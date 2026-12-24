#include "config.h"

#include <ts/ts.h>
#include <ts/remap.h>

#include <blocklist.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace {

using ats_blocklistd::load_yaml_ruleset;
using ats_blocklistd::MatchType;
using ats_blocklistd::Rule;
using ats_blocklistd::RuleSet;

constexpr char PLUGIN_NAME[] = "ats_blocklistd";
constexpr char MTLS_RULE_NAME[] = "mtls-strict-fail";
DbgCtl dbg_ctl{PLUGIN_NAME};

struct PluginInstance {
  std::string config_path;
  struct blocklist *bl_handle = nullptr;
  std::shared_ptr<const RuleSet> active_rules;

  ~PluginInstance() {
    if (bl_handle != nullptr) {
      blocklist_close(bl_handle);
    }
  }
};

using InstanceHandle = std::shared_ptr<PluginInstance>;

std::mutex instances_mutex;
std::unordered_set<PluginInstance *> active_instances;
bool shared_init_done = false;
int txn_arg_idx = -1;
int vconn_arg_idx = -1;
InstanceHandle global_instance;

// Unique static addresses used as tag values in ATS user-arg slots (never dereferenced).
char kTxnClaimedByRemap = 0;
char kTlsHandshakePending = 0;
char kTlsSessionEstablished = 0;

// Holds ref-counted snapshots so remap/YAML reloads cannot free data mid-transaction.
struct TxnMatchContext {
  InstanceHandle instance;
  std::shared_ptr<const RuleSet> ruleset_snapshot;
  std::vector<const Rule *> candidate_rules;
  bool is_global = false;
};

// Invoked via `traffic_ctl plugin msg ats_blocklistd reload`.
int handle_lifecycle_msg(TSCont /* contp */, TSEvent event, void *edata) {
  const auto *msg = static_cast<const TSPluginMsg *>(edata);
  if (event != TS_EVENT_LIFECYCLE_MSG || msg == nullptr ||
      msg->tag == nullptr || std::string_view(msg->tag) != PLUGIN_NAME) {
    return 0;
  }

  const std::string_view payload{
      msg->data != nullptr ? static_cast<const char *>(msg->data) : "",
      msg->data_size};

  if (payload == "reload") {
    std::lock_guard<std::mutex> lock(instances_mutex);
    for (PluginInstance *inst : active_instances) {
      std::string err;
      auto new_ruleset = load_yaml_ruleset(inst->config_path, err);
      if (new_ruleset == nullptr) {
        TSError("[%s] Reload failed for '%s': %s; keeping existing rules.",
                PLUGIN_NAME, inst->config_path.c_str(), err.c_str());
        continue;
      }
      const size_t rule_count = new_ruleset->rules.size();
      std::atomic_store(&inst->active_rules, std::move(new_ruleset));
      TSNote("[%s] Reloaded %zu rule(s) from '%s'.", PLUGIN_NAME, rule_count,
             inst->config_path.c_str());
    }
    return 0;
  }

  TSError("[%s] Unknown plugin msg '%.*s' (expected 'reload').", PLUGIN_NAME,
          static_cast<int>(payload.size()), payload.data());
  return 0;
}

bool ensure_shared_init() {
  std::lock_guard<std::mutex> lock(instances_mutex);
  if (shared_init_done) {
    return true;
  }

  if (TSUserArgIndexReserve(TS_USER_ARGS_TXN, PLUGIN_NAME,
                            "ats_blocklistd remap override flag",
                            &txn_arg_idx) != TS_SUCCESS) {
    TSError("[%s] Failed to reserve TSHttpTxn user arg index.", PLUGIN_NAME);
    return false;
  }

  if (TSUserArgIndexReserve(TS_USER_ARGS_VCONN, PLUGIN_NAME,
                            "ats_blocklistd TLS handshake state",
                            &vconn_arg_idx) != TS_SUCCESS) {
    TSError("[%s] Failed to reserve TSVConn user arg index.", PLUGIN_NAME);
    return false;
  }

  // Register one global reload listener shared across global and remap instances.
  TSCont msg_contp = TSContCreate(handle_lifecycle_msg, nullptr);
  TSLifecycleHookAdd(TS_LIFECYCLE_MSG_HOOK, msg_contp);
  shared_init_done = true;
  return true;
}

InstanceHandle create_instance(const std::string &config_path) {
  auto inst = std::make_shared<PluginInstance>();
  inst->config_path = config_path;

  std::string err;
  auto ruleset = load_yaml_ruleset(inst->config_path, err);
  if (ruleset == nullptr) {
    TSError("[%s] Failed to load ruleset from '%s': %s", PLUGIN_NAME,
            config_path.c_str(), err.c_str());
    return nullptr;
  }
  std::atomic_store(&inst->active_rules, std::move(ruleset));

  errno = 0;
  inst->bl_handle = blocklist_open();
  if (inst->bl_handle == nullptr) {
    TSError("[%s] blocklist_open() failed for '%s': %s (errno=%d)", PLUGIN_NAME,
            config_path.c_str(), std::strerror(errno), errno);
    return nullptr;
  }

  std::lock_guard<std::mutex> lock(instances_mutex);
  active_instances.insert(inst.get());
  return inst;
}

void report_to_blocklistd(const PluginInstance &inst, TSVConn vc,
                          const char *rule_name, int status = 0) {
  if (vc == nullptr) {
    return;
  }

  const int client_fd = TSVConnFdGet(vc);
  const sockaddr *client_sa = TSNetVConnRemoteAddrGet(vc);
  if (client_fd < 0 || client_sa == nullptr) {
    Dbg(dbg_ctl,
        "Rule '%s' matched (status=%d), but client socket is unavailable "
        "(closed early)",
        rule_name, status);
    return;
  }

  const socklen_t salen = (client_sa->sa_family == AF_INET6)
                              ? sizeof(sockaddr_in6)
                              : sizeof(sockaddr_in);

  errno = 0;
  if (blocklist_sa_r(inst.bl_handle, BLOCKLIST_AUTH_FAIL, client_fd, client_sa,
                     salen, rule_name) < 0) {
    TSError("[%s] blocklist_sa_r failed for rule '%s' (config='%s', status=%d, "
            "fd=%d): %s (errno=%d)",
            PLUGIN_NAME, rule_name, inst.config_path.c_str(), status, client_fd,
            std::strerror(errno), errno);
  } else {
    Dbg(dbg_ctl,
        "Reported event for rule '%s' (status=%d) to blocklistd (fd=%d)",
        rule_name, status, client_fd);
  }
}

bool contains_skip_header(TSMBuffer bufp, TSMLoc hdr_loc,
                          const std::vector<std::string> &headers) {
  for (const std::string &hdr_name : headers) {
    TSMLoc field_loc = TSMimeHdrFieldFind(bufp, hdr_loc, hdr_name.data(),
                                          static_cast<int>(hdr_name.size()));
    if (field_loc == TS_NULL_MLOC) {
      continue;
    }

    int header_len = 0;
    const char *header_val =
        TSMimeHdrFieldValueStringGet(bufp, hdr_loc, field_loc, 0, &header_len);
    TSHandleMLocRelease(bufp, hdr_loc, field_loc);

    if (header_val != nullptr && header_len > 0) {
      Dbg(dbg_ctl, "Bypassing rule due to present header '%s'",
          hdr_name.c_str());
      return true;
    }
  }
  return false;
}

bool path_matches(std::string_view req_path, MatchType match_type,
                  std::string_view pattern) {
  if (match_type == MatchType::Exact) {
    return req_path == pattern;
  }
  return req_path.size() >= pattern.size() &&
         req_path.substr(0, pattern.size()) == pattern;
}

std::vector<const Rule *> match_request_rules(TSMBuffer bufp, TSMLoc hdr_loc,
                                              TSMLoc url_loc,
                                              const RuleSet &ruleset) {
  int path_len = 0;
  const char *path_ptr = TSUrlPathGet(bufp, url_loc, &path_len);
  const std::string_view req_path(path_ptr != nullptr ? path_ptr : "",
                                  path_len);

  std::vector<const Rule *> matched;
  for (const auto &rule : ruleset.rules) {
    for (const auto &entry : rule.paths) {
      if (!path_matches(req_path, entry.match_type, entry.path)) {
        continue;
      }

      if (!entry.skip_headers.empty() &&
          contains_skip_header(bufp, hdr_loc, entry.skip_headers)) {
        continue;
      }

      matched.push_back(&rule);
      break;
    }
  }
  return matched;
}

void check_response_status(TSHttpTxn txnp, const TxnMatchContext &txn_ctx) {
  // Yield to remap-level override if a remap instance claimed this transaction.
  if (txn_ctx.is_global &&
      TSUserArgGet(txnp, txn_arg_idx) == &kTxnClaimedByRemap) {
    return;
  }

  TSMBuffer resp_bufp;
  TSMLoc resp_hdr_loc;
  if (TSHttpTxnClientRespGet(txnp, &resp_bufp, &resp_hdr_loc) != TS_SUCCESS) {
    return;
  }

  const int status =
      static_cast<int>(TSHttpHdrStatusGet(resp_bufp, resp_hdr_loc));
  TSHandleMLocRelease(resp_bufp, TS_NULL_MLOC, resp_hdr_loc);

  for (const Rule *rule : txn_ctx.candidate_rules) {
    if (rule->statuses.find(status) != rule->statuses.end()) {
      TSHttpSsn ssnp = TSHttpTxnSsnGet(txnp);
      TSVConn vc = (ssnp != nullptr) ? TSHttpSsnClientVConnGet(ssnp) : nullptr;
      report_to_blocklistd(*txn_ctx.instance, vc, rule->name.c_str(), status);
      break;
    }
  }
}

int handle_txn_event(TSCont contp, TSEvent event, void *edata) {
  auto *txnp = static_cast<TSHttpTxn>(edata);
  auto *txn_ctx = static_cast<TxnMatchContext *>(TSContDataGet(contp));

  switch (event) {
  // Response status is unavailable during remap; inspect it once ATS prepares the client response.
  case TS_EVENT_HTTP_SEND_RESPONSE_HDR:
    if (txn_ctx != nullptr) {
      check_response_status(txnp, *txn_ctx);
    }
    break;
  // Always clean up per-transaction state here so aborted transactions do not leak.
  case TS_EVENT_HTTP_TXN_CLOSE:
    delete txn_ctx;
    TSContDestroy(contp);
    break;
  default:
    break;
  }

  TSHttpTxnReenable(txnp, TS_EVENT_HTTP_CONTINUE);
  return 0;
}

// Global HTTP hook: catches unmapped 404s (remap_required=1) and early 400 parse errors.
int handle_global_read_req(TSCont /* contp */, TSEvent event, void *edata) {
  auto *txnp = static_cast<TSHttpTxn>(edata);

  if (event == TS_EVENT_HTTP_READ_REQUEST_HDR && global_instance != nullptr) {
    auto ruleset = std::atomic_load(&global_instance->active_rules);
    TSMBuffer req_bufp;
    TSMLoc req_hdr_loc;

    if (ruleset != nullptr && !ruleset->rules.empty() &&
        TSHttpTxnClientReqGet(txnp, &req_bufp, &req_hdr_loc) == TS_SUCCESS) {
      TSMLoc url_loc;
      if (TSHttpHdrUrlGet(req_bufp, req_hdr_loc, &url_loc) == TS_SUCCESS) {
        auto matched =
            match_request_rules(req_bufp, req_hdr_loc, url_loc, *ruleset);
        TSHandleMLocRelease(req_bufp, req_hdr_loc, url_loc);

        if (!matched.empty()) {
          auto *txn_ctx = new TxnMatchContext{
              global_instance, std::move(ruleset), std::move(matched), true};
          TSCont txn_contp = TSContCreate(handle_txn_event, nullptr);
          TSContDataSet(txn_contp, txn_ctx);
          TSHttpTxnHookAdd(txnp, TS_HTTP_SEND_RESPONSE_HDR_HOOK, txn_contp);
          TSHttpTxnHookAdd(txnp, TS_HTTP_TXN_CLOSE_HOOK, txn_contp);
        }
      }
      TSHandleMLocRelease(req_bufp, TS_NULL_MLOC, req_hdr_loc);
    }
  }

  TSHttpTxnReenable(txnp, TS_EVENT_HTTP_CONTINUE);
  return 0;
}

// Global TLS lifecycle hooks: detects clients that fail STRICT mTLS before HTTP starts.
int handle_global_tls_event(TSCont /* contp */, TSEvent event, void *edata) {
  switch (event) {
  case TS_EVENT_VCONN_START: {
    auto *vc = static_cast<TSVConn>(edata);
    if (vc != nullptr && TSVConnIsSsl(vc)) {
      TSUserArgSet(vc, vconn_arg_idx, &kTlsHandshakePending);
    }
    TSVConnReenable(vc);
    break;
  }

  case TS_EVENT_HTTP_SSN_START: {
    auto *ssnp = static_cast<TSHttpSsn>(edata);
    TSVConn vc = TSHttpSsnClientVConnGet(ssnp);
    if (vc != nullptr) {
      TSUserArgSet(vc, vconn_arg_idx, &kTlsSessionEstablished);
    }
    TSHttpSsnReenable(ssnp, TS_EVENT_HTTP_CONTINUE);
    break;
  }

  case TS_EVENT_VCONN_CLOSE: {
    auto *vc = static_cast<TSVConn>(edata);
    if (vc != nullptr && global_instance != nullptr &&
        TSUserArgGet(vc, vconn_arg_idx) == &kTlsHandshakePending) {
      auto ruleset = std::atomic_load(&global_instance->active_rules);
      TSSslConnection ssl_conn = TSVConnSslConnectionGet(vc);
      auto *ssl = reinterpret_cast<SSL *>(ssl_conn);

      // Report only if enabled and sni.yaml/records.yaml enforced verify_client: STRICT.
      if (ruleset != nullptr && ruleset->report_mtls_failures &&
          ssl != nullptr &&
          (SSL_get_verify_mode(ssl) & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0) {
        report_to_blocklistd(*global_instance, vc, MTLS_RULE_NAME);
      }
    }
    TSVConnReenable(vc);
    break;
  }

  default:
    break;
  }

  return 0;
}

} // namespace

// Global plugin entry point (plugin.config): ats_blocklistd.so /path/to/global.yaml
void TSPluginInit(int argc, const char *argv[]) {
  TSPluginRegistrationInfo info{};
  info.plugin_name = PLUGIN_NAME;
  info.vendor_name = "Apache Software Foundation";
  info.support_email = "dev@trafficserver.apache.org";

  if (TSPluginRegister(&info) != TS_SUCCESS) {
    TSError("[%s] Plugin registration failed.", PLUGIN_NAME);
    return;
  }

  if (argc < 2 || argv[1] == nullptr || argv[1][0] == '\0') {
    TSError("[%s] Missing config file argument in plugin.config.", PLUGIN_NAME);
    return;
  }

  if (!ensure_shared_init()) {
    TSError("[%s] Global initialization aborted during shared setup.",
            PLUGIN_NAME);
    return;
  }

  global_instance = create_instance(argv[1]);
  if (global_instance == nullptr) {
    TSError("[%s] Global initialization failed for config '%s'.", PLUGIN_NAME,
            argv[1]);
    return;
  }

  TSCont http_contp = TSContCreate(handle_global_read_req, nullptr);
  TSHttpHookAdd(TS_HTTP_READ_REQUEST_HDR_HOOK, http_contp);

  TSCont tls_contp = TSContCreate(handle_global_tls_event, nullptr);
  TSHttpHookAdd(TS_VCONN_START_HOOK, tls_contp);
  TSHttpHookAdd(TS_HTTP_SSN_START_HOOK, tls_contp);
  TSHttpHookAdd(TS_VCONN_CLOSE_HOOK, tls_contp);

  Dbg(dbg_ctl, "Initialized global plugin with config '%s'", argv[1]);
}

// Remap plugin entry points (remap.config): @plugin=ats_blocklistd.so @pparam=/path/to/app.yaml
TSReturnCode TSRemapInit(TSRemapInterface *api_info, char * /* errbuf */,
                         int /* errbuf_size */) {
  if (api_info == nullptr || api_info->size < sizeof(TSRemapInterface)) {
    TSError("[%s] Invalid TSRemapInterface.", PLUGIN_NAME);
    return TS_ERROR;
  }

  if (!ensure_shared_init()) {
    return TS_ERROR;
  }

  return TS_SUCCESS;
}

TSReturnCode TSRemapNewInstance(int argc, char *argv[], void **ih,
                                char * /* errbuf */, int /* errbuf_size */) {
  if (argc < 3) {
    TSError("[%s] Missing @pparam=<path-to-yaml> in remap.config.",
            PLUGIN_NAME);
    return TS_ERROR;
  }

  auto inst = create_instance(argv[2]);
  if (inst == nullptr) {
    return TS_ERROR;
  }

  *ih = new InstanceHandle(std::move(inst));
  Dbg(dbg_ctl, "Initialized remap instance with config '%s'", argv[2]);
  return TS_SUCCESS;
}

void TSRemapDeleteInstance(void *ih) {
  auto *handle = static_cast<InstanceHandle *>(ih);
  if (handle == nullptr) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(instances_mutex);
    active_instances.erase(handle->get());
  }
  delete handle;
}

TSRemapStatus TSRemapDoRemap(void *ih, TSHttpTxn txnp,
                             TSRemapRequestInfo *rri) {
  auto *handle = static_cast<InstanceHandle *>(ih);
  if (handle == nullptr || *handle == nullptr || rri == nullptr) {
    return TSREMAP_NO_REMAP;
  }

  // Unconditionally claim this transaction so strict global HTTP rules yield to remap.
  TSUserArgSet(txnp, txn_arg_idx, &kTxnClaimedByRemap);

  const InstanceHandle &inst = *handle;
  auto ruleset = std::atomic_load(&inst->active_rules);
  if (ruleset == nullptr || ruleset->rules.empty()) {
    return TSREMAP_NO_REMAP;
  }

  auto matched_uri_rules = match_request_rules(
      rri->requestBufp, rri->requestHdrp, rri->requestUrl, *ruleset);
  if (matched_uri_rules.empty()) {
    return TSREMAP_NO_REMAP;
  }

  // Defer status evaluation to the response phase via a per-transaction continuation.
  auto *txn_ctx = new TxnMatchContext{inst, std::move(ruleset),
                                      std::move(matched_uri_rules), false};
  TSCont txn_contp = TSContCreate(handle_txn_event, nullptr);
  TSContDataSet(txn_contp, txn_ctx);

  TSHttpTxnHookAdd(txnp, TS_HTTP_SEND_RESPONSE_HDR_HOOK, txn_contp);
  TSHttpTxnHookAdd(txnp, TS_HTTP_TXN_CLOSE_HOOK, txn_contp);

  return TSREMAP_NO_REMAP;
}
