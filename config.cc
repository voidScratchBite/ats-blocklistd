#include "config.h"

#include <yaml-cpp/yaml.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <optional>
#include <string_view>

namespace ats_blocklistd {
namespace {

std::string normalize_path(std::string_view raw) {
  while (!raw.empty() && raw.front() == '/') {
    raw.remove_prefix(1);
  }
  return std::string(raw);
}

MatchType parse_match_type(const YAML::Node &node, MatchType parent) {
  if (node && node.IsScalar() && node.as<std::string>() == "exact") {
    return MatchType::Exact;
  }
  return parent;
}

std::optional<PathEntry> parse_path_entry(const YAML::Node &node,
                                          MatchType default_match) {
  PathEntry entry;
  entry.match_type = default_match;
  std::string raw_path;

  if (node.IsScalar()) {
    raw_path = node.as<std::string>();
  } else if (node.IsMap() && node["path"] && node["path"].IsScalar()) {
    raw_path = node["path"].as<std::string>();
    entry.match_type = parse_match_type(node["match_type"], default_match);

    if (const auto sh_node = node["skip_headers"];
        sh_node && sh_node.IsSequence()) {
      for (const auto &h : sh_node) {
        if (h.IsScalar()) {
          entry.skip_headers.push_back(h.as<std::string>());
        }
      }
    }
  }

  if (raw_path.empty()) {
    return std::nullopt;
  }

  entry.path = normalize_path(raw_path);
  return entry;
}

} // namespace

std::shared_ptr<const RuleSet> load_yaml_ruleset(const std::string &filepath,
                                                 std::string &err_out) {
  errno = 0;
  std::ifstream file(filepath);
  if (!file.is_open()) {
    err_out = "Cannot open config '" + filepath + "': " + std::strerror(errno);
    return nullptr;
  }
  file.close();

  auto ruleset = std::make_shared<RuleSet>();

  try {
    const YAML::Node root = YAML::LoadFile(filepath);
    if (!root || !root.IsMap()) {
      err_out = "Config '" + filepath + "' is empty or not a YAML mapping.";
      return nullptr;
    }

    if (const auto mtls_node = root["report_mtls_failures"]; mtls_node) {
      if (!mtls_node.IsScalar()) {
        err_out = "Config '" + filepath +
                  "' has non-boolean 'report_mtls_failures'.";
        return nullptr;
      }
      ruleset->report_mtls_failures = mtls_node.as<bool>();
    }

    const YAML::Node rules_node = root["rules"];
    if (rules_node) {
      if (!rules_node.IsSequence()) {
        err_out = "Config '" + filepath + "' has non-sequence 'rules'.";
        return nullptr;
      }

      for (const auto &item : rules_node) {
        if (!item.IsMap()) {
          err_out = "Config '" + filepath + "' contains a non-map rule entry.";
          return nullptr;
        }

        Rule rule;
        rule.name = (item["name"] && item["name"].IsScalar())
                        ? item["name"].as<std::string>()
                        : "unnamed";
        const MatchType default_match =
            parse_match_type(item["match_type"], MatchType::Prefix);

        if (const auto st_node = item["statuses"];
            st_node && st_node.IsSequence()) {
          for (const auto &s : st_node) {
            const int status = s.as<int>();
            if (status < 100 || status > 599) {
              err_out = "Rule '" + rule.name + "' in '" + filepath +
                        "' has invalid HTTP status code " +
                        std::to_string(status) + ".";
              return nullptr;
            }
            rule.statuses.insert(status);
          }
        }

        if (const auto paths_node = item["paths"];
            paths_node && paths_node.IsSequence()) {
          for (const auto &p : paths_node) {
            if (auto entry = parse_path_entry(p, default_match)) {
              rule.paths.push_back(std::move(*entry));
            }
          }
        }

        if (rule.statuses.empty() || rule.paths.empty()) {
          err_out = "Rule '" + rule.name + "' in '" + filepath +
                    "' must define non-empty 'statuses' and 'paths'.";
          return nullptr;
        }

        ruleset->rules.push_back(std::move(rule));
      }
    }
  } catch (const YAML::Exception &e) {
    err_out = "YAML parse error in '" + filepath + "': " + e.what();
    return nullptr;
  }

  // Allow an empty 'rules' list only if mTLS failure reporting is enabled.
  if (ruleset->rules.empty() && !ruleset->report_mtls_failures) {
    err_out = "No valid rules loaded from '" + filepath +
              "' and 'report_mtls_failures' is false.";
    return nullptr;
  }

  return ruleset;
}

} // namespace ats_blocklistd
