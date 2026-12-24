# ats_blocklistd

An Apache Traffic Server (ATS) 10.x plugin that reports abusive HTTP clients and failed mutual-TLS (mTLS) handshakes to `blocklistd(8)` (`libblocklist`) for dynamic firewall blocking.

`ats_blocklistd` can run as a **global plugin** (`plugin.config`), a **remap plugin** (`remap.config`), or **both simultaneously** using an override model:
* **Global mode** acts as an aggressive catch-all for unmapped requests (such as `404` probes under `proxy.config.url_remap.remap_required=1`), malformed `400` requests, and rejected `STRICT` mTLS client connections.
* **Remap mode** overrides the global HTTP rules for specific mapped FQDNs or routes, allowing relaxed status-code thresholds, path scoping, and header bypasses per application.

---

## Prerequisites

* **Apache Traffic Server 10.x** (with `tsapi` CMake package and development headers)
* **`blocklistd`** Tested on NetBSD but should work on FreeBSD also
* **`yaml-cpp`**
* **OpenSSL** (matching the TLS library linked by ATS)
* **CMake 3.20+** and a **C++20** compiler

---

## Building & Installing

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Copy `build/ats_blocklistd.so` into your ATS plugin directory (for example, `/usr/pkg/libexec/trafficserver/` on NetBSD.

---

## Quick Start

### 1. Configure `blocklistd.conf`

ATS runs under an unprivileged user (commonly `nobody` or `trafficserver`), and `blocklistd` matches rules by service/port and rule name (`name` in YAML, or `mtls-strict-fail` for mTLS failures).

Add entries under `[local]` in `/etc/blocklistd.conf` and reload `blocklistd`:

```text
# /etc/blocklistd.conf
# adr/mask:port   type    proto   owner   name                    nfail   disable
[local]
http              stream  tcp     *       global-scanner-trap     3       1h
https             stream  tcp     *       global-scanner-trap     3       1h
https             stream  tcp     *       mtls-strict-fail        3       24h
https             stream  tcp     *       app-login               5       15m
```

```sh
service blocklistd reload
```

### 2. Create YAML Rulesets

#### Global Ruleset (`/usr/pkg/etc/trafficserver/blocklistd_global.yaml`)
Used by `plugin.config` to trap scanners hitting unmapped hosts/paths and clients failing `verify_client: STRICT` mTLS handshakes:

```yaml
# Report TLS connections that abort before completing handshake on SNIs
# configured with `verify_client: STRICT` in sni.yaml (defaults to true).
report_mtls_failures: true

rules:
  - name: global-scanner-trap
    match_type: prefix
    paths:
      - "/"
    statuses:
      - 400
      - 401
      - 403
      - 404
      - 405
      - 421
      - 444
```

#### Per-App Remap Ruleset (`/usr/pkg/etc/trafficserver/blocklistd_app.yaml`)
Used by `remap.config` to override the global HTTP rules for a specific application:

```yaml
rules:
  - name: app-login
    match_type: prefix # "prefix" (default) or "exact"
    paths:
      - path: "/api/v1/login"
        match_type: exact
        skip_headers:
          - "X-Internal-Healthcheck"
      - "/auth/"
    statuses:
      - 401
      - 403
```

### 3. Enable in ATS (`plugin.config` & `remap.config`)

#### Global (`plugin.config`)
```text
ats_blocklistd.so /usr/pkg/etc/trafficserver/blocklistd_global.yaml
```

#### Remap (`remap.config`)
```text
map https://example.com https://127.0.0.1:8443 \
  @plugin=ats_blocklistd.so @pparam=/usr/pkg/etc/trafficserver/blocklistd_app.yaml
```

> **Override Behavior:** When a request matches a remap rule with `@plugin=ats_blocklistd.so`, it unconditionally claims the transaction and suppresses `plugin.config` HTTP rules—even if the remap YAML matches zero paths or omits `404`. Remap rules that do *not* attach `ats_blocklistd.so` continue to be evaluated by the global ruleset.

---

## YAML Configuration Reference

| Key | Scope | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `report_mtls_failures` | Top-level (Global only) | `bool` | `true` | Reports TLS connections that fail handshake on SNIs enforcing `verify_client: STRICT`. Ignored in remap configs. |
| `rules` | Top-level | `list` | *(required unless `report_mtls_failures: true`)* | List of HTTP status/path matching rules. |
| `rules[].name` | Rule | `string` | `"unnamed"` | Rule identifier passed to `blocklist_sa_r()` (must match `name` in `blocklistd.conf`). |
| `rules[].match_type` | Rule | `string` | `"prefix"` | Default path matching mode for the rule: `"prefix"` or `"exact"`. |
| `rules[].statuses` | Rule | `list<int>` | *(required)* | HTTP response status codes that trigger a report to `blocklistd`. |
| `rules[].paths` | Rule | `list` | *(required)* | List of path strings (e.g. `"/auth/"`) or path mapping objects (`path`, `match_type`, `skip_headers`). Leading `/` is normalized automatically (`"/"` matches all paths in prefix mode). |
| `paths[].path` | Path object | `string` | *(required)* | URI path to match. |
| `paths[].match_type` | Path object | `string` | Rule `match_type` | Overrides the parent rule's `match_type` (`"prefix"` or `"exact"`) for this path. |
| `paths[].skip_headers` | Path object | `list<string>` | `[]` | Request header names that bypass this path entry when present and non-empty. |

---

## mTLS Failure Detection (`sni.yaml`)

When `report_mtls_failures: true` is set in the global YAML config, `ats_blocklistd` inspects closed TLS connections (`TS_VCONN_CLOSE_HOOK`) that failed prior to establishing an HTTP session (`TS_HTTP_SSN_START_HOOK`).

If OpenSSL's verify mode on that connection has `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` enabled—set automatically by ATS when `sni.yaml` (or `records.yaml`) specifies `verify_client: STRICT`—the client IP is reported to `blocklistd` under the rule name `mtls-strict-fail`. No duplicate FQDN list is required in `ats_blocklistd`'s YAML.

---

## Operational Notes & Commands

### Live Reload YAML Rulesets
Reload all active global and remap YAML files atomically without restarting ATS or dropping in-flight transactions:

```sh
traffic_ctl plugin msg ats_blocklistd reload
```

Check `diags.log` for reload confirmation (`Reloaded N rule(s) from '...'`). If a YAML file contains a syntax or validation error, the plugin logs an error and keeps the previous ruleset active.

### Reloading `remap.config` vs. Recompiling `.so`
* **Changing `remap.config` or YAML files:** `traffic_ctl config reload` cleanly creates new remap instances and tears down old ones while ref-counted snapshots protect in-flight transactions.
* **Recompiling `ats_blocklistd.so`:** When loaded in both `plugin.config` and `remap.config`, ATS keeps the shared library resident across `remap.config` reloads; restart `trafficserver` after replacing `ats_blocklistd.so` on disk.

### Debug Logging
Enable the `ats_blocklistd` debug tag in `records.yaml` or at runtime via `traffic_ctl`:

```sh
traffic_ctl config set proxy.config.diags.debug.enabled 1
traffic_ctl config set proxy.config.diags.debug.tags "ats_blocklistd"
```

### Inspect `blocklistd` State
```sh
blocklistctl dump -a
```

