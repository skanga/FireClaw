# JProxy

JProxy is a Java-based HTTP/HTTPS monitoring proxy with MITM interception, gateway TCP proxying, threat detection, and JSONL threat logging capabilities.

## Build

```bash
mvn clean package
```

## Test suites

Running all tests provides approx 90% code coverage, but it is significantly slower
```bash
mvn clean package -DskipTests -> 5.49 sec
mvn test -Pfast-tests -> 15.28 sec
mvn test -Pall-tests -> 52.32 sec
```
Here are the various available options:
```bash
# Fast unit/component checks (default)
mvn test

# Fast unit/component checks (explicit profile)
mvn test -Pfast-tests

# Full test suite (fast + e2e + perf)
mvn test -Pall-tests

# End-to-end system coverage
mvn test -Pe2e-tests

# Performance/stress checks (includes 300 concurrent HTTP requests)
mvn test -Pperf-tests
```

`mvn test` is intentionally fast by default (`e2e` and `perf` groups are excluded).
Use `-Pall-tests` for a single full-suite run.
See `docs/testing.md` for profile behavior and CI recommendations.

Jar output:

```text
target/JProxy-0.0.1.jar
```

## CLI

```bash
java -jar target/JProxy-0.0.1.jar start
java -jar target/JProxy-0.0.1.jar start --no-mitm
java -jar target/JProxy-0.0.1.jar start --insecure-upstream-tls
java -jar target/JProxy-0.0.1.jar stop
java -jar target/JProxy-0.0.1.jar status
java -jar target/JProxy-0.0.1.jar threats --limit 50
```

## Runtime directories

- `target/`: Maven build output (jar, reports, shaded artifacts).
- `log_dir`: runtime logs (`threats.jsonl`, `jproxy.log`, `monitor.pid`).
  Default is the OS temp dir + `jproxy` (for example `%TEMP%\\jproxy` on Windows).
- `cert_dir`: MITM CA and cert material. Default is `certs/` (includes generated CA password file `.jproxy-ca-password` when `ca_password` is unset).

`build/` is not required by JProxy runtime. You may see `build/...` paths in tests;
those are test fixtures/examples, not required directories for running JProxy.

## Proxy usage

Route clients through:

```text
http://127.0.0.1:8888
```

By default JProxy only accepts local clients (localhost), but you can set `allow_remote_clients: true` to permit remote access.

No-MITM tunnel mode requires no CA trust changes.

MITM mode requires trusting the generated CA (`<cert_dir>/<ca_alias>.pem`, default `certs/jproxy-mitm.pem`) for your client/runtime. For one-off curl testing, pass the CA explicitly:

```bash
curl -v --proxy http://127.0.0.1:8888 --cacert certs/jproxy-mitm.pem https://example.com
```

By default, MITM mode validates upstream TLS certificates strictly. For lab/testing environments only, you can override this with `--insecure-upstream-tls` or `insecure_upstream_tls: true`.

On first startup after the MITM stack migration, JProxy rotates legacy CA material once. If you previously trusted an older CA, re-import `certs/jproxy-mitm.pem`.

On Windows, curl uses schannel so revocation checks can block local CA chains, add --ssl-no-revoke to fix this like shown here:

```bash
curl -v --proxy http://127.0.0.1:8888 --cacert certs/jproxy-mitm.pem --ssl-no-revoke https://example.com
```

## Config file

Use:

```bash
java -jar target/JProxy-0.0.1.jar start --config path/to/config.json
```

Supported keys include:

- `http_proxy_port`
- `gateway_local_port`
- `gateway_target_port`
- `allow_remote_clients`
- `max_concurrent_connections`
- `ca_common_name`
- `ca_alias`
- `ca_password`
- `ca_organization`
- `ca_organizational_unit_name`
- `cert_organization`
- `cert_organizational_unit_name`
- `log_dir`
- `log_level`
- `max_scan_bytes`
- `scan_overlap_bytes`
- `dedup_window_secs`
- `app_log_max_bytes`
- `app_log_backups`
- `threat_log_max_bytes`
- `threat_log_backups`
- `enable_http_proxy`
- `enable_gateway_proxy`
- `enable_ssh_watcher`
- `enable_mitm`
- `insecure_upstream_tls`
- `request_rewrite_rules`

See `config/jproxy.sample.json` for a complete example.

`ca_password` is optional. When omitted or blank, JProxy generates a strong random PKCS#12 password on first run and stores it at `<cert_dir>/.jproxy-ca-password` with owner-only permissions where supported. If you explicitly set `ca_password: "changeit"`, JProxy logs a startup warning.

### request_rewrite_rules

`request_rewrite_rules` is a JSON array of rewrite rules. Each rule has:

- `id` (string)
- `enabled` (boolean, optional, defaults to `true`)
- `when` (optional matcher object)
- `actions` (array of actions)

`when` supports:

- `stages`: `connect` and/or `request`
- `methods`: list of HTTP methods
- `host_regex`
- `path_regex` (request stage only)
- `header_equals`: exact header match map

`actions` support:

- `type`: `header` or `query_param`
- `name`
- `value`
- `mode`: `set_if_absent`, `overwrite`, `append`

Notes:

- CONNECT requests are processed for matching/rules in MITM and non-MITM flows.
- Query-param actions are not applicable on CONNECT and are skipped with a warning.
- Query-param/header injection applies to decrypted HTTPS requests in MITM mode.

## Environment overrides (`JPROXY_*`)

You can override config values via environment variables, which is useful for
containers and cloud deployments.

Resolution order is:

1. Built-in defaults
2. JSON config file (`--config`)
3. `JPROXY_*` environment variables
4. CLI flags (`--no-mitm`, `--insecure-upstream-tls`)

Environment variable names are the config keys uppercased and prefixed with
`JPROXY_`.

`request_rewrite_rules` does not have an environment variable override in v1.

Examples:

```bash
export JPROXY_HTTP_PROXY_PORT=9191
export JPROXY_ENABLE_GATEWAY_PROXY=false
export JPROXY_LOG_DIR=/var/log/jproxy
export JPROXY_IDLE_TIMEOUT_MS=45000
```

Common variables include:

- `JPROXY_HTTP_PROXY_PORT`
- `JPROXY_GATEWAY_LOCAL_PORT`
- `JPROXY_GATEWAY_TARGET_PORT`
- `JPROXY_ENABLE_HTTP_PROXY`
- `JPROXY_ENABLE_GATEWAY_PROXY`
- `JPROXY_ALLOW_REMOTE_CLIENTS`
- `JPROXY_MAX_CONCURRENT_CONNECTIONS`
- `JPROXY_CERT_DIR`
- `JPROXY_CA_COMMON_NAME`
- `JPROXY_CA_ALIAS`
- `JPROXY_CA_PASSWORD`
- `JPROXY_CA_ORGANIZATION`
- `JPROXY_CA_ORGANIZATIONAL_UNIT_NAME`
- `JPROXY_CERT_ORGANIZATION`
- `JPROXY_CERT_ORGANIZATIONAL_UNIT_NAME`
- `JPROXY_IDLE_TIMEOUT_MS`
- `JPROXY_CONNECT_TIMEOUT_MS`
- `JPROXY_LOG_LEVEL`
- `JPROXY_LOG_DIR`
- `JPROXY_MAX_SCAN_BYTES`
- `JPROXY_SCAN_OVERLAP_BYTES`
- `JPROXY_DEDUP_WINDOW_SECS`
- `JPROXY_APP_LOG_MAX_BYTES`
- `JPROXY_APP_LOG_BACKUPS`
- `JPROXY_THREAT_LOG_MAX_BYTES`
- `JPROXY_THREAT_LOG_BACKUPS`
- `JPROXY_ENABLE_MITM`
- `JPROXY_INSECURE_UPSTREAM_TLS`
- `JPROXY_ENABLE_SSH_WATCHER`
- `JPROXY_SSH_POLL_INTERVAL`

## Docker

```bash
docker compose -f docker-compose.jproxy.yml up --build -d
docker compose -f docker-compose.jproxy.yml down
```

`docker-compose.jproxy.yml` persists runtime data at `/tmp/jproxy`, mounts
`./config/jproxy.sample.json` as `/config/config.json`, sets default `JPROXY_*`
overrides for container use, and includes a healthcheck plus 10-second stop
grace period.

## Verification script

Run both no-MITM and MITM curl checks using powershell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/validate-proxy.ps1
```

Or from Python:

```bash
python scripts/validate-proxy.py
```

Or with the standalone Java validator (uses OkHttp and validates both no-MITM and MITM flows):

```bash
scripts/validate-proxy-ok.sh
```

```powershell
scripts\validate-proxy-java.bat
```

`stop` only terminates processes that match JProxy PID metadata and process fingerprint checks; it refuses to kill unknown/non-JProxy processes.
