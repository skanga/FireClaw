# JProxy Architecture

## Components

- `ProxyServer`  
  Runs LittleProxy for HTTP/HTTPS proxying. In MITM mode it decrypts HTTPS traffic and applies outbound/inbound threat scanning.

- `GatewayProxy`  
  Local TCP proxy (`gateway_local_port` -> `gateway_target_port`) with bidirectional payload scanning using gateway protocol tagging.

- `SshWatcher`  
  Polls local socket tables and emits `SSH_CONNECT` threat events for newly observed SSH sessions.

- `ThreatRules`  
  Named regex rules for EXFIL/INJECTION categories.

- `RequestRewriter`
  Applies config-driven outbound request mutations (header/query actions) on CONNECT and request stages.

- `ThreatEmitter`  
  Writes `threats.jsonl` and rotating `jproxy.log` with deduplication.

- `JProxyMain` + `MonitorRuntime`  
  CLI entrypoint and runtime orchestration for `start|stop|status|threats`, plus component enable/disable toggles from configData.

## Data flow

1. Traffic enters HTTP proxy or gateway proxy.
2. Outbound requests are evaluated against `request_rewrite_rules` and mutated when rules match.
3. Payload text (headers/body/chunks) is scanned with `ThreatRules`.
4. Matches become `Threat` records.
5. `ThreatEmitter` deduplicates and writes structured JSONL/app logs.
6. CLI `status`/`threats` reads recent JSONL entries through `ThreatStore`.

## Runtime artifacts

- Threat log: `<log_dir>/threats.jsonl`
- App log: `<log_dir>/jproxy.log`
- PID file: `<log_dir>/monitor.pid`
- MITM CA cert: `<cert_dir>/<ca_alias>.pem` (default `jproxy-mitm.pem`)
