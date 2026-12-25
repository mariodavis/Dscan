# DScan Architecture

## Goals

- Show useful network context immediately (no long blocking scan).
- Stream normalized scan events to the UI in real time.
- Keep scanning safe: validated inputs, bounded concurrency, timeouts, cancellable jobs.
- Work self-hosted without paid services.

## Event model

Backend emits typed SSE events:

```json
{"type":"HostDiscovered","data":{"scan_id":"...","host":{...}}}
{"type":"PortUpdated","data":{"scan_id":"...","ip":"...","ports":[...]}}
{"type":"FingerprintReady","data":{"scan_id":"...","host":{...}}}
{"type":"VulnMatched","data":{"scan_id":"...","ip":"...","vulns":[...],"risk_score":42}}
{"type":"ScanProgress","data":{"scan_id":"...","stage":"stage2_fingerprint","message":"...","completed":3,"total":10}}
{"type":"ScanError","data":{"scan_id":"...","message":"...","fatal":false}}
{"type":"ScanComplete","data":{"scan_id":"...","message":"...","total_hosts":10}}
```

SSE endpoint replays in-memory event history for a scan, then tails live broadcast events. This makes the UI resilient to late subscription/rerender.

## Pipeline

### Stage 0 — Local context
- `ip -4 route show default` -> default gateway
- `ip neigh show` -> ARP/neighbor cache hosts
- Emits `HostDiscovered` immediately for gateway/known neighbors.

### Stage 1 — Discovery / triage
- Input parsed by `util::validate` (`IpAddr`, `IpNet`, strict hostname).
- CIDR expanded (bounded) and probed with async TCP connect sweep (Tokio tasks + timeout).
- Produces live hosts/open ports before deep fingerprinting.

### Stage 2 — Fingerprinting
- For each live host, runs:
  ```bash
  nmap -Pn -T4 -oX - -p <ports> -sV [-O] -- <target>
  ```
- Concurrency controlled by `tokio::sync::Semaphore`.
- Per-command timeout via `tokio::time::timeout`.
- Cancellation via atomic scan flag checked between/around stages.
- XML parsed by `quick-xml` into normalized `HostRecord`/`ServiceInfo`/`VulnMatch`.

### Stage 3 — CVE matching / deep analysis
- Local CVE index loaded from `DSCAN_CVE_DIR/*.json`.
- CPE prefix and product/version/banner heuristics produce immediate `VulnMatch` records.
- Deep NSE scan is on-demand:
  ```bash
  nmap -Pn -T4 -oX - -p <ports> -sV --script vuln -- <target>
  ```
- Detailed profile may run deep checks for high-risk ports.

## Persistence

SQLite tables:
- `scans(scan_id, target, created_at)`
- `host_snapshots(scan_id, target, ip, ..., data_json, created_at)`
- `port_observations(target, ip, port, protocol, banner_hash, service, banner, last_seen)`

`banner_hash` is SHA-256 of banner/product text. Rescan delta compares current observations against prior `(target,ip,port,protocol)` records and reports added/changed/removed.

## Frontend data flow

1. `useScanStream` POSTs `/api/scans`.
2. Opens `EventSource` to `/api/scans/:id/events`.
3. Event payloads are queued and merged into host state on `requestAnimationFrame` (batching).
4. `TopologyGraph` applies incremental `vis-data` DataSet add/update/remove; physics is disabled after stabilization to prevent layout jitter.
5. Host panel renders selected node details and can trigger `/deep`.

## Safety controls

- Reject empty/overlong/control/malformed targets.
- Reject shell metacharacters (`;|&$\`><"'(){}\\` etc.).
- CIDR caps: IPv4 `/20`, IPv6 `/112`.
- No shell execution; commands use arg vectors.
- `--` passed before nmap target.
- Scan cancellation and command timeouts.
- Deep scan endpoint validates IP/hostname and port list.
