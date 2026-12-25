# DScan

DScan is a fast, visual network topology mapper and scanner built for self-hosted, open-source use. It streams discovery results to a dark terminal-inspired React UI so hosts appear on the graph immediately while fingerprinting and local CVE matching continue in the background.

[![GitHub](https://img.shields.io/badge/GitHub-mariodavis%2FDscan-0f172a?logo=github)](https://github.com/mariodavis/Dscan)
[![Live UI](https://img.shields.io/badge/Vercel-Live%20UI-000000?logo=vercel)](https://frontend-rose-two-htqky04wze.vercel.app)

![DScan prototype](docs/prototype.jpeg)

## What it does

- **Stage 0 — Instant local context (<1s):** reads local route/default gateway and Linux neighbor/ARP cache (`ip route`, `ip neigh`) to place known hosts/gateway on the canvas immediately.
- **Stage 1 — Fast discovery:** validates the target, expands CIDRs/hosts, and runs an async TCP sweep for rapid live-host/open-port triage (no blocking full-subnet `nmap -A`).
- **Stage 2 — Targeted fingerprinting (bounded):** runs `nmap -sV -O -Pn -T4 -oX -` only on discovered hosts/open ports with Tokio semaphore concurrency, per-job timeouts, and cancellation.
- **Stage 3 — Local CVE matching + on-demand deep scan:** matches parsed CPE/banner data against a local JSON CVE index immediately; runs NSE vuln scripts only on demand (or risky ports in Detailed profile).
- **Live UI:** SSE event stream (`HostDiscovered`, `PortUpdated`, `FingerprintReady`, `VulnMatched`, `ScanProgress`, `ScanError`, `ScanComplete`) updates a `vis-network` graph in batches without freezing.
- **Persistence:** SQLite snapshots + port observations keyed by `(target, ip, port, protocol, banner_hash)` for rescan deltas.

## Stack

| Layer | Tech |
|---|---|
| Backend | Rust, Tokio, Axum, quick-xml, rusqlite |
| Frontend | React (JSX), Vite, Tailwind CSS, vis-network |
| Scan engine | Nmap (`-oX -` XML output), Linux `ip` tools |
| Streaming | Server-Sent Events (SSE) |
| Storage | SQLite (local file) |

## Repository layout

```text
.
├── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   └── prototype.jpeg
├── dscan/                  # Rust backend
│   ├── Cargo.toml
│   ├── cve_data/           # local CVE index JSON files
│   └── src/
│       ├── api/            # HTTP routes + SSE
│       ├── context/        # local ARP/route/gateway discovery
│       ├── models/         # typed scan events/models
│       ├── scan/           # pipeline, discovery, nmap, XML parsing
│       ├── store/          # SQLite snapshots/deltas
│       ├── util/           # target validation
│       └── vuln/           # local CVE matching
└── frontend/               # React + Vite UI
    └── src/
        ├── api/            # backend client
        ├── components/     # graph UI
        └── hooks/          # SSE stream + batched state
```

## Quick start (local)

### Prerequisites

- Linux (Stage 0 uses `ip route` / `ip neigh`; other stages work cross-platform where `nmap` is available)
- Rust stable
- Node.js 18+
- `nmap` in `PATH`

Check:

```bash
cargo --version
node --version
nmap --version
```

### 1) Run backend

```bash
cd dscan
cargo run
```

Backend starts on `http://127.0.0.1:3000` by default.

Environment variables:

```bash
DSCAN_ADDR=127.0.0.1:3000      # bind address
DSCAN_DB=./dscan.db            # SQLite path
DSCAN_CVE_DIR=./cve_data       # local CVE JSON directory
```

### 2) Run frontend

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL (usually `http://127.0.0.1:5173`).

To point the UI at a non-default backend:

```bash
VITE_API_BASE=http://127.0.0.1:3000 npm run dev
```

## Usage

1. Start backend + frontend.
2. Enter a target: IPv4/IPv6, CIDR, or hostname.
   - IPv4 CIDR limit: `/20` max (safety guard)
   - IPv6 CIDR limit: `/112` max
3. Pick profile:
   - **Fast:** discovery + service/version fingerprint.
   - **Detailed:** adds OS detection and deeper risky-port checks.
4. Watch nodes/edges appear live.
5. Click a node to inspect ports, banners, CPEs, and local CVE matches.
6. Click **Deep vuln scan** for on-demand NSE (`--script vuln`) against the selected host's open ports.
7. Use filters for host/port/service/CVE text and minimum severity.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | health check |
| `POST` | `/api/scans` | start scan (`{target, profile, deep}`) |
| `GET` | `/api/scans/:id/events` | SSE event stream (replays history + live) |
| `GET` | `/api/scans/:id` | scan snapshot |
| `DELETE` | `/api/scans/:id` | cancel scan |
| `POST` | `/api/scans/:id/deep` | on-demand deep NSE scan (`{scan_id, ip, ports}`) |
| `GET` | `/api/scans` | recent scans |

### Event types

- `ScanStarted`
- `HostDiscovered`
- `PortUpdated`
- `FingerprintReady`
- `VulnMatched`
- `ScanProgress`
- `ScanError`
- `ScanComplete`

## Security / least-privilege

- Run the backend as a **normal user**. Do not run the web server as root.
- Target input is validated server-side (IP/CIDR/hostname parsing, control/shell metacharacter rejection, CIDR size limits).
- Scanners are executed via argument vectors (no shell interpolation); nmap args use `--` before target.
- Prefer unprivileged scan mode first. `nmap -Pn -sV` works in many environments without raw socket caps.
- If you need raw-socket features (SYN scan/OS detection accuracy), grant capabilities to `nmap` only:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(command -v nmap)"
# verify
getcap "$(command -v nmap)"
```

- Only scan networks you own or are explicitly authorized to test.

## Local CVE index

DScan intentionally uses a local/offline CVE index (no paid API dependency). Place `*.json` files in `dscan/cve_data/`.

Supported shapes:

- Array of entries
- Object mapping keys to arrays

Entry schema:

```json
{
  "cve": "CVE-2024-XXXX",
  "cpe_prefix": "cpe:/a:vendor:product",
  "product": "openssh",
  "version_prefix": "8.",
  "severity": "high",
  "score": 7.8,
  "summary": "Short local description",
  "reference": "https://nvd.nist.gov/vuln/detail/CVE-2024-XXXX"
}
```

### Refresh the index

```bash
mkdir -p dscan/cve_data
# download/transform your trusted NVD/internal feed into normalized JSON files
# then restart backend to reload
```

The included `dscan/cve_data/sample-cves.json` is a small demo dataset; replace it with your normalized feed for real coverage.

## Vercel deployment (frontend)

The React frontend can be deployed to Vercel as a static Vite app. The Rust scanner backend **must run on a machine with nmap/network access** (VPS, homelab, local Linux box) and be reachable by the frontend.

1. Push this repo to GitHub.
2. In Vercel, import the repo.
3. Set **Root Directory** to `frontend`.
4. Build settings (auto-detected via `frontend/vercel.json`):
   - Build command: `npm run build`
   - Output directory: `dist`
5. Add environment variable:
   - `VITE_API_BASE=https://your-dscan-backend.example.com`
6. Deploy.

For local/self-hosted backend exposure, use a tunnel/reverse proxy (Tailscale, Cloudflare Tunnel, Nginx) and restrict access.

## Development

```bash
# backend tests
cd dscan && cargo test

# frontend lint/build
cd frontend && npm run lint && npm run build
```

## Notes / limitations

- Stage 1 uses a built-in async TCP sweep by default; a masscan adapter can be added for very large ranges.
- OS/service accuracy depends on target behavior and nmap privileges.
- CVE matching is local and best-effort (CPE/banner prefix matching), not a full vulnerability management system.
- Only scan authorized targets.

## License

Add a license file before public distribution (MIT/Apache-2.0 recommended for open-source use).
