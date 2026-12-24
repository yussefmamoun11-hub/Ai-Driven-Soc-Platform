# AI-Driven SOC Platform

A hands-on Security Operations Center (SOC) lab that combines a controlled SSH attack-simulation CLI with a live Linux authentication-log monitoring dashboard.

The repository is intended for cybersecurity education, defensive validation, and demonstrations in an isolated environment. It is a working lab prototype, not a hardened production SIEM.

## What the project currently includes

### Live SOC / SIEM dashboard

The unified service in `soc_unified_8080_live.py` serves the dashboard from `index.html` and listens on **port 8080**.

Its current log-monitoring path:

- Watches `/var/log/auth.log` for new entries.
- Recognizes failed SSH password attempts, successful SSH logins, and `sudo` activity.
- Assigns event types, severity labels, and scores using pattern-based rules.
- Correlates repeated failed SSH attempts from the same source IP. Five or more failures inside a 60-second window produce a correlated critical event.
- Persists observed events in `real_siem_db.json`.
- Publishes live updates through Flask-SocketIO.

The current live service uses explicit log patterns and threshold-based correlation. The repository contains additional AI/SOC modules and prototypes, but the live service should not be described as a trained-ML detection pipeline unless those components are separately configured and validated.

### Attack-simulation CLI

The command-line entry point is `main.py`, which launches `src/soc_tool/attack_engine.py`.

The interactive tool includes workflows for reconnaissance, an SSH attack simulation, a full lifecycle demonstration, run management, and evidence review. It uses Paramiko for SSH connectivity and writes its run evidence under `~/redteam/evidence`, with state and logs under `~/redteam`.

**Use this tool only against systems you own or have explicit permission to test, preferably inside an isolated lab network.**

## Architecture at a glance

```text
AI-Driven-Soc-Platform/
├── .gitignore
├── README.md
├── requirements.txt
├── version.txt
├── main.py                         # CLI entry point
├── soc_unified_8080_live.py        # Live dashboard service (port 8080)
├── index.html                      # Dashboard served by the live service
├── script.js                       # Existing dashboard script asset
├── enterprise_siem.json            # Supporting SIEM data
├── real_siem_db.json               # Live service event store
├── src/
│   ├── soc_tool/                   # SSH attack-simulation CLI
│   ├── detection_engine/           # Detection package area
│   └── core/                       # Shared package area
├── services/
│   ├── ai/                         # AI and analysis prototypes
│   ├── detection/                  # Detection and SIEM services
│   ├── monitoring/                 # Live state and panel writers
│   ├── network/                    # Packet capture and stream services
│   └── reporting/                  # PDF and incident reporting
├── tools/
│   ├── health/                     # Health checks
│   ├── maintenance/                # Repository maintenance utilities
│   └── setup/                      # Project bootstrap utilities
├── frontend/
│   ├── patches/                    # Source copies of frontend patches
│   └── ...                         # Existing dashboard assets
├── scripts/
│   ├── deployment/
│   ├── maintenance/
│   ├── operations/
│   ├── runtime/
│   └── setup/
├── docs/                           # Reports, reviews, diagnostics, notes
├── data/                           # Supporting and runtime data
├── evidence/                       # Project evidence
├── incidents/                      # Incident artifacts
├── logs/                           # Log artifacts
├── outputs/                        # Generated outputs
├── siem_logs/                      # SIEM log data
├── timeline/                       # Timeline and metrics data
├── backups/                        # Existing installer backup area
└── archive/                        # Historical backups and diagnostic dumps
```

Operational shell scripts are grouped under `scripts/`. See [scripts/README.md](scripts/README.md) for the index and execution notes. Supporting Python services live under `services/`, while frontend patch sources are kept under `frontend/patches/`. Some scripts contain machine-specific project paths and assume a local `venv/` directory; review them before running.

Run helper scripts from the repository root using their full paths. For example:

```bash
bash scripts/deployment/startup/START_UNIFIED_8080_LIVE_SIEM_SAFE.sh
```

## Technology

- **Python** for the SOC tooling and live service.
- **Flask** for HTTP routes and dashboard delivery.
- **Flask-SocketIO** and **Eventlet** for live browser updates.
- **Paramiko** for SSH connectivity in the lab simulation tool.
- **HTML, CSS, and JavaScript** for the dashboard interface.
- **JSON** for local event persistence and supporting data.

## Getting started

### 1. Clone the repository

```bash
git clone https://github.com/yussefmamoun11-hub/Ai-Driven-Soc-Platform.git
cd Ai-Driven-Soc-Platform
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

### 3. Install the Python dependencies

```bash
python -m pip install -r requirements.txt
```

The live dashboard reads `/var/log/auth.log`. Make sure this file exists on the Linux host and that the account running the service has permission to read it. The service will wait while the file is unavailable.

## Operational scripts

Shell scripts are grouped under `scripts/` by purpose. See [scripts/README.md](scripts/README.md) for the index and execution notes. Some scripts contain machine-specific paths and assume a local `venv/` directory; review before running. Supporting Python services are grouped under `services/`, and frontend patch sources are grouped under `frontend/patches/`.

## Run the live dashboard

From the repository root, with the virtual environment activated:

```bash
python soc_unified_8080_live.py
```

Open:

```text
http://127.0.0.1:8080
```

The service binds to `0.0.0.0:8080` by default. See the security notes below before using it on a shared network.

### Live HTTP endpoints

| Endpoint | Purpose |
|---|---|
| `/api/live/events` | Returns recent in-memory events, or persisted events when the live buffer is empty |
| `/api/live/packets` | Reads the packet data from `data/network_packets.json` when available |
| `/api/live/correlation` | Returns the current in-memory event timeline |

The Socket.IO service emits `soc_event`, `packet_event`, and `correlation_event`. On connection, the client receives a `soc_bootstrap` payload.

## Run supporting services

Run auxiliary services from the repository root so their relative paths resolve as expected. Examples:

```bash
python3 services/monitoring/soc_nexus_live_state_writer.py
python3 services/network/packet_stream_server.py
python3 tools/health/soc_final_health_check.py
```

These are supporting/alternate services; the primary live dashboard remains `soc_unified_8080_live.py`.

## Run the CLI

From the repository root, with the dependencies installed:

```bash
python main.py
```

The CLI opens an interactive menu for its available lab workflows. Review the target and configuration before starting any active test. Do not point the tool at public IP addresses, third-party infrastructure, or systems outside your authorized test scope.

## Important implementation details

- The live service currently reads `/var/log/auth.log` and stores event history in `real_siem_db.json` at the repository root.
- The dashboard is served from the repository root, and the service includes a catch-all static-file route.
- Several operational scripts assume a specific developer filesystem path and a pre-existing `venv/`. They are not portable deployment scripts as-is.
- The project contains historical backups, diagnostic exports, and evolving frontend iterations. These have been grouped into `archive/` and `docs/` without changing their contents.
- `backups/` remains at the root because existing installation scripts use it as their backup destination.

## Security and usage notes

This is a demonstration environment and **must not be exposed directly to the public internet**.

The current live service has no visible authentication layer, exposes its API routes without authentication, configures permissive Socket.IO CORS, binds to all interfaces, and serves static files from the repository root. Keep it on a trusted, isolated lab network. Do not commit credentials, tokens, private keys, or sensitive production logs to this repository.

The attack-simulation CLI can perform active network operations. Use it only in a controlled environment and only with explicit authorization.

## Project status

The repository is an evolving SOC lab. The live dashboard, log-pattern detection, event correlation, and SSH simulation workflow are present in the current code. Other modules and scripts represent supporting components or development iterations and should be evaluated individually before being treated as production-ready capabilities.

## Maintainer

**Yussef Mamoun**  
GitHub: [@yussefmamoun11-hub](https://github.com/yussefmamoun11-hub)
