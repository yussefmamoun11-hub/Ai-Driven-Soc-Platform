# AI-Driven SOC Platform

![CI](https://github.com/yussefmamoun11-hub/Ai-Driven-Soc-Platform/actions/workflows/ci.yml/badge.svg)

A hands-on Security Operations Center (SOC) lab for defensive monitoring, controlled SSH attack simulation, event correlation, and live security-event visualization.

> **Project maturity:** research and demonstration prototype. It is not a hardened production SIEM.

## Overview

The repository currently contains two primary workflows:

1. **Live monitoring dashboard** — tails Linux authentication logs, applies explicit pattern-based event classification, correlates repeated SSH failures, persists events locally, and streams updates to a browser dashboard.
2. **SSH simulation CLI** — provides operator-driven reconnaissance and SSH attack-simulation workflows for an authorized, isolated lab.

The project also contains supporting detection, AI-analysis, monitoring, network, and reporting modules. These components are maintained separately from the primary live-service path; their presence does not imply that every module is integrated into the dashboard.

## Current capabilities

### Live dashboard

The primary service is \`soc_unified_8080_live.py\`. It serves \`index.html\` and runs on **port 8080**.

| Area | Current behavior |
|---|---|
| Log source | Watches \`/var/log/auth.log\` |
| Event classification | Recognizes failed SSH passwords, accepted SSH passwords, and sudo activity |
| Correlation | Tracks failed SSH attempts by source IP; 5 or more within 60 seconds produce a critical correlated event |
| Persistence | Appends detected events to \`real_siem_db.json\` |
| HTTP API | Exposes live events, packet data, and the event timeline |
| Real-time transport | Flask-SocketIO events and an initial bootstrap payload |

Detection in this live path is **rule- and threshold-based**. The repository contains AI-related prototypes, but the primary live service should not be represented as a trained machine-learning detection pipeline.

### SSH simulation CLI

The CLI entry point is \`main.py\`, which delegates to \`src/soc_tool/attack_engine.py\`.

The interactive workflow includes reconnaissance and SSH simulation stages, with supporting run state, logs, and evidence output. Some operations invoke external tools and make real network connections.

**Only run the CLI against systems you own or are explicitly authorized to test. Use an isolated lab network.**

## Architecture

\`\`\`mermaid
flowchart LR
    A["Linux /var/log/auth.log"] --> B["Auth-log watcher"]
    B --> C["Pattern classifier"]
    C --> D["Event + severity"]
    D --> E["60-second SSH correlation"]
    D --> F["Local event store"]
    E --> F
    D --> G["Flask-SocketIO"]
    E --> G
    G --> H["Browser dashboard"]
    I["HTTP API"] --> H
    J["main.py"] --> K["SSH simulation CLI"]
    K --> L["Authorized lab target"]
    K --> M["Run evidence"]
\`\`\`

For implementation details, data flow, and current integration boundaries, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Repository structure

| Path | Responsibility |
|---|---|
| \`main.py\` | CLI entry point |
| \`soc_unified_8080_live.py\` | Primary live dashboard service |
| \`index.html\`, \`script.js\` | Dashboard assets |
| \`src/soc_tool/\` | SSH simulation CLI |
| \`src/detection_engine/\`, \`src/core/\` | Core package areas |
| \`services/ai/\` | AI and analysis prototypes |
| \`services/detection/\` | Detection and SIEM modules |
| \`services/monitoring/\` | Monitoring and panel writers |
| \`services/network/\` | Packet capture and network streaming |
| \`services/reporting/\` | Reporting utilities |
| \`tools/\` | Health, maintenance, and setup utilities |
| \`scripts/\` | Operational shell scripts |
| \`frontend/patches/\` | Historical frontend patch sources |
| \`docs/\` | Architecture, development, and operational documentation |
| \`archive/\` | Historical backups and diagnostic exports |

Operational scripts are indexed in [scripts/README.md](scripts/README.md). Read each script before execution: several scripts contain machine-specific paths and may use \`sudo\`, systemd, or process-management commands.

## Quick start

### Requirements

- Linux host for the live authentication-log workflow.
- Python 3.12 recommended.
- Read access to \`/var/log/auth.log\`.
- \`nmap\` for CLI reconnaissance workflows.
- Network connectivity only to an authorized lab target when running active simulations.

### Install

\`\`\`bash
git clone https://github.com/yussefmamoun11-hub/Ai-Driven-Soc-Platform.git
cd Ai-Driven-Soc-Platform

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
\`\`\`

### Start the live dashboard

\`\`\`bash
python soc_unified_8080_live.py
\`\`\`

Open:

\`\`\`text
http://127.0.0.1:8080
\`\`\`

The current service binds to \`0.0.0.0:8080\`, even when accessed through localhost. Restrict network access to the lab environment; see [SECURITY.md](SECURITY.md).

The watcher expects \`/var/log/auth.log\` to exist and be readable by the service account. Do not solve permission issues by running the entire dashboard as root.

### Start the CLI

\`\`\`bash
python main.py
\`\`\`

Review the target and operation before starting any active workflow. Never use public IPs, third-party infrastructure, or systems outside your authorized scope.

## Live interface contract

### HTTP endpoints

| Endpoint | Purpose |
|---|---|
| \`GET /\` | Serves the dashboard |
| \`GET /api/live/events\` | Returns recent in-memory events, falling back to persisted events when the live buffer is empty |
| \`GET /api/live/packets\` | Reads packet data from \`data/network_packets.json\` when available |
| \`GET /api/live/correlation\` | Returns the current event timeline |

### Socket.IO events

| Event | Direction / purpose |
|---|---|
| \`soc_bootstrap\` | Initial dashboard state on client connection |
| \`soc_event\` | Newly detected security event |
| \`packet_event\` | Packet-view update |
| \`correlation_event\` | Correlation/timeline update |

Port **8080** and these existing entry points are treated as compatibility contracts. Changes to them should include corresponding documentation and tests.

## Validation

Run the repository checks locally:

\`\`\`bash
python -m compileall -q main.py soc_unified_8080_live.py src services tools
python -m unittest discover -s tests -v
\`\`\`

GitHub Actions runs the same checks on pushes and pull requests. These checks validate Python syntax and repository-level compatibility contracts; they do **not** replace an end-to-end test on a Linux host with a real authentication log and an isolated lab target.

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for setup, validation, and troubleshooting notes.

## Security and data handling

This is a lab prototype, not a production deployment. The current dashboard has no visible authentication layer, permits wildcard Socket.IO CORS, binds to all interfaces, and includes a catch-all static-file route rooted at the repository directory. Keep it isolated and do not expose port 8080 to the public internet.

The repository currently contains committed event and log artifacts. Treat authentication logs, source IPs, usernames, host details, and event timelines as sensitive operational data. Review and sanitize any data before sharing or publishing it. Adding a path to \`.gitignore\` does not remove an already tracked file or erase its history.

Read [SECURITY.md](SECURITY.md) before deployment or external demonstrations.

## Engineering notes

- The live service uses explicit log patterns and a rolling time-window correlation rule.
- Supporting services and historical scripts are not necessarily part of the primary dashboard execution path.
- Several shell scripts require path and privilege review before use.
- Runtime behavior must be verified in the target Linux environment; repository checks alone cannot validate host permissions, systemd state, or network behavior.
- The project does not currently claim production hardening or validated ML-driven detection.

## Project documentation

- [Architecture and data flow](docs/ARCHITECTURE.md)
- [Development and validation](docs/DEVELOPMENT.md)
- [Engineering roadmap](docs/ROADMAP.md)
- [Security policy](SECURITY.md)
- [Contribution guidelines](CONTRIBUTING.md)
- [Operational script index](scripts/README.md)

## Maintainer

**Yussef Mamoun** · [GitHub](https://github.com/yussefmamoun11-hub)
