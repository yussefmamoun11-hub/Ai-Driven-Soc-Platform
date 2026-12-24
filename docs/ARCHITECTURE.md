# Architecture

## System boundaries

The repository currently has two primary execution paths. They are related by the SOC-lab use case, but they are not one integrated runtime pipeline.

1. **Live dashboard path:** Linux authentication log → watcher → rule classifier → correlation → local persistence and Socket.IO → browser.
2. **Simulation CLI path:** \`main.py\` → \`src/soc_tool/attack_engine.py\` → operator-selected reconnaissance / SSH simulation → run state and evidence.

The \`services/\` and \`tools/\` directories contain supporting and alternative implementations. Their presence does not mean they are all started by the primary live service.

## Live dashboard path

The primary service is \`soc_unified_8080_live.py\`.

### Processing flow

1. A daemon thread polls \`/var/log/auth.log\`.
2. New lines are deduplicated in a bounded in-memory collection.
3. \`classify()\` applies explicit string-pattern rules:
   - \`Failed password\` → \`ssh_bruteforce_attempt\`
   - \`Accepted password\` → \`ssh_login_success\`
   - \`sudo\` → \`privilege_activity\`
4. The service extracts a source IP and username when available, creates an event, and adds it to in-memory buffers.
5. \`correlate()\` tracks failed SSH attempts per source IP over a 60-second window. Five or more attempts in that window produce a \`correlated_bruteforce\` event with critical severity.
6. The event is appended to \`real_siem_db.json\`.
7. Flask-SocketIO emits event, packet, and correlation updates to connected clients.

This is deterministic, rule-based behavior. It is not a claim of model inference or autonomous AI analysis.

### Runtime interfaces

| Interface | Current contract |
|---|---|
| HTTP \`/\` | Serves \`index.html\` |
| \`GET /api/live/events\` | Recent in-memory events, or persisted events if the live buffer is empty |
| \`GET /api/live/packets\` | Reads \`data/network_packets.json\`; returns an empty list when unavailable |
| \`GET /api/live/correlation\` | Current in-memory timeline |
| Socket.IO \`soc_bootstrap\` | Sends the initial events, packets, and timeline on connection |
| Socket.IO \`soc_event\` | Publishes a newly detected event |
| Socket.IO \`packet_event\` | Publishes the packet-view update |
| Socket.IO \`correlation_event\` | Publishes the correlation update |

The live service currently binds to \`0.0.0.0:8080\`. These routes, events, and the port are compatibility-sensitive.

## CLI path

\`main.py\` imports and invokes \`main()\` from \`src.soc_tool.attack_engine\`.

The CLI contains operator-driven reconnaissance and SSH simulation stages. Its workflows can execute external commands such as Nmap and make SSH connection attempts through Paramiko. Run it only in an isolated lab and only against authorized systems.

The CLI has its own run state, logs, and evidence paths. It should not be described as an automated response engine for the live dashboard.

## Supporting components

| Directory | Responsibility |
|---|---|
| \`services/ai/\` | AI and analysis prototypes |
| \`services/detection/\` | Detection and SIEM implementations |
| \`services/monitoring/\` | Live state and panel writers |
| \`services/network/\` | Packet capture and streaming utilities |
| \`services/reporting/\` | PDF and incident reporting utilities |
| \`tools/health/\` | Health-check utilities |
| \`tools/maintenance/\` | Repository maintenance |
| \`tools/setup/\` | Bootstrap and setup utilities |
| \`scripts/\` | Operational shell scripts |
| \`frontend/patches/\` | Historical patch sources |
| \`archive/\` | Historical backups and diagnostic exports |

Review each auxiliary script before use. Some scripts contain fixed filesystem paths and operational side effects.

## State and data lifecycle

- The live service stores events in the repository-root file \`real_siem_db.json\`.
- Packet-view data is read from \`data/network_packets.json\` when present.
- The watcher and dashboard buffers are in memory and bounded.
- CLI state, logs, and evidence are separate from the live event store.
- Authentication logs and event records may contain sensitive operational data. Keep runtime data outside version control and sanitize any examples that are intentionally published.

## Security boundary

The current service has no visible authentication layer, uses wildcard Socket.IO CORS, binds to all interfaces, and serves static files from the repository root through a catch-all route. It must remain isolated from untrusted networks. See [../SECURITY.md](../SECURITY.md).

## Known architectural constraints

- The live service is a single Python process with a background log-watcher thread.
- Event correlation is an in-memory rolling-window rule.
- Local JSON persistence is not a substitute for a managed database, transactional writes, retention policy, or multi-process coordination.
- The supporting modules have not all been proven to be integrated with the live service.
- CI checks syntax and repository contracts; live behavior still needs validation on the target Linux host.
