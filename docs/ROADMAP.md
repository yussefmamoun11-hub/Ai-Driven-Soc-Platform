# Engineering Roadmap

This roadmap separates current prototype behavior from work required for a more reliable and secure platform.

## P0 — Security and data hygiene

- Add authentication and authorization to dashboard and API access.
- Replace wildcard Socket.IO CORS with an explicit trusted-origin configuration.
- Replace the repository-root catch-all file route with an explicit static-asset allowlist.
- Make host binding configurable and default deployments to a restricted interface.
- Move event storage and operational logs outside tracked source directories.
- Review committed event/log artifacts and decide whether redaction and a coordinated history cleanup are required.
- Replace automatic acceptance of unknown SSH host keys with explicit host-key validation.

## P1 — Testable detection pipeline

- Extract log parsing, classification, and correlation into independently testable modules.
- Add unit tests for accepted/failed login parsing, IP/user extraction, event severity, and the 60-second correlation boundary.
- Add tests for log rotation, duplicate lines, malformed records, and persistence failures.
- Define an event schema and version it.
- Add structured logging and controlled retention/rotation for local event storage.

## P2 — Configuration and operations

- Externalize log path, event-store path, bind host, port, and allowed origins.
- Add a documented service account and systemd unit with least privilege.
- Define backup, recovery, and evidence-retention procedures.
- Add deployment smoke tests that run in a disposable Linux environment.
- Review and document each maintained operational script; retire obsolete patch scripts when safe.

## P3 — AI integration and production readiness

- Define a measurable ML use case before integrating inference into the live detection path.
- Separate model inference from deterministic rules and expose the source of each detection.
- Add dataset provenance, evaluation methodology, false-positive/false-negative reporting, and model-version tracking.
- Add integration tests, dependency vulnerability review, and an explicit production threat model.
- Do not describe the platform as production-ready until the security, reliability, and operational controls above are implemented and independently validated.
