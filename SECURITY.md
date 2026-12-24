# Security Policy

## Scope and intended use

AI-Driven SOC Platform is an educational and demonstration lab. It is not a hardened SIEM, a production security appliance, or a safe public-facing service.

Use the platform only in an isolated environment and only against systems you own or are explicitly authorized to test.

## Current security considerations

The current implementation has important limitations that must be considered before deployment:

- The live dashboard binds to \`0.0.0.0:8080\`.
- No visible authentication or authorization layer protects the dashboard or its API routes.
- Flask-SocketIO is configured with wildcard allowed origins.
- A catch-all route serves files from the repository root.
- The live process reads Linux authentication logs and persists observed events locally.
- The SSH simulation CLI performs active network operations. Its SSH client currently accepts unknown host keys automatically.

These behaviors are acceptable only within a controlled demonstration environment with network-level restrictions. They are not production security controls.

## Required operating precautions

1. Do not expose port 8080 to the public internet.
2. Run the dashboard on a trusted, isolated lab network and restrict inbound traffic at the host firewall.
3. Run the service as a dedicated, unprivileged account with only the log permissions it needs.
4. Do not place passwords, tokens, private keys, or production credentials in source files or repository history.
5. Do not commit raw authentication logs, packet captures, event databases, or customer/third-party telemetry.
6. Review every operational shell script before execution. Some scripts use \`sudo\`, systemd, fixed filesystem paths, and process-management commands.
7. Use the attack-simulation CLI only against explicitly authorized lab targets.

## Data already present in the repository

The current repository history includes runtime event and log artifacts, including a root-level event store and log files under operational/evidence directories. These can contain IP addresses, usernames, timestamps, host metadata, and other sensitive operational context.

Before making the repository or a demonstration dataset more widely available:

- Review the committed data for personal, sensitive, or third-party information.
- Replace real records with synthetic or appropriately redacted examples where possible.
- Remember that \`.gitignore\` only affects untracked files. It does not remove files already tracked by Git or purge prior commits.
- If historical data must be removed, plan a coordinated Git history rewrite and rotate any exposed secrets. A normal file deletion does not erase old Git objects already present in history.

## Reporting a vulnerability

Do not publish credentials, exploitable details, or sensitive log samples in a public issue. Use GitHub's private vulnerability reporting / Security Advisories for this repository when available. Include the affected component, impact, reproduction conditions, and a suggested mitigation without attaching real user data.

## Production-hardening status

Production use requires, at minimum, authenticated access, restrictive CORS, an explicit static-asset allowlist, safe host binding, protected data storage, log retention controls, dependency review, and automated tests for the detection and persistence paths. These controls are not implied by the current prototype.
