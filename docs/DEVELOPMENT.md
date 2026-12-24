# Development and Validation

## Supported development baseline

- Python 3.12 is the recommended baseline.
- Use Linux for validating the live authentication-log watcher.
- Use an isolated lab network for any active SSH simulation.
- Keep runtime state, generated logs, and local credentials out of commits.

## Environment setup

\`\`\`bash
git clone https://github.com/yussefmamoun11-hub/Ai-Driven-Soc-Platform.git
cd Ai-Driven-Soc-Platform

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
\`\`\`

## Run the live dashboard

\`\`\`bash
python soc_unified_8080_live.py
\`\`\`

Browse to \`http://127.0.0.1:8080\`.

The watcher reads \`/var/log/auth.log\`. Confirm the file exists and that the service account can read it. Prefer granting the minimum required read permission to a dedicated unprivileged account rather than running the process as root.

The process currently binds to all network interfaces on port 8080. Restrict inbound access at the host firewall and keep the service on a trusted lab network.

## Run the CLI

\`\`\`bash
python main.py
\`\`\`

Install and validate Nmap before using reconnaissance features. Review the selected target, operation, and lab authorization before proceeding.

## Automated checks

Run the same checks used by GitHub Actions:

\`\`\`bash
python -m compileall -q main.py soc_unified_8080_live.py src services tools
python -m unittest discover -s tests -v
\`\`\`

The compile step checks Python syntax without importing or executing modules. The unit tests guard repository-level entry points and live-service interface contracts. Neither step performs active network tests or proves that the dashboard can read the host's authentication log.

## Manual validation checklist

- [ ] The virtual environment is active and dependencies install successfully.
- [ ] The Linux host has \`/var/log/auth.log\`.
- [ ] The service account can read the log without running the whole application as root.
- [ ] The dashboard starts on port 8080.
- [ ] The dashboard is reachable only from the intended lab network.
- [ ] Test log events produce the expected dashboard updates.
- [ ] Correlation behavior is checked with synthetic events in a controlled test environment.
- [ ] The CLI target is an authorized lab host.
- [ ] Runtime logs and generated event data are not staged for commit.

## Operational scripts

See [../scripts/README.md](../scripts/README.md). These scripts are not a universal bootstrap sequence. Inspect paths, privileges, systemd changes, process termination, and file overwrites before running one.

## Troubleshooting

| Symptom | Checks |
|---|---|
| Dashboard starts but has no events | Confirm the auth-log path, permissions, and whether new matching lines are being written |
| Port 8080 is unavailable | Check for an existing process and inspect local firewall rules |
| Packet endpoint is empty | Check whether \`data/network_packets.json\` exists and contains valid JSON |
| CLI reconnaissance fails | Confirm Nmap is installed and the target is reachable inside the authorized lab |
| Script cannot find project files | Check whether it assumes a developer-specific absolute path or a local \`venv/\` directory |
