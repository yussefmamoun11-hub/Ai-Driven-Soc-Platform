# Contributing

Thanks for helping improve the AI-Driven SOC Platform.

## Development principles

- Preserve the existing root entry points unless a migration includes a compatibility plan.
- Keep the primary live dashboard on port 8080 unless a deliberate architecture change is documented and tested.
- Keep detection claims aligned with executable behavior. Distinguish deterministic rules from machine-learning inference.
- Prefer small, reviewable changes over broad rewrites of legacy modules.
- Do not introduce real credentials, raw user telemetry, private logs, or packet captures into commits.
- Treat active scanning and SSH simulation as lab-only operations requiring explicit authorization.

## Local setup

\`\`\`bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
\`\`\`

## Checks before opening a pull request

\`\`\`bash
python -m compileall -q main.py soc_unified_8080_live.py src services tools
python -m unittest discover -s tests -v
\`\`\`

If you modify the live dashboard, also validate it manually on a Linux host with a test authentication-log source and an isolated lab network. Do not run active simulations against systems without authorization.

## Pull request expectations

A pull request should explain:

1. The problem and the intended behavior change.
2. The files/components affected and any compatibility implications.
3. The checks run, including any checks not run and why.
4. Security, privacy, and operational risks.
5. Any configuration, deployment, or documentation changes required.

Use the pull request template and include sanitized evidence only.
