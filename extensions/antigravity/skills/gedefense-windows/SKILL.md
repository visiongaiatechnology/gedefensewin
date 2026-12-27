---
name: gedefense-windows-v7
description: Operate GeDefense Windows V7 locally using a short-lived, operator-approved, ML-DSA-87-signed 12-hour Agent Lease (.vgt-agent.json). Zero MCP server, strict loopback (127.0.0.1:17831), fail-closed when expired or revoked.
---

# GeDefense Windows V7 — Local 12h Agent Lease Workflow (Zero MCP)

This plugin does **NOT** run an MCP server and holds **NO** standing credentials. Access exists **only** while the user has explicitly granted a time-limited (max 12h) lease inside GeDefense Windows V7 (`Setup Wizard → KI-Agenten-Freigabe`).

## Mandatory Operating Rules

1. **Locate the lease file:** Ask the user for the path to their exported `*.vgt-agent.json` bundle (or read `$env:VGT_AGENT_LEASE_FILE`). Never print the `token` field in chat, logs, or commits.
2. **Fail closed on expiry/401/403:** If the file is missing, expired (>12h), revoked (`401`), or scope-denied (`403`), **stop immediately** and tell the user to grant a fresh lease in GeDefense V7. Never fall back to reading `dashboard.token`.
3. **Read-only first:** Always inspect before mutating:
   ```powershell
   node "<plugin>/scripts/gedefense_client.mjs" status --lease "<path-to-.vgt-agent.json>"
   node "<plugin>/scripts/gedefense_client.mjs" get /api/v1/status --lease "<path-to-.vgt-agent.json>"
   node "<plugin>/scripts/gedefense_client.mjs" get /api/v1/protection/readiness?target=guarded --lease "<path-to-.vgt-agent.json>"
   node "<plugin>/scripts/gedefense_client.mjs" get /api/v1/mhx/symbiosis --lease "<path-to-.vgt-agent.json>"
   ```
4. **Mutations require explicit user confirmation:** Only call `post` if the user granted `operate` or `policy` scope **and** approved your plan. Pass exact `confirmation` phrases and a clear `reason` (≥ 8 chars) as documented in `AGENTS.md`:
   ```powershell
   node "<plugin>/scripts/gedefense_client.mjs" post /api/v1/titan/development-roots '{"path":"C:\\Dev\\Repo","reason":"Approved workspace root","confirmation":"ADD DEVELOPMENT ROOT"}' --lease "<path-to-.vgt-agent.json>"
   ```
5. **Hard boundaries:** Never disable Defender/ASR/CFA/Firewall, never resume a suspended containment without human review, and never attempt to grant/revoke agent leases or modify Guardian pairing via an agent lease (the server blocks this fail-closed with `403`).
