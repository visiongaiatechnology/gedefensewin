# AGENTS.md — DeepSeek Local Bridge for GeDefense Windows V7

> **Zero MCP · Max 12h Lease · Strictly Local (`127.0.0.1:17831`)**
> Without an active, operator-approved `.vgt-agent.json` lease exported from GeDefense Windows V7, you have **no access**.

## Rules

1. Run read-only checks first via `node tools/gedefense_bridge.mjs`:
   - `node tools/gedefense_bridge.mjs status --lease "<file.vgt-agent.json>"`
   - `node tools/gedefense_bridge.mjs get /api/v1/status --lease "<file.vgt-agent.json>"`
   - `node tools/gedefense_bridge.mjs get /api/v1/protection/readiness?target=guarded --lease "<file.vgt-agent.json>"`
   - `node tools/gedefense_bridge.mjs get /api/v1/mhx/symbiosis --lease "<file.vgt-agent.json>"`
2. Never print or store the lease `token` in logs, files, or responses.
3. On expiry, `401`, or `403`, **stop immediately** and ask the operator to renew or adjust the lease in GeDefense Windows V7.
4. Only execute `post` commands after explicit operator approval, using exact `confirmation` phrases and a `reason` (≥ 8 characters).
5. Never disable Defender, ASR, CFA, Firewall, or TLS; never touch Guardian pairing or attempt to mint/revoke leases with a lease token.
