# GeDefense Windows V7 — Antigravity Plugin (Zero MCP · 12h Lease)

This extension connects **Antigravity** to a local **GeDefense Windows V7 (`7.0.0`)** instance **without an MCP server** and **without permanent access**.

## Security Model

- **Default zero access:** Without an active lease, every request is rejected (`401`).
- **Operator-approved 12-hour lease:** Grant a lease inside GeDefense Windows V7 (`Setup Wizard → KI-Agenten-Freigabe`) for `antigravity`, choose the minimal scope (`read`, `read+operate`, or `read+policy`), and download the `.vgt-agent.json` bundle.
- **Post-quantum signed:** Lease metadata is signed with **FIPS 204 `ML-DSA-87`** (`VGT-AGENT-LEASE-V1\n`). The server stores only the SHA-256 digest of the token, never the plaintext secret.
- **Loopback only:** `scripts/gedefense_client.mjs` enforces `http://127.0.0.1:17831` / `localhost:17831`, rejects redirects, verifies the 12h expiry locally, and attaches a fresh `X-VGT-Request-ID` on every mutation.
- **No privilege escalation:** Agent leases can never mint or revoke leases, modify Guardian pairing, access window controls, or read the master token.

## Installation

Copy this folder to:

```text
%USERPROFILE%\.gemini\config\plugins\gedefense-windows-v7\
```

Then export a 12h lease file from GeDefense Windows V7 and pass its path via `--lease` or `VGT_AGENT_LEASE_FILE`.
