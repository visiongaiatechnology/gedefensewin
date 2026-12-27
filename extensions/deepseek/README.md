# GeDefense Windows V7 — DeepSeek Extension (Zero MCP · 12h Lease)

This extension connects **DeepSeek / DeepSeek Harness** to a local **GeDefense Windows V7 (`7.0.0`)** control plane **without an MCP server** and **without standing credentials**.

## Usage

1. In GeDefense Windows V7, open **Setup Wizard → KI-Agenten-Freigabe (12h-Lease)**.
2. Select **DeepSeek**, pick minimal scopes (`read` recommended), enter a reason (≥ 8 chars), and click **12h-Freigabe erstellen**.
3. Download the `.vgt-agent.json` bundle and set `VGT_AGENT_LEASE_FILE` or pass `--lease <file>`:

```powershell
node tools/gedefense_bridge.mjs status --lease .\gedefense-deepseek-xxxxxxxx.vgt-agent.json
node tools/gedefense_bridge.mjs get /api/v1/status --lease .\gedefense-deepseek-xxxxxxxx.vgt-agent.json
```

The lease automatically expires after **12 hours** and can be revoked instantly inside the GeDefense Setup Wizard.
