# Architecture: VGT GeDefense Windows V7 (`7.0.0`)

```text
// STATUS: DIAMANT VGT SUPREME
// PLATFORM: Windows 11 x64
// ARCHITECTURE MAP VERSION: 7.0.0
// CONTROL PLANE: 127.0.0.1:17831 (loopback only)
// GUARDIAN SENDER: 0.0.0.0:9846 (default-off, TLS 1.3 X25519MLKEM768 + ML-DSA-87, read-only)
// CRYPTOGRAPHY: 100% Post-Quantum (FIPS 204 ML-DSA-87, SLH-DSA-SHAKE-256s, KMAC, Go 1.27 stdlib)
// EXTERNAL DEPENDENCIES: 0 (Go stdlib + zero-dep Rust COM cdylib)
```

---

## 1. Systemübersicht & Layer-DAG

```mermaid
flowchart TB
  L0["L0 · Foundation\ninternal/platform/{atomic,winprim} · internal/pqc{,/slhdsa}\ninternal/product · internal/audit · internal/cleanup · internal/localhttp"]
  L1["L1 · OS & Execution Primitives\ninternal/winapi/{core,tpm,window,etw,firewall}\ninternal/evidence/secretfs · internal/winexec · internal/userlaunch · internal/scriptengine"]
  L2["L2 · Trust, Evidence & Companion\ninternal/evidence · internal/witness · internal/guardian\ninternal/settings · internal/integrity · internal/permits · internal/trust · internal/geoip"]
  L3["L3 · Security Engines\ninternal/mhx/{core,styx,defender,sensor,network,telemetry,containment}\ninternal/titan · internal/threatintel/{core,tuf} · internal/lockdown · internal/hardening\ninternal/spyware · internal/amsi/{evaluator,pipe,protocol,ratelimit} · internal/parsercells\ninternal/kernel · internal/kinetic · internal/chameleon · internal/traffic · internal/gief · internal/sbc"]
  L4["L4 · Orchestration & Control Plane\ninternal/app · internal/server (+ web/ V7 Obsidian Champagne UI)\ninternal/launcher · internal/service · internal/startup · internal/wintray · internal/winframe · internal/xdr · internal/operatorclient"]
  L5["L5 · Entrypoints (cmd/*)\ngedefense-windows · gedefense-center · gedefense-tray · gedefense-installer"]

  L0 --> L1 --> L2 --> L3 --> L4 --> L5
```

---

## 2. Verzeichnis- & Paketkarte (`src/GeDefense/`)

### Go-Module (`src/GeDefense/windows/`, `go 1.27.0`, `toolchain go1.27.5`)

| Schicht | Paket | Rolle |
| --- | --- | --- |
| **L0** | `internal/platform/atomic` | Zentrale atomare Datei-Writes (`WriteFile`), ersetzt 3 frühere Kopien (`mhx`, `settings`, `threatintel`) |
| **L0** | `internal/platform/winprim` | Win32-Grundtypen (`Handle`, `UTF16Ptr`, `ErrnoResult`, `CheckBOOL`, `CheckHRESULT`, `ReportError`) |
| **L0** | `internal/pqc`, `internal/pqc/slhdsa` | Pure-stdlib Post-Quantum-Krypto aus Linux V7: **FIPS 204 `ML-DSA-87`**, **`SLH-DSA-SHAKE-256s`** (NIST ACVP KAT), `KMAC`, `hybrid`, `domains` |
| **L0** | `internal/product` | Produktversion (`7.0.0`) |
| **L0** | `internal/audit`, `internal/cleanup`, `internal/localhttp` | Audit-Typen, sicheres Cleanup, Loopback-HTTP-Client (ohne Proxy/Redirects) |
| **L1** | `internal/winapi` | Windows-Adapter (Root: `23` Dateien) + **`4` eigene Subpakete:** `winapi/tpm`, `winapi/window`, `winapi/etw`, `winapi/firewall` (Re-Exports via `subpackage_compat.go`) |
| **L1** | `internal/evidence/secretfs` | DACL-gehärteter Secret-Speicher; `LoadOrCreateMLDSA87` (`LoadOrCreateEd25519Seed` entfernt) |
| **L1** | `internal/winexec`, `internal/userlaunch`, `internal/scriptengine` | Gehärtete Prozess- & Skriptausführung |
| **L2** | `internal/evidence` | HMAC-verkettetes Evidence-Ledger; Checkpoints & Witness-Tips signiert mit **`ML-DSA-87`** (`maxWitnessFileBytes = 32 KiB`) |
| **L2** | `internal/witness` | Externes Witness-Protokoll (`SigningPublicKey() *pqc.PublicKey`, `ml-dsa-87`, `ExportMaxTokenBytes = 16384`) |
| **L2** | `internal/guardian` | Read-Only PQC-Companion-Sender (`X25519MLKEM768` TLS 1.3, `ML-DSA-87` Auth, 120s Single-Use-Pairing, lokaler ISO/IEC-18004-QR-Encoder, SSRF-/IMDS-Validierung, `ProductWindows = "gedefense-windows"`) |
| **L2** | `internal/agentlease` | Zeitbegrenzte (max. **12 h**), widerrufbare, **`ML-DSA-87`**-signierte Loopback-Agenten-Leases (`vgtal1.*`, SHA-256-Hash at rest, kein MCP, Scope-Deckel `read`/`operate`/`policy`, Clients: `antigravity`, `deepseek`) |
| **L2** | `internal/permits` | Signierte `PermitV1`-Tokens mit **`ML-DSA-87`** (Domain `VGT-GEDEFENSE-PERMIT-V1\n`) |
| **L2** | `internal/settings`, `internal/integrity`, `internal/trust`, `internal/geoip` | Konfiguration, Baseline-Integrität, Trust-Policies & lokales GeoIP |
| **L3** | `internal/mhx` | MHX-Orchestrator (`47` Root-Dateien, inkl. `spyware_bridge.go`) + **`6` eigene Subpakete:** `mhx/styx`, `mhx/defender`, `mhx/sensor`, `mhx/network`, `mhx/telemetry`, `mhx/containment` |
| **L3** | `internal/titan` | Titan Integrity Engine; Journal-Checkpoints & Archiv-Manifeste mit **`ML-DSA-87`** (`checkpointStoreRotateBytes = 32 MiB`) |
| **L3** | `internal/threatintel` | Feed-Verwaltung (`SignatureMLDSA87` + Keyring) + **`threatintel/tuf`** (S09 Anti-Poisoning Guard) |
| **L3** | `internal/amsi` | Bereits modular: `evaluator/`, `pipe/`, `protocol/`, `ratelimit/` |
| **L3** | `internal/lockdown`, `internal/hardening`, `internal/spyware`, `internal/parsercells`, `internal/kernel`, `internal/kinetic`, `internal/chameleon`, `internal/traffic`, `internal/gief`, `internal/sbc`, `internal/monitor`, `internal/security` | Domänen-Engines |
| **L4** | `internal/app` | Laufzeit-Orchestrator (`sovereign.go`, `sensors.go`, `isolation_windows.go`, `kernel_sensor.go`, `parity.go`, `persistence_windows.go`, `platform_windows.go`, `app.go`, `sec_crit.go`, `settings_applier.go`, `upgrade.go`, `etw_runtime_windows.go`) |
| **L4** | `internal/server` | HTTP Control Plane (`handlers_mhx_policy.go`, `handlers_sovereign.go`, `handlers_parity.go`, **`handlers_guardian.go`**, **`handlers_agent_lease.go`**, weitere Domänen-Handler) + `web/` |
| **L4** | `internal/launcher`, `internal/service`, `internal/startup`, `internal/wintray`, `internal/winframe`, `internal/xdr`, `internal/operatorclient` | Windows-Service, Tray, Frameless-Window & Operator-IPC |
| **L5** | `cmd/*` | `gedefense-windows`, `gedefense-center`, `gedefense-tray`, `gedefense-installer` |

### Weitere Komponenten
- **AMSI Provider (Rust, zero-dep):** `src/GeDefense/amsi-provider/` (`cdylib`, `panic = "abort"`, Rust `1.95`)
- **Kernel-Prep (C):** `src/GeDefense/kernel/VgtElam/`, `src/GeDefense/kernel/VgtShield/`
- **PowerShell Engines / Tooling:** `engine/`, `xdr/`, `installer/`, `build/`, `tools/`, `audit/`, `diagnostics/`
- **Agent Extensions (Zero MCP · 12h Lease):** `extensions/antigravity/` (`plugin.json`, `skills/gedefense-windows/SKILL.md`, `scripts/gedefense_client.mjs`), `extensions/deepseek/` (`manifest.json`, `AGENTS.md`, `tools/gedefense_bridge.mjs`)

---

## 3. Neue Guardian-API (`/api/v1/guardian/*`)

| Endpoint | Methode | Scope | Handler (`internal/server/handlers_guardian.go`) | Beschreibung |
| --- | --- | --- | --- | --- |
| `/api/v1/guardian/status` | `GET` | `read` | `guardianStatus` | Status, Node-ID, Server-Key-Fingerprint, gekoppelte Clients (`no-store`) |
| `/api/v1/guardian/config` | `POST` | `policy` | `guardianUpdateConfig` | Listener ein/aus, ListenAddr, AdvertisedEndpoint (`DisallowUnknownFields`, `Sec-Fetch-Site`) |
| `/api/v1/guardian/pair/start` | `POST` | `policy` | `guardianPairStart` | 120s Single-Use-Token + lokaler SVG-QR-Matrix-Payload (`gedefense-windows`) |
| `/api/v1/guardian/pair/download` | `GET` | `policy` | `guardianPairDownload` | `.vgtg.json` Download mit sanitiziertem Attachment-Dateinamen (`no-store`) |
| `/api/v1/guardian/pair/cancel` | `POST` | `policy` | `guardianPairCancel` | Aktives Pairing-Fenster sofort löschen & nullen |
| `/api/v1/guardian/clients/{id}/revoke` | `POST` | `policy` | `guardianRevokeClient` | Gekoppelten Client sofort widerrufen & trennen |
| `/api/v1/guardian/clients/{id}` | `DELETE` | `policy` | `guardianRevokeClient` | REST-Alias für Widerruf |

---

## 3b. Agent-Lease-API (`/api/v1/agent-lease/*`, kein MCP, max. 12 h)

| Endpoint | Methode | Scope | Handler (`internal/server/handlers_agent_lease.go`) | Beschreibung |
| --- | --- | --- | --- | --- |
| `/api/v1/agent-lease/status` | `GET` | `read` | `agentLeaseStatus` | Aktive Leases (ohne Secrets), Signer-Alg `ML-DSA-87`, Fingerprint, `no_mcp: true` |
| `/api/v1/agent-lease/grant` | `POST` | `policy` | `agentLeaseGrant` | Erstellt max. 12h Lease + einmaliges `.vgt-agent.json` (durch Lease selbst gesperrt) |
| `/api/v1/agent-lease/{id}/revoke` | `POST` | `policy` | `agentLeaseRevoke` | Sofortiger Einzel-Widerruf (durch Lease selbst gesperrt) |
| `/api/v1/agent-lease/{id}` | `DELETE` | `policy` | `agentLeaseRevoke` | REST-Alias für Einzel-Widerruf |
| `/api/v1/agent-lease/revoke-all` | `POST` | `policy` | `agentLeaseRevokeAll` | Sofortiger Widerruf aller aktiven Leases |

---

## 4. UI-Architektur (`internal/server/web/`)

- **V7 Design Layer (`v7-obsidian.css`):** **Obsidian Champagne** (Standard) + umschaltbar auf *Amethyst Sovereign*, *Amethyst Velvet* und *Classic 6.3* (lokal gespeichert in `localStorage`, 0 externe Fonts/CDNs).
- **Branding:** `GeDefense` + goldenes **`V7`**-Badge + `Community Edition`.
- **Sidebar:** Fixierter Footer (`.sidebar-foot`) mit Theme-Umschalter; `<nav>` unabhängig scrollbar; ausklappbare Navigationsgruppen (`.nav-group-toggle`, aktiver Tab bleibt stets geöffnet).
- **Guardian-UI (`guardian.js`):** Strikte DOM-API (`createElement`/`createElementNS`, 0 `innerHTML`), verdrahtet auf alle 7 `/api/v1/guardian/*` Endpunkte.

---

## 5. Verifikation & Hygiene

- **Zero Legacy Crypto:** `0` `ed25519`/`x25519` Treffer in `src/` (non-test).
- **Kompatibilitäts-Hinweis:** Bestehende Ed25519-Evidence-/Witness-/Titan-Dateien aus `6.x` werden bewusst **nicht** stillschweigend weiterverwendet; V7 legt frische `*.mldsa87.key`-Anker an.
- **Bekannte offene Punkte (ehrlich ausgewiesen):**
  - Restliche `47` Dateien im `internal/mhx`-Root und `23` Dateien im `internal/winapi`-Root sind eng an `*Engine` / `model.ProcessEvent` / `core_windows.go` gekoppelt.
  - Die älteren CSS-Dateien (`v5*.css`, `titan-v6.css`) liegen noch unterhalb von `v7-obsidian.css` für Abwärtskompatibilität der Bestands-Views; komplette CSS-Zusammenlegung und Split von `i18n-data.js` (`720 KB`) sind als V7.x-Folgepaket offen.
