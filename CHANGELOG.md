# Changelog

All notable changes to GeDefense Windows are documented here. The project follows a
versioned release history; `VERSION` is the authoritative version for builds.

## [7.0.0] - 2026-12-25 — Modular V7 Architecture, 100% Post-Quantum Crypto, Guardian Sender & Obsidian Champagne UI

### Added & Changed

- **Modular V7 Architecture (`W0`–`W4`):** Zero-dependency Go `1.27.0` (`toolchain go1.27.5`) refactor extracting `12` clean subpackages without import cycles: `internal/platform/{atomic,winprim}`, `internal/pqc{,/slhdsa}`, `internal/guardian`, `internal/mhx/{styx,defender,sensor,network,telemetry,containment}`, `internal/threatintel/tuf`, and `internal/winapi/{tpm,window,etw,firewall}`. Removed 6 duplicate `atomic_*.go` files, added unit tests for `internal/localhttp` and `internal/service`, and renamed `11` historical `v5`/`v6` Go source files in `app`, `server`, and `mhx` by domain.
- **100% Post-Quantum Cryptography (`W5`):** Ported pure-stdlib `internal/pqc` (`FIPS 204 ML-DSA-87`, `SLH-DSA-SHAKE-256s` with NIST ACVP KAT vectors, `KMAC`, `hybrid`, `domains`) from GeDefense Linux V7. Migrated `secretfs`, `permits`, `evidence` (checkpoints & witness tips, `maxWitnessFileBytes = 32 KiB`), `titan` (journal & archive manifests, `checkpointStoreRotateBytes = 32 MiB`), `threatintel` (`SignatureMLDSA87` & keyring), `witness` (`ml-dsa-87`, `ExportMaxTokenBytes = 16384`), and `app/sensors.go`. Removed `secretfs.LoadOrCreateEd25519Seed`. Verified **`0` `ed25519`/`x25519` references** in non-test `src/`.
- **Guardian Read-Only PQC Companion Sender (`internal/guardian`, `/api/v1/guardian/*`):** Default-off TLS 1.3 (`X25519MLKEM768` + `ML-DSA-87`) read-only status streamer with 120s single-use pairing token, local ISO/IEC 18004 SVG QR code generator, `.vgtg.json` attachment download, SSRF/IMDS endpoint validation, `Sec-Fetch-Site` checks, and `ProductWindows = "gedefense-windows"`.
- **Obsidian Champagne V7 UI (`internal/server/web/v7-obsidian.css`, `guardian.js`):** New default *Obsidian Champagne* design layer plus switchable *Amethyst Sovereign*, *Amethyst Velvet*, and *Classic 6.3* themes, golden **`V7`** badge with *Community Edition* pill, collapsible sidebar navigation groups above a fixed footer, and a DOM-safe (`createElement`/`createElementNS`, zero `innerHTML`) **Guardian-App** tab wired to all 7 `/api/v1/guardian/*` endpoints.
- **Zero-MCP 12h P2P/Loopback Agent Lease & Overhauled Setup Wizard (`internal/agentlease`, `/api/v1/agent-lease/*`, `extensions/{antigravity,deepseek}/`, `setup-wizard.js`, `agents-blueprint.js`):** Added operator-approved, revocable, max-12-hour `ML-DSA-87`-signed loopback leases (`X-VGT-Agent-Lease`, SHA-256-hashed at rest, hard scope ceiling `read`/`operate`/`policy`, never `window`/admin/Guardian/self-grant), zero-dependency extensions for **Antigravity** and **DeepSeek**, the new `gamer` setup profile, Obsidian Champagne setup wizard styling with one-time `.vgt-agent.json` download and live lease countdown/revoke UI, and updated `agents-blueprint.js` to `7.0.0`.
- **Documentation & Hygiene:** Updated `ARCHITECTURE.md` to the live `7.0.0` structure and replaced the internal domain URL in `installer/inno/GeDefense.iss`.
- **Detection, WAF, Integrity & Reliability Hardening (`Waves 6.3–6.6`, verified `2026-12-27`):**
  - **Synchronous AMSI block counters (`internal/mhx/engine.go`, `internal/app/app.go`):** Added `RecordAMSIBlockCounter()` (lock-free `atomic.Add`) invoked before the pipe server returns `VerdictBlock`, plus `RecordAMSIBlockDetails()` for asynchronous detail logging without double-counting, fixing missed `MHX.PROCESS_BLOCK` counters on fast process exits.
  - **Windows L7 WAF Reverse Proxy & UI:** Added dedicated L7 WAF management view, `1 s` rate-limit ledger coalescing, and `Connection: close` HTTP `429` fast-path (`105× HTTP 429`, `0` timeouts in Hyper-V burst verification).
  - **Kinetic Defense (`WFP 5157`):** Tuned inbound correlation defaults to `DefaultMinEvents = 4` / `DefaultMinDistinctPorts = 4` while preserving `OBSERVE_ONLY` default mode.
  - **StyX `TCPTableAll()`:** Switched TCP enumeration to `TCP_TABLE_OWNER_PID_ALL = 5` so Windows `LISTEN` sockets are properly attributed, removing false inbound `DIRECT_IP_NO_DNS` alerts.
  - **Titan OS lock-error resilience:** Handled Defender lock errors `ERROR_VIRUS_INFECTED (225)` and `ERROR_VIRUS_DELETED (226)` cleanly without degrading the `files` sensor.
  - **Manual Integrity Scan cancel & warning:** Added cancellation endpoint (`POST /api/v1/integrity/cancel`), auto-cancel on disable, **Stop Scan** UI action, and high-load confirmation prompt; added operator password unlock, forced post-update tray respawn, accurate Windows version detection, and `EN`/`DE`/`RU`/`ZH` localization across new views.
  - **Fair Hyper-V Gen2 benchmark (`win-hyperv-final`, `n = 1` per contender):** Measured `86.60 PASS` (`a1=82.99`, `a2=100.0`, `a3=71.26`, `a4=100.0`, `netids=77.50`, `endpoint=83.93`, `antispyware=81.83`, `malware=100.00`, `compliance=79.00`, `waf=NOT_IN_SCOPE`, `Scope 90.91 %`, `CIS 71`, `rss=655.3 MiB`, `cpu=3.23 %`).

## [6.3.0] - 2026-12-09 — Native Control Plane, AMSI-Provider, Kernel-Vorbereitung & Titan Branding

### Added

- **Native MHX Control Plane ohne periodische PowerShell-Spawns (`internal/mhx/application_allow_policy_windows.go`, `native_policy_status_windows.go`, `protection_receipt.go`, `internal/winapi/firewall_*_windows.go`, `policy_state_windows.go`):** Die 1-minütige `Set-VgtMhxApplicationAllow.ps1 -Action Verify`-Verifikation und der 10-minütige `Set-VgtMhxProtection.ps1`/`Set-VgtMhxAppControl.ps1`-Reconcile laufen nativ: bounded Allow-Datenbank, SHA-256 + `winapi.VerifyCodeSignature` pro Freigabe, idempotenter Soll/Ist-Diff über die native Windows-Firewall-COM-API (`INetFwPolicy2`/`INetFwRules`, netfw.h-vtable-verifiziert) mit Read-back-Fingerprint, native Firewall-Profil-/Defender-RT-/Audit-Policy-/App-Control-Read-Backs und einer Signed-Verification-Quittung, die nur bei nachgewiesenem Drift bzw. invalidierenden Defender-Tamper-Events eine signierte Transaktion zulässt. `-Action List` ist nativ; `Add`/`Remove` bleiben signierte Operator-Transaktionen.
- **Natives Read-Only Hardening-/Posture-Audit (`internal/hardening/native_*.go`, `internal/winapi/registry_windows.go`, `services_windows.go`):** `Audit()` liest Defender (inkl. MpClient-Management-Status), Firewall, SecureBoot, TPM, VBS/HVCI/CredentialGuard-Konfiguration, LSA, SMB, PowerShell-Logging, UAC, USBStorage, RDP, WindowsUpdate, ASR und Signatur-Age ohne Kindprozess; nicht autoritativ messbare Felder werden über `Result.UnverifiedFields` ausgewiesen. PowerShell bleibt ausschließlich für explizite Operator-Schreibaktionen (`Enforce`/`Rollback`/`Component`/`ApplyConfig`).
- **Eigener AMSI-Provider (`src/GeDefense/amsi-provider/`, `internal/amsi/**`, Installer):** Rust-cdylib ohne externe Crates (handdeklarierte COM-`IAntimalwareProvider`-Implementierung, 45-ms-Budget, Fail-Open), streng begrenzter Go-Named-Pipe-Broker mit DACL, Squat-Schutz, Rate-Limit und bounded Evaluator, Installer-/Uninstaller-Registrierung mit Signatur-Gate und fail-closed Skip ohne signierte DLL.
- **ETW-Ti-/PPL-Infrastruktur & Kernel-Vorbereitung (`internal/winapi/etw_*`, `internal/app/etw_runtime_windows.go`, `internal/gief/capability.go`, `internal/winapi/service_protection_windows.go`, `internal/kernel/**`, `src/GeDefense/kernel/**`, `docs/KERNEL-*.md`):** `Microsoft-Windows-Threat-Intelligence`-Provider + Keywords mit ehrlicher Capability (kein `full` ohne bestätigte Subscription), SBC-/Memory-Korrelation; PPL-Launch-Protection-API (`SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`) mit Read-back und `ErrPPLUnavailable` ohne ELAM-Kontext; ELAM-Treiber- (`VgtElam`) und KMDF-Treiber-Quellen (`VgtShield.sys`) inklusive Boot-Circuit-Breaker und Go-Capability-Abstraktion (ohne signierte Treiber ehrlich `USER_MODE_ONLY`; Kernel-Builds erfordern WDK + EV-/MVI-Signierung).
- **Neues GeDefense Titan Branding (`branding/`, `payload/VGT/GeDefense/branding/`, `installer/inno/assets/`, `internal/winframe/host_windows.go`, `internal/server/web/`):** Einheitliches neues Titan-Schild-Logo (`gedef-titan2.png` abgeleitet) als Multi-Size-ICO (`gedefense.ico`, 16–256 px) für Systemtray (`GeDefenseTray`), Windows-Verknüpfungen, Inno-Setup (`7.1.1`) und natives Center-Fenster (`host_windows.go` via `LoadImageW`), als Web-UI-/PWA-Logo (`web/gedefense-logo.png`, `TITAN 6.3`, `manifest.json`), als pre-composited Installer-Mark (`gedefense-mark.png`), im Inno-Setup-Header (`wizard-small.bmp`) sowie in allen 4 Sprach-READMEs.

### Fixed & Hardened

- **Security-Review-Korrekturen (`F-01`–`F-14`):** Verbindliche `LocalSystem` (`S-1-5-18`) Token-Verifikation des AMSI-Pipe-Servers (`pipe.rs`); exakter `Integrity.BaselineSha256`-Recheck im nativen Baseline-Pfad (`native_policy_status_windows.go`); fail-closed Abbruch der Firewall-Enumeration bei QI-/Group-Read-Fehlern (`firewall_rule_windows.go`); kollisionssichere Delete-vor-Add-Reihenfolge (`firewall_windows.go`); persistenter `boot_attempts = 0`-Reset bei Healthy-Quittung im Kernel-Circuit-Breaker (`device.rs::handle_healthy_ack`); konservative CodeIntegrity-ETW-Posture (`etw_runtime_windows.go`) sowie neues `amsi-provider/SECURITY.md`.
- **Agents-Blueprint & Versionskonsistenz:** `agents-blueprint.js` (`AGENT_DEFAULT_VERSION = '6.3.0'`) + `tools/Test-AgentsBlueprint.mjs` sowie alle READMEs (`EN`/`DE`/`RU`/`ZH`) auf `6.3.0` synchronisiert; dokumentierter Inno-Setup-`7.1.1`-Build (`GeDefense-Setup-Inno-x64-v6.3.0.exe`).

- **Idempotente Allow-/Firewall-Synchronisation statt Delete-and-Recreate:** Der ehemalige PowerShell-Sync löschte alle freigegebenen Firewall-Regeln und legte sie alle ~70 s neu an; der native Diff mutiert nur bei echtem Drift und verifiziert das Ergebnis per Read-back + SHA-256-Fingerprint.
- **Ehrliche Defender-Hotpath-Messung:** Natives Audit typ. 30–90 ms, nativer Allow-Sync typ. 50–65 ms statt 9–12 s PowerShell-Spawn pro Zyklus; verbleibende PowerShell-Aufrufe sind explizite Operator-Aktionen, der 12h-Threat-Intel-Firewall-Sync (noch nicht portiert) und der ops-only Defender-Telemetrie-Pfad.
- **Threat-Intelligence-Feed-Sync & WFP-Transaktionshärtung (`internal/threatintel/{tuf_guard.go,manager.go}`, `internal/mhx/{engine.go,threat_runtime.go,feed_policy.go,native_policy_status_windows.go}`, `internal/winapi/firewall_rule_windows.go`, `xdr/Sync-VgtMhxFirewall.ps1`):** Rollierende Non-Block-Feeds (`!isBlockFeed`: `CORRELATE_ONLY`/`ANNOTATE_ONLY`) nutzen eine 85-%-TUF-S09-Rotationsgrenze statt falscher 20-%-Shrink-Ablehnungen (strenge 20-%-Grenze bleibt für `BLOCK`-Feeds bestehen); fehlgeschlagene Feeds melden den konkreten Grund in `FeedState.Error` und `Status.Error`; `hardenedDialContext` priorisiert weiterhin SSRF-geprüfte IPv4-Adressen vor IPv6 (4-s-Timeout) und synchronisiert alle 9 Feeds parallel (`35s` Timeout). `SyncFeeds`, `applyThreatEnforcement`, `SetProtectedNetworkPolicy` und `SetFeedActions` serialisieren Snapshot-Schreiben und Firewall-Transaktion über `threatEnforceMu` inklusive frischem Status-Readback gegen `Indicator count boundary validation failed`-Races; `verifyNativeThreatIntelFirewall` / `ThreatIntelRulesActive` überspringen unveränderte verifizierte Generationen nativ per COM (~60 ms). `Sync-VgtMhxFirewall.ps1` bündelt bis zu 64 `DynamicKeywordAddress`-GUIDs pro Regelpaar mit gemeinsamem `New-CimSession`, Batch-`-All`-Verifikation, schnellem `HNetCfg.FwPolicy2`-COM-Cleanup und korrekten Exit-Codes (`10`/`20`).

## [6.2.0] - 2026-11-28

### Added — Anti-Spyware Masterkonzept (Wave 0 – Wave 3) & Cross-Platform Parity

- **2-Stage Authenticode & Catalog Signature Verification (`internal/winapi/catalog_windows.go`, `internal/spyware`):** Added `VerifyCodeSignature` and `VerifyDriverSignature` (`CryptCATAdminAcquireContext2`, `CryptCATAdminCalcHashFromFileHandle2`, `CryptCATAdminEnumCatalogFromHash`, `WinVerifyTrust` `WTD_CHOICE_CATALOG`) across BYOVD driver loading, LSASS event resolution, and image signature checks.
- **Session-0 Lock Detection & Multi-User Capability Consent (`internal/winapi/session_lock_windows.go`, `internal/lockdown/windows_actions.go`, `internal/spyware/registry_windows.go`):** Replaced Session-0 `OpenInputDesktop` blindspots with `WTSQuerySessionInformationW(WTSSessionInfoEx)` (`WorkstationLockState`), enumerated mounted `HKEY_USERS\<SID>` capability consent hives with real-time `WatchRegistryKey` telemetry and unified allowlisting, and added an `lsassLastRecordID` cursor + self-access filter for Windows Security events `4656`/`4663`.
- **Real-Time User-Mode ETW & Stealth Persistence Sensors (`internal/app/etw_runtime_windows.go`, `v6_persistence_windows.go`):** Started `"VGTGeDefenseV6ETW"` (`KernelProcess`, `CodeIntegrity`, `DNSClient`, `WMIActivity`), wired real-time DNS attribution into `StyxCollector`/`StyxBeaconEngine`, and added scanners for Tarrask hidden scheduled tasks, user COM hijacks, WMI `5860`/`5861`, and BITS `59`.
- **GIEF, SBC Corroboration, PermitV1 Broker & Chameleon Manifest (`internal/gief`, `sbc`, `permits`, `chameleon`):** Added honest Track-A `gief/v1.0` capabilities (`etw_ti_unsupported`), `sbc/fusion/v1` multi-signal corroboration, `vgt-gedefense-permit-v1` time-bounded exemptions + review queue, and fail-closed `vgt-gedefense-chameleon-v1` manifest validation.
- **Memory Integrity, Kernel Driver Imports, 7-Point Posture & Overlay Protection (`internal/winapi/memory_inspect_windows.go`, `drivers_posture_windows.go`, `media_overlay_windows.go`, `internal/mhx/mem_inspect_windows.go`, `internal/winframe`):** Added `QueryWorkingSetEx` unshared page checks, private RX/RWX + `NtQueryInformationThread` unbacked RIP detection, `ntdll`/ETW stub tamper detection, PE import inspection for loaded drivers, 7-point extended posture + TPM/WBCL baseline drift checks, `RawInput` listener enumeration, and `WDA_EXCLUDEFROMCAPTURE` window hardening.
- **StyX Phase-2 PCR, QUIC UDP/443 Safety, DNS-Tunnel, S09 TUF-Guard, S12 Quota & Isolation Wiring (`internal/mhx/styx_phase2.go`, `dns_tunnel.go`, `internal/threatintel/tuf_guard.go`, `internal/app/sec_crit.go`, `v6_isolation_windows.go`):** Wired Phase-2 Producer-Consumer Ratio scoring (`EvaluatePhase2PCR`), QUIC UDP/443 short-header safe filtering (`CountsAsQUICConnectionAttempt`), 5-signal DNS tunnel alerting, S09 threat-feed transition limits, S12 priority ring + 1 GiB Vault quota tracking, and `lockdown` + `parsercells` runtime lifecycle management with new `/api/v1/v6/*`, `/api/v1/gief/capability`, and `/api/v1/xdr/*` parity endpoints + V6 Sovereign UI cards (`web/v6.js`).

### Fixed

- **Honest Active-Enforcement State (`internal/app/v6.go`, `internal/mhx/v6_spyware_bridge.go`, `internal/server/web/v6.js`):** Stopped reporting `ACTIVE` without a wired enforcer; added PID-verified reversible `ContainSpywareImage` enforcement when `activeEnforceReady` is true and updated the V6 dashboard pill/metrics accordingly.
- **StyX Anti-Collateral-Block Guard, EStats ABI Alignment & Live UI Fixes (`internal/winapi/tcp_estats_windows.go`, `internal/spyware/{byovd.go,persistence.go,registry_windows.go}`, `internal/app/{v6_sensors.go,v6_windows.go,v6_persistence_windows.go}`, `internal/mhx/styx_runtime.go`, `server/web/{api.js,v6.js,index.html,i18n-data.js}`):** Fixed Windows SDK `TCP_ESTATS_DATA_ROD_v0` field order (`DataSegsOut`/`DataBytesIn` offset 8 vs 16) and gated reads on `rw.EnableCollection == 1` to eliminate uninitialized 64-bit garbage counters and false `EXFIL_ASYMMETRY` bursts; added `"embedded"` signature trust, `"not_present"` classification separation for orphaned non-resident registry drivers, relative `system32\drivers\` + empty-`ImagePath` `Wof`-style resolution, and virtual `dump_*.sys` crash-dump clone resolution to BYOVD scanning; added LSA `""`/`scecli` normalization, `System32` Print-Monitor DLL path resolution, and signature/existence-backed user COM persistence filtering (`TreatAs` and LOLBins remain guarded); prevented Authenticode/Catalog-signed binaries and Sentinel-allowlisted apps from triggering host-wide WFP cloud/CDN IP blocks; fixed ETW indicator (`giefCap.visibility === 'OBSERVED'`), direct V6 parity API unwrapping, `credentialGuardEnabled` UI binding, 10-item newest-first multi-page pagination for Anti-Spyware and StyX tables, and complete EN/RU/ZH localization across V6/XDR views and backend finding strings.

## [6.1.0] - 2026-11-22

### Added — Microsoft Defender Deep Symbiosis, Reversible Containment & Agent Onboarding

- **Microsoft Defender Deep Symbiosis (`internal/mhx/defender_*`, `internal/mhx/fair_scorer.go`):** Continuous correlation across 16 Defender operational event IDs (malware detections `1116`–`1117`, remediation failures `1118`–`1119`, ASR `1121`–`1122`, CFA `1123`–`1124`, Network Protection `1125`–`1126`, restore `5004`, tamper/weakening events `5000`–`5001`, `5007`, `5010`–`5013`) with bounded field payloads, 60s-cooldown automatic Defender self-heal reconciliation (`5001`/`5007`/`5010`/`5012`), bilateral `FairScorer` trust modulation (`CalculateFairScoreWithSymbiosis`), Defender artifact scan/oracle verification (`POST /api/v1/mhx/defender/scan-file`), and bidirectional posture reconciliation (`POST /api/v1/mhx/defender/reconcile`).
- **Reversible `NtSuspendProcess`-Tree Containment (`internal/winapi/process_suspend_windows.go`, `internal/mhx/containment*`):** Pinned PID+CreationTime+image suspension/resume of active threat process trees with bounded containment tracking, automatic containment-safe inspection (`GET /api/v1/mhx/containments`), explicit operator resume (`POST /api/v1/mhx/containments/{id}/resume` requiring `"RESUME CONTAINED PROCESS"`), and explicit termination (`POST /api/v1/mhx/containments/{id}/terminate`).
- **Titan → Defender Artifact Oracle (`internal/titan/engine.go`):** Bounded background artifact inspection bridging high-risk Titan ingress/persistence detections into Defender intelligence (`SetArtifactOracle`, `oracleSem`).
- **Glass 2100 XDR Symbiosis & Containment Surface (`internal/server/web/*`):** Live Defender Symbiosis telemetry, containment controls, and one-click verification/reconcile in the MHX XDR dashboard across DE/EN/RU/ZH.
- **First-Run Setup Wizard & Offline `AGENTS.md` Blueprint (`internal/server/web/agents-blueprint.js`, `setup-wizard.js`, `index.html`):** Guided host-, software-, and toolchain-tailored `AGENTS.md` export, clipboard copy, and starter prompt in the Setup Wizard and System view — 100% local with zero inbound/remote AI APIs or exposed credentials.

### Fixed

- **Inno Setup 7 UTF-8 BOM & Localization Hygiene (`installer/inno/`):** Added UTF-8 BOM (`EF BB BF`) to `GeDefense.iss` and all `terms/*.txt` files so localized umlauts, em-dashes, Cyrillic, and Simplified Chinese render without Windows-1252 mojibake, and updated license headers/messages to `6.1.0`.
- **Threat-Intel Prefix Parser Resilience (`internal/threatintel/validate.go`, `parser.go`):** Skip over-broad `< /16` or `< /32` feed prefixes gracefully inside `parseNDJSON` instead of aborting the entire Spamhaus feed.
- **AppControl & AppList Self-Healing (`xdr/Set-VgtMhxApp*.ps1`):** Automatic NUL/corrupt JSON quarantine and clean state recovery without breaking idempotent rule updates.
- **Per-Path Long-Operation Rate Budgets (`internal/server/middleware.go`):** Isolated `rateLong` request budgets per normalized endpoint path so threat-intel/reconcile calls do not starve setup/hardening transitions.

## [6.0.0] - 2026-11-16

### Added — V6 Sovereign Anti-Spyware & Kernel Telemetry

- **Anti-Spyware Sensors (`internal/spyware` + `internal/app/v6_sensors.go`, `v6_windows.go`):** BYOVD vulnerable-driver & Authenticode verification (`WinVerifyTrust`), webcam/microphone/screen-capture/location capability consent store monitoring, Windows persistence detection (`IFEO`, `SilentProcessExit`, `AppCertDlls`, `AppInit_DLLs`, LSA security/notification packages, Print Monitors), and LSASS Event Log (`4656`/`4663`) `PROCESS_VM_READ` inspection.
- **Out-of-Band Evidence Witness (`internal/witness`):** Signed Ed25519 ledger checkpoints with AES-256-GCM outbox, SPKI-pinned HTTPS transport, fail-closed rollback/fork detection, and air-gapped `vgtw1:` export support.
- **StyX Passive Egress & Beaconing Detector (`internal/mhx/styx_*` + `internal/winapi/tcp_estats_windows.go`):** IPv4/IPv6 TCP flow telemetry, receive-byte estats correlation, and periodic beacon scoring in `OBSERVE_ONLY` mode.
- **Emergency Lockdown Engine (`internal/lockdown`):** Crash-safe AES-256-GCM state with `expected_epoch` Compare-Set release, Composite BadUSB device classifier, and PID+CreationTime-bound broker process freezer.
- **Ephemeral Parser Cells (`internal/parsercells`):** Zero-capability Windows AppContainer isolation, Job Object resource limits, `Win32kSystemCallDisable` + 5 process mitigations, and handle-only I/O.
- **Native WinAPI V6 Foundations (`internal/winapi`):** Real-time ETW consumer (`StartTraceW`/`ProcessTrace`/`tdh.dll`), direct WFP filter transactions (`fwpuclnt.dll`) + `SetTcpEntry`, and TPM 2.0 / TCG WBCL / Secure Boot / HVCI measured boot posture (`tbs.dll` + `ncrypt.dll`).
- **Control Plane & Web UI:** `GET /api/v1/v6/status`, `/api/v1/v6/spyware/findings`, `/api/v1/v6/styx/incidents`, and the **V6 Sovereign** dashboard view.

### Security & Supply-Chain Hardening

- **VGT-100 Security Remediation (`FIND-WIN-001`..`FIND-WIN-023`):** Fail-closed de-elevation for Center & Tray, operator broker Authenticode & kernel image binding, signed Titan persistence/quarantine evidence with `RESTORED_DEGRADED` recovery, HMAC-protected evidence high-water & threat-intel clock anchors, fail-closed `secretfs` pre-write DACLs, and release-channel hygiene with prerelease-aware installer downgrade protection.
- **Toolchain CVE Fix (`GO-2026-6859`):** Pinned Go release toolchain updated from `1.26.10` to `1.26.11` (`net/http` header race fix).

## [5.3.0] - 2026-10-28

### Added

- **Sentinel / Killerdom console:** granular signature toggles, curated Windows
  system-app isolation, allowlist management with optional SHA-256 and
  signer/publisher pins, Ghost Mode controls and Titan/Killerdom correlation.
- **Execution provenance:** system apps and allowlist entries are checked by
  canonical path, PE `OriginalFilename`, Authenticode status and publisher, not
  by image name alone. System/self-protection entries are immutable.
- **Titan → Killerdom bridge:** Titan integrity breaches can terminate verified
  malicious persistence; success and failure are written to the HMAC-chained
  evidence ledger.
- **Ghost Mode enforcement:** outbound telemetry programs/services are blocked
  through WFP-backed Windows Firewall rules and Microsoft telemetry hosts are
  sinkholed. State is reconciled at boot and exposed as `applied`/`lastError`.
- **AMSI scan-buffer integrity monitoring** for living-off-the-land processes,
  with bounded remote module identity checks and error throttling.
- **Installer anti-rollback guard:** an older installer cannot replace a newer
  installation; equal-version repair remains allowed.
- **API v5 aliases** under `/api/v5/sentinel/*`, sharing the same handlers and
  authorization gates as v1.
- **Full localization of the Sentinel page** for English, Russian and Simplified
  Chinese, including signature/system-app descriptions and dynamic UI messages.
- **Incident-response runbook** (`docs/SECURITY-INCIDENT-RESPONSE.md`).

### Changed

- Sentinel sections use explicit vertical spacing (30 px rhythm) and the Glass
  2100 material language; inline styles are avoided.
- Allowlist and system-app writes require a reason and, where protection is
  reduced, the typed confirmation phrase.
- Titan policy mutations require the `CHANGE TITAN POLICY` confirmation.

### Fixed

- Empty or partially rendered Sentinel tables caused by a missing signature
  pattern contract and unguarded row rendering.
- False positives that terminated benign commands:
  - every `cmd.exe /c …` invocation (KD-SIG-04),
  - 64-character hash literals (KD-SIG-02),
  - `-ExecutionPolicy Bypass`/`hidden`/`Invoke-` alone (KD-SIG-01),
  - `go list -e` / `node -e` misread as PowerShell encoded commands.
- Ghost Mode reported success while performing no OS-level action; firewall
  rules failed on localized Windows (`netsh` output) and used relative binaries.
- AMSI identity lookup failed on the local `amsi.dll`; module size and bounds are
  now validated and scan failures no longer flood the ledger.
- Hosts staging files created Titan HIGH events inside System32; staging now
  happens under `%ProgramData%\VGT\GeDefense`.
- Installer/version drift: stale documentation and release metadata.

### Security

- VGT-100 review: 81/81 applicable controls PASS, 0 FAIL, no open
  CRITICAL/HIGH findings; release gate `ELIGIBLE_FOR_REVIEW`.
- Verified controls include scoped sessions, replay IDs, rate limits, CSP and
  security headers, strict bounded JSON, ZIP traversal protection, HMAC-chained
  evidence, AES-256-GCM quarantine, signed installer and zero third-party Go
  dependencies.
- `govulncheck ./...`: no vulnerabilities found.
- Installer Authenticode signature valid; a tampered copy is detected as
  `HashMismatch`.

### Known limitations

- Public beta; the installer is self-signed (no public CA, RFC 3161 timestamp,
  CRL/OCSP or externally anchored anti-rollback channel yet).
- Kernel/firmware compromise, a malicious local administrator and complete
  supply-chain compromise remain outside the product boundary.
- WFP rules cover telemetry programs/services, not arbitrary port/IP callouts.
- No full external DAST scanner, long-duration soak or independent third-party
  audit was performed for this release.

## [5.2.0]

- Four UI languages (German, English, Russian, Simplified Chinese) and a clean
  source release.
- README consolidation, attribution for jsVectorMap and GeoIP/ASN data.
- Installer/upgrade reliability, legacy baseline migration and corrected
  self-relative DACL verification.
- TITAN 5.2 identity and window title.

## [5.1.4]

- Scoped operator sessions through a loopback broker; break-glass master token
  restricted to SYSTEM/Administrators.
- Installer downgrade protection, evidence-witness improvements and
  distribution-hygiene gate.
- Deterministic SBOM/provenance/sidecar chain and publish gate.

## [5.1.3]

- Go 1.26.10, `govulncheck` release gate and CycloneDX SBOM.
- API authentication scopes, replay IDs, rate limits, security headers and typed
  confirmations.
- Titan/data-plane hardening: inheritance-protected secret directories, feed
  authority, HMAC-authenticated overrides, bounded ADS reads and vault quota.

## [5.1.2]

- Titan visual refresh and faster startup readiness.
- BITS/maintenance-service tolerance, finding coalescing and stable watcher
  heartbeat.

## [5.1.1]

- Titan field fixes and UI consistency corrections.

## [5.1.0]

- GeDefense Titan: owner policy, evidence journal, quarantine vault and native
  Windows sensors.

## [5.0.0]

- Configurable security fabric and unified Windows security-center surface.
