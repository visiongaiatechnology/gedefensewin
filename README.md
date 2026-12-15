<div align="center">

<img width="256" alt="GeDefense Titan" src="branding/gedefense-logo-v1.png" />

# VGT GeDefense Titan

### Sovereign Endpoint Security Center &amp; Kinetic Threat Fabric

**English** · [Deutsch](README.de.md) · [Русский](README.ru.md) · [中文](README.zh.md)

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Version](https://img.shields.io/badge/Version-6.3.0-orange?style=for-the-badge)](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v6.3.0)
[![Status](https://img.shields.io/badge/Status-Public_Beta-yellow?style=for-the-badge)](#public-beta-advisory)
[![Platform](https://img.shields.io/badge/Platform-Windows_11_x64-lightgrey?style=for-the-badge&logo=windows)](#system-requirements)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Local%2FSovereign-brightgreen?style=for-the-badge)](#local-sovereignty-and-privacy)
[![Architecture](https://img.shields.io/badge/Architecture-Zero_Go_Dependencies-blue?style=for-the-badge)](#architecture)
[![Evidence](https://img.shields.io/badge/Evidence-HMAC--SHA256_Ledger-gold?style=for-the-badge)](#what-is-geodefense-titan)
[![Signing](https://img.shields.io/badge/Signing-Self--Signed_Beta_Only-lightgrey?style=for-the-badge)](#verification-and-trust)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://visiongaiatechnology.de)

**DEFENDER · WFP FIREWALL · ASR · APP CONTROL · KINETIC DEFENSE · MHX EDR/XDR · TITAN INTEGRITY · NATIVE TRAFFIC · GEOIP/ASN**

<br />

[Installation and releases](https://github.com/visiongaiatechnology/gedefensewin/releases) · [Changelog](CHANGELOG.md) · [Architecture](ARCHITECTURE.md) · [Titan concept](docs/TITAN.md) · [Build guide](docs/BUILDING.md) · [Operations](docs/OPERATIONS.md) · [Security policy](SECURITY.md)

</div>

---

<img width="1536" height="1024" alt="GeDefense_ Real Security, Many Feathers" src="https://github.com/user-attachments/assets/68406427-a185-4fa5-b06a-af874a747dcb" />


> [!IMPORTANT]
> **GeDefense Windows 6.3.0 (`v6.3.0`):** Moves steady-state policy verification and hardening audits to **native WinAPI/COM** (eliminating ~92/h periodic PowerShell spawns; `~30–90 ms` native checks), adds a Rust **AMSI provider** + DACL-protected broker foundation (external code-signing gate before live activation), adds **ETW-Ti**, **PPL** and **ELAM / `VgtShield.sys`** kernel preparation (`USER_MODE_ONLY` without WDK/MVI-signed drivers), and introduces the new **GeDefense Titan** branding across Tray, Center, Web UI and Inno Setup `7.1.1`. See [CHANGELOG.md](CHANGELOG.md) for full details.
>
> **[Download Inno Setup Installer (v6.3.0, x64)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v6.3.0/GeDefense-Setup-Inno-x64-v6.3.0.exe)** · **[SHA-256](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v6.3.0/GeDefense-Setup-Inno-x64-v6.3.0.exe.sha256)** · **[Source Archive (v6.3.0)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v6.3.0/VGT_GeDefense_Windows_6.3.0_Source.zip)**

## 🌐 The GeDefense universe

GeDefense is one local-first security fabric — for Linux, Windows, Android and WordPress. Every sibling project follows the same philosophy: local-only control, honest visibility, no silent telemetry.

| Project | Focus |
| --- | --- |
| [![Android TV](https://img.shields.io/badge/Android_TV-3DDC84?style=flat-square&logo=android&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefense_androidtv) **GeDefense TV** | Security console for Android TV / Google TV: loopback VPN, traffic map, XDR-Light and reversible Kinetic-Lite containment. |
| [![Linux](https://img.shields.io/badge/Linux-D4AF37?style=flat-square&logo=linux&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefense) **GeDefense Linux** | Kernel-near network defense: eBPF/XDP enforcement, L7 WAF, host XDR with signed evidence and reversible hardening (Rust/Go, fully local). |
| [![Windows](https://img.shields.io/badge/Windows-8B5CF6?style=flat-square&logo=windows&logoColor=ffffff)](https://github.com/visiongaiatechnology/gedefensewin) **GeDefense Windows** *(this repository)* | Local sovereign Windows 11 security console: Defender/ASR/WFP/App Control, hardening, MHX EDR/XDR, local threat intelligence and HMAC-chained evidence. |
| [![Android](https://img.shields.io/badge/Android-22D3EE?style=flat-square&logo=android&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefenseandroid) **GeDefense Android** | Native Android security platform: local VPN enforcement, endpoint telemetry, XDR/EDR correlation, threat intelligence, app-risk analysis and encrypted evidence. |
| [![WordPress](https://img.shields.io/badge/WordPress-1F8FFF?style=flat-square&logo=wordpress&logoColor=ffffff)](https://github.com/visiongaiatechnology/gedefensewp) **GeDefense WordPress** | AGPL-3.0 open-core suite for WordPress: ZEUS WAF, AEGIS deep-packet inspection, TRINITY XDR, ThroneGuard lockdown and HADES admin cloaking. |


## ⚠️ Public Beta Advisory

> [!IMPORTANT]
> **Status: Public Beta — GeDefense Windows 6.3.0 (not externally audited).**
>
> GeDefense Titan is under active development and has **not undergone an independent third-party security audit**. **This beta can contain errors — including security defects.** We work continuously on hardening, testing and fixes, and we welcome every reproducible report.
>
> - Please use the beta on test systems first, keep backups and do not rely on it as the only security control of a productive environment.
> - Report bugs, security issues and feature requests via [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) or responsibly via [SECURITY.md](SECURITY.md).
> - This release is **self-signed** and has **no public CA trust**; there is no RFC 3161 timestamp, CRL/OCSP revocation path or externally anchored anti-rollback channel yet. For these reasons, 6.3.0 is **not a publicly trusted release**. See [Verification, tests and supply chain](#verification-and-trust).
> - The Go test suite (`205` `*_test.go` files, `1,137` test/benchmark/fuzz functions) passes locally, and release gates verify `go vet`, `govulncheck`, CycloneDX SBOM, and provenance. Live installation and security-policy mutations still belong on an isolated test VM.

---

## 01 · Quick Navigation

| Section | Focus | Link |
|---|---|---|
| **GeDefense Titan** | Control fabric, MHX EDR/XDR, Kinetic Defense & Titan Integrity | [Overview](#what-is-geodefense-titan) |
| **What's New (`6.3.0`)** | Native WinAPI/COM control plane, AMSI foundation, ETW-Ti/PPL/ELAM prep | [What's new in 6.3.0](#whats-new-in-630-changelogmd) |
| **Architecture & Threat Model** | Localhost loopback service, trust boundaries & explicit non-goals | [Architecture](#architecture) |
| **System Requirements & Install** | Windows 11 x64, SHA-256 verification, First-Run Setup & operations | [Installation](#installation) |
| **Local Sovereignty & Privacy** | Zero cloud control plane, local GeoIP/ASN CSV, feed boundaries | [Privacy](#local-sovereignty-and-privacy) |
| **Verification & Supply Chain** | `1,137` Go tests, `go vet`/`govulncheck`, SHA-256 vs. signing vs. provenance | [Verification & Trust](#verification-and-trust) |
| **Licenses & Attribution** | `AGPL-3.0-only`, third-party notices & CLA licensing terms | [Licenses](#licenses-and-attribution) |
| **Build from Source** | Reproducible Go `1.27.5` source/release build & contributing | [Build from source](#build-from-source) |

---

## What is GeDefense Titan?

GeDefense Titan is a local, sovereign security console for Windows 11. It unifies the Windows security layers into one operator surface and adds its own authorization, evidence and integrity layer:

- **Windows control fabric:** Defender, ASR, Windows Firewall/WFP, App Control, audit policy, SMB/RDP/LSA/UAC settings and hardening components are measured, compared against a baseline, and can be applied idempotently with evidence.
- **MHX EDR/XDR:** native process, Defender and network correlation, process ancestry, owning-PID resolution, encoded-command detection and guarded response actions.
- **Threat Intelligence:** curated feeds, validated per-feed authority, WFP block generation and strict lifecycle limits.
- **Kinetic Defense:** burst correlation for real inbound WFP block events (OBSERVE_ONLY by default; ARMED requires explicit operator confirmation and verified active telemetry).
- **Native network telemetry and local GeoIP/ASN map:** RX/TX interface counters and local CSV-based country/ASN attribution for actually observed sources — no external IP lookup, no invented host positions.
- **Titan:** the integrity, authorization and evidence layer described below.
- **Local-only control plane:** the service listens on loopback (`127.0.0.1:17831`). There is no cloud control plane and no silent telemetry to third parties.

### Titan — Sovereign Endpoint Integrity

Titan answers a question that classic antivirus tools often blur: *was this change authorized by the owner?* Every change is classified as `AUTHORIZED`, `TOLERATED`, `UNEXPECTED` or `COMPROMISED`, based on the stored owner policy — not on the fact that a process is signed or that an administrator started it.

Titan combines:

- a native Windows sensor (`ReadDirectoryChangesW` with overlapped I/O) for protected system, startup, driver, task and user-ingress paths;
- SHA-256 evidence, zone identifiers, native process lists, TCP context and temporal process/network correlation — without invented file-to-PID attribution;
- a persistence and security inventory (services, Run/RunOnce keys, Defender/firewall/LSA/UAC/SMB/RDP/PowerShell logging controls, secure-boot state) with baselines that are only advanced after evidence has been written successfully;
- an append-only, HMAC/SHA-256-chained evidence journal with Ed25519-signed checkpoints, integrity verification and signed retention archives;
- an AES-256-GCM quarantine vault with bounded file size, SHA-256 verification, original-path traceability and controlled restore that never overwrites an existing target;
- owner policy (`OBSERVE`, `CONTAIN`, `STRICT`), owner permits, development-tree markers, review decisions and native Windows block toasts.

**Honest limits:** no claim of complete attribution, no protection against full kernel/firmware compromise, no TPM measured-boot attestation and no minifilter-based execution blocking in this phase. These limits are documented in the UI and in [`docs/TITAN.md`](docs/TITAN.md).

---

## What's new in 6.3.0 ([CHANGELOG.md](CHANGELOG.md))

- **Native WinAPI Control Plane (Zero Steady-State PowerShell Spawns):** Replaces the 1-minute `Set-VgtMhxApplicationAllow.ps1 -Action Verify` and 10-minute `Set-VgtMhxProtection`/`AppControl` loops plus `Audit()` posture checks with native Windows Firewall COM (`INetFwPolicy2`/`INetFwRules`, idempotent drift-only sync with read-back + SHA-256 fingerprint, `~50–65 ms`), native Registry/SCM/Authenticode-pinned `MpClient.dll` hardening reads (`~30–90 ms`, honest `UnverifiedFields`), and `ProtectionReceipt` gating. *(Explicit operator mutations and the 12h threat-intel feed sync `Sync-VgtMhxFirewall.ps1` remain signed PowerShell transactions.)*
- **Native AMSI Provider Foundation (`src/GeDefense/amsi-provider/` + `internal/amsi/`):** Dependency-free Rust `cdylib` (`IAntimalwareProvider`, 45 ms budget, fail-open) verifying the `LocalSystem` (`S-1-5-18`) pipe server token against a DACL-hardened Go Named-Pipe broker (`\\.\pipe\vgt-gedefense-amsi`). *(Not shipped in active beta payload yet; live activation requires public-trust code signing and Admin registration.)*
- **ETW-Ti, PPL & Kernel Preparation (`USER_MODE_ONLY`):** Adds the `Microsoft-Windows-Threat-Intelligence` consumer (`VGTGeDefenseV6ETW`) with honest capability gating, `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT` PPL API (`ErrPPLUnavailable` without ELAM), and `VgtElam` / `VgtShield.sys` kernel sources with a persistent boot circuit breaker (driver compilation blocked externally until WDK + Microsoft MVI + EV signing are available).
- **New GeDefense Titan Branding:** Updated shield emblem across `GeDefenseTray`, `GeDefenseCenter` window/taskbar icon, Web UI (`TITAN 6.3`), native installer, Inno Setup `7.1.1` header, and READMEs.
- **6.1.0 / 6.2.0 Foundations Included:** Anti-Spyware Wave 0–3 (BYOVD, consent hives, LSASS, memory integrity, TPM/WBCL, StyX Phase-2 PCR, S09 TUF-Guard, S12 Vault Quota, AppContainer ParserCells), Microsoft Defender Deep Symbiosis (16 event IDs, Titan Artifact Oracle, `FairScorer`), reversible `NtSuspendProcess` containment, and offline `AGENTS.md` onboarding.

## Built for critical scenarios

GeDefense Windows 6.3.0 is designed for Windows 11 endpoints where the operator must keep control in isolated, regulated or offline environments: local-only control plane, no cloud dependency, verifiable evidence, bounded resources and explicit response boundaries. It is **not** a claim of complete protection: kernel/firmware compromise, a malicious local administrator and a full supply-chain compromise remain outside the product boundary; the build is self-signed and still a public beta.

## Architecture

```text
GeDefenseCenter.exe / GeDefenseTray.exe        operator surfaces (unprivileged)
        │  operator broker session (Windows process token verified)
        ▼
127.0.0.1:17831                                authenticated loopback API
        │
        ▼
VGTGeDefense Windows Service (LocalSystem)     sovereign control plane
        ├── Defender / ASR / Firewall / WFP / App Control / Hardening
        ├── MHX EDR/XDR process and network correlation
        ├── Threat Intelligence feeds and WFP generation
        ├── Kinetic Defense burst correlation
        ├── Native traffic + local GeoIP/ASN map
        ├── Titan sensor, quarantine, owner policy and signed evidence
        └── HMAC/SHA-256 evidence ledger + Ed25519 checkpoints
```

- **Zero external Go modules.** Only the Go standard library and small internal Win32 wrappers.
- **Local host UI.** The embedded web UI is served locally; the native Win32 host launches an installed Chromium browser in kiosk mode (external renderer, no embedded WebView2).
- **No runtime CDNs.** All UI assets, the map geometry and the GeoIP/ASN CSV are local.

### Threat model & explicit non-goals

| Boundary | Status / Scope |
|---|---|
| **In-Scope** | Service (`LocalSystem`), loopback API (`127.0.0.1:17831`), operator broker, Center/Tray, Inno installer, MHX, Titan integrity sensor, hardening, and feed/evidence validation. |
| **External Blockers (Beta)** | `AMSI` provider live registration and `VgtShield.sys` (`ELAM` / `PPL`) kernel enforcement remain `USER_MODE_ONLY` until external EV/MVI code signing and WDK verification are obtained. |
| **Explicit Non-Goals** | No protection against an already-compromised kernel/firmware, a malicious local administrator (`SYSTEM` compromise), or a full upstream supply-chain compromise; no TPM measured-boot attestation or minifilter execution blocking in this phase. |

---

## System requirements

- Windows 11 x64 (build 22621 or newer recommended).
- Local administrator rights for installation and policy configuration. Center and Tray run in the operator's unprivileged user context.
- Windows PowerShell 5.1 x64.
- A locally installed Chromium browser (Edge, Chrome or Brave) for the Center UI.
- Optional: local GeoIP/ASN CSV (`data/geoip.csv` plus `.sha256`) for the map; without it the map reports "not loaded" and the rest of the product keeps working.

## Installation

1. Download `GeDefense-Setup-Inno-x64-v6.3.0.exe` (plus `.sha256`) from the [releases page](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v6.3.0).
2. Measure and inspect the artifact:

   ```powershell
   Get-FileHash -Algorithm SHA256 .\GeDefense-Setup-Inno-x64-v6.3.0.exe
   Get-AuthenticodeSignature .\GeDefense-Setup-Inno-x64-v6.3.0.exe
   ```

   The installer is currently **self-signed**. `Get-AuthenticodeSignature` reports `Valid` only on hosts that already trust the VGT certificate; for everyone else the expected state is `NotTrusted`/`UnknownError`. The measured SHA-256 must match `SHA256SUMS.txt` and the `.sha256` sidecar of the release.
3. Run the installer as administrator. It installs the service, Center, Tray, hardening/XDR assets and the evidence/Titan runtime data root.
4. Start the Center. Center and Tray obtain short-lived operator sessions through the loopback broker; the long-lived master token is a SYSTEM/Administrators-only break-glass credential.
5. Open the **Protection Center** and follow the readiness guidance. Defensive default is `OBSERVE_ONLY`; sharp Kinetic correlation (`ARMED_TI_CORRELATION`) requires explicit operator confirmation.


### First-run setup

On the first Center start after installation or update, the **first-run setup
assistant** opens until setup has been completed server-side. It guides the
operator through four steps: use case, recommendation, activation and
verification:

1. **Use case:** personal PC, business/office, server/high-risk or
   developer/build.
2. **Recommendation:** **Enterprise Balanced** is the default for personal and
   business use; **Isolation** additionally disables USB storage and RDP and is
   only appropriate for matching server/high-risk environments. The protection
   level table explains what `OBSERVE`, `BALANCED` and `ISOLATION` mean.
3. **Activation:** hardening profile, integrity monitor, Titan policy and MHX
   policy reconciliation are applied through the existing operator APIs. The
   assistant exposes errors and rejected preconditions; it never pretends that
   an apply succeeded.
4. **Verification:** setup can only be completed after Defender, ASR (11/11
   blocking), Controlled Folder Access, firewall, protection policy and the
   integrity monitor are actually verified.

The completion marker is stored server-side and authenticated. A different
browser, machine or session does not reset it; a new program version may request
the setup again. The wizard is not an authorization bypass: mutations remain
bound to the local operator session and the server-side confirmation phrases.

### Important operating notes

1. **Local sovereignty:** the control plane runs on loopback only; no cloud control plane and no silent third-party telemetry.
2. **Defensive default:** Kinetic Defense starts in observe-only mode.
3. **Windows audit policy:** inbound WFP block telemetry (event ID 5157) requires the Windows Filtering Platform audit policy to be enabled.
4. **Uninstall:** exports relevant evidence first, then removes managed protection policies as far as configured.

### UI languages

The Center UI is available in **German, English, Russian and Simplified Chinese**. The language is detected automatically from the system/browser language and can be changed at any time via the language switcher in the header. The choice is remembered locally (cookie, no external service). The README is available in the same four languages.

---

## Local sovereignty and privacy

- No external cloud control plane.
- No silent telemetry to third parties.
- Threat-intel feeds are fetched from their documented upstream sources; feed content is not sent anywhere else.
- GeoIP/ASN attribution is local CSV-based; IP addresses are not sent to external geo services.
- Evidence and quarantine data stay on the local host and are protected by ACLs; evidence exports are explicit operator actions.

---

## Verification and trust

- **Automated test suite (`VERIFIED`):** `go test ./...` passes across all Windows Go packages (`205` `*_test.go` files, `35,655` lines, `1,137` `Test`/`Benchmark`/`Fuzz` functions).
- **Release gates:** Go race suite (including `vgt_bundle`), Go vet, `govulncheck -mode=binary` (0 reachable vulnerabilities), four Windows builds, PowerShell 5.1 parsing, frontend security invariants, distribution hygiene, installer safety, release-channel hygiene, sidecar binding and offline publish verification.
- **Supply-chain & release-integrity separation:**
  - **Integrity (`SHA-256`):** `SHA256SUMS.txt` and `.sha256` sidecars verify file bytes against the published release hashes.
  - **Authenticity (Self-Signed Beta Only):** The current installer is signed with a **local self-signed identity** (no public CA, no RFC 3161 timestamp, no online revocation). **No public trust is claimed**, and the project has **not been externally audited**.
  - **Build Provenance & SBOM:** CycloneDX SBOM and deliberately **unsigned-local provenance** prove build inputs, hashes, and source-archive reproducibility (not remote attestation).
- **CI:** `.github/workflows/security-gate.yml` runs the release gate on a Windows runner when the repository is tagged and CI is available.

---

## Licenses and attribution

### Software license

GeDefense Windows source code and documentation are licensed under the **GNU Affero General Public License v3.0 only (AGPL-3.0-only)** — see [LICENSE](LICENSE). Names, logos and visual brand assets are covered by [TRADEMARKS.md](TRADEMARKS.md); third-party components are listed below and in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), [LICENSE-MATRIX.md](LICENSE-MATRIX.md) and [DEPENDENCIES.md](DEPENDENCIES.md).

### World map geometry — jsVectorMap (MIT)

The bundled local world map geometry (`src/GeDefense/windows/internal/server/web/world-merc.js`, `world-merc.js`) is taken from the open-source **jsVectorMap** project and matches its Mercator world map, version **1.7.0**:

- Project: [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap)
- Map file: [world-merc.js 1.7.0](https://cdn.jsdelivr.net/npm/jsvectormap@1.7.0/dist/maps/world-merc.js)
- License: [MIT License](https://github.com/themustafaomar/jsvectormap/blob/main/LICENSE) · Copyright © 2020 Mustafa Omar
- Full license text: [LICENSES/jsVectorMap-LICENSE](LICENSES/jsVectorMap-LICENSE)

The local file is wrapped as an ES module; the jsVectorMap runtime library itself is not used.

### GeoIP/ASN data — iplocate and DB-IP (attribution required)

The optional local CSV (`data/geoip.csv`, delivered in the installer payload, not in the public Git) merges public IP-to-country/IP-to-ASN data. Attribution is required for redistribution and derivative works:

- **ASN data:** [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) — public IP-to-country and IP-to-ASN databases, licensed under **CC BY-SA 4.0** ([license](https://creativecommons.org/licenses/by-sa/4.0/)). A concrete example: the network `1.0.4.0/22` is listed with ASN `38803` and organisation `Gtelecom Pty Ltd`, matching the bundled CSV. Source attribution: © iplocate/ip-address-databases contributors, CC BY-SA 4.0.
- **Geolocation data (prior/combined base):** DB-IP Lite — [DB-IP](https://db-ip.com), **CC BY 4.0** ([license](https://creativecommons.org/licenses/by/4.0/)).
- **Status:** the exact upstream snapshot date and completeness of the bundled CSV are not independently confirmed; the SHA-256 sidecar was corrected against the actual bytes. Details: [GEOIP_LICENSE_AND_DEPLOYMENT.md](GEOIP_LICENSE_AND_DEPLOYMENT.md).
- The data grants no enforcement authority; country/ASN describe approximate network registration origin, not a person's physical location.

### Other third-party material

- Go standard library and toolchain: Go/BSD license; pinned toolchain hash in [TOOLCHAINS.lock](TOOLCHAINS.lock), not redistributed.
- Microsoft Windows, Defender, Firewall/WFP and App Control: Microsoft license; not part of the repository.
- Threat-intelligence feeds (Feodo Tracker, Spamhaus DROP, FireHOL, CINS, blocklist.de, Emerging Threats, IPsum, Tor exit nodes): provider terms apply; snapshots are not bundled. See [docs/THREAT-INTELLIGENCE.md](docs/THREAT-INTELLIGENCE.md).
- Windows PowerShell 5.1: Microsoft platform component, not redistributed.

---

## Build from source

Requirements: Windows 11 x64, Windows PowerShell 5.1 x64, Go **1.27.5** (see `TOOLCHAINS.lock`) and a C compiler suitable for the Go race detector.

```powershell
$env:GOTOOLCHAIN = 'go1.27.5'
# 1) deterministic source archive + SOURCE-MANIFEST
& .\build\Build-SourceRelease.ps1
# 2) full release gate + signed payload/installer + SBOM/provenance/sidecar/SHA256SUMS
& .\build\Build-GeDefenseStandalone.ps1
# 3) offline publish verification (no Git/VCS required with the explicit override)
& .\build\Publish-GitHubRelease.ps1 -VerifyOnly -AllowMissingVcs
```

The signing identity must be provisioned in the build account's certificate store (private key, code-signing EKU); `certificates/release-thumbprint.txt` references it by thumbprint only. Private keys are never committed. See [docs/BUILDING.md](docs/BUILDING.md).

---

## Feedback and contributing

- Bug reports, false-positive reports and feature requests: [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues).
- Security disclosures: please follow [SECURITY.md](SECURITY.md) — do not publish exploitable details before a fix is available.
- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). A [Contributor License Agreement](CONTRIBUTOR-LICENSE-AGREEMENT.md) applies (contributors retain copyright and grant VGT a perpetual, irrevocable, sublicensable license including dual/commercial licensing alongside `AGPL-3.0-only`).

**Thank you for testing the GeDefense Titan beta.** Reproducible feedback — including honest failure reports — is what makes the next release better.
