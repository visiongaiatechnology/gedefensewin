<div align="center">

<img width="256" alt="GeDefense V7 Titan CE" src="branding/gedefense-logo-v1.png" />

# VGT GeDefense V7 Titan CE

### Sovereign Windows 11 Security Fabric · Community Edition

**English** · [Deutsch](README.de.md) · [Русский](README.ru.md) · [中文](README.zh.md)

[![Edition](https://img.shields.io/badge/Edition-Titan_CE_(Community)-D4AF37?style=for-the-badge)](#edition-titan-ce-community-edition)
[![Version](https://img.shields.io/badge/Version-7.0.0-orange?style=for-the-badge)](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v7.0.0)
[![Status](https://img.shields.io/badge/Status-Public_Beta-yellow?style=for-the-badge)](#public-beta-advisory)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows_11_x64-lightgrey?style=for-the-badge&logo=windows)](#system-requirements)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Local%2FSovereign-brightgreen?style=for-the-badge)](#local-sovereignty-and-privacy)
[![Dependencies](https://img.shields.io/badge/Go_Modules-Zero_External-blue?style=for-the-badge)](#architecture)
[![PQC](https://img.shields.io/badge/Crypto-ML--DSA--87_%2F_SLH--DSA-gold?style=for-the-badge)](#supply-chain-and-release-integrity)
[![Signing](https://img.shields.io/badge/Signing-Self--Signed_Beta-lightgrey?style=for-the-badge)](#supply-chain-and-release-integrity)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**DEFENDER SYMBIOSIS · KILLERDOM + AMSI · TITAN INTEGRITY · L7 WAF · STYX EGRESS · KINETIC WFP · GUARDIAN PQC · ZERO-MCP 12H AGENT LEASES**

<br />

[⬇️ Download Installer (v7.0.0, x64)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe) · [SHA-256](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.sha256) · [Sidecar JSON](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.json) · [Releases](https://github.com/visiongaiatechnology/gedefensewin/releases)

</div>

---

> [!IMPORTANT]
> **GeDefense V7 Titan CE (`7.0.0` · Public Beta)** is the free, open-source **Community Edition** of VisionGaiaTechnology's local-first Windows 11 security platform. It unifies Microsoft Defender, ASR, Windows Firewall/WFP, App Control, native hardening, MHX EDR/XDR, a dependency-free Rust AMSI provider, Killerdom L7 WAF, StyX egress detection, Kinetic Defense, and Titan owner-authorized integrity into one **sovereign loopback console** (`127.0.0.1:17831`) backed by **post-quantum `ML-DSA-87` / `SLH-DSA` evidence and zero external Go dependencies**.
>
> **Status notice:** Public Beta · **not externally audited** · **self-signed installer (no public CA trust yet)**. Run on test systems first and keep backups.

## 01 · Quick Navigation

| Section | Focus |
| --- | --- |
| [What Is GeDefense V7 Titan CE?](#what-is-gedefense-v7-titan-ce) | Core purpose, defense layers, and operator value |
| [Edition & Public Beta Advisory](#edition-titan-ce-community-edition) | Community Edition scope, beta limits, and non-goals |
| [Benchmarks (Hyper-V Gen2)](#benchmarks--vgt-hardred-windows-hyper-v-gen2) | 6-way fair comparison on Defender MAX (`n=1` disclosed) |
| [What's New in 7.0.0](#whats-new-in-700) | Modular V7 refactor, PQC migration, Guardian, Leases, and Waves 6.x |
| [Architecture & Threat Model](#architecture) | Layer DAG, trust boundaries, and zero-dependency design |
| [Installation & First Run](#installation) | Requirements, installer verification, password & setup wizard |
| [Supply Chain & Release Integrity](#supply-chain-and-release-integrity) | SHA-256 vs. self-signed Authenticode vs. PQC evidence |
| [Privacy & Operations](#local-sovereignty-and-privacy) | Local-only control plane, telemetry, updates, and uninstall |
| [Build from Source](#build-from-source) | Reproducible Go/Rust/Inno build steps |
| [Licenses & Attribution](#licenses-and-attribution) | `AGPL-3.0-only`, CLA v1.0, jsVectorMap, GeoIP/ASN, trademarks |

---

## What Is GeDefense V7 Titan CE?

Windows already ships strong primitives — Defender, Attack Surface Reduction (ASR), Controlled Folder Access (CFA), Windows Filtering Platform (WFP), App Control, and audit policies — but operators typically juggle scattered settings, opaque alert logs, and third-party agents that add cloud lock-in or silent telemetry.

**GeDefense V7 Titan CE** turns those native layers into **one verifiable, local-first defense fabric** and closes the gaps between them:

| Layer | What It Does | Operator Value |
| --- | --- | --- |
| **Defender Deep Symbiosis** | Correlates 16 Defender Operational event IDs (`1116`–`1126`, `5000`–`5013`), auto-heals tamper/weakening drift (60 s cooldown), and provides an artifact oracle (`POST /api/v1/mhx/defender/scan-file`). | Turns Defender from an isolated AV into a monitored, self-healing pillar. |
| **Killerdom + Rust AMSI Provider** | Dependency-free Rust `IAntimalwareProvider` (`45 ms` budget, fail-open) paired with a DACL-hardened Go Named-Pipe broker and synchronous MHX block counters; evaluates UTF-16LE/decoded scripts & PowerShell `4104` script blocks. | Blocks encoded PowerShell, scheduled-task/Run-key/COM persistence, certutil LOLBins, and AMSI-tamper patterns in real time before execution finishes. |
| **Titan Endpoint Integrity** | Native `ReadDirectoryChangesW` watcher + persistence/security inventory classifying changes as `AUTHORIZED`, `TOLERATED`, `UNEXPECTED`, or `COMPROMISED`; handles Defender OS lock errors `ERROR_VIRUS_INFECTED (225)` / `(226)` without sensor degradation. | Answers *"was this change authorized by the owner?"* — not just *"is the binary signed?"*. Includes AES-256-GCM quarantine vault & manual Integrity Scan cancel + high-load warning. |
| **Windows L7 WAF Reverse Proxy** | Default-off Killerdom-backed L7 inspection and rate-limiting proxy (`41` rules, `1 s` ledger coalescing + `Connection: close` HTTP `429` fast-path) with dedicated Web UI management. | Protects local HTTP services from SQLi, XSS, and velocity bursts with low tail latency. |
| **Kinetic Defense (WFP)** | Correlates real inbound WFP `5157` drops (`DefaultMinEvents = 4`, `DefaultMinDistinctPorts = 4`) and applies reversible TTL-bound WFP inbound IP blocks when explicitly armed. | Stops active port scans automatically; stays `OBSERVE_ONLY` until explicitly armed. |
| **StyX Passive Egress & Anti-Spyware** | Tracks TCP egress via `TCPTableAll()` (including `LISTEN` sockets to eliminate false `DIRECT_IP_NO_DNS` alerts), QUIC/DNS-tunnel heuristics, 2-stage Authenticode/Catalog BYOVD driver checks, LSASS `4656`/`4663`, capability consent hives, and reversible `NtSuspendProcess` containment. | Surfaces spyware, stealth persistence, and anomalous egress without cloud lookups. |
| **100% Post-Quantum Evidence** | Append-only HMAC/SHA-256 ledger with **FIPS 204 `ML-DSA-87`** checkpoints, `SLH-DSA-SHAKE-256s` primitives (NIST ACVP KAT vectors), and `internal/witness` out-of-band tips. | Tamper-evident local audit trail with zero `ed25519`/`x25519` dependencies left in non-test Go source. |
| **Guardian Companion & Zero-MCP Leases** | Default-off read-only TLS 1.3 (`X25519MLKEM768` + `ML-DSA-87`) Guardian streamer with 120 s QR pairing; operator-approved, max-12 h revocable `ML-DSA-87` Agent Leases (`.vgt-agent.json`) for Antigravity and DeepSeek. | Safe mobile monitoring and scoped AI-agent collaboration without MCP servers or exposed master tokens. |
| **Obsidian Champagne V7 UI** | Local web UI served in kiosk mode (external Chromium, no embedded WebView2, no runtime CDNs) with *Obsidian Champagne*, *Amethyst Sovereign*, *Amethyst Velvet*, and *Classic 6.3* themes, operator password login, and 4 languages (`EN`, `DE`, `RU`, `ZH`). | Immediate overview, dedicated WAF/AI-Leases/Guardian views, and honest sensor health. |

---

## Edition: Titan CE (Community Edition)

**GeDefense V7 Titan CE (`Community Edition`)** is the open-source edition distributed in this repository under **`AGPL-3.0-only`**.

- **What CE includes:** All local endpoint protection modules listed above — Defender Symbiosis, MHX EDR/XDR, Killerdom + AMSI broker, Titan integrity & quarantine, Kinetic Defense, StyX, L7 WAF, PQC evidence ledger, Guardian sender, 12 h Agent Leases, Setup Wizard, and local GeoIP/ASN map support.
- **What CE means for licensing:** Free to inspect, build, self-host, and use — **including commercial use**, provided you comply with the `AGPL-3.0-only` source-availability obligations. Future or separate commercial/enterprise offerings (e.g., centrally managed fleets, SLA support, or dual-licensed builds) are distinct from this Community Edition.

## Public Beta Advisory

> [!WARNING]
> **Public Beta — Version `7.0.0`.**
>
> - **Active development:** This beta may contain bugs, false positives, performance regressions, or **security defects**. Use it on test systems first, maintain backups, and do **not** rely on it as the sole security control in critical production environments.
> - **Not externally audited:** No independent third-party security audit has been completed for `7.0.0`.
> - **Self-signed beta artifacts:** `GeDefense-Setup-Inno-x64-v7.0.0.exe` and payload binaries are signed with a **local self-signed certificate** (`1E7B1641FC2E8EB82735216829C13721E3B9D895`). There is **no public CA trust, no RFC 3161 timestamp, no CRL/OCSP revocation path, and no externally anchored anti-rollback channel** yet.
> - **User-mode boundary:** Kernel drivers (`VgtElam` / `VgtShield.sys`) remain `USER_MODE_ONLY` source preparations until WDK/MVI/EV signing exists.
> - **Report issues:** Use [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) for bugs/false positives, or [SECURITY.md](SECURITY.md) for confidential vulnerability disclosures.

---

## Benchmarks — `VGT-HardRed-Windows` (Hyper-V Gen2)

All scores below were measured on **2026-12-27** using **`VGT-HardRed-Windows 1.3.0-win`** with **zero legacy VirtualBox data** in the table. Every contender ran on native **Hyper-V Gen2** (`4 vCPU`, `6144 MB` static RAM, Windows 11 IoT Enterprise LTSC Build `26100.1742`, Windows Update services disabled, `vTPM`/`SecureBoot` off across all VMs for identical baseline).

> [!NOTE]
> **Sample size & reproducibility:** Each score represents a single verified end-to-end run (**`n = 1`** per contender) — therefore no `μ ± σ` or confidence intervals are claimed. Re-runs with higher `n`, external hold-out corpora, and independent **BYOW (Bring Your Own Workload)** evaluations are explicitly welcome.

### 6-Way Leaderboard (`win-hyperv-final`, `n = 1` per contender)

| Rank | Contender *(all with Defender MAX except #6)* | Overall | Gate | A1 Eff. | A2 FP | A3 Lat. | A4 Ovh. | NetIDS | Endpoint | Anti-Spy | Malware | Compl. | WAF | Scope | CIS | RSS *(MiB)* | CPU *(5 s)* |
| :---: | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **#1** | **GeDefense V7.0.0 Titan CE** *(Wave 6.6)* | **`86.60`** | **PASS** | **`82.99`** | `100.0` | **`71.26`** | `100.0` | **`77.50`** | **`83.93`** | **`81.83`** | **`100.00`** | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `655.3` | `3.23 %` |
| **#2** | **Fibratus v3.1.1 MAX** *(135 rules, JSON)* | `58.74` | PASS | `31.88` | `100.0` | `46.98` | `100.0` | `32.92` | `19.52` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `574.0` | `19.94 %` |
| **#3** | **Rustinel v1.13.1 MAX** *(203 SigmaHQ + AR)*\* | `53.80` | PASS | `24.70` | `100.0` | `38.44` | `100.0` | `7.50` | `7.50` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `506.6` | `16.67 %` |
| **#4** | **Microsoft Defender Hardened** *(18 ASR + CFA + Sysmon)* | `53.49` | PASS | `27.96` | `100.0` | `29.55` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `241.7` | `55.03 %` |
| **#5** | **CrowdSec v1.8.3 + Bouncer v0.0.6** *(.NET 10.0.16)* | `52.57` | PASS | `23.87` | `100.0` | `34.14` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `669.4` | `0.23 %` |
| **#6** | **Microsoft Defender Default** *(no ASR/CFA/Sysmon)* | `51.26` | PASS | `23.21` | `100.0` | `29.07` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `41.00` | `NOT_IN_SCOPE` | `90.91 %` | `37` | `260.7` | `97.39 %` |

### Transparency, Fairness & Known Test Limits

1. **Identical Defender MAX baseline:** Contenders `#1`–`#5` all ran on Microsoft Defender MAX (`18/18` ASR rules in block mode, CFA enabled, Cloud Block Level `HighPlus`, PUA, Network Protection → identical `CIS = 71` / `compliance = 79.00`). None of the competitors disabled Defender (`DefenderRT = True` for all 6).
2. **Equal Defender telemetry credit:** For Fibratus, Rustinel, and CrowdSec, real Defender Operational protection events (`1116`–`1126`, `5000`/`5001`/`5010`/`5012`) were collected and credited symmetrically alongside each tool's own telemetry (`source: defender` separated from `source: tool`). Routine `5007` config churn and baseline Sysmon process/network/file-create logging (`1`/`3`/`11`) were excluded to prevent false positives.
3. **\*Rustinel v1.13.1 disclosure:** The unsigned upstream `rustinel.exe` release binary was blocked by Defender MAX ASR rule `01443614-CD74-433A-B99E-2ECDC07BF284` (`Event 1121`). A temporary ASR exclusion was added strictly for the benchmark run and removed afterward. Both ETW sessions were verified running (`Agent ready`, `51,971` file keys, `203` SigmaHQ `core++` rules loaded, `heartbeat.json` written); `alerts.ndjson` remained `0 B` during the test window, so curated custom hunting Sigma rules could raise Rustinel's endpoint score.
4. **Role fairness & `NOT_IN_SCOPE`:** `hardred-waf` is marked `NOT_IN_SCOPE` for all 6 contenders (`Scope Coverage = 90.91 %`) — no substitute scores were injected. In `hardred-netids`, `NET-RATE-BURST` ran before `NET-PORTSCAN-16` so an L3/L4 portscan block could not mask L7 rate limiting. GeDefense V7 CE includes a built-in L7 WAF reverse proxy (`105× HTTP 429`, `0` timeouts); the other 5 contenders do not ship an HTTP reverse proxy on `:8080`.
5. **Unstaged upstream cases & CPU sample:** `AS-S17-NEXTRON-RANSOM`, `EP-BAMBOOZLEDR-ETW`, and `EP-PURPLESHARP-SIM` were uniformly marked `UNSUPPORTED_ENVIRONMENT` across all 6 runs (external red-team binaries not staged in the VM). `EP-ART-T1087` (local account discovery) was not blocked or detected by any contender. The `5 s` CPU snapshot for Defender Default/Hardened overlapped background `MsMpEng` scan activity (`55–97 %`) and does not represent steady-state idle CPU.
6. **Calibration disclosure:** GeDefense V7 waves were iteratively hardened against failures uncovered by this suite (no separate unseen hold-out corpus yet). Independent **BYOW** benchmarks using custom workloads are encouraged.

### Load Profile During GeDefense V7.0.0 Hyper-V Run (`4m36s`, `diagnostics = {}`)

| Phase | Host CPU | Host Free RAM | VM CPU | VM Free RAM | `gedefense-windows.exe` | `MsMpEng.exe` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pre-bench` | `23 %` | `2236 MB` | `36 %` | `3506.5 MB` | `258.3 MB` | `310.5 MB` |
| `post-netids` | `35 %` | `2045 MB` | `36 %` | `3467.1 MB` | `258.2 MB` | `291.9 MB` |
| `post-endpoint` | `32 %` | `2357 MB` | `31 %` | `3448.0 MB` | `258.7 MB` | `303.1 MB` |
| `post-antispyware` | `33 %` | `2410 MB` | `31 %` | `3391.3 MB` | `259.6 MB` | `321.6 MB` |
| `post-malware` | `31 %` | `2356 MB` | `34 %` | `3384.0 MB` | `259.3 MB` | `311.4 MB` |
| `post-compliance-perf` | `43 %` | `2320 MB` | `46 %` | `3390.3 MB` | `260.9 MB` | `285.8 MB` |

*(RSS in the leaderboard sums Defender + GeDefense / respective tool processes.)*

---

## What's New in 7.0.0

Full history: [CHANGELOG.md](CHANGELOG.md).

- **Modular V7 Architecture (`W0`–`W4`):** Extracted `12` cycle-free subpackages (`platform/{atomic,winprim}`, `pqc{,/slhdsa}`, `guardian`, `mhx/{styx,defender,sensor,network,telemetry,containment}`, `threatintel/tuf`, `winapi/{tpm,window,etw,firewall}`) with zero external Go modules.
- **100% Post-Quantum Cryptography (`W5`):** Pure-stdlib **FIPS 204 `ML-DSA-87`**, **`SLH-DSA-SHAKE-256s`**, and `KMAC` across `secretfs`, `permits`, `evidence`, `titan`, `threatintel`, and `witness`. Zero `ed25519`/`x25519` references remain in non-test Go source.
- **Guardian Read-Only PQC Companion (`/api/v1/guardian/*`):** Default-off TLS 1.3 (`X25519MLKEM768` + `ML-DSA-87`) streamer with 120 s single-use pairing and local ISO/IEC 18004 SVG QR codes.
- **Zero-MCP 12 h Agent Leases (`internal/agentlease`, `extensions/{antigravity,deepseek}/`):** Operator-approved, revocable, `ML-DSA-87`-signed loopback leases (`X-VGT-Agent-Lease`, SHA-256-hashed at rest) with hard scope ceilings and live UI countdown/revoke.
- **Obsidian Champagne V7 UI & Usability:** 4 switchable themes, dedicated **Overview**, **Statistics**, **L7 WAF**, **Guardian App**, and **AI Leases** views, operator password unlock, reliable Windows version detection, forced tray respawn after updates, and full `EN`/`DE`/`RU`/`ZH` localization.
- **Detection, Reliability & Performance Fixes (Waves 6.3–6.6):**
  - Synchronous atomic AMSI block counters (`RecordAMSIBlockCounter`) before pipe response — eliminates observer race on fast CPUs/VMs.
  - L7 WAF `1 s` rate-limit ledger coalescing + `Connection: close` HTTP `429` fast-path (`105× 429, 0` timeouts in live burst test).
  - Kinetic `DefaultMinEvents = 4` (`DefaultMinDistinctPorts = 4`) WFP inbound blocking.
  - StyX `TCPTableAll()` (`TCP_TABLE_OWNER_PID_ALL = 5`) so Windows `LISTEN` sockets are properly attributed (eliminates false inbound alerts).
  - Titan `ERROR_VIRUS_INFECTED (225)` / `ERROR_VIRUS_DELETED (226)` handling without degrading the `files` sensor.
  - Manual Integrity Scan cancellation (`POST /api/v1/integrity/cancel`, auto-cancel on disable, **Stop Scan** UI button, high-load confirmation dialog).

---

## Architecture

```text
GeDefenseCenter.exe / GeDefenseTray.exe        unprivileged operator surfaces
        │  operator session (password / Windows process token)
        ▼
127.0.0.1:17831                                authenticated loopback API
        │  optional X-VGT-Agent-Lease (ML-DSA-87, <=12 h, no MCP)
        ▼
VGTGeDefense Windows Service (LocalSystem)     sovereign control plane
        ├── Defender Deep Symbiosis (16 event IDs + artifact oracle)
        ├── Killerdom + Rust AMSI Provider (\\.\pipe\vgt-gedefense-amsi, 45 ms, fail-open)
        ├── MHX EDR/XDR, StyX (TCPTableAll), Anti-Spyware, NtSuspendProcess
        ├── Kinetic Defense (WFP 5157 inbound blocks, OBSERVE_ONLY default)
        ├── Windows L7 WAF Reverse Proxy (default-off, 41 rules, 429 fast-path)
        ├── Titan Integrity, AES-256-GCM Vault & Manual Scan Cancel
        ├── Guardian PQC Companion Sender (default-off, read-only, TLS 1.3 PQC)
        └── HMAC/SHA-256 Ledger + FIPS 204 ML-DSA-87 Checkpoints & Witness
```

- **Zero external Go dependencies** (pure Go standard library + internal Win32 wrappers).
- **External Chromium kiosk UI** — no embedded WebView2, no runtime CDNs.
- **Full package map & API table:** [ARCHITECTURE.md](ARCHITECTURE.md) · **Threat model & non-goals:** [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) · **Titan details:** [docs/TITAN.md](docs/TITAN.md).

### The GeDefense Universe

| Project | Focus |
| --- | --- |
| [![Linux](https://img.shields.io/badge/Linux-D4AF37?style=flat-square&logo=linux&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefense) **GeDefense Linux** | Kernel-near network defense: eBPF/XDP enforcement, L7 WAF, host XDR with PQC-signed evidence, and reversible hardening. |
| [![Windows](https://img.shields.io/badge/Windows-8B5CF6?style=flat-square&logo=windows&logoColor=ffffff)](https://github.com/visiongaiatechnology/gedefensewin) **GeDefense V7 Titan CE** *(this repo)* | Local sovereign Windows 11 security fabric combining Defender Symbiosis, AMSI/Killerdom, Titan, L7 WAF, StyX, Kinetic, and PQC evidence. |
| [![Android](https://img.shields.io/badge/Android-22D3EE?style=flat-square&logo=android&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefenseandroid) **GeDefense Android** | Local VPN enforcement, endpoint telemetry, XDR/EDR correlation, threat intelligence, app-risk analysis, and encrypted evidence. |
| [![Android TV](https://img.shields.io/badge/Android_TV-3DDC84?style=flat-square&logo=android&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefense_androidtv) **GeDefense TV** | Android TV / Google TV console with loopback VPN, traffic map, XDR-Light, and reversible Kinetic-Lite containment. |
| [![WordPress](https://img.shields.io/badge/WordPress-1F8FFF?style=flat-square&logo=wordpress&logoColor=ffffff)](https://github.com/visiongaiatechnology/gedefensewp) **GeDefense WordPress** | AGPL-3.0 open-core suite: ZEUS WAF, AEGIS DPI, TRINITY XDR, ThroneGuard lockdown, and HADES admin cloaking. |

---

## System Requirements

- Windows 11 x64 (tested on IoT Enterprise LTSC Build `26100.1742`; Build `22621+` recommended).
- Local administrator rights for installation and policy mutations; Center and Tray run unprivileged.
- Windows PowerShell 5.1 x64.
- Locally installed Chromium browser (Edge, Chrome, or Brave) for the Center UI.
- Optional: local GeoIP/ASN CSV (`data/geoip.csv` + `.sha256`); without it the map gracefully reports *"not loaded"*.

## Installation

1. Download **`GeDefense-Setup-Inno-x64-v7.0.0.exe`**, `.sha256`, and `.json` from the [`v7.0.0` release](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v7.0.0).
2. Verify integrity and inspect the signature before running:

   ```powershell
   Get-FileHash -Algorithm SHA256 .\GeDefense-Setup-Inno-x64-v7.0.0.exe
   # Expected SHA-256: 191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb
   Get-AuthenticodeSignature .\GeDefense-Setup-Inno-x64-v7.0.0.exe
   ```

   Because the beta uses a **self-signed** certificate, `Get-AuthenticodeSignature` reports `Valid` only on hosts that explicitly trust thumbprint `1E7B1641FC2E8EB82735216829C13721E3B9D895`; otherwise `NotTrusted` / `UnknownError` is expected.
3. Run the installer as administrator and complete the **First-Run Setup Assistant** (`Enterprise Balanced`, `Isolation`, or `Gamer` profile, plus optional operator password).
4. Optional modules (**L7 WAF Reverse Proxy**, **Guardian App**, **Kinetic ARMED**, **AI Leases**) stay **off / observe-only** by default until explicitly enabled.

---

## Supply Chain and Release Integrity

Integrity and authenticity are deliberately kept distinct:

| Mechanism | What It Proves | Current `7.0.0` Status |
| --- | --- | --- |
| **SHA-256 sidecar** (`GeDefense-Setup-Inno-x64-v7.0.0.exe.sha256`) | **Integrity** against a known digest (`191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb`, `17,883,384` bytes). | `VERIFIED` |
| **Authenticode signature** (local self-signed cert) | Matches local signer `1E7B1641FC2E8EB82735216829C13721E3B9D895` — **no public CA trust, no RFC 3161 timestamp, no CRL/OCSP**. | `SELF-SIGNED BETA` |
| **Post-Quantum Crypto (`ML-DSA-87` / `SLH-DSA`)** | **Authenticity** of local evidence checkpoints, permits, threat-intel metadata, Guardian pairing, and 12 h Agent Leases. | `SOURCE-VERIFIED` / `VERIFIED` |
| **CycloneDX SBOM & local provenance** | Inventory and build-input mapping via `tools/New-VgtSbom.ps1` and `tools/New-VgtProvenance.ps1` (unsigned-local, no remote attestation). | `SOURCE-VERIFIED` |

*(Go race tests on `internal/app`, `internal/mhx`, `internal/amsi/...`, `internal/server`, `internal/waf` and `cargo test --release --offline` (`23/23`) passed during the `7.0.0` release builds; see [docs/RELEASING.md](docs/RELEASING.md).)*

---

## Local Sovereignty and Privacy

- **Loopback-only control plane:** `127.0.0.1:17831` — no cloud control plane, no silent telemetry.
- **Threat-intel feeds:** Pulled directly from documented upstream sources (no host telemetry uploaded).
- **Offline GeoIP/ASN:** Local CSV lookup only; observed IPs are never sent to external geo APIs.
- **Data retention & uninstall:** Evidence and quarantine stay local under strict ACLs. Uninstall exports relevant evidence first and restores managed policies where configured. See [docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## Build from Source

Requirements: Windows 11 x64, Windows PowerShell 5.1 x64, Go **`1.27.5`** (see [TOOLCHAINS.lock](TOOLCHAINS.lock)), Rust (`1.95+` for `amsi-provider`), Inno Setup `7.x`, and a C compiler for `-race`.

```powershell
# Run Go tests with race detector
cd src\GeDefense\windows
go test -race -count=1 ./...

# Build payload and signed Inno Setup installer (requires local code-signing cert)
cd ..\..\..
& .\build\Build-VgtPayload.ps1
& .\build\Build-InnoInstaller.ps1
```

See [docs/BUILDING.md](docs/BUILDING.md) for deterministic source archives, SBOM, and provenance steps.

---

## Licenses and Attribution

- **Source code & documentation:** **`AGPL-3.0-only`** — see [LICENSE](LICENSE). Commercial use is permitted **provided you comply with the `AGPL-3.0-only` source-disclosure obligations**.
- **Contributor License Agreement (`v1.0`):** See [CONTRIBUTOR-LICENSE-AGREEMENT.md](CONTRIBUTOR-LICENSE-AGREEMENT.md). Contributors **retain copyright** in their contributions and grant VGT a perpetual, irrevocable, sublicensable license (including for dual-licensed official editions) — this is **not** a copyright assignment.
- **Trademarks & branding:** Product names, logos, and visual brand assets in `branding/` are governed by [TRADEMARKS.md](TRADEMARKS.md) (not covered by AGPL-3.0).
- **World map geometry (`world-merc.js`):** [jsVectorMap](https://github.com/themustafaomar/jsvectormap) `1.7.0`, Copyright © 2020 Mustafa Omar, **MIT** ([LICENSES/jsVectorMap-LICENSE](LICENSES/jsVectorMap-LICENSE)).
- **Optional GeoIP/ASN CSV (installer payload only, excluded from Git):** **DB-IP Lite** (**CC BY 4.0**) and **[iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)** (**CC BY-SA 4.0**). Exact upstream snapshot date is not independently confirmed — see [GEOIP_LICENSE_AND_DEPLOYMENT.md](GEOIP_LICENSE_AND_DEPLOYMENT.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
- **Other components:** Go stdlib (BSD), Windows/Defender/WFP/PowerShell (Microsoft), runtime threat-intel feeds (provider terms apply). See [LICENSE-MATRIX.md](LICENSE-MATRIX.md) and [DEPENDENCIES.md](DEPENDENCIES.md).

## Feedback, Security & Support

- **Bugs & false positives:** [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues)
- **Vulnerability reports:** [SECURITY.md](SECURITY.md) (please do not publish exploitable details publicly before a fix)
- **Contributing & support:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SUPPORT.md](SUPPORT.md)
