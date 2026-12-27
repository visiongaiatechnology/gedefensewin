<div align="center">

<img width="256" alt="GeDefense V7 Titan CE" src="branding/gedefense-logo-v1.png" />

# VGT GeDefense V7 Titan CE

### Souveräne Windows-11-Sicherheitsplattform · Community Edition

[English](README.md) · **Deutsch** · [Русский](README.ru.md) · [中文](README.zh.md)

[![Edition](https://img.shields.io/badge/Edition-Titan_CE_(Community)-D4AF37?style=for-the-badge)](#edition-titan-ce-community-edition)
[![Version](https://img.shields.io/badge/Version-7.0.0-orange?style=for-the-badge)](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v7.0.0)
[![Status](https://img.shields.io/badge/Status-Public_Beta-yellow?style=for-the-badge)](#public-beta-hinweis)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows_11_x64-lightgrey?style=for-the-badge&logo=windows)](#systemanforderungen)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Lokal%2FSouver%C3%A4n-brightgreen?style=for-the-badge)](#lokale-souveränität-und-datenschutz)
[![Dependencies](https://img.shields.io/badge/Go_Module-Zero_External-blue?style=for-the-badge)](#architektur)
[![PQC](https://img.shields.io/badge/Crypto-ML--DSA--87_%2F_SLH--DSA-gold?style=for-the-badge)](#supply-chain-und-release-integrität)
[![Signing](https://img.shields.io/badge/Signing-Self--Signed_Beta-lightgrey?style=for-the-badge)](#supply-chain-und-release-integrität)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**DEFENDER-SYMBIOSE · KILLERDOM + AMSI · TITAN-INTEGRITÄT · L7-WAF · STYX-EGRESS · KINETIC-WFP · GUARDIAN-PQC · ZERO-MCP 12H-LEASES**

<br />

[⬇️ Installer herunterladen (v7.0.0, x64)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe) · [SHA-256](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.sha256) · [Sidecar-JSON](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.json) · [Releases](https://github.com/visiongaiatechnology/gedefensewin/releases)

</div>

---

> [!IMPORTANT]
> **GeDefense V7 Titan CE (`7.0.0` · Public Beta)** ist die kostenfreie Open-Source-**Community Edition** der lokalen Windows-11-Sicherheitsplattform von VisionGaiaTechnology. Sie bündelt Microsoft Defender, ASR, Windows Firewall/WFP, App Control, natives Hardening, MHX EDR/XDR, einen abhängigkeitsfreien Rust-AMSI-Provider, Killerdom L7-WAF, StyX-Egress-Erkennung, Kinetic Defense und Titan-Integrität in einer **souveränen Loopback-Konsole** (`127.0.0.1:17831`) — abgesichert durch **Post-Quantum-Kryptografie (`ML-DSA-87` / `SLH-DSA`)** und **null externe Go-Abhängigkeiten**.
>
> **Statushinweis:** Öffentliche Beta · **nicht extern auditiert** · **selbstsignierter Installer (noch ohne öffentliches CA-Vertrauen)**. Zuerst auf Testsystemen einsetzen und Backups vorhalten.

## 01 · Schnellnavigation

| Bereich | Fokus |
| --- | --- |
| [Was ist GeDefense V7 Titan CE?](#was-ist-gedefense-v7-titan-ce) | Zweck, Schutzschichten und praktischer Mehrwert |
| [Edition & Public-Beta-Hinweis](#edition-titan-ce-community-edition) | Community Edition, Beta-Grenzen und Nicht-Ziele |
| [Benchmarks (Hyper-V Gen2)](#benchmarks--vgt-hardred-windows-hyper-v-gen2) | Fairer 6-Wege-Vergleich auf Defender MAX (`n=1` ausgewiesen) |
| [Neu in 7.0.0](#neu-in-700) | Modulare V7-Architektur, PQC, Guardian, Leases & Waves 6.x |
| [Architektur](#architektur) | Layer-DAG, Vertrauensgrenzen, Zero-Dependency-Ansatz |
| [Installation](#installation) | Voraussetzungen, Prüfsumme, Signatur & Ersteinrichtung |
| [Supply Chain & Integrität](#supply-chain-und-release-integrität) | SHA-256 vs. selbstsigniertes Authenticode vs. PQC |
| [Lizenzen & CLA](#lizenzen-und-zuordnung) | `AGPL-3.0-only`, CLA v1.0, Drittkomponenten, Markenrecht |

---

## Was ist GeDefense V7 Titan CE?

Windows bringt starke Basismechanismen mit (Defender, ASR, CFA, WFP, App Control, Audit-Richtlinien) — in der Praxis bleiben sie jedoch über viele Einstellungen verstreut, während Drittanbieter-Tools oft Cloud-Abhängigkeiten oder stille Telemetrie mitbringen.

**GeDefense V7 Titan CE** verbindet diese Schichten zu **einer überprüfbaren, lokalen Verteidigungsplattform** und ergänzt eigene Erkennungs-, Autorisierungs- und Nachweismechanismen:

- **Defender Deep Symbiosis:** Korreliert 16 Defender-Operational-Event-IDs (`1116`–`1126`, `5000`–`5013`), heilt Tamper-/Drift-Ereignisse automatisch (60 s Cooldown) und ergänzt ein Datei-Oracle.
- **Killerdom + Rust-AMSI-Provider:** Abhängigkeitsfreier Rust-`IAntimalwareProvider` (`45 ms`-Budget, fail-open) mit DACL-gehärtetem Go-Named-Pipe-Broker und **synchronen** MHX-Block-Zählern gegen kodiertes PowerShell, Persistenz (Run/Tasks/COM), Certutil-LOLBins und AMSI-Tamper.
- **Titan-Integrität & Quarantäne:** Nativer `ReadDirectoryChangesW`-Watcher + Inventar (`AUTHORIZED`, `TOLERATED`, `UNEXPECTED`, `COMPROMISED`), saubere Behandlung von `ERROR_VIRUS_INFECTED (225)`/`(226)` ohne Sensor-Degradierung, AES-256-GCM-Quarantäne-Tresor sowie abbrechbarer Integrity-Scan inkl. Last-Warnung.
- **Windows L7-WAF Reverse Proxy:** Standardmäßig deaktivierter Killerdom-Proxy (`41` Regeln, `1 s`-Ledger-Coalescing, `Connection: close` HTTP-`429`-Fast-Path) mit eigener Web-UI-Ansicht.
- **Kinetic Defense (WFP):** Korreliert echte eingehende WFP-`5157`-Drops (`DefaultMinEvents = 4`, `DefaultMinDistinctPorts = 4`) und sperrt aktive Scanner reversibel mit TTL (Standard `OBSERVE_ONLY`).
- **StyX & Anti-Spyware:** `TCPTableAll()` (inkl. `LISTEN`-Sockets gegen Fehlalarme), DNS-Tunnel-Heuristik, 2-stufige Authenticode-/Katalog-BYOVD-Prüfung, LSASS `4656`/`4663`, Capability-Consent-Überwachung und reversible `NtSuspendProcess`-Isolierung.
- **100 % Post-Quantum-Evidenz:** HMAC/SHA-256-Ledger mit **`ML-DSA-87`**-Checkpoints und `SLH-DSA-SHAKE-256s` (NIST ACVP KAT). Keine `ed25519`/`x25519`-Reste mehr im Go-Produktionscode.
- **Guardian-App & Zero-MCP 12h-Agent-Leases:** Read-Only TLS 1.3 (`X25519MLKEM768` + `ML-DSA-87`) Status-Stream mit 120-s-QR-Kopplung sowie widerrufbare, auf 12 h begrenzte `.vgt-agent.json`-Leases für Antigravity und DeepSeek.
- **Obsidian Champagne V7 UI:** Lokale Weboberfläche im externen Chromium-Kiosk-Modus (kein WebView2, keine Runtime-CDNs) mit 4 Themes, Operator-Passwort und 4 Sprachen (`DE`, `EN`, `RU`, `ZH`).

## Edition: Titan CE (Community Edition)

Diese Veröffentlichung ist die **Titan CE (Community Edition)** unter **`AGPL-3.0-only`**. Sie ist kostenlos nutzbar, einsehbar und selbst baubar — **einschließlich kommerzieller Nutzung**, sofern die Quellcodepflichten der `AGPL-3.0-only` eingehalten werden.

## Public-Beta-Hinweis

> [!WARNING]
> **Öffentliche Beta — Version `7.0.0`.**
> - Kann Fehler, Fehlalarme oder **Sicherheitslücken** enthalten; nicht als einzige Schutzmaßnahme auf kritischen Produktivsystemen betreiben.
> - **Nicht extern auditiert.** Es liegt noch kein unabhängiges Sicherheitsaudit vor.
> - **Selbstsigniert:** Keine öffentliche CA, kein RFC-3161-Zeitstempel, keine CRL/OCSP-Sperrliste und kein extern verankerter Anti-Rollback-Kanal.
> - **User-Mode-Grenze:** Kernel-Treiberquellen (`VgtElam` / `VgtShield.sys`) sind ohne WDK/MVI/EV-Signatur `USER_MODE_ONLY`.
> - Fehler: [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) · Sicherheitsmeldungen: [SECURITY.md](SECURITY.md).

---

## Benchmarks — `VGT-HardRed-Windows` (Hyper-V Gen2)

Gemessen am **2026-12-27** auf nativem **Hyper-V Gen2** (`4 vCPU`, `6144 MB` statischer RAM, Windows 11 IoT Enterprise LTSC Build `26100.1742`, Windows-Update-Dienste aus, `vTPM`/`SecureBoot` bei allen VMs aus) mit **`VGT-HardRed-Windows 1.3.0-win`**. **Keine alten VirtualBox-Daten in dieser Tabelle.** Stichprobe: **`n = 1` pro Contender** (daher bewusst keine `μ ± σ`-Angabe; **BYOW**-Reproduktion ausdrücklich erwünscht).

| Rang | Contender *(alle + Defender MAX außer #6)* | Overall | Gate | A1 Eff. | A2 FP | A3 Lat. | A4 Ovh. | NetIDS | Endpoint | Anti-Spy | Malware | Compl. | WAF | Scope | CIS | RSS *(MiB)* | CPU *(5 s)* |
| :---: | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **#1** | **GeDefense V7.0.0 Titan CE** *(Wave 6.6)* | **`86.60`** | **PASS** | **`82.99`** | `100.0` | **`71.26`** | `100.0` | **`77.50`** | **`83.93`** | **`81.83`** | **`100.00`** | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `655.3` | `3.23 %` |
| **#2** | **Fibratus v3.1.1 MAX** *(135 Rules, JSON)* | `58.74` | PASS | `31.88` | `100.0` | `46.98` | `100.0` | `32.92` | `19.52` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `574.0` | `19.94 %` |
| **#3** | **Rustinel v1.13.1 MAX** *(203 SigmaHQ + AR)*\* | `53.80` | PASS | `24.70` | `100.0` | `38.44` | `100.0` | `7.50` | `7.50` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `506.6` | `16.67 %` |
| **#4** | **Microsoft Defender Hardened** *(18 ASR + CFA + Sysmon)* | `53.49` | PASS | `27.96` | `100.0` | `29.55` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `241.7` | `55.03 %` |
| **#5** | **CrowdSec v1.8.3 + Bouncer v0.0.6** *(.NET 10.0.16)* | `52.57` | PASS | `23.87` | `100.0` | `34.14` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `669.4` | `0.23 %` |
| **#6** | **Microsoft Defender Default** *(ohne ASR/CFA/Sysmon)* | `51.26` | PASS | `23.21` | `100.0` | `29.07` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `41.00` | `NOT_IN_SCOPE` | `90.91 %` | `37` | `260.7` | `97.39 %` |

**Fairness- & Methodikhinweise:**
- **Gleiche Ausgangsbasis:** `#1`–`#5` liefen alle auf Defender MAX (`18/18 ASR Block`, `CFA`, `HighPlus`, `CIS = 71` / `compliance = 79.00`); kein Tool deaktivierte Defender (`DefenderRT = True`). Bei Fibratus, Rustinel und CrowdSec wurden dieselben Defender-Protection-Events (`1116`–`1126`, `5000`/`5001`/`5010`/`5012`) fair mitgezählt; `5007` und Routine-Sysmon `1`/`3`/`11` blieben ausgefiltert.
- **\*Rustinel:** Die unsignierte `rustinel.exe` (`v1.13.1`) wurde von Defender-MAX-ASR `01443614-…` (`Event 1121`) blockiert und erhielt für den Testlauf eine temporäre, danach entfernte ASR-Ausnahme. Beide ETW-Sessions liefen (`51.971` File-Keys, `203` SigmaHQ-`core++`-Rules); `alerts.ndjson` blieb `0 B` — kuratierte Custom-Hunting-Regeln können `endpoint` erhöhen.
- **WAF & Reihenfolge:** `hardred-waf` ist für alle 6 ehrlich **`NOT_IN_SCOPE`** (`Scope = 90.91 %`, keine Ersatzwerte). `NET-RATE-BURST` lief vor `NET-PORTSCAN-16` (GeDefense L7-WAF: `105× HTTP 429, 0` Timeouts).
- **Grenzen:** `AS-S17-NEXTRON-RANSOM`, `EP-BAMBOOZLEDR-ETW` und `EP-PURPLESHARP-SIM` fehlten einheitlich (`UNSUPPORTED_ENVIRONMENT`). Die 5-s-CPU-Stichprobe bei Defender Default/Hardened traf `MsMpEng`-Hintergrundscans (`55–97 %`). Kalibrierung gegen dieses Korpus liegt vor (kein separates Hold-out-Korpus); **GeDefense-V7-Last auf Hyper-V:** Host-CPU `23–43 %`, VM-CPU `31–46 %`, `gedefense-windows.exe` `258–261 MB`, Gesamtdauer `4m36s`, `diagnostics = {}`.

---

## Neu in 7.0.0

Vollständiges Protokoll: [CHANGELOG.md](CHANGELOG.md).

- Modulare V7-Architektur (`12` zyklusfreie Subpakete, null externe Go-Module).
- 100 % Post-Quantum-Kryptografie (**`ML-DSA-87`**, **`SLH-DSA-SHAKE-256s`**, `KMAC`).
- Guardian Read-Only PQC-Companion (`/api/v1/guardian/*`) & Zero-MCP 12h-Agent-Leases (`internal/agentlease`, Antigravity & DeepSeek).
- Obsidian Champagne V7 UI (4 Themes, L7-WAF-/Guardian-/AI-Lease-Ansichten, Operator-Passwort, `EN`/`DE`/`RU`/`ZH`).
- Waves 6.3–6.6: synchrone AMSI-Block-Zähler, L7-WAF `429` Fast-Path, Kinetic `DefaultMinEvents = 4`, StyX `TCPTableAll()`, Titan `ERROR_VIRUS_INFECTED (225)`, Integrity-Scan Cancel & Last-Warnung.

## Architektur

Siehe [ARCHITECTURE.md](ARCHITECTURE.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) und [docs/TITAN.md](docs/TITAN.md). Loopback-API: `127.0.0.1:17831` · Guardian (default-off): `0.0.0.0:9846` · Null externe Go-Module · Externer Chromium-Kiosk-Browser (kein WebView2, keine Runtime-CDNs).

## Systemanforderungen

- Windows 11 x64 (getestet auf IoT Enterprise LTSC Build `26100.1742`; Build `22621+` empfohlen).
- Lokale Admin-Rechte für Installation/Richtlinien; Center und Tray laufen unprivilegiert.
- Windows PowerShell 5.1 x64 und ein lokal installierter Chromium-Browser (Edge, Chrome oder Brave).
- Optional: lokale GeoIP/ASN-CSV (`data/geoip.csv` + `.sha256`).

## Installation

```powershell
Get-FileHash -Algorithm SHA256 .\GeDefense-Setup-Inno-x64-v7.0.0.exe
# Erwarteter SHA-256: 191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb
Get-AuthenticodeSignature .\GeDefense-Setup-Inno-x64-v7.0.0.exe
```

Die Beta ist **selbstsigniert** (`1E7B1641FC2E8EB82735216829C13721E3B9D895`) — ohne installiertes VGT-Zertifikat ist `NotTrusted`/`UnknownError` erwartet. Als Admin installieren, Ersteinrichtungsassistent (`Enterprise Balanced`, `Isolation` oder `Gamer`) inkl. Operator-Passwort durchlaufen; L7-WAF, Guardian, Kinetic `ARMED` und AI-Leases bleiben bis zur expliziten Aktivierung aus / `OBSERVE_ONLY`.

## Supply Chain und Release-Integrität

- **SHA-256-Sidecar:** prüft die **Integrität** (`191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb`, `17.883.384` Bytes).
- **Authenticode (self-signed):** nur lokaler Signer `1E7B1641FC2E8EB82735216829C13721E3B9D895`, kein öffentliches CA-Vertrauen, kein RFC 3161, kein CRL/OCSP.
- **PQC (`ML-DSA-87` / `SLH-DSA`):** **Authentizität** lokaler Checkpoints, Permits, Feed-Metadaten, Guardian-Pairing und Agent-Leases.
- **SBOM & Provenance:** lokal über `tools/New-VgtSbom.ps1` und `tools/New-VgtProvenance.ps1` (unsigniert-lokal, keine Remote-Attestierung).

## Lokale Souveränität und Datenschutz

- Keine Cloud-Control-Plane, keine stille Telemetrie, GeoIP/ASN rein lokal.
- Threat-Intel-Feeds werden direkt von den dokumentierten Quellen geladen; Evidenz und Quarantäne bleiben ACL-geschützt lokal. Betrieb & Deinstallation: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Aus dem Quellcode bauen

```powershell
cd src\GeDefense\windows
go test -race -count=1 ./...
cd ..\..\..
& .\build\Build-VgtPayload.ps1
& .\build\Build-InnoInstaller.ps1
```

Details: [docs/BUILDING.md](docs/BUILDING.md) · Go-Toolchain-Pin: [TOOLCHAINS.lock](TOOLCHAINS.lock).

## Lizenzen und Zuordnung

- **Quellcode & Doku:** **`AGPL-3.0-only`** ([LICENSE](LICENSE)). Kommerzielle Nutzung ist unter Einhaltung der AGPL-3.0-Quellcodepflicht erlaubt.
- **CLA v1.0:** [CONTRIBUTOR-LICENSE-AGREEMENT.md](CONTRIBUTOR-LICENSE-AGREEMENT.md) — Contributors **behalten ihr Urheberrecht** und gewähren eine Lizenz (inkl. Dual-Licensing), **keine** Voll-Rechteübertragung.
- **Marken & Drittkomponenten:** [TRADEMARKS.md](TRADEMARKS.md) · `jsVectorMap 1.7.0` (MIT, [LICENSES/jsVectorMap-LICENSE](LICENSES/jsVectorMap-LICENSE)) · DB-IP Lite (`CC BY 4.0`) & `iplocate/ip-address-databases` (`CC BY-SA 4.0`, [GEOIP_LICENSE_AND_DEPLOYMENT.md](GEOIP_LICENSE_AND_DEPLOYMENT.md)) · [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) · [LICENSE-MATRIX.md](LICENSE-MATRIX.md).

## Feedback & Sicherheit

[GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SUPPORT.md](SUPPORT.md)
