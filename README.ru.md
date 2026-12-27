<div align="center">

<img width="256" alt="GeDefense V7 Titan CE" src="branding/gedefense-logo-v1.png" />

# VGT GeDefense V7 Titan CE

### Суверенная платформа безопасности Windows 11 · Community Edition

[English](README.md) · [Deutsch](README.de.md) · **Русский** · [中文](README.zh.md)

[![Edition](https://img.shields.io/badge/Edition-Titan_CE_(Community)-D4AF37?style=for-the-badge)](#версия-titan-ce-community-edition)
[![Version](https://img.shields.io/badge/Version-7.0.0-orange?style=for-the-badge)](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v7.0.0)
[![Status](https://img.shields.io/badge/Status-Public_Beta-yellow?style=for-the-badge)](#предупреждение-о-публичной-бете)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows_11_x64-lightgrey?style=for-the-badge&logo=windows)](#системные-требования)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Local%2FSovereign-brightgreen?style=for-the-badge)](#приватность-и-суверенитет)
[![Dependencies](https://img.shields.io/badge/Go_Modules-Zero_External-blue?style=for-the-badge)](#архитектура)
[![PQC](https://img.shields.io/badge/Crypto-ML--DSA--87_%2F_SLH--DSA-gold?style=for-the-badge)](#цепочка-поставок-и-целостность-релизов)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

<br />

[⬇️ Скачать установщик (v7.0.0, x64)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe) · [SHA-256](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.sha256) · [Sidecar JSON](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.json) · [Releases](https://github.com/visiongaiatechnology/gedefensewin/releases)

</div>

---

> [!IMPORTANT]
> **GeDefense V7 Titan CE (`7.0.0` · Public Beta)** — бесплатная открытая **Community Edition** локальной платформы безопасности VisionGaiaTechnology для Windows 11. Объединяет Microsoft Defender, ASR, Windows Firewall/WFP, App Control, нативный харденинг, MHX EDR/XDR, Rust AMSI-провайдер без внешних зависимостей, L7 WAF Killerdom, StyX, Kinetic Defense и Titan Integrity в единой **локальной консоли** (`127.0.0.1:17831`) с **постквантовой криптографией `ML-DSA-87` / `SLH-DSA`** и **нулевым числом внешних Go-модулей**.
>
> **Статус:** Публичная бета · **внешний аудит не проводился** · **самоподписанный установщик (без доверия публичного CA)**.

## Версия: Titan CE (Community Edition)

Открытое издание под лицензией **`AGPL-3.0-only`**. Бесплатно для изучения, сборки и использования — **включая коммерческое применение** при соблюдении требований `AGPL-3.0-only` к раскрытию исходного кода.

## Предупреждение о публичной бете

> [!WARNING]
> **Public Beta — `7.0.0`.** Возможны ошибки, ложные срабатывания и **уязвимости безопасности**. Используйте сначала на тестовых машинах, храните резервные копии и не полагайтесь на бету как на единственную защиту критичной инфраструктуры. Установщик **самоподписан** (`1E7B1641FC2E8EB82735216829C13721E3B9D895`, без RFC 3161 и CRL/OCSP). Драйверы ядра (`VgtElam` / `VgtShield.sys`) остаются в режиме `USER_MODE_ONLY`. О проблемах сообщайте через [Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) или [SECURITY.md](SECURITY.md).

## Что такое GeDefense V7 Titan CE?

- **Defender Deep Symbiosis:** корреляция 16 событий Defender (`1116`–`1126`, `5000`–`5013`), автоисправление дрейфа/тамперинга и Oracle-проверка файлов.
- **Killerdom + Rust AMSI-провайдер:** `IAntimalwareProvider` (`45 мс`, fail-open), DACL-защищённый Go-брокер и синхронные счётчики блокировок MHX против кодированного PowerShell, персистенции, LOLBins и тамперинга AMSI.
- **Titan Integrity:** `ReadDirectoryChangesW`, инвентарь (`AUTHORIZED`/`TOLERATED`/`UNEXPECTED`/`COMPROMISED`), обработка `ERROR_VIRUS_INFECTED (225)`/`(226)`, карантин AES-256-GCM и отмена ручного сканирования с предупреждением о нагрузке.
- **L7 WAF Reverse Proxy, Kinetic WFP & StyX:** Killerdom-прокси (по умолчанию выкл., `41` правило, HTTP `429` fast-path), корреляция WFP `5157` (`DefaultMinEvents = 4`), `TCPTableAll()` (включая `LISTEN`-сокеты), проверки BYOVD/LSASS и обратимая приостановка процессов (`NtSuspendProcess`).
- **100% PQC, Guardian & 12h Agent Leases:** журнал доказательств с `ML-DSA-87`, read-only TLS 1.3 PQC Guardian (`X25519MLKEM768` + `ML-DSA-87`, QR 120 с), отзываемые 12-часовые `.vgt-agent.json` для Antigravity/DeepSeek без MCP и интерфейс *Obsidian Champagne* (4 темы, `EN`/`DE`/`RU`/`ZH`).

---

## Бенчмарки — `VGT-HardRed-Windows` (Hyper-V Gen2)

Измерено **2026-12-27** на нативном **Hyper-V Gen2** (`4 vCPU`, `6144 MB` статической ОЗУ, Windows 11 IoT Enterprise LTSC Build `26100.1742`, службы Windows Update отключены, `vTPM`/`SecureBoot` выключены у всех ВМ). **Старых данных VirtualBox в таблице нет.** Выборка: **`n = 1` на участника** (дисперсия не заявляется; приветствуются независимые прогоны **BYOW**).

| Место | Участник *(все + Defender MAX кроме #6)* | Overall | Gate | A1 Eff. | A2 FP | A3 Lat. | A4 Ovh. | NetIDS | Endpoint | Anti-Spy | Malware | Compl. | WAF | Scope | CIS | RSS *(МиБ)* | CPU *(5 с)* |
| :---: | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **#1** | **GeDefense V7.0.0 Titan CE** *(Wave 6.6)* | **`86.60`** | **PASS** | **`82.99`** | `100.0` | **`71.26`** | `100.0` | **`77.50`** | **`83.93`** | **`81.83`** | **`100.00`** | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `655.3` | `3.23 %` |
| **#2** | **Fibratus v3.1.1 MAX** *(135 правил, JSON)* | `58.74` | PASS | `31.88` | `100.0` | `46.98` | `100.0` | `32.92` | `19.52` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `574.0` | `19.94 %` |
| **#3** | **Rustinel v1.13.1 MAX** *(203 SigmaHQ + AR)*\* | `53.80` | PASS | `24.70` | `100.0` | `38.44` | `100.0` | `7.50` | `7.50` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `506.6` | `16.67 %` |
| **#4** | **Microsoft Defender Hardened** *(18 ASR + CFA + Sysmon)* | `53.49` | PASS | `27.96` | `100.0` | `29.55` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `241.7` | `55.03 %` |
| **#5** | **CrowdSec v1.8.3 + Bouncer v0.0.6** *(.NET 10.0.16)* | `52.57` | PASS | `23.87` | `100.0` | `34.14` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `669.4` | `0.23 %` |
| **#6** | **Microsoft Defender Default** *(без ASR/CFA/Sysmon)* | `51.26` | PASS | `23.21` | `100.0` | `29.07` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `41.00` | `NOT_IN_SCOPE` | `90.91 %` | `37` | `260.7` | `97.39 %` |

**Честные примечания к методике:** Все `#1`–`#5` работали с Defender MAX (`CIS = 71`, `DefenderRT = True`); события защиты Defender (`1116`–`1126`, `5000`/`5001`/`5010`/`5012`) засчитывались и для Fibratus, Rustinel и CrowdSec (`5007` и рутинный Sysmon `1`/`3`/`11` отфильтрованы). \*Неподписанный `rustinel.exe` (`v1.13.1`) блокировался правилом ASR `01443614-…` (`Event 1121`) и получил временное исключение на время прогона (после — удалено); обе ETW-сессии работали (`203` правила SigmaHQ `core++`), но `alerts.ndjson` остался `0 B`. `hardred-waf` честно помечен **`NOT_IN_SCOPE`** для всех 6 (`Scope = 90.91 %`). `NET-RATE-BURST` запускался до `NET-PORTSCAN-16` (GeDefense L7 WAF: `105× HTTP 429, 0` таймаутов). `AS-S17-NEXTRON-RANSOM`, `EP-BAMBOOZLEDR-ETW` и `EP-PURPLESHARP-SIM` не размещены (`UNSUPPORTED_ENVIRONMENT`). Подробнее: [README.md](README.md#benchmarks--vgt-hardred-windows-hyper-v-gen2).

## Архитектура

Подробно: [ARCHITECTURE.md](ARCHITECTURE.md) · [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) · [docs/TITAN.md](docs/TITAN.md).

## Системные требования

Windows 11 x64 (`22621+`, протестировано на `26100.1742`), права администратора для установки, PowerShell 5.1 x64, локально установленный браузер Chromium (Edge/Chrome/Brave).

## Установка

```powershell
Get-FileHash -Algorithm SHA256 .\GeDefense-Setup-Inno-x64-v7.0.0.exe
# Ожидаемый SHA-256: 191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb
Get-AuthenticodeSignature .\GeDefense-Setup-Inno-x64-v7.0.0.exe
```

## Цепочка поставок и целостность релизов

- **SHA-256:** проверка **целостности** (`191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb`, `17 883 384` байт).
- **Authenticode (self-signed):** локальный отпечаток `1E7B1641FC2E8EB82735216829C13721E3B9D895`, без доверия публичного CA, RFC 3161 и CRL/OCSP.
- **PQC (`ML-DSA-87` / `SLH-DSA`):** подлинность локальных контрольных точек, разрешений, метаданных фидов, Guardian и Agent Leases.
- **SBOM / Provenance:** локальные `tools/New-VgtSbom.ps1` и `tools/New-VgtProvenance.ps1`.

## Приватность и суверенитет

Локальный loopback (`127.0.0.1:17831`), без облачной панели управления и скрытой телеметрии; GeoIP/ASN работает по локальному CSV. См. [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Сборка из исходников

```powershell
cd src\GeDefense\windows
go test -race -count=1 ./...
cd ..\..\..
& .\build\Build-VgtPayload.ps1
& .\build\Build-InnoInstaller.ps1
```

См. [docs/BUILDING.md](docs/BUILDING.md) и [TOOLCHAINS.lock](TOOLCHAINS.lock).

## Лицензии и атрибуция

- **Код и документация:** **`AGPL-3.0-only`** ([LICENSE](LICENSE)); коммерческое использование допускается при соблюдении обязательств `AGPL-3.0-only` по раскрытию исходников.
- **CLA v1.0:** [CONTRIBUTOR-LICENSE-AGREEMENT.md](CONTRIBUTOR-LICENSE-AGREEMENT.md) — автор **сохраняет авторское право** и предоставляет лицензию (вкл. двойное лицензирование), без передачи полных прав.
- **Товарные знаки и сторонние компоненты:** [TRADEMARKS.md](TRADEMARKS.md) · `jsVectorMap 1.7.0` (MIT, [LICENSES/jsVectorMap-LICENSE](LICENSES/jsVectorMap-LICENSE)) · DB-IP Lite (`CC BY 4.0`) & `iplocate` (`CC BY-SA 4.0`, [GEOIP_LICENSE_AND_DEPLOYMENT.md](GEOIP_LICENSE_AND_DEPLOYMENT.md)) · [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) · [LICENSE-MATRIX.md](LICENSE-MATRIX.md).
