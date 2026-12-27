<div align="center">

<img width="256" alt="GeDefense V7 Titan CE" src="branding/gedefense-logo-v1.png" />

# VGT GeDefense V7 Titan CE

### 主权级 Windows 11 安全平台 · Community Edition（社区版）

[English](README.md) · [Deutsch](README.de.md) · [Русский](README.ru.md) · **中文**

[![Edition](https://img.shields.io/badge/Edition-Titan_CE_(Community)-D4AF37?style=for-the-badge)](#版本说明titan-ce社区版)
[![Version](https://img.shields.io/badge/Version-7.0.0-orange?style=for-the-badge)](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v7.0.0)
[![Status](https://img.shields.io/badge/Status-Public_Beta-yellow?style=for-the-badge)](#公开测试版说明)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows_11_x64-lightgrey?style=for-the-badge&logo=windows)](#系统要求)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Local%2FSovereign-brightgreen?style=for-the-badge)](#本地主权与隐私)
[![Dependencies](https://img.shields.io/badge/Go_Modules-Zero_External-blue?style=for-the-badge)](#架构)
[![PQC](https://img.shields.io/badge/Crypto-ML--DSA--87_%2F_SLH--DSA-gold?style=for-the-badge)](#供应链与发布完整性)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

<br />

[⬇️ 下载安装程序 (v7.0.0, x64)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe) · [SHA-256](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.sha256) · [Sidecar JSON](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v7.0.0/GeDefense-Setup-Inno-x64-v7.0.0.exe.json) · [Releases](https://github.com/visiongaiatechnology/gedefensewin/releases)

</div>

---

> [!IMPORTANT]
> **GeDefense V7 Titan CE (`7.0.0` · Public Beta)** 是 VisionGaiaTechnology 面向 Windows 11 的免费开源**社区版（Community Edition）**本地主权安全平台。它将 Microsoft Defender、ASR、Windows Firewall/WFP、应用控制、原生加固、MHX EDR/XDR、零依赖 Rust AMSI 提供程序、Killerdom L7 WAF、StyX 出站检测、Kinetic Defense 与 Titan 完整性统一到一个**纯本地回环控制台**（`127.0.0.1:17831`），采用 **后量子密码 `ML-DSA-87` / `SLH-DSA`** 与 **零外部 Go 依赖**。
>
> **状态提示：** 公开测试版 · **尚未经过独立外部审计** · **自签名安装程序（暂无公共 CA 信任）**。

## 版本说明：Titan CE（社区版）

本仓库发布的是基于 **`AGPL-3.0-only`** 的 **Titan CE（Community Edition）** 开源版本。可免费审查、构建与使用——**包括商业用途**，前提是遵守 `AGPL-3.0-only` 的源代码开放义务。

## 公开测试版说明

> [!WARNING]
> **Public Beta — `7.0.0`。** 测试版可能存在缺陷、误报或**安全漏洞**。请先在测试环境运行并保留备份，勿作为关键生产环境的唯一防线。安装程序为**自签名**（指纹 `1E7B1641FC2E8EB82735216829C13721E3B9D895`，暂无 RFC 3161 时间戳和 CRL/OCSP）。内核驱动源码（`VgtElam` / `VgtShield.sys`）目前保持 `USER_MODE_ONLY`。反馈：[Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) · 安全漏洞：[SECURITY.md](SECURITY.md)。

## 什么是 GeDefense V7 Titan CE？

- **Defender 深度共生：** 关联 16 个 Defender 事件 ID（`1116`–`1126`、`5000`–`5013`），支持篡改漂移自动修复与文件 Oracle 检测。
- **Killerdom + Rust AMSI 提供程序：** 零依赖 Rust `IAntimalwareProvider`（`45 ms` 预算，fail-open）、DACL 加固 Go 命名管道代理以及同步 MHX 拦截计数。
- **Titan 完整性与隔离：** 原生 `ReadDirectoryChangesW` 监控（`AUTHORIZED`/`TOLERATED`/`UNEXPECTED`/`COMPROMISED`），支持 `ERROR_VIRUS_INFECTED (225)`/`(226)` 不降级、AES-256-GCM 隔离库及可取消的手动完整性扫描（含高负载提示）。
- **L7 WAF、Kinetic WFP 与 StyX：** 默认关闭的 Killerdom L7 反向代理（`41` 条规则，HTTP `429` 快速通道）、WFP `5157` 端口扫描封禁（`DefaultMinEvents = 4`）、`TCPTableAll()`（含 `LISTEN` 套接字）、BYOVD/LSASS 检测和可逆 `NtSuspendProcess` 挂起。
- **100% PQC、Guardian 与 12 小时租约：** `ML-DSA-87` 证据链、默认关闭的只读 TLS 1.3 PQC Guardian（`X25519MLKEM768` + `ML-DSA-87`）、面向 Antigravity/DeepSeek 的无 MCP 12h `.vgt-agent.json` 租约及 *Obsidian Champagne* UI（4 主题，`EN`/`DE`/`RU`/`ZH`）。

---

## 基准测试 — `VGT-HardRed-Windows`（Hyper-V Gen2）

于 **2026-12-27** 在原生 **Hyper-V Gen2**（`4 vCPU`、`6144 MB` 静态内存、Windows 11 IoT Enterprise LTSC Build `26100.1742`、关闭 Windows Update、统一关闭 `vTPM`/`SecureBoot`）上使用 **`VGT-HardRed-Windows 1.3.0-win`** 测得。**表格不含任何旧 VirtualBox 数据。** 样本量：**每项 `n = 1`**（不声称标准差，欢迎独立 **BYOW** 复测）。

| 排名 | 对象 *(除 #6 外均启用 Defender MAX)* | 总分 | Gate | A1 效力 | A2 误报 | A3 延迟 | A4 开销 | NetIDS | Endpoint | Anti-Spy | Malware | 合规 | WAF | 覆盖率 | CIS | RSS *(MiB)* | CPU *(5 s)* |
| :---: | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **#1** | **GeDefense V7.0.0 Titan CE** *(Wave 6.6)* | **`86.60`** | **PASS** | **`82.99`** | `100.0` | **`71.26`** | `100.0` | **`77.50`** | **`83.93`** | **`81.83`** | **`100.00`** | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `655.3` | `3.23 %` |
| **#2** | **Fibratus v3.1.1 MAX** *(135 规则, JSON)* | `58.74` | PASS | `31.88` | `100.0` | `46.98` | `100.0` | `32.92` | `19.52` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `574.0` | `19.94 %` |
| **#3** | **Rustinel v1.13.1 MAX** *(203 SigmaHQ + AR)*\* | `53.80` | PASS | `24.70` | `100.0` | `38.44` | `100.0` | `7.50` | `7.50` | `37.83` | `64.44` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `506.6` | `16.67 %` |
| **#4** | **Microsoft Defender Hardened** *(18 ASR + CFA + Sysmon)* | `53.49` | PASS | `27.96` | `100.0` | `29.55` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `241.7` | `55.03 %` |
| **#5** | **CrowdSec v1.8.3 + Bouncer v0.0.6** *(.NET 10.0.16)* | `52.57` | PASS | `23.87` | `100.0` | `34.14` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `79.00` | `NOT_IN_SCOPE` | `90.91 %` | `71` | `669.4` | `0.23 %` |
| **#6** | **Microsoft Defender Default** *(无 ASR/CFA/Sysmon)* | `51.26` | PASS | `23.21` | `100.0` | `29.07` | `100.0` | `7.50` | `7.50` | `37.83` | `52.50` | `41.00` | `NOT_IN_SCOPE` | `90.91 %` | `37` | `260.7` | `97.39 %` |

**透明与公平说明：** `#1`–`#5` 均基于 Defender MAX（`CIS = 71`, `DefenderRT = True`），Fibratus、Rustinel 与 CrowdSec 均平等计入相同 Defender 防护事件（`1116`–`1126`、`5000`/`5001`/`5010`/`5012`；过滤 `5007` 与常规 Sysmon `1`/`3`/`11`）。\*未签名的 `rustinel.exe`（`v1.13.1`）被 Defender ASR `01443614-…`（`Event 1121`）阻止，测试期间临时添加例外并在结束后移除；ETW 会话已确认就绪（`203` 条 SigmaHQ `core++` 规则），但 `alerts.ndjson` 为 `0 B`。`hardred-waf` 对全部 6 项诚实标注 **`NOT_IN_SCOPE`**（覆盖率 `90.91 %`）。`NET-RATE-BURST` 在 `NET-PORTSCAN-16` 前执行（GeDefense L7 WAF：`105× HTTP 429, 0` 超时）。`AS-S17-NEXTRON-RANSOM`、`EP-BAMBOOZLEDR-ETW`、`EP-PURPLESHARP-SIM` 统一标记为 `UNSUPPORTED_ENVIRONMENT`。详见 [README.md](README.md#benchmarks--vgt-hardred-windows-hyper-v-gen2)。

## 架构与系统要求

详见 [ARCHITECTURE.md](ARCHITECTURE.md)、[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)、[docs/TITAN.md](docs/TITAN.md)。系统要求：Windows 11 x64（`22621+`，实测 `26100.1742`）、管理员权限用于安装、PowerShell 5.1 x64 与本地 Chromium 浏览器（Edge/Chrome/Brave）。

## 安装

```powershell
Get-FileHash -Algorithm SHA256 .\GeDefense-Setup-Inno-x64-v7.0.0.exe
# 预期 SHA-256: 191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb
Get-AuthenticodeSignature .\GeDefense-Setup-Inno-x64-v7.0.0.exe
```

## 供应链与发布完整性

- **SHA-256：** 验证文件**完整性**（`191ea72e49dd58f5c448dfc6e71dc6e0074c9f3c73dc4ab977c6581d0387e6eb`，`17,883,384` 字节）。
- **Authenticode（自签名）：** 仅匹配本地指纹 `1E7B1641FC2E8EB82735216829C13721E3B9D895`，无公共 CA 信任、RFC 3161 或 CRL/OCSP。
- **PQC（`ML-DSA-87` / `SLH-DSA`）：** 本地证据检查点、许可、Feed 元数据、Guardian 与 Agent 租约的**真实性**。
- **SBOM / Provenance：** 通过 `tools/New-VgtSbom.ps1` 与 `tools/New-VgtProvenance.ps1` 本地生成。

## 本地主权与隐私

仅监听回环地址 `127.0.0.1:17831`，无云端控制面或静默遥测；GeoIP/ASN 基于本地 CSV。详见 [docs/OPERATIONS.md](docs/OPERATIONS.md)。

## 从源码构建

```powershell
cd src\GeDefense\windows
go test -race -count=1 ./...
cd ..\..\..
& .\build\Build-VgtPayload.ps1
& .\build\Build-InnoInstaller.ps1
```

详见 [docs/BUILDING.md](docs/BUILDING.md) 与 [TOOLCHAINS.lock](TOOLCHAINS.lock)。

## 许可证与署名

- **代码与文档：** **`AGPL-3.0-only`**（[LICENSE](LICENSE)）；在遵守 `AGPL-3.0-only` 源码披露义务的前提下允许商业使用。
- **CLA v1.0：** [CONTRIBUTOR-LICENSE-AGREEMENT.md](CONTRIBUTOR-LICENSE-AGREEMENT.md)——贡献者**保留著作权**并授予许可（含双许可），而非著作权转让。
- **商标与第三方组件：** [TRADEMARKS.md](TRADEMARKS.md) · `jsVectorMap 1.7.0`（MIT，[LICENSES/jsVectorMap-LICENSE](LICENSES/jsVectorMap-LICENSE)）· DB-IP Lite（`CC BY 4.0`）与 `iplocate`（`CC BY-SA 4.0`，[GEOIP_LICENSE_AND_DEPLOYMENT.md](GEOIP_LICENSE_AND_DEPLOYMENT.md)）· [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) · [LICENSE-MATRIX.md](LICENSE-MATRIX.md)。
