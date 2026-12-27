# Lizenzmatrix

| Bereich | Pfade beziehungsweise Komponente | Lizenz / Status |
|---|---|---|
| GeDefense-Quellcode | `src/`, `extensions/`, `audit/`, `engine/`, `xdr/`, `installer/`, `build/`, `tools/` | AGPL-3.0-only |
| AMSI-Provider (Rust cdylib) | `src/GeDefense/amsi-provider/` (keine externen Crates, nur `core`/`std`) | AGPL-3.0-only |
| Projektdokumentation | `README.md`, `docs/`, Richtlinien und Metadaten | AGPL-3.0-only, soweit nicht anders markiert |
| VGT-Markenmaterial | `branding/`, Namen und Produktaufmachung | Nicht unter AGPL; Nutzung gemäß `TRADEMARKS.md` |
| Go Toolchain / Standardbibliothek | externe Build-Abhängigkeit | jeweilige Go-/BSD-Lizenz, nicht vendored |
| Microsoft Windows | Betriebssystem und Systembibliotheken | Microsoft-Lizenz; nicht Bestandteil des Repositorys |
| Microsoft Defender / WFP / App Control | Betriebssystemfunktionen | Microsoft-Lizenz |
| abuse.ch Feodo Tracker | Laufzeit-Feed | Bedingungen des Anbieters; nicht gebündelt |
| Spamhaus DROP | Laufzeit-Feed | Spamhaus-Nutzungsbedingungen; nicht gebündelt |
| Kartengeometrie | src/GeDefense/windows/internal/server/web/world-merc.js (jsVectorMap world-merc 1.7.0) | MIT; LICENSES/jsVectorMap-LICENSE |
| Optionale GeoIP/ASN-Daten | lokale geoip.csv im Installer; nicht in Git | Geolocation: DB-IP Lite / CC BY 4.0; ASN: iplocate/ip-address-databases / CC BY-SA 4.0; siehe THIRD-PARTY-NOTICES.md |
| Go-Toolchain (Build) | `TOOLCHAINS.lock` Pin (`go=1.27.5`) + Archiv-SHA-256 | Go-/BSD-Lizenz, nicht redistribuiert |
| Rust-Toolchain (Build) | `src/GeDefense/amsi-provider/Cargo.toml` (`rust-version = 1.95`, keine externen Crates) | MIT / Apache-2.0 (Compiler/stdlib), nicht redistribuiert |
| Windows PowerShell 5.1 (Laufzeit) | Plattformkomponente | Microsoft-EULA, nicht redistribuiert |
| Build-/Supply-Chain-Tools | `tools/New-VgtSbom.ps1`, `tools/Test-VgtSbom.ps1`, `tools/New-VgtProvenance.ps1`, `tools/Test-VgtProvenance.ps1`, `build/PublishVerification.psm1` | AGPL-3.0-only |

GeDefense Windows 7.0.0 (Titan CE · Public Beta) besitzt keine externen Go-Module und keine externen Rust-Crates im AMSI-Provider (`vgt-amsi-provider`). Die maschinenlesbare Komponenten-/Lizenzzuordnung wird im Build als CycloneDX-SBOM (`sbom/gedefense-windows.cdx.json`, gitignoriert) erzeugt.
