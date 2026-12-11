# KERNEL-PHASE3 — ELAM + PPL + ETW-Ti (Track B)

- **Status:** `PARTIAL / BUILD-BLOCKED (extern)`
- **Datum:** `2026-12-08`
- **Scope:** Phase 3 (ELAM, PPL & ETW-Ti Kernel Preparation)
- **Quellen (autoritativ):** Microsoft Learn „ELAM Driver Requirements", „Protecting anti-malware services", „Overview of Early Launch AntiMalware", Windows-driver-samples `security/elam` (RC-Struktur, Boot-Callback-API).

---

## 1. Was in dieser Phase implementiert wurde

| Baustein | Datei | Status |
| --- | --- | --- |
| ETW-Ti Provider-GUID + Live-Keywords | `windows/internal/winapi/etw_types_windows.go` | implementiert |
| ETW-Ti Klassifikation/Parsing (bounded) | `windows/internal/winapi/etw_threatint_windows.go` | implementiert + Tests |
| Provider-Enable-Degradation (`etw_ti_unsupported`/`pending`/`active`) | `windows/internal/winapi/etw_session_windows.go` | implementiert + Tests |
| GIEF-Capability ehrlich (`full` nur bei bestätigter Subscription) | `windows/internal/gief/capability.go`, `app/v6_parity.go` | implementiert + Tests |
| TI → SBC-Fusion (EXEC/CRED/EVASION/KERNEL) | `windows/internal/sbc/fusion.go` | implementiert + Tests |
| TI → gezielte Memory-Inspektion (Budget 30/min) | `windows/internal/mhx/mem_inspect_windows.go` | implementiert + Tests |
| TI → App-Wiring (SBC, Permit-Review, Ledger, Sensor-Status) | `windows/internal/app/etw_runtime_windows.go` | implementiert |
| PPL-Service-Infrastruktur (`ChangeServiceConfig2W`) | `windows/internal/winapi/service_protection_windows.go` | implementiert + Tests |
| ELAM-Treiberquelle `VgtElam.sys` | `kernel/VgtElam/` | Quelltext komplett, **Build BLOCKED** |

---

## 2. ETW-Ti: ehrliches Degradationsmodell

Provider: `Microsoft-Windows-Threat-Intelligence` `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`.

Live-Keywords (User-Mode-Subscription-Maske):

| Konstante | Wert | SBC-Familie |
| --- | --- | --- |
| `KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE` | `0x00000004` | `SBC-EXEC-02` |
| `KERNEL_THREATINT_KEYWORD_PROTECTVM_REMOTE` | `0x00000040` | `SBC-EVASION-07` |
| `KERNEL_THREATINT_KEYWORD_MAPVIEW_REMOTE` | `0x00000400` | `SBC-EXEC-02` |
| `KERNEL_THREATINT_KEYWORD_QUEUEUSERAPC_REMOTE` | `0x00001000` | `SBC-EXEC-02` |
| `KERNEL_THREATINT_KEYWORD_SETTHREADCONTEXT_REMOTE` | `0x00004000` | `SBC-EXEC-02` |
| `KERNEL_THREATINT_KEYWORD_WRITEVM_REMOTE` | `0x00080000` | `SBC-EXEC-02` (Ziel `lsass.exe` → `SBC-CRED-04`) |
| `KERNEL_THREATINT_KEYWORD_SUSPEND_THREAD` | `0x00100000` | `SBC-EVASION-07` |
| optional `..._DEVICE_EVENTS` | `0x40000000` | `SBC-KERNL-03` (nur PPL) |
| optional `..._DRIVER_EVENTS` | `0x80000000` | `SBC-KERNL-03` (nur PPL) |

**Drei-Zustands-Wahrheit statt „full aus Konfiguration":**

| Zustand | Bedingung | GIEF-Reason |
| --- | --- | --- |
| `etw_ti_inactive` | Provider nicht konfiguriert oder Session nicht gestartet | `etw_ti_unsupported` (Capability) |
| `etw_ti_unsupported` | `EnableTraceEx2` verweigert (ohne PPL meist `ERROR_ACCESS_DENIED 5`) | `etw_ti_unsupported` |
| `etw_ti_pending` | Kernel akzeptierte Subscription, aber **kein** Live-Record beobachtet | `etw_ti_pending` |
| `etw_ti_active` | Subscription akzeptiert **und** ≥ 1 Live-Record beobachtet | `etw_ti_active` |

`gief.LevelFull` wird ausschließlich bei `ETWRunning && WFPActive && ThreatIntelligenceActive` gesetzt. Ohne PPL-Kontext bleibt die Capability `OBSERVED`/`partial` — nie „full".

Bounded Parsing: max. 16 TDH-Properties, Property-Name ≤ 256 Zeichen, numerische Werte ≤ 32 Zeichen, `strconv.ParseUint` mit Fehlerbehandlung, unbekannte Property-Namen werden ignoriert. Klassifikation ausschließlich über die Keyword-Bits (autoritativ), Property-Felder nur ergänzend.

---

## 3. PPL-Infrastruktur (`service_protection_windows.go`)

- `ChangeServiceConfig2W(hService, SERVICE_CONFIG_LAUNCH_PROTECTED=12, &SERVICE_LAUNCH_PROTECTED_INFO{3})`
  mit `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT = 3` (`winsvc.h`).
- `PPLContext{ELAMCertificateBound, ServiceBinarySigned, SignerAuthorizedForMVI}` ist das Gate:
  ohne alle drei bestätigten Fakten wird **vor jedem SCM-Aufruf** `ErrPPLUnavailable` zurückgegeben.
- Nach dem Setzen wird der Wert per `QueryServiceConfig2W` **zurückgelesen** und verglichen; eine
  nicht persistierte Änderung ist ein Fehler, kein Scheinerfolg.
- `DisableLaunchProtection` dient dem Uninstall durch den geschützten Dienst selbst und verifiziert ebenfalls den Rücklesewert.
- **Keine Installer-Änderung** (Lead integriert), **kein Signing** auf diesem Host.

---

## 4. ELAM-Quellen (`kernel/VgtElam/`)

| Datei | Inhalt |
| --- | --- |
| `VgtElam.h` | Konstanten, Boot-Statistik, Protokollversion, Grenzen |
| `VgtElam.c` | `DriverEntry`, `IoRegisterBootDriverCallback`, Unload, Callback-Dispatch |
| `VgtElamBootScore.c` | konservative Klassifikation (immer `Unknown` ohne signierten Policy-Blob), gebundenes Risk-Scoring, Registry-Persistenz der Score-DWORDs |
| `VgtElamTelemetry.c` | ein ETW-Provider `{9D2F6C31-7A44-4E2B-8F16-5C0A73D942E1}`, genau **ein** Event pro Boot |
| `VgtElam.inf` | Boot-Start (`StartType=0`), `LoadOrderGroup="Early-Launch"`, `ErrorControl=3`, `[SignatureAttributes] Elam=true` |
| `VgtElam.rc` | `MicrosoftElamCertificateInfo MSElamCertInfoID` **Template** + Versionsressource |
| `VgtElam.vcxproj` | WDK-Projekt (VS „Windows Driver"-Workload) |

Sicherheitsinvarianten:
- Der Boot-Callback ist `VOID` und kann keinen Treiber laden/blockieren → kein BSOD-Risiko durch Veto.
- Keine Allokation, kein Blocking, keine File-/Netzwerk-I/O im Callback; Score-Update über `Interlocked*`.
- Klassifikation ohne signierten Blob = `BdCbClassificationUnknownImage` (Microsoft-Vorgabe), kein `KnownGood`/`KnownBad` erfinden.
- Registry-Schreibzugriffe nur als 7 feste `REG_DWORD` unter dem eigenen Service-`Parameters`-Key (kein ELAM-Konfigurationshive, das ohnehin verworfen wird).
- `VgtElam.sys` enthält bewusst **keine** Runtime-I/O-/Filter-Callouts.

### 4.1 Externer Blocker — exakte Evidenz auf diesem Host (2026-12-08)

```powershell
Test-Path 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km'
# False
Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Include'
# 10.0.10240.0  10.0.22621.0  10.0.26100.0  10.0.28000.0   (nur um/shared/ucrt/winrt/cppwinrt; kein "km")
Get-ChildItem 'C:\Program Files (x86)\Windows Kits' -Directory -Recurse -Depth 3 -Filter km
# (leer)
(Get-Command msbuild.exe -ErrorAction SilentlyContinue).Source
# (leer)
```

Damit fehlen: Kernel-Header (`ntddk.h`, `wdm.h`, `fltkernel.h`), Kernel-Libs (`ntoskrnl.lib`, `wdm.lib`), `WdfDriverEntry`/KMDF-Bibliotheken, MSBuild-Driver-Targets. **Kein Kernel-Build möglich, kein Artefakt erzeugt.**

### 4.2 Aktivierung (externe, nicht auf diesem Host mögliche Schritte)

1. **WDK + VS installieren** (Versionen müssen zusammenpassen):
   - Visual Studio 2022/2026 mit Workload „Desktopentwicklung mit C++" **und** „Windows Driver" (VSIX `Windows Driver Kit`).
   - Windows SDK `10.0.26100.0` und WDK `10.0.26100.0`.
   - Zielpfade: `...\Windows Kits\10\Include\10.0.26100.0\km` und `...\Lib\10.0.26100.0\km`.
   - Prüfung: `build\VgtBuildKernel.ps1 -Component Elam -BuildRequested` → muss dann `READY`/Buildpfad erreichen.
2. **MVI-Mitgliedschaft** bei Microsoft beantragen (`mvi@microsoft.com`); ohne MVI scheitert die WHQL-Submission für ELAM.
3. **EV-Code-Signing-Zertifikat** von einer Microsoft-vertrauenswürdigen CA beschaffen (für die User-Mode-Binaries; seit 2022 Signierung über Microsoft Artifact Signing).
4. **ELAM-Certificate-TBS-Hash** in `VgtElam.rc` eintragen:
   - Zertifikat der User-Mode-Signatur (bzw. Artifact-Signing-PCA) exportieren,
   - TBS-Hash (SHA-256) erzeugen (`certutil -dump` bzw. `Get-AuthenticodeSignature` + Zertifikats-TBS),
   - 64 Hex-Zeichen **ohne** Leerzeichen in den Platzhalter ersetzen,
   - Algorithmus `0x800c` (SHA256), EKU `\0` (Code-Signing-EKU `1.3.6.1.5.5.7.3.3` darf **nicht** eingetragen werden).
5. **ELAM-Treiber signieren** mit Early-Launch-EKU `1.3.6.1.4.1.311.61.4.1` + Code-Signing-EKU:
   ```cmd
   makecert -a SHA256 -r -pe -ss my -n "CN=VGT Test ELAM" -eku 1.3.6.1.4.1.311.61.4.1,1.3.6.1.5.5.7.3.3 vgt-test-elam.cer
   signtool sign /fd sha256 /tr <RFC3161-Timestamp-URL> /td sha256 /f vgt-test-elam.pfx /p <pw> VgtElam.sys
   ```
   Nur für isolierte Test-VMs mit `bcdedit /set testsigning on`; **nicht** auf Produktivsystemen.
6. **WHQL/Attestation-Submission** (HLK + MVI-Prüfung) für produktionsfähige Signatur.
7. **Installation** (Legacy-Service, kein PnP):
   ```cmd
   rundll32 setupapi,InstallHinfSection DefaultInstall 132 %CD%\VgtElam.inf
   ```
   Backup-Kopie gemäß `HKLM\SYSTEM\CurrentControlSet\Control\EarlyLaunch\BackupPath` durch den Installer (Lead).
8. **PPL aktivieren** über `winapi.ApplyAntimalwareLightProtection("VGTGeDefense", PPLContext{...})` → `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`.
9. **ETW-Ti verifizieren:** Sensor-Status muss nach Neustart `etw_ti_active` liefern (nicht `pending`).

### 4.3 Verifikations-Gates nach Aktivierung (nicht auf diesem Host ausgeführt)

- `build\VgtBuildKernel.ps1 -Component Elam -BuildRequested` → Exit 0 nur bei echter Kompilierung.
- `InfVerif.exe /w` und `Inf2Cat.exe /driver:... /os:10_X64` → keine Fehler.
- Signaturprüfung: `signtool verify /pa /v VgtElam.sys`, EKU-Präsenz prüfen.
- Test-VM: `bcdedit /set testsigning on`, Neustart, `fltmc`/Boot-Log, Kernel-Debugger `DbgPrintEx`-Spuren.
- Nach Installation: `Get-WinEvent` CodeIntegrity 3077 (falls Block) = 0; Early-Launch-Policy prüfen.
- Danach ETW-Ti: mindestens ein legitimes Remote-Injection-Testereignis muss als `Threat-Intelligence`/`WriteVmRemote` in der SBC-Fusion erscheinen.

---

## 5. Security / Trust Boundaries

- **Kernel → User Mode (ELAM):** nur 7 feste `REG_DWORD` + ein festes ETW-Event. Keine Zeiger, keine Längen, keine Strings → kein Parser-Risiko.
- **ETW-Ti (Kernel → User Mode):** Payload ist feindlich. Bounded Property-Lookup, `ParseUint`-Fehler werden verworfen, Klassifikation nur über Keyword-Bits; App-seitig zusätzlich `boundedV6ReasonText`, Entity-Bound 160 Zeichen, Ledger-Detail ≤ 200 Zeichen.
- **TI → Memory-Inspection:** strikte PID-Zuordnung (`TargetPID == pid`), Identitätsprüfung über Image-Pfad, Rate-Limit 30/min; bei fehlender Identität **keine** Inspection (kein PID-Reuse-Risiko).
- **PPL-Gate:** `ChangeServiceConfig2W` wird nur mit vollständig bestätigtem Kontext aufgerufen; Rücklese-Verifikation verhindert Scheinerfolg.
- **CHAIN-Risiko:** Wer den User-Mode-Dienst kompromittiert, kann SBC-Gewichte/Permit-Reviews beeinflussen (dokumentiert). Die PPL-Härtung adressiert genau diese Kette, ist aber ohne ELAM+Signatur nicht aktiv (deshalb bleibt `etw_ti_unsupported` bis dahin ehrlich).
- **CHAIN-Risiko:** ELAM-Score kann durch gefälschte/nicht signierte Boot-Treiber manipuliert werden, solange kein signierter Policy-Blob existiert; Klassifikation bleibt deshalb `Unknown` und die OS-Policy entscheidet.

## 6. NOT_TESTED

- Jeder Kernel-Build (WDK fehlt, s. §4.1).
- ELAM-Installation/Boot-Verhalten, `IoRegisterBootDriverCallback` live.
- ETW-Ti Live-Subscription ohne PPL (Access-Denied-Pfad ist implementiert, aber ohne PPL-Kontext nicht live ausgeführt; `go test -race ./internal/winapi/` prüft nur die Logik/Synthetik).
- PPL-Aktivierung (`ChangeServiceConfig2W`) — erfordert signierten Dienst + ELAM.
- MVI/WHQL-Signierung.
