# KERNEL-VGTSHIELD — VgtShield.sys Design & Build Gate (Phase 4)

- **Status:** `DESIGN-SOURCE / BUILD-BLOCKED (extern + dependency policy)`
- **Datum:** `2026-12-08`
- **Ziel:** Synchrones Pre-Execution- und Pre-Write-Blocking (Parität zu Linux eBPF-LSM) ohne BSOD-Risiko.
- **Quelle:** `src/GeDefense/kernel/VgtShield/` (Rust, `no_std`, sieben Module)
- **Go-Abstraktion:** `windows/internal/kernel/` (Capability, Boot-State-Machine, IOCTL-Protokoll, Tests)

---

## 1. Die 5 verpflichtenden BSOD-Schutzprinzipien (Umsetzung)

### 1.1 Zero-Parsing-Kernel-Stub
Kein JSON/XML/Regex/dynamische Strings im Kernel. Nur feste `#[repr(C)]`-Strukturen,
`UNICODE_STRING`-Vergleiche mit harten Längen und eine bounds-geprüfte Hash-Cache-Suche.
`#![no_std]`, `clippy::unwrap_used / expect_used / panic` und `unsafe_op_in_unsafe_fn` sind
deny; jede `unsafe`-Operation trägt eine `SAFETY:`-Begründung. Der einzige Terminierungspfad
ist der `#[panic_handler]` → `KeBugCheckEx` (kein Unwinding im Kernel).

### 1.2 Anti-Brick Boot-Circuit-Breaker
- `DriverEntry` liest den persistierten Marker (`BootMarker`, `BootAttempts`) aus
  `HKLM\SYSTEM\CurrentControlSet\Services\VgtShield\Parameters` (nur 2 `REG_DWORD`).
- Entscheidung (identisch in Rust `boot_state.rs` und Go `internal/kernel/bootstate.go`):

| Eingabe | Entscheidung |
| --- | --- |
| Protokoll-Mismatch | `PASSIVE_BYPASS` |
| Marker `Dirty` (Crash vor Healthy-Ack) | `PASSIVE_BYPASS` |
| `BootAttempts >= 3` | `PASSIVE_BYPASS` |
| Marker `Active`/`Healthy` | `ACTIVE` |
| Marker `Uninitialized` (Erststart) | `ACTIVE` |
| Marker `PassiveBypass` | `PASSIVE_BYPASS` |

- Vor der Entscheidung wird `Dirty` + `attempts+1` persistiert. Schlägt die Persistenz fehl,
  fällt der Treiber **fail-safe** auf `PASSIVE_BYPASS` (Anti-Brick-Garantie wäre sonst nicht haltbar).
- Der User-Mode-Daemon darf erst nach **60 s** stabiler Laufzeit `IOCTL_HEALTHY_ACK`
  senden; erst dann wird `Healthy` persistiert. Ein Boot-Abbruch davor erzwingt beim nächsten
  Start `PASSIVE_BYPASS` → niemals eine Boot-BSOD-Schleife.
- `PASSIVE_BYPASS` registriert **keine** blockenden Primitives und meldet ehrlich `Enforcing=0`.

### 1.3 Genau drei Kernel-Primitives (kein WFP-Callout)

| Primitive | Datei | Wirkung |
| --- | --- | --- |
| `PsSetCreateProcessNotifyRoutineEx` | `primitives/process.rs` | Deny-Verdict → `CreationStatus = STATUS_ACCESS_DENIED` **vor** der ersten User-Instruktion |
| `FltRegisterFilter` (`IRP_MJ_CREATE/WRITE/SET_INFORMATION`) | `primitives/minifilter.rs` | Tamper-Shield auf `\ProgramData\VGT\GeDefense\` + Ransomware-Burst-Circuit-Breaker |
| `ObRegisterCallbacks` | `primitives/object.rs` | Entfernt `PROCESS_TERMINATE/VM_WRITE/VM_OPERATION` + `THREAD_SUSPEND_RESUME/SET_CONTEXT` auf dem Daemon |

Registration ist **all-or-nothing**: scheitert ein Primitiv, werden die vorherigen
zurückgerollt und `enforcing=false` gemeldet (nie „teilweise enforcing" behaupten).

Bewusste Entscheidungen:
- **Cache-Miss = fail-open + asynchrone Bewertung.** Der Kernel blockiert nie auf User Mode im
  Process-Notify-Pfad; ein unbekanntes Image wird zugelassen und ein Verdict-Request in den Ring
  gelegt. Restrisiko dokumentiert (§5 CHAIN-001).
- **`lsass.exe` nur Monitoring** (Zähler `lsa_tamper_observations`), kein Access-Stripping: ein
  falsches Stripping könnte OS-Dienste brechen. Restrisiko dokumentiert (§5 CHAIN-002).
- **Kein WFP-Callout:** WFP bleibt vollständig in User-Mode-Go (Phase 1), der Treiber dupliziert
  keine Netzwerk-Policy.

### 1.4 Bounded-Timeout User-Mode-Bridge
- Kernel-eigener Ring: `NonPagedPoolNx` + MDL + `MmMapLockedPagesSpecifyMap` in den
  Daemon-Prozess (kein RWX, `MDL_MAPPING_NO_EXECUTE`).
- Zwei Richtungen:
  1. **Kernel → User:** Request in Ring-Slot schreiben, `request_event` signalisieren;
     Daemon blockiert in `IOCTL_WAIT_REQUEST` (max. 1 s Poll-Fenster).
  2. **User → Kernel:** `IOCTL_SUBMIT_VERDICT` verifiziert Sequenz, schreibt das Ergebnis in den
     Ring-Header und signalisiert `verdict_event`; der synchron wartende Kernel-Thread wacht auf.
- **Harte Obergrenze:** synchroner Verdict-Wait `20–50 ms` (`ClampVerdictTimeout`, Default 35 ms).
  Bei Timeout/Fehler greift der gecachte Fail-Safe-Verdict. Kein OS-weiter I/O-Stall möglich, auch
  wenn der Daemon hängt, stirbt oder neu startet.
- Ring voll → Request wird verworfen, `DroppedRequests` zählt ehrlich hoch, Rückgabe
  `STATUS_BUFFER_TOO_SMALL`.
- **Warum kein pending IRP:** cancel-sichere IRP-Queues sind das höchste BSOD-Risiko eines
  Filtertreibers. Der blockierende IOCTL mit hartem Timeout liefert dieselbe Semantik ohne
  IRP-Cancel-Races. (Bewusste Design-Entscheidung, kein Stub.)

### 1.5 Ehrliche Go-Abstraktion (`internal/kernel/`)
- `Capability(ctx)` liefert `USER_MODE_ONLY` **oder** `KERNEL_SYNCHRONOUS` **nur** wenn der
  Treiber den Status-IOCTL beantwortet und `BootState=Active && Enforcing=1` meldet. Zusätzlich
  `KERNEL_PASSIVE_BYPASS` für geladenen, aber fail-safern Treiber.
- `FromStatus` kann nicht durch Konfiguration hochgestuft werden; Protokoll-Mismatch,
  unbekannter Boot-State, `Enforcing=0` und fehlender Device-Open degradieren ehrlich.
- Boot-State-Machine + Protokoll-Encoding/Decoding sind pure, getestete Funktionen
  (`bootstate_test.go`, `protocol_test.go`, `capability_gief_test.go`).
- `gief.TrackAPosture.KernelEnforcement` transportiert den Modus in die GIEF-Capability;
  `KERNEL_PASSIVE_BYPASS` setzt `Degraded=true`.
- **Standardmäßig inaktiv:** keine Installation, kein Laden, kein Test-Signing. Der Daemon läuft
  ohne Treiber in `USER_MODE_ONLY` weiter.

---

## 2. ABI / Protokoll (konstant, beidseitig gepinnt)

| IOCTL | Code | Richtung | Payload |
| --- | --- | --- | --- |
| `IOCTL_QUERY_STATUS` | `0x00226004` | out 16 B | `{ProtocolVersion u32, BootState u32, Enforcing u32, PendingRequests u32}` |
| `IOCTL_HEALTHY_ACK` | `0x0022A008` | in 8 B | `BootStartedUnixNano i64` (100 ns seit Unix-Epoch) |
| `IOCTL_WAIT_REQUEST` | `0x0022600C` | – | blockiert bis Request-Event oder Timeout (1 s) |
| `IOCTL_SUBMIT_VERDICT` | `0x0022A010` | in 24 B | `{Sequence u64, Verdict u32 (1 allow, 2 deny), ReasonCode u32, CacheTTLMillis u32}` |
| `IOCTL_GET_BRIDGE` | `0x00226018` | out 24 B | `{UserVA u64, Magic u32, Version u32, Capacity u32, SlotBytes u32}` |
| `IOCTL_REGISTER_SERVICE` | `0x0022A01C` | in 8 B | `{PID u32, Reserved u32}` |

`CTL_CODE = (DeviceType<<16)|(Access<<14)|(Function<<2)|Method`, `DeviceType=FILE_DEVICE_UNKNOWN (0x22)`,
`Method=METHOD_BUFFERED (0)`. Go-Tests pinnen die exakten Zahlen; Rust `config.rs` nutzt dieselbe Formel.

Ring-Layout:
- Header 48 B: `Magic "VGSR" 0x56475352`, Version, Capacity (256), SlotBytes (540), Producer/Consumer,
  Dropped, VerdictSequence/Result/Reason.
- Slot 540 B: `{Sequence u64, Kind u32, PID u32, PathUnits u32, Reserved u32, ImagePath [260]u16}`.
- Max. IOCTL-Payload 4096 B; Image-Pfad max. 260 UTF-16-Units; Base-Name-Fallback über
  `PsGetProcessImageFileName` (15 Zeichen).

Boot-Circuit-Breaker-Konstanten: `HEALTHY_BOOT_WINDOW = 60 s`, `MAX_BOOT_ATTEMPTS = 3`,
`PROTOCOL_VERSION = 1`.

Bounded Cache: 512 Einträge, 4-way set-associative, FNV-1a über A–Z-gefaltete UTF-16-Units,
TTL-basiert; keine Allokation, keine Rekursion. Ransomware-Tracker: 512 Slots, 300 Writes/5 s/Prozess.

---

## 3. Build-Gate / Aktivierung (BLOCKED, extern)

### 3.1 Faktenlage auf diesem Host (2026-12-08)

```powershell
Test-Path 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km'   # False
Get-ChildItem 'C:\Program Files (x86)\Windows Kits' -Directory -Recurse -Depth 3 -Filter km  # leer
(Get-Command msbuild.exe -ErrorAction SilentlyContinue).Source              # leer
rustc --version                                                             # rustc 1.95.0
rustup toolchain list                                                       # stable + nightly-2026-07-16 vorhanden
```

`cargo build --offline` im Projekt liefert deterministisch:

```
 VGTSHIELD BUILD GATE: BLOCKED (no artifact produced)
 - WDK kernel headers missing: C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km
 - WDK kernel libraries missing: C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km
 - windows-drivers-rs integration (wdk / wdk-sys / wdk-build) is not enabled
 exit code 1 (via build.rs; cargo meldet 101)
```

### 3.2 Was exakt fehlt

1. **WDK 10.0.26100.0** (VS-Workload „Windows Driver"): `km`-Header, `ntoskrnl.lib`, KMDF, MSBuild-Targets.
2. **windows-drivers-rs** (`wdk`, `wdk-sys`, `wdk-build`, `wdk-panic`): laut Repository-Policy
   dürfen keine ungeprüften externen Abhängigkeiten aktiviert werden; Vendoring/Security-Review
   ist Voraussetzung. `Cargo.toml` dokumentiert die geplante Integration auskommentiert.
3. **Nightly-Toolchain** ist vorhanden (`nightly-2026-07-16`), reicht aber ohne 1./2. nicht.
4. **Produktions-Signierung:** Attestation/WHQL-Signatur + Microsoft-Altitude-Zuteilung für den
   Minifilter und ein ELAM-Kontext für PPL. **Kein Test-Signing auf diesem Host** (externe Freigabe).
5. **Minifilter-Altitude:** „328510" ist ein dokumentierter Platzhalter; Microsoft weist
   Anti-Malware-Altitudes zu.

### 3.3 Aktivierungsreihenfolge

1. `build\VgtBuildKernel.ps1 -Component Shield -BuildRequested` → aktuell Exit 2 (BLOCKED, kein Compiler).
2. WDK/VS installieren; `WDKContentRoot` prüfen.
3. windows-drivers-rs nach Security-/Lizenz-Review vendoren, `[dependencies]`/`[build-dependencies]`
   in `Cargo.toml` aktivieren, `build.rs` durch `wdk_build`-Integration ersetzen.
4. `cargo +nightly build --release`; Ergebnisse mit SDV/Clippy/CodeQL prüfen.
5. Driver-Verifier-Matrix in isolierter Test-VM (§4) — erst danach Signierung.
6. Altitude bei Microsoft anfordern und in die Minifilter-INF übernehmen.
7. Attestation-/WHQL-Signatur; erst danach Verteilung.

---

## 4. Verification-Matrix (vor jeder Signierung, NICHT auf diesem Host ausgeführt)

| Gate | Werkzeug/Setting | Erwartung |
| --- | --- | --- |
| Static Analysis Rust | `cargo clippy -- -D warnings`, `cargo fmt --check` | 0 Warnungen |
| Static Driver Verifier | SDV, alle Rules für KMDF/WDM | clean |
| CodeQL | C/C++/Rust-Queries | clean |
| Driver Verifier | `Special Pool`, `Force IRQL Checking`, `Pool Tracking`, `I/O Verification`, `Deadlock Detection` | kein BugCheck unter Stresstest |
| Stresstest | parallele Prozess-Spawns, Massen-File-I/O, Daemon-Kill/-Restart, Boot-Abbruch-Simulation | Circuit Breaker greift, kein Boot-Loop |
| HVCI Readiness | ausschließlich `NonPagedPoolNx`, keine RWX-Sektion | bestanden |
| Timeout-Test | Daemon hängt/antwortet nicht | Verdict fällt nach 20–50 ms auf Cache zurück |
| Bridge-Fuzz | oversized/negative Path-Längen, Sequenz-Replay, Ring-Full | `STATUS_INVALID_PARAMETER`/`BUFFER_TOO_SMALL`, kein OOB |
| Boot-Marker-Fuzz | korrupte/fehlende Registry-Werte | `PASSIVE_BYPASS`, kein BSOD |

---

## 5. Trust Boundaries & CHAIN-Risiken (Kernel → User Mode)

- **CHAIN-001 (fail-open Cache-Miss):** Ein neues/umbenanntes Image kann einmalig starten, bevor
  der Daemon das Verdict liefert. Gegenkontrolle: Process-Notify-Request, SBC-Korrelation,
  Permit-Review; Breakpoint: PoC „unbekanntes Image blockieren" erfordert Pre-Population der Policy.
- **CHAIN-002 (lsass Monitoring-only):** Handle-Missbrauch auf `lsass.exe` wird gezählt, nicht
  blockiert. Gegenkontrolle: LSASS-ETW/Event-4656/4663-Sensor in Go, Titan-FIM.
- **CHAIN-003 (PID-Spoofing der Image-Name-Fallback-Erkennung):** Ein Prozess mit Namen
  `GEDEFENSE-WINDO…` könnte den Namens-Fallback treffen. Gegenkontrolle: primär PID-Registrierung
  über `IOCTL_REGISTER_SERVICE`; Name dient nur der Frühphase.
- **CHAIN-004 (kompromittierter Daemon):** Der Daemon liefert Verdicts; wer ihn kontrolliert,
  kontrolliert die Policy. Gegenkontrolle: PPL (`ANTIMALWARE_LIGHT`) + ObRegisterCallbacks +
  ELAM-Signaturkette. Ohne PPL bleibt `USER_MODE_ONLY`/`KERNEL_PASSIVE_BYPASS` ehrlich sichtbar.
- **CHAIN-005 (Bridge-Mapping, offener Pre-Signing-Blocker F-05):** Ein bösartiger Aufrufer
  könnte versuchen, den Ring in einen fremden Prozess mappen zu lassen. **Ist-Stand der Quellen:**
  das Ring-Mapping wird derzeit in `DriverEntry` (Lader-Kontext, z. B. services.exe) aufgebaut und
  `IOCTL_GET_BRIDGE` gibt diese VA an jeden Device-Öffner zurück; die frühere Behauptung eines
  Mappings „im Kontext des registrierenden Daemons" ist damit **sachlich falsch**. Vor jeder
  Signierung ist das Mapping in den Handler von `IOCTL_REGISTER_SERVICE` zu verlagern und ausschließlich
  an den verifizierten Dienstprozess auszugeben. Gegenkontrolle bis dahin: keine Signierung, kein
  Ausliefern, ehrliche `USER_MODE_ONLY`-Capability.
- **CHAIN-006 (IOCTL-Buffer):** Alle Pufferlängen werden gegen `MAX_IOCTL_PAYLOAD` validiert; die
  Ausgabepuffer werden nur bei ausreichender Länge geschrieben; `AssociatedIrp.SystemBuffer` wird
  bei METHOD_BUFFERED vom I/O-Manager bereitgestellt.

---

## 5a. Verbindliche Pre-Signing-Korrekturen (unabhängiges Security-Review 2026-12-08)

Diese Punkte sind **vor** jeder Signierung/Verteilung zu beheben; die Quellen sind Design-Source und
werden ohne diese Fixes nicht als „implementiert" beworben:

- **F-02 (HIGH, IOCTL-Identität):** `IOCTL_REGISTER_SERVICE` übernimmt eine beliebige PID ohne
  Aufrufer-/Imagetest; `service_pid` hebelt danach Tamper-Shield, Ransomware-Burst und
  Handle-Rechte-Entzug aus. Erforderlich: explizites Device-SDDL, verifizierte Aufruferidentität
  (Image-Pfad + Signatur + Token-SID, im Kernel als ge pinntes Prozessobjekt), Verdicts nur für
  tatsächlich offene Request-Sequenzen.
- **F-05 (MEDIUM, Bridge-Mapping-Kontext):** siehe CHAIN-005 oben — Mapping muss im
  `IOCTL_REGISTER_SERVICE`-Kontext des verifizierten Dienstprozesses erfolgen.
- **F-06 (MEDIUM, Boot-Circuit-Breaker):** Healthy-Quittung muss `boot_attempts = 0` persistieren
  (kein Aufsummieren über gesunde Boots hinweg). Implementiert in `device.rs::handle_healthy_ack`;
  Build-/Verifier-Test steht aus.

## 6. NOT_TESTED / offene Punkte

- **Kein Build, kein Laden, kein Driver Verifier** auf diesem Host (WDK + Dependency-Policy fehlen).
- FFI-Layouts (IRP/FLT/OB) sind handdeklarierte WDK-Subset-Deklarationen mit Compile-Time-Asserts;
  vor einem Build muss `wdk-sys` die autoritative Quelle werden. Die Quellen sind als Design-Source
  markiert, nicht als releasefähiger Treiber.
- `IOCTL_WAIT_REQUEST`-Pollfenster, Ring-Mapping und Verdict-Timeout sind nicht live gemessen.
- Altitude-Zuteilung, Signierung, PPL-Kontext, MVI-Zulassung sind externe Blocker.
- Go-Integration: `internal/kernel.Capability` ist implementiert und getestet, aber noch nicht im
  App-Supervisor verdrahtet (siehe NEXT im Abschlussbericht; erfordert Probe-Feld im Runtime-State).
