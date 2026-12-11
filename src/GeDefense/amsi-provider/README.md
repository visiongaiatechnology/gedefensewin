# VGT GeDefense AMSI Provider — `VgtAmsiProvider.dll`

STATUS: DIAMANT VGT SUPREME (Code/Build/Tests) — Live-Integration ehrlich **NOT_TESTED** (siehe unten)

Zero-dependency Windows AMSI provider (`IAntimalwareProvider`) plus a strictly
bounded named-pipe broker client. The DLL is loaded in-process by AMSI hosts
(PowerShell, WSH/VBScript/JScript, .NET, Office macros) and forwards only a
bounded content snippet to the GeDefense Go service, which owns all evaluation.

## Interface (authoritative: Windows SDK `um/amsi.h` / `um/amsi.idl`)

| Item | Value |
| --- | --- |
| Provider CLSID | `{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}` |
| `IID_IAntimalwareProvider` | `{B2CABFE3-FE04-42B1-A5DF-08D483D4D125}` |
| `IID_IAmsiStream` | `{3E47F2E5-81D4-4D3B-897F-545096770373}` |
| `IID_IClassFactory` | `{00000001-0000-0000-C000-000000000046}` |
| `IID_IUnknown` | `{00000000-0000-0000-C000-000000000046}` |
| DLL exports | `DllGetClassObject`, `DllCanUnloadNow`, `DllMain` |
| `InprocServer32` | `ThreadingModel = Both` |
| Broker endpoint | `\\.\pipe\vgt-gedefense-amsi` |

`IAntimalwareProvider` vtable order (verified against `amsi.idl`): `IUnknown`
(QueryInterface/AddRef/Release), `Scan(IAmsiStream*, AMSI_RESULT*)`,
`CloseSession(ULONGLONG)`, `DisplayName(LPWSTR*)`. `IAmsiStream` is consumed
read-only: `GetAttribute` for `APP_NAME`, `CONTENT_NAME`, `CONTENT_SIZE`,
`CONTENT_ADDRESS`, `SESSION` and `Read(0, min(size, 64 KiB), …)` with a bounded
single copy from `CONTENT_ADDRESS` as the IDL-documented fallback.

## Build

```powershell
cd src\GeDefense\amsi-provider
cargo build --release    # zero external crates, MSVC target, static CRT
cargo test               # protocol/COM/strings/scan unit tests (22)
```

Output: `target\release\vgt_amsi_provider.dll` (~197 KiB, imports only
`KERNEL32.dll`, `ole32.dll`, `api-ms-win-core-synch-l1-2-0.dll`).
`Cargo.toml` has **no** `[dependencies]` section. `.cargo/config.toml` pins
`crt-static` so the DLL does not depend on a host-resolvable UCRT.

## Wire protocol (byte twin of `internal/amsi/protocol`)

One request per connection, little-endian:

```text
u32 frame_length (32..=262144) | u32 magic "VAMS" | u16 version=1 | u16 flags=0
u64 session | u16 app_len | u16 name_len | u32 content_len | u64 content_size
content bytes | app name (UTF-8) | content name (UTF-8)
```

Response: 12 bytes — `"VAMS"`, version, verdict (0 = clean, 1 = detected),
reason code, reserved. Anything malformed or absent ⇒ `AMSI_RESULT_CLEAN`
(fail-open). Golden frames are asserted by both `protocol.rs` and Go
`protocol_test.go`, so a drift between DLL and broker fails on either side.

## Security model

* **Trust boundary:** the host process is untrusted. The DLL performs no
  evaluation, no file/registry/process operation and sends no self-claimed
  identity; the broker derives the peer PID from
  `GetNamedPipeClientProcessId`.
* **Hard budget:** connect + write + read ≤ 45 ms (requirement ≤ 50 ms).
  Enforced with `FILE_FLAG_OVERLAPPED` + absolute `WaitForSingleObject`
  deadlines and `CancelIoEx` so no host can be frozen.
* **Fail-open, never fail-blocked:** missing service, timeout, malformed
  response, unsupported stream or allocation refusal all return CLEAN. The Go
  broker reports its own health honestly (`Snapshot.Started/Error`).
* **Pipe squatting:** the broker creates its first instance with
  `FILE_FLAG_FIRST_PIPE_INSTANCE` (detects a pre-squatted name) and the DLL
  requires the pipe server process token to be `LocalSystem` (`S-1-5-18`) before
  sending anything. A same-named pipe created by an unprivileged process cannot
  present a SYSTEM token. As defence in depth the DLL additionally checks that the
  server image ends in `\VGT\GeDefense\bin\gedefense-windows.exe`; the path check
  alone is deliberately not the trust decision. Authenticode verification in the
  DLL does not fit the 45 ms budget. See `SECURITY.md` for the full threat model
  and the residual administrator-level risk.
* **Bounded decoding:** every length is checked before allocation,
  `try_reserve` is used, unknown CLSIDs/IIDs are rejected, reference counts are
  underflow-checked, and the release profile aborts on panic so no unwinding
  crosses FFI.
* **DisplayName** is allocated with `CoTaskMemAlloc`, as required by the AMSI
  provider contract.

## Installation

The installer registers the provider **only** when `bin\VgtAmsiProvider.dll` is
part of the catalog-verified payload and carries a valid release signature:

```text
HKLM\SOFTWARE\Microsoft\AMSI\Providers\{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}
HKLM\SOFTWARE\Classes\CLSID\{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}\InprocServer32
  (default) = %ProgramFiles%\VGT\GeDefense\bin\VgtAmsiProvider.dll
  ThreadingModel = Both
```

Missing DLL ⇒ install log phase `AmsiProvider|SKIPPED` (no false protection
claim). Invalid signature ⇒ installer aborts (exit 90, fail-closed). The
uninstaller removes the registration only when its `InprocServer32` path lies
inside the product's own `bin` directory.

## Live end-to-end verification (NOT_TESTED in this build)

Not executed here: it requires administrator registration of a release-signed
DLL and a restart of AMSI host processes. Exact procedure:

1. Build + sign the DLL with the VGT release certificate; place it in the
   payload `bin\` directory (`VgtAmsiProvider.dll`).
2. Install: `powershell -NoProfile -ExecutionPolicy Bypass -File installer\Install-GeDefense.ps1 -PayloadRoot <payload>`.
3. Verify registration:
   `Get-ItemProperty 'HKLM:\SOFTWARE\Classes\CLSID\{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}\InprocServer32'`
   and `Test-Path 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}'`.
4. Confirm the Go broker is listening (`Get-Content` the service log for
   `AMSI provider broker`; `\\.\pipe\vgt-gedefense-amsi` exists while the
   service runs).
5. Start a fresh host and drive a scan, e.g.
   `powershell -NoProfile -Command "IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1:9/x')"`
   (network error is irrelevant; the AMSI scan of the script text happens first).
   Expected: blocked script with a broker block toast/evidence record
   `amsi.provider|scan.blocked`; benign `Get-ChildItem` is scanned and allowed.
6. Negative test: stop the service (`Stop-Service VGTGeDefense`), repeat step 5 —
   the host must execute normally (fail-open) and no hang beyond ~50 ms may be
   observable.

## Residual risks

* Server identity: LocalSystem process token (primary) plus image-path suffix
  (defence in depth); no Authenticode pinning inside the DLL (45 ms budget).
* A compromised local administrator can stop the service or tamper with the
  registration; AMSI coverage then silently degrades to fail-open, which the
  broker snapshot and Titan FIM expose but cannot prevent.
* Heuristic content detection (broker side) is a bounded first layer; it does
  not replace the mhx process/ETW sensors and is not a full AV engine.
