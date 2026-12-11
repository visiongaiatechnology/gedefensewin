# VgtAmsiProvider — Security Model

Status: source implementation, not shipped in the 6.2.0 payload unless a signed DLL
is staged by the release pipeline and the installer registers it.

## Trust boundary

```
AMSI host process (untrusted, arbitrary user/integrity level)
  └─ VgtAmsiProvider.dll (in-proc COM, no evaluation, no privileged action)
       └─ \\.\pipe\vgt-gedefense-amsi  (length-prefixed, bounded)
            └─ gedefense-windows.exe AMSI broker (SYSTEM service, fail-open)
                 └─ bounded evaluator heuristics + content-free evidence ledger
```

The host process is hostile by definition. The DLL must never block it beyond the
45 ms scan budget, must never perform file/registry/process/network actions and
must fail open (`AMSI_RESULT_CLEAN`) on every error path.

## Server authentication (pipe squatting)

The named-pipe name is a machine-global namespace, so a normal user can try to
create a same-named server. Two independent checks protect the DLL:

1. **Primary — process token:** the DLL opens the pipe server process and requires
   its token user to be `LocalSystem` (`S-1-5-18`). Only the GeDefense service
   runs as SYSTEM; an unprivileged squatter cannot present that token.
2. **Defence in depth — image path:** the server image must end in
   `\VGT\GeDefense\bin\gedefense-windows.exe`. This is a path heuristic and is
   deliberately *not* the trust decision (a user-writable directory can copy the
   suffix).

The broker additionally creates its first pipe instance with
`FILE_FLAG_FIRST_PIPE_INSTANCE` and rejects remote clients
(`PIPE_REJECT_REMOTE_CLIENTS`, restrictive SDDL).

Residual risk: a compromised administrator can stop the service or register a
hostile DLL; that is outside the in-proc provider boundary and is covered by the
service self-protection / Titan FIM roadmap. Authenticode verification of the
server binary inside the DLL is not implemented because it does not fit the
45 ms budget; the SYSTEM-token gate makes the remaining path-only weakness
non-exploitable for unprivileged users.

## Broker hardening

- Bounded length-prefix frames (frame ≤ 256 KiB, content ≤ 64 KiB), hard read/write
  deadlines, global and per-PID rate limits, no privileged action on any request.
- Verdicts are content heuristics only; they are an additional detection layer,
  never a replacement for ETW/AMSI-scan/kernel enforcement.
- Content-free evidence: only SHA-256, labels and host metadata are recorded.

Residual risk: several slow unprivileged connections can exhaust the broker worker
pool and degrade AMSI coverage to fail-open (local detection-blindness DoS). This
is configured with a bounded worker pool and rate limits and is tracked as a
pre-GA hardening item (per-PID connection limits, shorter read deadline).

## Registration

The installer registers the provider only when the staged DLL exists and its
Authenticode status is `Valid` with the release thumbprint; otherwise it logs an
explicit `AmsiProvider|SKIPPED` and does not touch the registry. The uninstaller
removes only product-owned registrations under `%ProgramFiles%\VGT\GeDefense\bin`.
