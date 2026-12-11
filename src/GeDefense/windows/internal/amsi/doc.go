// STATUS: DIAMANT VGT SUPREME
// Package amsi implements the GeDefense AMSI broker: a strictly bounded local
// named-pipe service that receives script snippets from the in-process
// IAntimalwareProvider (VgtAmsiProvider.dll), evaluates them with an injected,
// bounded evaluator and returns an allow/block verdict.
//
// Trust model (binding for every change in this package):
//
//   - The host process that loads the provider DLL is untrusted. It chooses the
//     content, the metadata and can call the provider entry points directly.
//   - The wire protocol is length-prefixed with hard ceilings
//     (256 KiB frame, 64 KiB content, 256 B app name, 512 B content name),
//     rejects trailing bytes, unknown versions, reserved flags and invalid
//     UTF-8, and carries no client-claimed identity: the caller PID is taken
//     from GetNamedPipeClientProcessId on the accepted handle.
//   - The broker performs no file, registry, process or network operation on
//     behalf of a request. The only side effects are statistics, an optional
//     bounded observer callback for blocked verdicts and the verdict itself.
//   - Every failure (read timeout, decode error, rate limit, evaluator error,
//     observer overflow) fails open with AMSI_RESULT_CLEAN. A host is never
//     blocked by the availability of this broker, and detection quality is
//     reported honestly in Snapshot().
//
// Client identity: a local standard user can create additional server
// instances of the same pipe name and, with the fixed DACL below, could
// connect to them. Strong client authentication is impossible here because the
// provider runs inside arbitrary host processes (including AppContainer
// hosts); it has no trustworthy secret. Counter-controls are fail-open
// verdicts, rate limits, no privileged action and the client-side server image
// check in the DLL. This residual pipe-squatting risk is documented in
// SECURITY.md of amsi-provider and in the Phase-2 report; it is not silently
// treated as solved.
//
// Pipe DACL: SYSTEM and Administrators get full access, Authenticated Users
// and All Application Packages get generic read/write. This is required
// because the provider must reach the broker from arbitrary user contexts.
// PIPE_REJECT_REMOTE_CLIENTS blocks SMB access. The grant carries no
// WRITE_DAC and the broker treats every byte as hostile.
package amsi

// Source of truth for the on-the-wire constants is ../protocol; the DLL
// duplicates them in src/GeDefense/amsi-provider/src/protocol.rs and both sides
// assert the same golden frame in their test suites.
