// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// Bounded ETW-Ti correlation limits. A TI storm must never turn into an
// unbounded memory-inspection or signal-amplification path.
const (
	maxMemoryIntegritySignals                     = 16
	maxThreatIntelligenceEvents                   = 8
	defaultThreatIntelligenceInspectionsPerMinute = 30
	maxThreatIntelligenceInspectionsPerMinute     = 120
	threatIntelligenceRateWindow                  = time.Minute
	maxThreatIntelligenceKindChars                = 32
)

// MemoryIntegrityReport summarizes deep user-mode anti-spyware memory checks
// (QueryWorkingSetEx Copy-on-Write, ntdll/ETW stub tamper, private RWX, unbacked threads).
type MemoryIntegrityReport struct {
	Verified            bool     `json:"verified"`
	NtdllUnsharedPages  int      `json:"ntdllUnsharedPages"`
	NtdllSampledPages   int      `json:"ntdllSampledPages"`
	ETWTamperDetected   bool     `json:"etwTamperDetected"`
	PrivateRWXRegions   int      `json:"privateRwxRegions"`
	UnbackedThreadCount int      `json:"unbackedThreadCount"`
	TIInjectionSignals  int      `json:"tiInjectionSignals,omitempty"`
	Signals             []string `json:"signals,omitempty"`
}

// ThreatIntelligenceInspectionBudget bounds how many ETW-Ti triggered memory
// inspections may run inside one time window. It is not a security gate: it is
// a DoS ceiling for kernel-threat telemetry that a hostile process could
// otherwise use to force unbounded inspection work.
type ThreatIntelligenceInspectionBudget struct {
	mu          sync.Mutex
	perWindow   int
	windowStart time.Time
	used        int
}

// NewThreatIntelligenceInspectionBudget creates a bounded budget. Values above
// the hard ceiling are clamped, non-positive values fall back to the default.
func NewThreatIntelligenceInspectionBudget(perMinute int) *ThreatIntelligenceInspectionBudget {
	if perMinute <= 0 {
		perMinute = defaultThreatIntelligenceInspectionsPerMinute
	}
	if perMinute > maxThreatIntelligenceInspectionsPerMinute {
		perMinute = maxThreatIntelligenceInspectionsPerMinute
	}
	return &ThreatIntelligenceInspectionBudget{perWindow: perMinute}
}

// Allow reports whether one more TI-triggered inspection fits into the current
// window. Time is supplied by the caller so the decision is deterministic and
// testable without sleeping.
func (b *ThreatIntelligenceInspectionBudget) Allow(now time.Time) bool {
	if b == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.windowStart.IsZero() || now.Before(b.windowStart) || now.Sub(b.windowStart) >= threatIntelligenceRateWindow {
		b.windowStart = now
		b.used = 0
	}
	if b.used >= b.perWindow {
		return false
	}
	b.used++
	return true
}

// CorrelateThreatIntelligence merges strictly attributed ETW-Ti remote
// injection evidence into an existing memory integrity report. Events whose
// target PID does not equal pid are ignored: the kernel threat path never
// invents an attribution it did not verify.
func CorrelateThreatIntelligence(report MemoryIntegrityReport, pid uint32, events []winapi.ThreatIntelligenceEvent) MemoryIntegrityReport {
	if pid <= 4 {
		return report
	}
	limit := len(events)
	if limit > maxThreatIntelligenceEvents {
		limit = maxThreatIntelligenceEvents
	}
	seen := make(map[string]struct{}, maxMemoryIntegritySignals)
	signals := make([]string, 0, maxMemoryIntegritySignals)
	appendSignal := func(signal string) {
		if signal == "" || len(signals) >= maxMemoryIntegritySignals {
			return
		}
		if _, exists := seen[signal]; exists {
			return
		}
		seen[signal] = struct{}{}
		signals = append(signals, signal)
	}
	for _, existing := range report.Signals {
		appendSignal(existing)
	}
	for i := 0; i < limit; i++ {
		event := events[i]
		if event.TargetPID != pid || !event.RemoteInjection() {
			continue
		}
		appendSignal("etwti_remote_injection:" + boundedThreatIntelligenceKind(event.Kind))
		report.TIInjectionSignals++
	}
	report.Signals = signals
	return report
}

func boundedThreatIntelligenceKind(kind string) string {
	trimmed := strings.TrimSpace(kind)
	if trimmed == "" {
		return "unknown"
	}
	if len(trimmed) > maxThreatIntelligenceKindChars {
		trimmed = trimmed[:maxThreatIntelligenceKindChars]
	}
	var builder strings.Builder
	builder.Grow(len(trimmed))
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			builder.WriteRune(r)
		default:
			builder.WriteByte('_')
		}
	}
	return builder.String()
}

// InspectProcessMemoryIntegrity performs bounded, PID-reuse-safe memory
// inspection for Track-A spyware/implant telemetry: CoW unshared code pages
// in ntdll.dll, EtwEventWrite / NtTraceEvent tamper prologs, private RWX
// regions, and threads executing outside mapped MEM_IMAGE sections.
func InspectProcessMemoryIntegrity(pid uint32, creationUnixNano int64, expectedImagePath string) (MemoryIntegrityReport, error) {
	var rep MemoryIntegrityReport
	if pid <= 4 {
		return rep, fmt.Errorf("pid %d outside user inspection boundary", pid)
	}
	id, err := winapi.OpenProcessIdentityAccess(pid, processQueryInformation|processVMRead)
	if err != nil {
		return rep, err
	}
	defer func() { _ = id.Close() }()
	if creationUnixNano > 0 && id.CreationUnixNano != creationUnixNano {
		return rep, fmt.Errorf("process identity changed for pid %d (creation mismatch)", pid)
	}
	if strings.TrimSpace(expectedImagePath) != "" && !winapi.SameImagePath(id.ImagePath, expectedImagePath) {
		return rep, fmt.Errorf("process identity changed for pid %d (image mismatch)", pid)
	}
	handle := uintptr(id.Handle)
	rep.Verified = true

	ntdllBase, ntdllSize, findErr := findRemoteModuleByName(handle, "ntdll.dll")
	if findErr == nil && ntdllBase != 0 && ntdllSize > 0x2000 {
		unshared, sampled, wsErr := winapi.QueryWorkingSetExUnsharedPages(handle, ntdllBase+0x1000, 16*4096)
		if wsErr == nil {
			rep.NtdllUnsharedPages = unshared
			rep.NtdllSampledPages = sampled
			if unshared > 0 {
				rep.Signals = append(rep.Signals, fmt.Sprintf("ntdll_cow_unshared=%d", unshared))
			}
		}

		systemNtdll := filepath.Join(triageSystemRoot(), "System32", "ntdll.dll")
		for _, symName := range []string{"EtwEventWrite", "NtTraceEvent"} {
			if _, expRVA, peErr := peImageIdentity(systemNtdll, symName); peErr == nil && expRVA > 0 && expRVA+16 <= ntdllSize {
				remoteStub, readErr := winapi.ReadRemoteBytes(handle, ntdllBase+uintptr(expRVA), 16)
				localStub, locErr := readLocalNtdllStub(symName)
				if readErr == nil && locErr == nil {
					if tampered, reason := winapi.DetectStubTamper(remoteStub, localStub); tampered {
						rep.ETWTamperDetected = true
						rep.Signals = append(rep.Signals, fmt.Sprintf("etw_stub_tamper:%s:%s", symName, reason))
					}
				}
			}
		}
	}

	execSum, scanErr := winapi.ScanProcessPrivateExecAndThreads(handle, pid)
	if scanErr == nil {
		rep.PrivateRWXRegions = execSum.PrivateRWXRegions
		rep.UnbackedThreadCount = execSum.UnbackedStartAddresses
		if execSum.PrivateRWXRegions > 0 {
			rep.Signals = append(rep.Signals, fmt.Sprintf("private_rwx=%d", execSum.PrivateRWXRegions))
		}
		if execSum.UnbackedStartAddresses > 0 {
			rep.Signals = append(rep.Signals, fmt.Sprintf("unbacked_threads=%d", execSum.UnbackedStartAddresses))
		}
	}
	return rep, nil
}

func findRemoteModuleByName(hProcess uintptr, targetBaseName string) (uintptr, uint32, error) {
	var modules [maxAmsiModules]uintptr
	var needed uint32
	r1, _, err := procEnumProcessModulesEx.Call(
		hProcess,
		uintptr(unsafe.Pointer(&modules[0])),
		uintptr(unsafe.Sizeof(modules)),
		uintptr(unsafe.Pointer(&needed)),
		listModulesAll,
	)
	if r1 == 0 {
		return 0, 0, fmt.Errorf("EnumProcessModulesEx failed: %v", err)
	}
	count := int(needed / uint32(unsafe.Sizeof(uintptr(0))))
	if count > maxAmsiModules {
		count = maxAmsiModules
	}
	for i := 0; i < count; i++ {
		mod := modules[i]
		if mod == 0 {
			continue
		}
		path, nameErr := getModuleFileName(hProcess, mod)
		if nameErr != nil {
			continue
		}
		if strings.EqualFold(filepath.Base(path), targetBaseName) {
			info, infoErr := getModuleInformation(hProcess, mod)
			if infoErr != nil {
				return 0, 0, infoErr
			}
			return info.base, info.size, nil
		}
	}
	return 0, 0, fmt.Errorf("module %q not loaded", targetBaseName)
}

func readLocalNtdllStub(symbol string) ([]byte, error) {
	nameUTF16, err := syscall.UTF16PtrFromString("ntdll.dll")
	if err != nil {
		return nil, err
	}
	hMod, _, _ := procLoadLibraryW.Call(uintptr(unsafe.Pointer(nameUTF16)))
	if hMod == 0 {
		return nil, fmt.Errorf("ntdll load failed")
	}
	defer func() { _, _, _ = procFreeLibrary.Call(hMod) }()
	symBytes := append([]byte(symbol), 0)
	addr, _, _ := procGetProcAddress.Call(hMod, uintptr(unsafe.Pointer(&symBytes[0])))
	if addr == 0 {
		return nil, fmt.Errorf("symbol %q not found", symbol)
	}
	selfProc, _ := syscall.GetCurrentProcess()
	return winapi.ReadRemoteBytes(uintptr(selfProc), addr, 16)
}
