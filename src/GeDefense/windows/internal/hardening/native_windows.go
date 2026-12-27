// STATUS: PLATIN VGT SUPREME
//go:build windows

package hardening

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

const (
	// maxUnverifiedFields bounds the honesty ledger attached to a Result so a
	// hostile or broken host cannot grow the JSON payload without limit.
	maxUnverifiedFields = 64
	// maxAuditTextChars bounds every registry- or host-derived display string.
	maxAuditTextChars = 256
	// auditRegistryValueChars bounds string registry reads used by the audit.
	auditRegistryValueChars = 1024
	// windowsCurrentVersionPath is the authoritative OS identity key.
	windowsCurrentVersionPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
)

// auditCollector carries the atomic Result plus the explicit list of fields
// that could not be verified on this host. It never converts a failed read into
// a silent "false = off"; that distinction is what callers and the UI need.
type auditCollector struct {
	result     Result
	unverified []string
}

// nativeAudit is the PowerShell-free, read-only hardening audit. Every section
// is individually defensive: a missing registry key, an unavailable Defender
// management interface or a denied SCM query degrades only the affected fields
// into Result.UnverifiedFields. Only context cancellation aborts the audit.
func nativeAudit(ctx context.Context) (Result, error) {
	if ctx == nil {
		return Result{}, errors.New("native audit context required")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("native audit cancelled: %w", err)
	}
	collector := &auditCollector{result: Result{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		NativeAudit:  true,
	}}
	collector.populateHostIdentity()
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("native audit cancelled: %w", err)
	}
	collector.auditDefender(ctx)
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("native audit cancelled: %w", err)
	}
	collector.auditFirewall(ctx)
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("native audit cancelled: %w", err)
	}
	collector.auditKernelPosture()
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("native audit cancelled: %w", err)
	}
	collector.auditPolicyPosture(ctx)
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("native audit cancelled: %w", err)
	}
	return collector.finalize(), nil
}

// markUnverified records a field whose value could not be measured. Duplicates
// are collapsed and the list is hard-bounded.
func (collector *auditCollector) markUnverified(field string) {
	if field == "" || len(collector.unverified) >= maxUnverifiedFields {
		return
	}
	for _, existing := range collector.unverified {
		if existing == field {
			return
		}
	}
	collector.unverified = append(collector.unverified, field)
}

// finalize seals the collector into an immutable Result. The slice is copied so
// the cached result cannot be mutated by later audit sections.
func (collector *auditCollector) finalize() Result {
	result := collector.result
	if len(collector.unverified) > 0 {
		result.UnverifiedFields = append([]string(nil), collector.unverified...)
	}
	return result
}

func (collector *auditCollector) populateHostIdentity() {
	hostname, err := os.Hostname()
	if err != nil {
		collector.markUnverified("ComputerName")
	} else if sanitized := sanitizeAuditText(hostname, maxAuditTextChars); sanitized != "" {
		collector.result.ComputerName = sanitized
	} else {
		collector.markUnverified("ComputerName")
	}

	key, err := winapi.OpenRegistryKey(syscall.HKEY_LOCAL_MACHINE, windowsCurrentVersionPath)
	if err != nil {
		for _, field := range []string{"WindowsProductName", "WindowsEditionID", "WindowsDisplayVersion", "WindowsBuild"} {
			collector.markUnverified(field)
		}
		return
	}
	defer func() {
		if closeErr := key.Close(); closeErr != nil {
			collector.markUnverified("WindowsVersion.RegistryHandle")
		}
	}()
	if value, readErr := key.ReadSZ("ProductName", auditRegistryValueChars); readErr == nil {
		collector.result.WindowsProductName = sanitizeAuditText(value, maxAuditTextChars)
	} else {
		collector.markUnverified("WindowsProductName")
	}
	if value, readErr := key.ReadSZ("EditionID", auditRegistryValueChars); readErr == nil {
		collector.result.WindowsEditionID = sanitizeAuditText(value, maxAuditTextChars)
	} else {
		collector.markUnverified("WindowsEditionID")
	}
	if value, readErr := key.ReadSZ("DisplayVersion", auditRegistryValueChars); readErr == nil {
		collector.result.WindowsDisplayVersion = sanitizeAuditText(value, maxAuditTextChars)
	} else {
		collector.markUnverified("WindowsDisplayVersion")
	}
	currentBuild, buildErr := key.ReadSZ("CurrentBuild", 64)
	updateBuildRevision, ubrErr := key.ReadDWORD("UBR")
	switch {
	case buildErr == nil && ubrErr == nil:
		collector.result.WindowsBuild = fmt.Sprintf("%s.%d", strings.TrimSpace(currentBuild), updateBuildRevision)
	case buildErr == nil:
		collector.result.WindowsBuild = sanitizeAuditText(currentBuild, 64)
		collector.markUnverified("WindowsBuild.UpdateBuildRevision")
	default:
		collector.markUnverified("WindowsBuild")
	}
	if collector.result.WindowsProductName != "" {
		collector.result.WindowsProductName = normalizeWindowsProductName(collector.result.WindowsProductName, collector.result.WindowsBuild)
	}
}

// sanitizeAuditText treats every registry string as untrusted display data. It
// strips control characters, replaces invalid UTF-16 replacements explicitly
// and enforces a byte bound so no hostile value can flood the JSON payload.
func sanitizeAuditText(value string, maxChars int) string {
	if maxChars <= 0 {
		return ""
	}
	var builder strings.Builder
	builder.Grow(len(value))
	for _, character := range value {
		if builder.Len() >= maxChars {
			break
		}
		switch {
		case character == '\uFFFD':
			builder.WriteByte('?')
		case character < 0x20 || character == 0x7f:
			builder.WriteByte(' ')
		case character == '\u2028' || character == '\u2029':
			builder.WriteByte(' ')
		default:
			builder.WriteRune(character)
		}
	}
	return strings.TrimSpace(builder.String())
}

// openRegistry opens a read-only HKLM key. On failure every affected field is
// marked unverified so the caller can continue with the remaining checks.
func (collector *auditCollector) openRegistry(path string, fields ...string) (winapi.RegistryKey, bool) {
	key, err := winapi.OpenRegistryKey(syscall.HKEY_LOCAL_MACHINE, path)
	if err != nil {
		for _, field := range fields {
			collector.markUnverified(field)
		}
		return winapi.RegistryKey{}, false
	}
	return key, true
}

func (collector *auditCollector) closeRegistry(key winapi.RegistryKey, fields ...string) {
	if err := key.Close(); err != nil {
		for _, field := range fields {
			collector.markUnverified(field)
		}
	}
}

// readRequiredDWORD reads a value whose absence makes the affected hardening
// field unknowable (system defaults are not inferred).
func (collector *auditCollector) readRequiredDWORD(key winapi.RegistryKey, name, field string) (uint32, bool) {
	value, err := key.ReadDWORD(name)
	if err != nil {
		collector.markUnverified(field)
		return 0, false
	}
	return value, true
}

// readPolicyDWORD reads a policy value where absence is the documented
// "not configured" state and therefore safely verifiable as disabled.
func (collector *auditCollector) readPolicyDWORD(key winapi.RegistryKey, name string) (uint32, bool) {
	value, err := key.ReadDWORD(name)
	if err != nil {
		if winapi.IsRegistryValueMissing(err) {
			return 0, true
		}
		return 0, false
	}
	return value, true
}

// readRequiredSZ reads a bounded string value whose absence is unverified.
func (collector *auditCollector) readRequiredSZ(key winapi.RegistryKey, name, field string, maxChars int) (string, bool) {
	value, err := key.ReadSZ(name, maxChars)
	if err != nil {
		collector.markUnverified(field)
		return "", false
	}
	return sanitizeAuditText(value, maxAuditTextChars), true
}

// winFileTimeToTime converts a Windows FILETIME tick count (100 ns since
// 1601-01-01) into a Go time. Zero and pre-1970 values are rejected.
func winFileTimeToTime(ticks uint64) (time.Time, bool) {
	const epochDifference100ns = uint64(116444736000000000) // 1970-01-01
	if ticks <= epochDifference100ns {
		return time.Time{}, false
	}
	unixNanos := int64((ticks - epochDifference100ns) * 100)
	if unixNanos <= 0 {
		return time.Time{}, false
	}
	return time.Unix(0, unixNanos).UTC(), true
}

// signatureAgeDays converts a signature update timestamp into whole days. A
// future timestamp (clock skew or tampering) is clamped to zero rather than
// producing a negative age that would look better than reality.
func signatureAgeDays(updated time.Time, now time.Time) (int, bool) {
	if updated.IsZero() {
		return 0, false
	}
	age := now.Sub(updated)
	if age < 0 {
		return 0, true
	}
	days := int(age / (24 * time.Hour))
	if days > 3650 {
		return 3650, true
	}
	return days, true
}

func auditBoolPointer(value bool) *bool {
	copyValue := value
	return &copyValue
}

func auditIntPointer(value int) *int {
	copyValue := value
	return &copyValue
}

func auditStringPointer(value string) *string {
	copyValue := value
	return &copyValue
}
