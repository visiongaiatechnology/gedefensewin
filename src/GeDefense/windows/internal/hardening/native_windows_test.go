// STATUS: PLATIN VGT SUPREME
//go:build windows

package hardening

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNativeAuditReadOnlySmoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	started := time.Now()
	result, err := nativeAudit(ctx)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("nativeAudit error = %v", err)
	}
	if !result.NativeAudit {
		t.Fatal("native audit must be marked as native")
	}
	if _, parseErr := time.Parse(time.RFC3339Nano, result.TimestampUTC); parseErr != nil {
		t.Fatalf("TimestampUTC %q is not RFC3339Nano: %v", result.TimestampUTC, parseErr)
	}
	if strings.TrimSpace(result.ComputerName) == "" {
		t.Fatal("ComputerName was not measured")
	}
	if strings.TrimSpace(result.WindowsBuild) == "" {
		t.Fatal("WindowsBuild was not measured")
	}
	if len(result.UnverifiedFields) > maxUnverifiedFields {
		t.Fatalf("UnverifiedFields grew beyond the hard bound: %d", len(result.UnverifiedFields))
	}
	for _, field := range result.UnverifiedFields {
		if strings.TrimSpace(field) == "" {
			t.Fatal("UnverifiedFields contains an empty field name")
		}
	}
	// Performance contract of the periodic audit: registry/SCM reads only.
	if elapsed > 15*time.Second {
		t.Fatalf("native audit took %v, expected a bounded sub-second audit", elapsed)
	}
	t.Logf("native audit: defender=%t service=%t rt=%t behavior=%t cloud=%t firewall=%t sigAgeDays=%d unverified=%v",
		result.Defender, result.DefenderService, result.RealTimeProtection, result.BehaviorProtection,
		result.CloudProtection, result.Firewall, result.SignatureAgeDays, result.UnverifiedFields)
}

func TestNativeAuditDeclaresUnqueryableFields(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := nativeAudit(ctx)
	if err != nil {
		t.Fatalf("nativeAudit error = %v", err)
	}
	// BitLocker volume protection cannot be measured with the registry/SCM
	// subset used by the native audit; it must be declared, never fabricated.
	if !containsUnverified(result.UnverifiedFields, "BitLocker") {
		t.Fatalf("BitLocker was not declared unverified: %v", result.UnverifiedFields)
	}
	if result.BitLocker {
		t.Fatal("BitLocker must not be reported as verified without a measurement source")
	}
}

func containsUnverified(fields []string, target string) bool {
	for _, field := range fields {
		if field == target {
			return true
		}
	}
	return false
}

func TestNativeAuditRejectsNilAndCancelledContext(t *testing.T) {
	if _, err := nativeAudit(nil); err == nil {
		t.Fatal("nil context must be rejected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := nativeAudit(ctx)
	if err == nil {
		t.Fatal("cancelled context must abort the native audit")
	}
	if result.NativeAudit || result.ComputerName != "" {
		t.Fatalf("cancelled audit returned partially initialized data: %+v", result)
	}
}

func TestNativeAuditIsConcurrencySafe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var wait sync.WaitGroup
	for worker := 0; worker < 3; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := nativeAudit(ctx)
			if err != nil {
				t.Errorf("concurrent nativeAudit error = %v", err)
				return
			}
			if !result.NativeAudit {
				t.Error("concurrent audit was not marked native")
			}
		}()
	}
	wait.Wait()
}

func TestEngineAuditUsesNativePathOnly(t *testing.T) {
	engine := &Engine{operationRoot: t.TempDir()}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := engine.Audit(ctx)
	if err != nil {
		t.Fatalf("Engine.Audit error = %v", err)
	}
	if !result.NativeAudit {
		t.Fatal("Engine.Audit must use the native read-only path")
	}
	if _, err := engine.execute(ctx, "Audit", "EnterpriseBalanced", "", "", "Audit:test"); err == nil {
		t.Fatal("execute(Audit) must be rejected so the audit path cannot regress to PowerShell")
	}
}

func TestAuditCollectorBoundsAndDeduplicates(t *testing.T) {
	collector := &auditCollector{}
	collector.markUnverified("Firewall")
	collector.markUnverified("Firewall")
	collector.markUnverified("BitLocker")
	if len(collector.unverified) != 2 {
		t.Fatalf("duplicate unverified markers were not collapsed: %v", collector.unverified)
	}
	for index := 0; index < maxUnverifiedFields*2; index++ {
		collector.markUnverified("field-" + strings.Repeat("x", index%5) + string(rune('a'+index%26)))
	}
	if len(collector.unverified) > maxUnverifiedFields {
		t.Fatalf("unverified list exceeded the hard bound: %d", len(collector.unverified))
	}
	seed := &auditCollector{}
	seed.markUnverified("One")
	result := seed.finalize()
	seed.markUnverified("Two")
	if len(result.UnverifiedFields) != 1 {
		t.Fatalf("finalized unverified slice must not alias the collector: %v", result.UnverifiedFields)
	}
	empty := (&auditCollector{}).finalize()
	if empty.UnverifiedFields != nil {
		t.Fatal("an audit without unverified fields must leave the slice nil")
	}
}

func TestSignatureAgeAndFileTimeConversions(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if age, ok := signatureAgeDays(now.Add(-30*time.Hour), now); !ok || age != 1 {
		t.Fatalf("signatureAgeDays(30h) = %d, %v", age, ok)
	}
	if age, ok := signatureAgeDays(now.Add(time.Hour), now); !ok || age != 0 {
		t.Fatalf("future signature timestamp must clamp to zero, got %d, %v", age, ok)
	}
	if _, ok := signatureAgeDays(time.Time{}, now); ok {
		t.Fatal("zero time must not produce a signature age")
	}
	ticks := uint64(116444736000000000) + uint64(10*24*3600)*10000000
	converted, ok := winFileTimeToTime(ticks)
	if !ok {
		t.Fatal("valid FILETIME was rejected")
	}
	if got := converted.UTC().Format("2006-01-02"); got != "1970-01-11" {
		t.Fatalf("FILETIME conversion = %s", got)
	}
	if _, ok := winFileTimeToTime(0); ok {
		t.Fatal("zero FILETIME was accepted")
	}
}

func TestSanitizeAuditTextBoundsAndControls(t *testing.T) {
	value := "VGT\x00Audit\nNode\t\uFFFD"
	sanitized := sanitizeAuditText(value, 16)
	if strings.ContainsAny(sanitized, "\x00\n\t") {
		t.Fatalf("control characters survived sanitization: %q", sanitized)
	}
	if len(sanitized) > 16 {
		t.Fatalf("sanitized text exceeded its bound: %q", sanitized)
	}
	if sanitized != "VGT Audit Node ?" {
		t.Fatalf("sanitized text = %q", sanitized)
	}
	if sanitizeAuditText("value", 0) != "" {
		t.Fatal("zero bound must yield an empty string")
	}
}
