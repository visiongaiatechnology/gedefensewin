// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectionReceiptLifecycle(t *testing.T) {
	engine := &Engine{}
	if engine.protectionReceiptValid("guarded") {
		t.Fatal("empty engine reports a valid protection receipt")
	}
	engine.recordProtectionVerification("guarded")
	if !engine.protectionReceiptValid("guarded") {
		t.Fatal("fresh receipt is not valid")
	}
	if engine.protectionReceiptValid("sovereign") {
		t.Fatal("receipt leaked across modes")
	}
	engine.recordDefenderConfigEvent(time.Now().Add(time.Second))
	if engine.protectionReceiptValid("guarded") {
		t.Fatal("defender config event did not invalidate the receipt")
	}
	engine.recordProtectionVerification("guarded")
	if engine.protectionReceiptValid("guarded") {
		t.Fatal("receipt became valid although the tamper event is newer")
	}
	recovered := &Engine{}
	recovered.recordDefenderConfigEvent(time.Now().Add(-time.Minute))
	recovered.recordProtectionVerification("guarded")
	if !recovered.protectionReceiptValid("guarded") {
		t.Fatal("receipt did not recover after a fresh signed verification")
	}
}

func TestVerifyNativeProtectionStateRejectsUnknownMode(t *testing.T) {
	engine := &Engine{}
	engine.recordProtectionVerification("guarded")
	if err := engine.verifyNativeProtectionState(context.Background(), "unbounded"); err == nil {
		t.Fatal("unknown mode was accepted")
	}
	engine.mu.Lock()
	engine.mode = "guarded"
	engine.mu.Unlock()
	if err := engine.verifyNativeProtectionState(context.Background(), "sovereign"); err == nil {
		t.Fatal("mode mismatch was accepted")
	}
}

func baselineJSONWithIntegrity(document mhxBaselineDocument) string {
	document.Integrity = &struct {
		Algorithm      string `json:"Algorithm"`
		BaselineSHA256 string `json:"BaselineSha256"`
	}{
		Algorithm:      "SHA256",
		BaselineSHA256: sha256Hex(document.integrityMaterial()),
	}
	payload, err := json.Marshal(document)
	if err != nil {
		panic(err)
	}
	return string(payload)
}

func sha256Hex(payload []byte) string {
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func TestReadNativeBaselineValidation(t *testing.T) {
	root := t.TempDir()
	engine := &Engine{root: root}
	format := 2
	document := mhxBaselineDocument{
		Format: &format,
		FirewallProfiles: []struct {
			Name                  string `json:"Name"`
			DefaultOutboundAction string `json:"DefaultOutboundAction"`
		}{
			{Name: "Domain", DefaultOutboundAction: "Allow"},
		},
		AsrIDs:     []string{"5beb7efe-fd9a-4556-801d-275e5ffc04cc"},
		AsrActions: []int{1},
	}
	valid := baselineJSONWithIntegrity(document)
	if err := os.WriteFile(filepath.Join(root, mhxPolicyBaselineFile), []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := engine.readNativeBaseline(context.Background())
	if err != nil {
		t.Fatalf("valid baseline rejected: %v", err)
	}
	if len(parsed.FirewallProfiles) != 1 || parsed.FirewallProfiles[0].DefaultOutboundAction != "Allow" {
		t.Fatalf("baseline parse = %+v", parsed)
	}

	// PowerShell 5.1 writes UTF-8 BOM (EF BB BF); native reader must accept it.
	bomValid := append([]byte{0xEF, 0xBB, 0xBF}, []byte(valid)...)
	if err := os.WriteFile(filepath.Join(root, mhxPolicyBaselineFile), bomValid, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.readNativeBaseline(context.Background()); err != nil {
		t.Fatalf("UTF-8 BOM baseline written by PowerShell 5.1 rejected: %v", err)
	}

	// A tampered content change without a matching integrity hash must fail.
	tampered := strings.Replace(valid, `"DefaultOutboundAction":"Allow"`, `"DefaultOutboundAction":"Block"`, 1)
	if tampered == valid {
		t.Fatal("test fixture tamper did not apply")
	}
	if err := os.WriteFile(filepath.Join(root, mhxPolicyBaselineFile), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.readNativeBaseline(context.Background()); err == nil {
		t.Fatal("baseline with a stale integrity hash was accepted")
	}

	invalidAction := strings.Replace(valid, `"Allow"`, `"Warn"`, 1)
	if err := os.WriteFile(filepath.Join(root, mhxPolicyBaselineFile), []byte(invalidAction), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.readNativeBaseline(context.Background()); err == nil {
		t.Fatal("baseline with unknown firewall action was accepted")
	}

	invalidFormat := strings.Replace(valid, `"Format":2`, `"Format":9`, 1)
	if err := os.WriteFile(filepath.Join(root, mhxPolicyBaselineFile), []byte(invalidFormat), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.readNativeBaseline(context.Background()); err == nil {
		t.Fatal("baseline with unknown format was accepted")
	}

	if err := os.Remove(filepath.Join(root, mhxPolicyBaselineFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.readNativeBaseline(context.Background()); err == nil {
		t.Fatal("missing baseline was accepted")
	}
}

func TestBaselineActionValueMapping(t *testing.T) {
	if value, err := baselineActionValue("Allow"); err != nil || value != firewallActionAllow {
		t.Fatalf("Allow mapping = %d/%v", value, err)
	}
	if value, err := baselineActionValue("Block"); err != nil || value != firewallActionBlock {
		t.Fatalf("Block mapping = %d/%v", value, err)
	}
	if _, err := baselineActionValue("NotConfigured"); err == nil {
		t.Fatal("NotConfigured must not be claimed as natively verifiable")
	}
	if _, err := baselineActionValue("Drop"); err == nil {
		t.Fatal("unknown action was accepted")
	}
}

func writeAppControlState(t *testing.T, root, content string) {
	t.Helper()
	directory := filepath.Join(root, mhxAppControlDirectory)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, mhxAppControlStateFile)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNativeAppControlStatus(t *testing.T) {
	root := t.TempDir()
	engine := &Engine{root: root}
	ctx := context.Background()

	absent, err := engine.nativeAppControlStatus(ctx)
	if err != nil || absent.State != "ABSENT" || absent.Enforced {
		t.Fatalf("absent state = %+v/%v", absent, err)
	}

	writeAppControlState(t, root, `{"policyId":"{9A2F7C14-61A3-4D88-910B-564745360001}","enforced":true,"allowedApplications":3}`)
	deployed, err := engine.nativeAppControlStatus(ctx)
	if err != nil {
		t.Fatalf("deployed read: %v", err)
	}
	if deployed.State != "DEPLOYED" || !deployed.Enforced || !deployed.KernelEnforcement || deployed.PolicyID == "" {
		t.Fatalf("deployed state = %+v", deployed)
	}

	// PowerShell 5.1 writes UTF-8 BOM; native status must accept it instead of quarantining.
	writeAppControlState(t, root, "\xEF\xBB\xBF"+`{"policyId":"{9A2F7C14-61A3-4D88-910B-564745360001}","enforced":false,"allowedApplications":0}`)
	bomDeployed, err := engine.nativeAppControlStatus(ctx)
	if err != nil || bomDeployed.State != "DEPLOYED" || bomDeployed.Enforced {
		t.Fatalf("UTF-8 BOM app control state = %+v/%v", bomDeployed, err)
	}
	if matches, _ := filepath.Glob(filepath.Join(root, mhxAppControlDirectory, mhxAppControlStateFile+".corrupt-*")); len(matches) != 0 {
		t.Fatalf("valid UTF-8 BOM app control state was quarantined: %v", matches)
	}

	writeAppControlState(t, root, `{"policyId":"dest","enforced":true,"allowedApplications":-1}`)
	if _, err := engine.nativeAppControlStatus(ctx); err == nil {
		t.Fatal("negative allowed application count was accepted")
	}

	writeAppControlState(t, root, `{"enforced":true}`)
	corrupt, err := engine.nativeAppControlStatus(ctx)
	if err != nil {
		t.Fatalf("incomplete state read: %v", err)
	}
	if corrupt.State != "ABSENT" {
		t.Fatalf("incomplete state = %+v, want quarantined ABSENT", corrupt)
	}
	if !findAppControlQuarantine(t, root) {
		t.Fatal("incomplete state was not quarantined")
	}
}

func findAppControlQuarantine(t *testing.T, root string) bool {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(root, mhxAppControlDirectory, mhxAppControlStateFile+".corrupt-*"))
	if err != nil {
		t.Fatalf("glob app control quarantine: %v", err)
	}
	return len(matches) == 1
}
