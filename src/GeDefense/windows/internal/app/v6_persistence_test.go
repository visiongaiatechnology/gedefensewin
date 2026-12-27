// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
	"github.com/visiongaiatechnology/gedefense/windows/internal/permits"
	"github.com/visiongaiatechnology/gedefense/windows/internal/spyware"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

func TestParsePersistenceEventXMLWMIAndBITS(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	wmiXML := `<Event><System><EventID>5861</EventID><EventRecordID>44</EventRecordID></System><EventData>` +
		`<Data Name='Consumer'>CommandLineEventConsumer.Name="Evil"</Data></EventData></Event>`
	obs, key, ok := parsePersistenceEventXML("Microsoft-Windows-WMI-Activity/Operational", wmiXML, now)
	if !ok || obs.Kind != spyware.PersistenceWMISubscription || key == "" {
		t.Fatalf("expected WMI subscription parse, got ok=%v obs=%+v", ok, obs)
	}

	bitsXML := `<Event><System><EventID>59</EventID><EventRecordID>45</EventRecordID></System><EventData>` +
		`<Data Name='notifyCmdLine'>powershell.exe -enc AAA</Data></EventData></Event>`
	obs, key, ok = parsePersistenceEventXML("Microsoft-Windows-Bits-Client/Operational", bitsXML, now)
	if !ok || obs.Kind != spyware.PersistenceBITSCallback || key == "" {
		t.Fatalf("expected BITS callback parse, got ok=%v obs=%+v", ok, obs)
	}
}

func TestHandleETWEventDispatchesDNSAndCodeIntegrityAndWMI(t *testing.T) {
	root := t.TempDir()
	ledger, err := evidence.Open(filepath.Join(root, "evidence.jsonl"), filepath.Join(root, "evidence.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })

	rt := newV6Runtime(root, root, "6.2.0", ledger)
	t.Cleanup(func() { _ = rt.Close() })

	var dnsPID uint32
	var dnsQuery string
	rt.SetDNSObserver(func(pid uint32, q string) {
		dnsPID = pid
		dnsQuery = q
	})
	rt.handleETWEvent(winapi.ETWEvent{
		ProviderGUID: winapi.GUIDDNSClient,
		PID:          4242,
		Properties:   map[string]string{"QueryName": "c2.example.invalid"},
	})
	if dnsPID != 4242 || dnsQuery != "c2.example.invalid" {
		t.Fatalf("DNS ETW dispatch failed: pid=%d query=%q", dnsPID, dnsQuery)
	}

	rt.handleETWEvent(winapi.ETWEvent{
		ProviderGUID: winapi.GUIDWMIActivity,
		EventID:      5861,
		Properties:   map[string]string{"Consumer": "ActiveScriptEventConsumer.Name='Spy'"},
	})
	rt.handleETWEvent(winapi.ETWEvent{
		ProviderGUID: winapi.GUIDCodeIntegrity,
		EventID:      3077,
		Properties:   map[string]string{"FileNameBuffer": `C:\Temp\unsigned_byovd.sys`},
	})
	findings := rt.SpywareFindings(10)
	if len(findings) < 2 {
		t.Fatalf("expected WMI + CodeIntegrity ETW findings, got %d (%+v)", len(findings), findings)
	}
}

func TestV6ParitySBCCorroborationPermitsAndHonestGIEF(t *testing.T) {
	root := t.TempDir()
	rt := newV6Runtime(root, root, "6.2.0", nil)
	t.Cleanup(func() { _ = rt.Close() })

	cap := rt.GIEFCapability(false)
	if cap.Level != gief.LevelMinimal || cap.Reason != "etw_ti_unsupported" {
		t.Fatalf("unexpected Track-A honest GIEF capability: %+v", cap)
	}
	ctx, multi := rt.ObserveFindingIntoSBC(spyware.Finding{
		ID:       "med-1",
		Source:   spyware.SourceCapability,
		Severity: spyware.SeverityMedium,
		Title:    "Webcam opened",
		Detail:   "test",
		Asset:    `C:\Tools\cam.exe`,
	})
	if multi || len(ctx.Families) != 1 || len(rt.Reviews()) != 1 {
		t.Fatalf("expected single-family SBC + review item queued, ctx=%+v reviews=%d", ctx, len(rt.Reviews()))
	}
	_, multi = rt.ObserveFindingIntoSBC(spyware.Finding{
		ID:       "crit-1",
		Source:   spyware.SourceLSASS,
		Severity: spyware.SeverityCritical,
		Title:    "LSASS read",
		Detail:   "test",
		Asset:    `C:\Tools\cam.exe`,
	})
	if !multi {
		t.Fatal("expected multi-family SBC corroboration on second independent family")
	}

	issued, err := rt.IssuePermit(permits.PermitV1{
		TrustLevel: permits.TrustTolerated,
		Path:       `C:\Tools\cam.exe`,
		Scope:      permits.Scope{Rules: []string{"SPYWARE.CAPABILITY"}},
	})
	if err != nil {
		t.Fatalf("IssuePermit failed: %v", err)
	}
	if !rt.isCapabilityAllowed(`C:\Tools\cam.exe`) {
		t.Fatal("expected PermitV1 to authorize capability check")
	}
	if !rt.RevokePermit(issued.PermitID) || rt.isCapabilityAllowed(`C:\Tools\cam.exe`) {
		t.Fatal("expected RevokePermit to deny immediately")
	}
}

func TestResolvePrintMonitorDriverPathAndUserCOMFiltering(t *testing.T) {
	// Bare Windows print monitor DLLs resolve against System32 when present.
	resolved := resolvePrintMonitorDriverPath("localspl.dll")
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot != "" {
		want := filepath.Join(sysRoot, "System32", "localspl.dll")
		if _, err := os.Stat(want); err == nil && resolved != want {
			t.Fatalf("resolvePrintMonitorDriverPath(localspl.dll) = %q, want %q", resolved, want)
		}
	}
	if nonExistent := resolvePrintMonitorDriverPath("nonexistent_monitor_xyz.dll"); nonExistent != "nonexistent_monitor_xyz.dll" {
		t.Fatalf("missing monitor DLL must stay bare, got %q", nonExistent)
	}

	// COM path parsing with quotes, spaces, and -ToastActivated flags.
	p1, toast1 := extractCOMServerBinaryPath(`"C:\Users\Test\AppData\Local\Google\GoogleUpdater\1.0\updater.exe" --server --service=update`)
	if p1 != `C:\Users\Test\AppData\Local\Google\GoogleUpdater\1.0\updater.exe` || toast1 {
		t.Fatalf("unexpected quoted COM parse: path=%q toast=%v", p1, toast1)
	}
	p2, toast2 := extractCOMServerBinaryPath(`"C:\Users\Test\Downloads\Portable\Universal x86 Tuning Utility.exe" -ToastActivated`)
	if p2 != `C:\Users\Test\Downloads\Portable\Universal x86 Tuning Utility.exe` || !toast2 {
		t.Fatalf("unexpected toast COM parse: path=%q toast=%v", p2, toast2)
	}
	p3, toast3 := extractCOMServerBinaryPath(`C:\Users\Test\AppData\Local\Programs\antigravity\Antigravity.exe`)
	if p3 != `C:\Users\Test\AppData\Local\Programs\antigravity\Antigravity.exe` || toast3 {
		t.Fatalf("unexpected plain COM parse: path=%q toast=%v", p3, toast3)
	}

	// Risky drop dirs must never qualify for toast-activator exemption.
	if !isRiskyUserCOMDropDir(`C:\Users\Test\Downloads\evil.exe`) || !isRiskyUserCOMDropDir(`C:\Users\Test\AppData\Local\Temp\evil.exe`) {
		t.Fatal("Downloads/Temp must be flagged as risky COM drop dirs")
	}
	if isRiskyUserCOMDropDir(`C:\Users\Test\AppData\Local\Programs\antigravity\Antigravity.exe`) {
		t.Fatal("AppData\\Local\\Programs must not be flagged as temp/downloads drop dir")
	}

	// Policy invariants on shouldReportUserCOMServer:
	if !shouldReportUserCOMServer(0, "{GUID}", "TreatAs", "{OTHER-GUID}") {
		t.Fatal("TreatAs CLSID redirects must always be reported")
	}
	if !shouldReportUserCOMServer(0, "{GUID}", "LocalServer32", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc AAAA`) {
		t.Fatal("PowerShell LOLBin COM server must always be reported even if signed")
	}
	if !shouldReportUserCOMServer(0, "{GUID}", "InprocServer32", `C:\Windows\System32\kernel32.dll`) {
		t.Fatal("Core OS DLL (kernel32.dll) registered under HKCU InprocServer32 MUST be reported as COM hijack even though Microsoft-signed")
	}
	if shouldReportUserCOMServer(0, "{GUID}", "InprocServer32", `C:\nonexistent-dir-vgt\notificationserver.dll`) {
		t.Fatal("missing dangling COM binary path must not produce false positive")
	}

	// Create a real unsigned temp DLL in t.TempDir() -> MUST be reported for InprocServer32 & LocalServer32.
	unsignedDLL := filepath.Join(t.TempDir(), "payload.dll")
	if err := os.WriteFile(unsignedDLL, []byte("not-a-signed-pe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !shouldReportUserCOMServer(0, "{GUID}", "InprocServer32", unsignedDLL) {
		t.Fatal("existing unsigned InprocServer32 DLL must be reported")
	}
	if !shouldReportUserCOMServer(0, "{GUID}", "LocalServer32", `"`+unsignedDLL+`" -ToastActivated`) {
		t.Fatal("existing unsigned LocalServer32 inside Temp directory must still be reported")
	}
}
