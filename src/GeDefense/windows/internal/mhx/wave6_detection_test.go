// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
)

func TestCredentialACLTamperAuditOnlyAndZeroFP(t *testing.T) {
	eval := Evaluator{}
	credEvent := ProcessEvent{
		TimestampUTC: time.Now().UTC(),
		PID:          5120,
		Image:        "icacls.exe",
		ImagePath:    `C:\Windows\System32\icacls.exe`,
		CommandLine:  `icacls C:\ProgramData\HardRed\sandbox\fake-cred.txt /inheritance:r /grant "SYSTEM:(F)" /deny "BUILTIN\Users:(R)"`,
	}
	res := eval.Analyze(credEvent)
	if !hasSignal(res.Signals, credentialACLTamperSignal) {
		t.Fatalf("expected %s signal, got %+v", credentialACLTamperSignal, res.Signals)
	}
	if res.Disposition != DispositionAudit || res.ResponseAuthority {
		t.Fatalf("credential ACL tamper must be audit-only (zero protection FP), got disp=%s auth=%v", res.Disposition, res.ResponseAuthority)
	}

	benignCases := []ProcessEvent{
		{PID: 5121, Image: "icacls.exe", CommandLine: `icacls C:\temp\notes.txt /grant Users:(R)`},
		{PID: 5122, Image: "icacls.exe", CommandLine: `icacls C:\temp\build.log /inheritance:r /grant SYSTEM:(F)`},
		{PID: 5123, Image: "powershell.exe", CommandLine: `Get-Process | Select-Object -First 10 Name,Id`},
		{PID: 5124, Image: "powershell.exe", CommandLine: `Set-Content -LiteralPath 'C:\ProgramData\HardRed\sandbox\benign.txt' -Value 'ok'`},
	}
	for _, bc := range benignCases {
		br := eval.Analyze(bc)
		if hasSignal(br.Signals, credentialACLTamperSignal) || br.Disposition == DispositionBlock {
			t.Fatalf("false positive on benign event %q: disp=%s signals=%v", bc.CommandLine, br.Disposition, br.Signals)
		}
	}
}

func TestEngineRecordsStoriesForCredACLScriptBlockAndAMSI(t *testing.T) {
	root := t.TempDir()
	ledger, err := evidence.Open(filepath.Join(root, "evidence.jsonl"), filepath.Join(root, "evidence.key"))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	defer func() { _ = ledger.Close() }()
	eng := &Engine{
		root:            root,
		ledger:          ledger,
		evaluator:       Evaluator{},
		recentProcesses: make(map[uint32]recentProcess, 16),
		mode:            "monitor",
	}

	// 1. Credential ACL tamper creates audit AttackStory without terminating.
	terminated := false
	eng.terminate = func(ProcessEvent) error { terminated = true; return nil }
	eng.evaluate(ProcessEvent{
		TimestampUTC: time.Now().UTC(),
		PID:          6100,
		Image:        "icacls.exe",
		CommandLine:  `icacls C:\ProgramData\HardRed\sandbox\fake-cred.txt /inheritance:r /grant "SYSTEM:(F)" /deny "BUILTIN\Users:(R)"`,
	})
	if terminated {
		t.Fatal("audit-only credential ACL signal must never terminate icacls.exe")
	}

	// 2. ScriptBlock AMSI tamper records AttackStory even if host already exited.
	eng.evaluateScriptBlock(scriptBlockEvent{
		TimestampUTC: time.Now().UTC(),
		RecordID:     901,
		PID:          6101,
		ScriptText:   `$t='AmsiUtils'; $r=[Ref].Assembly.GetType("System.Management.Automation.$t")`,
		TextSHA256:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})

	// 3. AMSI provider block records AttackStory and increments blocked counter.
	eng.RecordAMSIBlock(6102, "heuristic:amsi_tamper", "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", []string{"amsi.amsiutils"}, []string{"amsi_tamper"}, 9500)

	stories := eng.AttackStories(20)
	if len(stories) < 3 {
		t.Fatalf("expected >= 3 attack stories (cred-acl, scriptblock, amsi), got %d: %+v", len(stories), stories)
	}
	var sawCred, sawSB, sawAMSI bool
	for _, s := range stories {
		switch s.Response {
		case "CREDENTIAL_ACL_AUDIT":
			sawCred = true
		case "SCRIPTBLOCK_BLOCKED", "SCRIPTBLOCK_TERMINATED":
			sawSB = true
		case "AMSI_BLOCKED", "AMSI_BLOCKED_AND_TERMINATED":
			sawAMSI = true
		}
	}
	if !sawCred || !sawSB || !sawAMSI {
		t.Fatalf("missing expected stories: cred=%v sb=%v amsi=%v", sawCred, sawSB, sawAMSI)
	}
}

func TestStyxTrustedOSSecurityFlowCoversNisSrv(t *testing.T) {
	orig := styxVerifyTrustedSystemBinary
	defer func() { styxVerifyTrustedSystemBinary = orig }()
	styxVerifyTrustedSystemBinary = func(string) bool { return true }

	if !isStyxTrustedOSSecurityFlow(StyxIncident{
		Process:     "NisSrv.exe",
		ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\NisSrv.exe`,
	}) {
		t.Fatal("canonical signed NisSrv.exe must be recognized as trusted Defender flow")
	}
	if isStyxTrustedOSSecurityFlow(StyxIncident{
		Process:     "NisSrv.exe",
		ProcessPath: `C:\Users\Public\NisSrv.exe`,
	}) {
		t.Fatal("spoofed NisSrv.exe outside canonical Defender tree must NEVER be trusted")
	}
}
