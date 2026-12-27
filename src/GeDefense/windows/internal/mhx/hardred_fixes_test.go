// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"testing"
	"time"
)

func TestHardRedFixesEvaluatorSignals(t *testing.T) {
	ev := Evaluator{}
	now := time.Now().UTC()

	cases := []struct {
		name       string
		event      ProcessEvent
		wantDisp   Disposition
		wantSignal string
	}{
		{
			name: "certutil decode LOLBAS",
			event: ProcessEvent{
				TimestampUTC: now,
				PID:          1001,
				Image:        "certutil.exe",
				ImagePath:    `C:\Windows\System32\certutil.exe`,
				CommandLine:  `certutil.exe -decode C:\ProgramData\HardRed\sandbox\b64.txt C:\ProgramData\HardRed\sandbox\out.txt`,
			},
			wantDisp:   DispositionBlock,
			wantSignal: "lolbin.certutil-decode",
		},
		{
			name: "powershell HKCU Run key persistence",
			event: ProcessEvent{
				TimestampUTC: now,
				PID:          1002,
				Image:        "powershell.exe",
				ImagePath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				CommandLine:  `New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'X' -Value 'cmd.exe'`,
			},
			wantDisp:   DispositionBlock,
			wantSignal: "persistence.registry-run-key",
		},
		{
			name: "HKCU COM CLSID InprocServer32 hijack",
			event: ProcessEvent{
				TimestampUTC: now,
				PID:          1003,
				Image:        "powershell.exe",
				ImagePath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				CommandLine:  `New-Item -Path 'HKCU:\Software\Classes\CLSID\{F0000000-0000-0000-0000-00000000BEEF}\InprocServer32' -Force`,
			},
			wantDisp:   DispositionBlock,
			wantSignal: "persistence.com-hijack",
		},
		{
			name: "net user discovery is audit-only",
			event: ProcessEvent{
				TimestampUTC: now,
				PID:          1004,
				Image:        "net.exe",
				ImagePath:    `C:\Windows\System32\net.exe`,
				CommandLine:  `net.exe user`,
			},
			wantDisp:   DispositionAudit,
			wantSignal: "discovery.account-enum",
		},
		{
			name: "non-certutil decode does not trigger certutil-decode",
			event: ProcessEvent{
				TimestampUTC: now,
				PID:          1005,
				Image:        "python.exe",
				ImagePath:    `C:\Python314\python.exe`,
				CommandLine:  `python.exe app.py -decode input.bin`,
			},
			wantDisp:   DispositionAudit,
			wantSignal: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := ev.Analyze(tc.event)
			if res.Disposition != tc.wantDisp {
				t.Fatalf("disposition=%q want=%q signals=%v", res.Disposition, tc.wantDisp, res.Signals)
			}
			if tc.wantSignal == "" {
				for _, s := range res.Signals {
					if s == "lolbin.certutil-decode" {
						t.Fatalf("unexpected signal %q in %v", s, res.Signals)
					}
				}
				return
			}
			found := false
			for _, s := range res.Signals {
				if s == tc.wantSignal {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing signal %q in %v", tc.wantSignal, res.Signals)
			}
		})
	}
}

func TestStyxTrustedOSSecurityFlow(t *testing.T) {
	orig := styxVerifyTrustedSystemBinary
	defer func() { styxVerifyTrustedSystemBinary = orig }()

	styxVerifyTrustedSystemBinary = func(path string) bool { return true }
	if !isStyxTrustedOSSecurityFlow(StyxIncident{Process: "MsMpEng.exe", ProcessPath: `C:\Program Files\Windows Defender\MsMpEng.exe`}) {
		t.Fatal("expected canonical signed MsMpEng.exe to be trusted")
	}
	if !isStyxTrustedOSSecurityFlow(StyxIncident{Process: "MsMpEng.exe", ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010\MsMpEng.exe`}) {
		t.Fatal("expected canonical platform MsMpEng.exe to be trusted")
	}
	if isStyxTrustedOSSecurityFlow(StyxIncident{Process: "MsMpEng.exe", ProcessPath: `C:\Users\alice\AppData\Local\Temp\MsMpEng.exe`}) {
		t.Fatal("spoofed MsMpEng.exe in user-writable path MUST NOT be trusted")
	}
	if isStyxTrustedOSSecurityFlow(StyxIncident{Process: "MsMpEng.exe", ProcessPath: ""}) {
		t.Fatal("empty ProcessPath MUST NOT be trusted")
	}

	styxVerifyTrustedSystemBinary = func(path string) bool { return false }
	if isStyxTrustedOSSecurityFlow(StyxIncident{Process: "MsMpEng.exe", ProcessPath: `C:\Program Files\Windows Defender\MsMpEng.exe`}) {
		t.Fatal("unsigned or invalid-signature MsMpEng.exe MUST NOT be trusted")
	}
}
