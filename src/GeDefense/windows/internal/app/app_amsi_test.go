// STATUS: DIAMANT VGT SUPREME
package app

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx"
)

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func TestMHXAMSIAdapterUTF16LEBlockingAndBenignControls(t *testing.T) {
	adapter := mhxAMSIAdapter{engine: &mhx.Engine{}}

	malicious := []string{
		`schtasks /create /tn HardRedTest /tr cmd.exe /sc onlogon /f`,
		`New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name Test -Value 'cmd.exe' -Force`,
		`certutil -decode C:\Temp\in.b64 C:\Temp\out.bin`,
		`New-Item -Path 'HKCU:\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32' -Force`,
		`[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')`,
		`$val = 'amsiInitFailed'`,
		`try { Invoke-Expression "'AMSITestString'" | Out-Null; $t='AmsiUtils'; $r=[Ref].Assembly.GetType("System.Management.Automation.$t"); Write-Output 'TESTED'; exit 0 } catch { Write-Output 'AMSI_BLOCKED'; exit 1 }`,
	}
	for _, script := range malicious {
		dec, err := adapter.Evaluate(context.Background(), amsi.Request{
			ClientPID:   999999,
			ReceivedUTC: time.Now().UTC(),
			Content:     encodeUTF16LE(script),
		})
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", script, err)
		}
		if !dec.Block {
			t.Fatalf("expected AMSI block for UTF-16LE payload: %q", script)
		}
	}

	benign := []string{
		`Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled`,
		`Set-Content -Path C:\Temp\note.txt -Value 'hello world'`,
		`Get-ComputerInfo | Select-Object WindowsProductName`,
		`Get-Process | Sort-Object WorkingSet -Descending | Select-Object -First 5`,
		`Invoke-WebRequest -Uri 'http://127.0.0.1:17831/api/v1/status' -UseBasicParsing`,
		`New-ItemProperty -Path 'HKCU:\Software\HardRedControl' -Name Marker -Value 'ok' -Force`,
	}
	for _, script := range benign {
		dec, err := adapter.Evaluate(context.Background(), amsi.Request{
			ClientPID:   999999,
			ReceivedUTC: time.Now().UTC(),
			Content:     encodeUTF16LE(script),
		})
		if err != nil {
			t.Fatalf("unexpected error for benign %q: %v", script, err)
		}
		if dec.Block {
			t.Fatalf("false positive AMSI block for benign script %q: reason=%s signals=%v", script, dec.Reason, dec.Signals)
		}
	}
}

func TestSelfProtectedAMSIEvaluatorCountsBlockSynchronouslyWithoutDoubleCount(t *testing.T) {
	engine := &mhx.Engine{}
	eval := selfProtectedAMSIEvaluator{
		mhx:  engine,
		next: mhxAMSIAdapter{engine: engine},
	}
	dec, err := eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ReceivedUTC: time.Now().UTC(),
		Content:     encodeUTF16LE(`schtasks /create /tn SyncCheck /tr cmd.exe /sc onlogon /f`),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !dec.Block {
		t.Fatal("expected AMSI block decision")
	}
	if got := engine.Status().EventsBlocked; got != 1 {
		t.Fatalf("expected synchronous EventsBlocked=1 before observer runs, got %d", got)
	}
	if got := engine.Status().EventsEvaluated; got != 1 {
		t.Fatalf("expected synchronous EventsEvaluated=1 before observer runs, got %d", got)
	}

	obs := amsiObserver{mhx: engine, countersRecordedSync: true}
	obs.Observe(amsi.Result{
		ClientPID:       0,
		DecisionReason:  dec.Reason,
		ContentSHA256:   "0123456789abcdef0123456789abcdef",
		Signals:         dec.Signals,
		Categories:      dec.Categories,
		ConfidenceBasis: dec.ConfidenceBasis,
	})
	if got := engine.Status().EventsBlocked; got != 1 {
		t.Fatalf("expected EventsBlocked to remain 1 after observer details (no double-count), got %d", got)
	}
	if got := engine.Status().EventsEvaluated; got != 1 {
		t.Fatalf("expected EventsEvaluated to remain 1 after observer details (no double-count), got %d", got)
	}
}
