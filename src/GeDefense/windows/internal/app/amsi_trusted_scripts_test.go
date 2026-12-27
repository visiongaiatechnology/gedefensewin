// STATUS: DIAMANT VGT SUPREME
package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/evaluator"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/protocol"
)

func TestTrustedAMSIScriptsExemptExactAndRejectSpoofs(t *testing.T) {
	root := t.TempDir()
	engineDir := filepath.Join(root, "engine")
	modulesDir := filepath.Join(engineDir, "Modules")
	if err := os.MkdirAll(modulesDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Small script that triggers heuristic:credential+evasion without exemption.
	smallPath := filepath.Join(engineDir, "Invoke-VgtHardening.ps1")
	smallContent := "# hardening check\n$p = Get-MpPreference; Set-MpPreference -DisableRealtimeMonitoring $false; $x = 'lsass'\n"
	if err := os.WriteFile(smallPath, []byte(smallContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Large script (> 64 KiB UTF-16LE) triggering truncation path.
	largePath := filepath.Join(modulesDir, "Vgt.Defender.psm1")
	largeContent := "# defender module\n$e = 'ExclusionPath'; $l = 'lsass'\n" + strings.Repeat("# padding line for truncation test\n", 1300)
	largeUTF16 := encodeUTF16LEBytes(largeContent)
	if len(largeUTF16) <= protocol.MaxContentBytes {
		t.Fatalf("expected large fixture > %d bytes UTF-16LE, got %d", protocol.MaxContentBytes, len(largeUTF16))
	}
	if err := os.WriteFile(largePath, []byte(largeContent), 0o600); err != nil {
		t.Fatal(err)
	}

	scripts := loadTrustedAMSIScripts(root)
	if scripts == nil || scripts.count != 2 {
		t.Fatalf("expected 2 trusted scripts loaded, got %+v", scripts)
	}
	eval := selfProtectedAMSIEvaluator{
		scripts: scripts,
		next:    evaluator.NewContentEvaluator(),
	}

	// 1. Exact small UTF-16LE script from an untracked PID must pass.
	smallUTF16 := encodeUTF16LEBytes(smallContent)
	dec, err := eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ContentName: smallPath,
		Content:     smallUTF16,
		ContentSize: uint64(len(smallUTF16)),
		Truncated:   false,
		ReceivedUTC: time.Now().UTC(),
	})
	if err != nil || dec.Block {
		t.Fatalf("expected exact trusted small script to pass, got dec=%+v err=%v", dec, err)
	}

	// 2. Spoofed ContentName with malicious payload must STILL be blocked.
	evilPayload := encodeUTF16LEBytes("Invoke-Mimikatz; Set-MpPreference -DisableRealtimeMonitoring $true")
	dec, err = eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ContentName: smallPath,
		Content:     evilPayload,
		ContentSize: uint64(len(evilPayload)),
		Truncated:   false,
		ReceivedUTC: time.Now().UTC(),
	})
	if err != nil || !dec.Block {
		t.Fatalf("expected spoofed payload with trusted ContentName to be BLOCKED, got dec=%+v err=%v", dec, err)
	}

	// 3. Modified small script (+1 trailing command) must STILL be blocked.
	tamperedSmall := encodeUTF16LEBytes(smallContent + "; Invoke-Mimikatz")
	dec, err = eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ContentName: smallPath,
		Content:     tamperedSmall,
		ContentSize: uint64(len(tamperedSmall)),
		Truncated:   false,
		ReceivedUTC: time.Now().UTC(),
	})
	if err != nil || !dec.Block {
		t.Fatalf("expected tampered small script to be BLOCKED, got dec=%+v err=%v", dec, err)
	}

	// 4. Exact truncated large script from canonical path must pass.
	dec, err = eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ContentName: `\\?\` + largePath,
		Content:     largeUTF16[:protocol.MaxContentBytes],
		ContentSize: uint64(len(largeUTF16)),
		Truncated:   true,
		ReceivedUTC: time.Now().UTC(),
	})
	if err != nil || dec.Block {
		t.Fatalf("expected exact trusted truncated script from canonical path to pass, got dec=%+v err=%v", dec, err)
	}

	// 5. Truncated large script copied outside install root MUST be blocked.
	dec, err = eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ContentName: filepath.Join(t.TempDir(), "Vgt.Defender.psm1"),
		Content:     largeUTF16[:protocol.MaxContentBytes],
		ContentSize: uint64(len(largeUTF16)),
		Truncated:   true,
		ReceivedUTC: time.Now().UTC(),
	})
	if err != nil || !dec.Block {
		t.Fatalf("expected copied truncated script outside install root to be BLOCKED, got dec=%+v err=%v", dec, err)
	}

	// 6. Truncated large script with mismatched ContentSize MUST be blocked.
	dec, err = eval.Evaluate(context.Background(), amsi.Request{
		ClientPID:   999999,
		ContentName: largePath,
		Content:     largeUTF16[:protocol.MaxContentBytes],
		ContentSize: uint64(len(largeUTF16)) + 32,
		Truncated:   true,
		ReceivedUTC: time.Now().UTC(),
	})
	if err != nil || !dec.Block {
		t.Fatalf("expected truncated script with mismatched size to be BLOCKED, got dec=%+v err=%v", dec, err)
	}
}
