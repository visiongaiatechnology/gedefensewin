// STATUS: DIAMANT VGT SUPREME
//go:build windows

package integrity

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
)

func TestCancelStopsActiveScanAndDisableStopsActiveScan(t *testing.T) {
	root := t.TempDir()
	ledger, err := evidence.Open(filepath.Join(root, "evidence.jsonl"), filepath.Join(root, "evidence.key"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New(filepath.Join(root, "integrity"), ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, cancelled := engine.Cancel(); cancelled {
		t.Fatal("Cancel must return false when no scan is running")
	}

	// Simulate an active scan goroutine that waits on context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	engine.mu.Lock()
	engine.scanSeq++
	seq := engine.scanSeq
	engine.scanCancel = cancel
	engine.scanDone = done
	engine.status.Enabled = true
	engine.status.Running = true
	engine.status.State = "SCANNING"
	engine.mu.Unlock()
	go func() {
		defer close(done)
		<-ctx.Done()
		engine.finishCancelled(seq, scanCounters{discovered: 100, hashed: 42, bytes: 4096})
	}()

	st, cancelled := engine.Cancel()
	if !cancelled || st.Running || st.State != "CANCELLED" || st.FilesHashed != 42 {
		t.Fatalf("unexpected status after Cancel: cancelled=%v status=%+v", cancelled, st)
	}

	// Simulate disabling monitoring while a scan is actively running.
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	engine.mu.Lock()
	engine.scanSeq++
	seq2 := engine.scanSeq
	engine.scanCancel = cancel2
	engine.scanDone = done2
	engine.status.Enabled = true
	engine.status.Running = true
	engine.status.State = "SCANNING"
	engine.mu.Unlock()
	go func() {
		defer close(done2)
		<-ctx2.Done()
		engine.finishCancelled(seq2, scanCounters{discovered: 20, hashed: 5})
	}()

	st2, err := engine.Configure(false, 24)
	if err != nil {
		t.Fatalf("Configure(false,24): %v", err)
	}
	if st2.Enabled || st2.Running || st2.State != "DISABLED" {
		t.Fatalf("Configure(false) must cancel active scan and report DISABLED, got %+v", st2)
	}

	// Ensure a late stale finishFailure cannot overwrite a newer state.
	engine.finishFailure(seq, context.DeadlineExceeded)
	if after := engine.Status(); after.State != "DISABLED" || after.Error != "" {
		t.Fatalf("stale finishFailure overwrote state: %+v", after)
	}
	_ = time.Second
}
