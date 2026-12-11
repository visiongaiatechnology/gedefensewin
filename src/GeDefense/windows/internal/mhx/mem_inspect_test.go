// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"os"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

func TestInspectProcessMemoryIntegrityRejectsProtectedAndChecksSelf(t *testing.T) {
	if _, err := InspectProcessMemoryIntegrity(4, 1, `C:\Windows\System32\ntoskrnl.exe`); err == nil {
		t.Fatal("expected PID 4 inspection to be rejected")
	}
	pid := uint32(os.Getpid())
	id, err := winapi.OpenProcessIdentityAccess(pid, winapi.ProcessQueryLimitedInformation)
	if err != nil {
		t.Skipf("cannot query self identity: %v", err)
	}
	imagePath := id.ImagePath
	creation := id.CreationUnixNano
	_ = id.Close()

	rep, err := InspectProcessMemoryIntegrity(pid, creation, imagePath)
	if err != nil {
		t.Skipf("self memory inspection skipped under token restriction: %v", err)
	}
	if !rep.Verified || rep.ETWTamperDetected {
		t.Fatalf("expected verified & untampered self ETW stub, got %+v", rep)
	}
	_ = time.Second
}
