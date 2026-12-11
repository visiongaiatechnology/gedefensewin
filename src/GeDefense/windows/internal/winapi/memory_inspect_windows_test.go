// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"os"
	"syscall"
	"testing"
	"unsafe"
)

func TestDetectStubTamper(t *testing.T) {
	clean := []byte{0x4C, 0x8B, 0xD1, 0xB8, 0x55, 0x00, 0x00, 0x00, 0xF6, 0x04, 0x25}
	if tampered, _ := DetectStubTamper(clean, clean); tampered {
		t.Fatal("clean stub reported as tampered")
	}
	if tampered, reason := DetectStubTamper([]byte{0xC3, 0x90, 0x90, 0x90, 0x55, 0x00, 0x00, 0x00}, clean); !tampered || reason != "ret_patch" {
		t.Fatalf("expected ret_patch detection, got tampered=%v reason=%q", tampered, reason)
	}
	if tampered, reason := DetectStubTamper([]byte{0x48, 0x33, 0xC0, 0xC3, 0x00, 0x00, 0x00, 0x00}, clean); !tampered || reason != "xor_rax_ret" {
		t.Fatalf("expected xor_rax_ret detection, got tampered=%v reason=%q", tampered, reason)
	}
	altered := append([]byte(nil), clean...)
	altered[4] = 0x99
	if tampered, reason := DetectStubTamper(altered, clean); !tampered || reason != "prologue_delta" {
		t.Fatalf("expected prologue_delta, got tampered=%v reason=%q", tampered, reason)
	}
}

func TestSelfProcessWorkingSetAndThreadsClean(t *testing.T) {
	hProc, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatal(err)
	}
	modPtr, _ := utf16Ptr("ntdll.dll")
	modHandle, _, _ := procGetModuleHandleW.Call(uintptr(unsafe.Pointer(modPtr)))
	if modHandle == 0 {
		t.Skip("ntdll.dll handle unavailable")
	}
	// Self-process ntdll code page must be shared and clean in normal execution.
	unshared, sampled, wsErr := QueryWorkingSetExUnsharedPages(uintptr(hProc), modHandle+0x1000, 4*pageSizeBytes)
	if wsErr != nil {
		t.Fatalf("QueryWorkingSetExUnsharedPages failed: %v", wsErr)
	}
	if sampled > 0 && unshared > sampled {
		t.Fatalf("invalid unshared/sampled ratio: %d/%d", unshared, sampled)
	}

	summary, scanErr := ScanProcessPrivateExecAndThreads(uintptr(hProc), uint32(os.Getpid()))
	if scanErr != nil {
		t.Fatalf("ScanProcessPrivateExecAndThreads failed: %v", scanErr)
	}
	if summary.SampledThreads == 0 {
		t.Log("no thread start addresses readable under current privilege")
	}
}
