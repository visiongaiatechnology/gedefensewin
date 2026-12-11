// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	memCommit              uint32 = 0x1000
	memPrivate             uint32 = 0x20000
	memImage               uint32 = 0x1000000
	pageExecute            uint32 = 0x10
	pageExecuteRead        uint32 = 0x20
	pageExecuteReadWrite   uint32 = 0x40
	pageExecuteWriteCopy   uint32 = 0x80
	th32csSnapThread       uint32 = 0x00000004
	threadQueryInformation uint32 = 0x0040
	threadQueryStartAddr   uint32 = 9 // ThreadQuerySetWin32StartAddress
	pageSizeBytes                 = 4096
	maxWorkingSetSample           = 16
	maxVirtualRegionsScan         = 4096
	maxThreadScanEntries          = 4096
)

var (
	psapiWin                  = syscall.NewLazyDLL("psapi.dll")
	procK32QueryWorkingSetEx  = kernel32.NewProc("K32QueryWorkingSetEx")
	procPsapiQueryWorkingSetE = psapiWin.NewProc("QueryWorkingSetEx")
	procVirtualQueryEx        = kernel32.NewProc("VirtualQueryEx")
	procReadProcMemWin        = kernel32.NewProc("ReadProcessMemory")
	procThread32First         = kernel32.NewProc("Thread32First")
	procThread32Next          = kernel32.NewProc("Thread32Next")
	procOpenThread            = kernel32.NewProc("OpenThread")
	procNtQueryInfoThread     = ntdll.NewProc("NtQueryInformationThread")
)

type workingSetExInfo struct {
	VirtualAddress uintptr
	Flags          uintptr // bit 0=Valid, bit 15=Shared on Windows x64/x86
}

type memoryBasicInfo struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionID       uint16
	_pad1             uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
	_pad2             uint32
}

type threadEntry32 struct {
	Size           uint32
	Usage          uint32
	ThreadID       uint32
	OwnerProcessID uint32
	BasePri        int32
	DeltaPri       int32
	Flags          uint32
}

type memRange struct {
	start uintptr
	end   uintptr
}

// PrivateExecSummary reports private executable memory regions and threads
// starting outside any PE MEM_IMAGE section (indicators of shellcode/implants).
type PrivateExecSummary struct {
	PrivateRWXRegions      int
	PrivateRXRegions       int
	UnbackedStartAddresses int
	SampledThreads         int
}

// QueryWorkingSetExUnsharedPages samples up to maxWorkingSetSample code pages
// starting at codeBase in hProcess (which must carry PROCESS_QUERY_INFORMATION
// or PROCESS_QUERY_LIMITED_INFORMATION + PROCESS_VM_READ). A valid page whose
// Shared bit (bit 15) is 0 was Copy-on-Written (hooked/unhooked privately).
func QueryWorkingSetExUnsharedPages(hProcess, codeBase uintptr, codeBytes uint32) (unshared int, sampled int, err error) {
	if hProcess == 0 || codeBase == 0 {
		return 0, 0, errors.New("invalid process handle or module code base")
	}
	pages := int(codeBytes / pageSizeBytes)
	if pages <= 0 {
		pages = 1
	}
	if pages > maxWorkingSetSample {
		pages = maxWorkingSetSample
	}
	entries := make([]workingSetExInfo, pages)
	for i := 0; i < pages; i++ {
		entries[i].VirtualAddress = codeBase + uintptr(i*pageSizeBytes)
	}

	callSize := uintptr(len(entries)) * unsafe.Sizeof(entries[0])
	r1, _, callErr := procK32QueryWorkingSetEx.Call(hProcess, uintptr(unsafe.Pointer(&entries[0])), callSize)
	if r1 == 0 {
		r1, _, callErr = procPsapiQueryWorkingSetE.Call(hProcess, uintptr(unsafe.Pointer(&entries[0])), callSize)
		if r1 == 0 {
			return 0, 0, fmt.Errorf("QueryWorkingSetEx: %w", errnoResult(callErr))
		}
	}

	for _, e := range entries {
		const (
			wsValid  = uintptr(1 << 0)
			wsShared = uintptr(1 << 15)
		)
		if e.Flags&wsValid == 0 {
			continue
		}
		sampled++
		if e.Flags&wsShared == 0 {
			unshared++
		}
	}
	return unshared, sampled, nil
}

// ScanProcessPrivateExecAndThreads walks committed virtual memory and process
// threads to detect unbacked executable allocations and floating thread RIPs.
func ScanProcessPrivateExecAndThreads(hProcess uintptr, pid uint32) (PrivateExecSummary, error) {
	var summary PrivateExecSummary
	if hProcess == 0 || pid <= 4 {
		return summary, errors.New("invalid target for memory scan")
	}

	var imageRanges []memRange
	var addr uintptr
	mbiSize := unsafe.Sizeof(memoryBasicInfo{})
	for i := 0; i < maxVirtualRegionsScan; i++ {
		var mbi memoryBasicInfo
		r1, _, _ := procVirtualQueryEx.Call(hProcess, addr, uintptr(unsafe.Pointer(&mbi)), mbiSize)
		if r1 == 0 || mbi.RegionSize == 0 {
			break
		}
		if mbi.State == memCommit {
			if mbi.Type == memImage {
				imageRanges = append(imageRanges, memRange{
					start: mbi.BaseAddress,
					end:   mbi.BaseAddress + mbi.RegionSize,
				})
			} else if mbi.Type == memPrivate {
				prot := mbi.Protect & 0xFF
				if prot == pageExecuteReadWrite || prot == pageExecuteWriteCopy {
					summary.PrivateRWXRegions++
				} else if prot == pageExecuteRead || prot == pageExecute {
					summary.PrivateRXRegions++
				}
			}
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}

	snap, _, _ := procCreateToolhelp32Snapshot.Call(uintptr(th32csSnapThread), 0)
	if snap == 0 || snap == ^uintptr(0) {
		return summary, nil
	}
	defer func() { _ = CloseHandle(Handle(snap)) }()

	var te threadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	r1, _, _ := procThread32First.Call(snap, uintptr(unsafe.Pointer(&te)))
	for scanned := 0; r1 != 0 && scanned < maxThreadScanEntries; scanned++ {
		if te.OwnerProcessID == pid && te.ThreadID != 0 {
			th, _, _ := procOpenThread.Call(uintptr(threadQueryInformation), 0, uintptr(te.ThreadID))
			if th != 0 {
				var startAddr uintptr
				var retLen uint32
				ntStatus, _, _ := procNtQueryInfoThread.Call(
					th,
					uintptr(threadQueryStartAddr),
					uintptr(unsafe.Pointer(&startAddr)),
					unsafe.Sizeof(startAddr),
					uintptr(unsafe.Pointer(&retLen)),
				)
				_ = CloseHandle(Handle(th))
				if int32(ntStatus) >= 0 && startAddr != 0 {
					summary.SampledThreads++
					if !addressInRanges(startAddr, imageRanges) {
						summary.UnbackedStartAddresses++
					}
				}
			}
		}
		te.Size = uint32(unsafe.Sizeof(te))
		r1, _, _ = procThread32Next.Call(snap, uintptr(unsafe.Pointer(&te)))
	}
	return summary, nil
}

// DetectStubTamper inspects remote bytes vs clean host stub bytes plus classic
// ETW/AMSI/syscall patch prefixes (ret, xor eax,eax;ret, jmp rel32).
func DetectStubTamper(remoteBytes, localClean []byte) (bool, string) {
	if len(remoteBytes) < 4 {
		return false, ""
	}
	for _, pat := range []struct {
		name  string
		bytes []byte
	}{
		{"ret_patch", []byte{0xC3}},
		{"ret14_patch", []byte{0xC2, 0x14, 0x00}},
		{"xor_eax_ret", []byte{0x33, 0xC0, 0xC3}},
		{"xor_eax_ret31", []byte{0x31, 0xC0, 0xC3}},
		{"xor_rax_ret", []byte{0x48, 0x33, 0xC0, 0xC3}},
		{"near_jmp", []byte{0xE9}},
		{"rax_jmp", []byte{0x48, 0xB8}},
	} {
		if bytes.HasPrefix(remoteBytes, pat.bytes) && (len(localClean) < len(pat.bytes) || !bytes.HasPrefix(localClean, pat.bytes)) {
			return true, pat.name
		}
	}
	if len(localClean) >= 8 && len(remoteBytes) >= 8 && !bytes.Equal(remoteBytes[:8], localClean[:8]) {
		return true, "prologue_delta"
	}
	return false, ""
}

// ReadRemoteBytes performs a bounded ReadProcessMemory call on hProcess.
func ReadRemoteBytes(hProcess, remoteAddr uintptr, size int) ([]byte, error) {
	if hProcess == 0 || remoteAddr == 0 || size <= 0 || size > 4096 {
		return nil, errors.New("invalid ReadRemoteBytes arguments")
	}
	buf := make([]byte, size)
	var read uintptr
	r1, _, callErr := procReadProcMemWin.Call(
		hProcess,
		remoteAddr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size),
		uintptr(unsafe.Pointer(&read)),
	)
	if r1 == 0 || read == 0 {
		return nil, fmt.Errorf("ReadProcessMemory: %w", errnoResult(callErr))
	}
	return buf[:int(read)], nil
}

func addressInRanges(addr uintptr, ranges []memRange) bool {
	for _, r := range ranges {
		if addr >= r.start && addr < r.end {
			return true
		}
	}
	return false
}

// unused compile guard to preserve binary import if extended later
var _ = binary.LittleEndian
