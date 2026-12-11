// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	// WTS_INFO_CLASS::WTSSessionInfoEx = 25
	wtsSessionInfoEx = 25

	// WTS_SESSIONSTATE_* values for WTSINFOEX_LEVEL1_W.SessionFlags on Windows 8+/10/11.
	wtsSessionStateLock    int32 = 0
	wtsSessionStateUnlock  int32 = 1
	wtsSessionStateUnknown int32 = -1 // 0xFFFFFFFF

	WorkstationStateLocked      = "LOCKED"
	WorkstationStateUnlocked    = "UNLOCKED"
	WorkstationStateUnavailable = "UNAVAILABLE"
)

var (
	wtsapi32Session                 = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSGetActiveConsoleSession  = kernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQuerySessionInformationW = wtsapi32Session.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemorySession        = wtsapi32Session.NewProc("WTSFreeMemory")
)

// wtsInfoExLevel1W mirrors WTSINFOEX_LEVEL1_W (wtsapi32.h).
type wtsInfoExLevel1W struct {
	SessionID               uint32
	SessionState            uint32
	SessionFlags            int32
	WinStationName          [33]uint16
	UserName                [21]uint16
	DomainName              [17]uint16
	_                       [2]byte // x64 MSVC aligns 8-byte LARGE_INTEGER LogonTime after odd uint16 arrays
	LogonTime               int64
	ConnectTime             int64
	DisconnectTime          int64
	LastInputTime           int64
	CurrentTime             int64
	IncomingBytes           uint32
	OutgoingBytes           uint32
	IncomingFrames          uint32
	OutgoingFrames          uint32
	IncomingCompressedBytes uint32
	OutgoingCompressedBytes uint32
}

// wtsInfoExW mirrors WTSINFOEXW (wtsapi32.h) where Data contains 8-byte aligned
// int64 fields so x64 MSVC inserts 4 bytes of padding after Level.
type wtsInfoExW struct {
	Level uint32
	Data  wtsInfoExLevel1W
}

// WorkstationLockState queries the active console session lock state via WTS
// (WTSQuerySessionInformationW / WTSSessionInfoEx), avoiding the Session-0
// OpenInputDesktop trap under LocalSystem. On unavailable or unknown state, it
// returns locked=false with state=WorkstationStateUnavailable.
func WorkstationLockState() (bool, string, error) {
	sessionIDRaw, _, _ := procWTSGetActiveConsoleSession.Call()
	sessionID := uint32(sessionIDRaw)
	if sessionID == 0xFFFFFFFF {
		return false, WorkstationStateUnavailable, errors.New("no active console session")
	}

	var bufPtr unsafe.Pointer
	var bytesReturned uint32
	r1, _, callErr := procWTSQuerySessionInformationW.Call(
		0, // WTS_CURRENT_SERVER_HANDLE
		uintptr(sessionID),
		uintptr(wtsSessionInfoEx),
		uintptr(unsafe.Pointer(&bufPtr)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r1 == 0 || bufPtr == nil {
		return false, WorkstationStateUnavailable, fmt.Errorf("WTSQuerySessionInformationW: %w", errnoResult(callErr))
	}
	defer func() { _, _, _ = procWTSFreeMemorySession.Call(uintptr(bufPtr)) }()

	const minSize = unsafe.Sizeof(wtsInfoExW{})
	if uintptr(bytesReturned) < minSize {
		return false, WorkstationStateUnavailable, fmt.Errorf("WTSINFOEXW truncated (%d bytes)", bytesReturned)
	}
	raw := unsafe.Slice((*byte)(bufPtr), int(bytesReturned))
	levelOff := unsafe.Offsetof(wtsInfoExW{}.Level)
	flagsOff := unsafe.Offsetof(wtsInfoExW{}.Data) + unsafe.Offsetof(wtsInfoExLevel1W{}.SessionFlags)
	level := binary.LittleEndian.Uint32(raw[levelOff : levelOff+4])
	if level != 1 {
		return false, WorkstationStateUnavailable, fmt.Errorf("unsupported WTSINFOEXW level %d", level)
	}
	flags := int32(binary.LittleEndian.Uint32(raw[flagsOff : flagsOff+4]))
	locked, state := parseWTSSessionFlags(flags)
	return locked, state, nil
}

func parseWTSSessionFlags(flags int32) (bool, string) {
	switch flags {
	case wtsSessionStateLock:
		return true, WorkstationStateLocked
	case wtsSessionStateUnlock:
		return false, WorkstationStateUnlocked
	default:
		return false, WorkstationStateUnavailable
	}
}
