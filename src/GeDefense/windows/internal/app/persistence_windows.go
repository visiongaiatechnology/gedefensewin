// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/visiongaiatechnology/gedefense/windows/internal/spyware"
)

const (
	maxTarraskTreeEntries = 512
	maxTarraskDepth       = 4
	maxCOMClassesPerSID   = 256
	maxUserSIDsScanned    = 8
	maxPersLogEvents      = 16
)

var (
	persLogMu   sync.Mutex
	persLogSeen = make(map[string]struct{}, 256)
)

// scanTarraskHiddenTasks detects scheduled tasks under
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree
// that carry an active Id string but had their SD (Security Descriptor) removed
// (the documented Tarrask technique used to hide tasks from schtasks/UI).
func scanTarraskHiddenTasks(now time.Time, out *[]spyware.PersistenceObservation) {
	if out == nil || len(*out) >= maxPersistencePerScan {
		return
	}
	const treeRoot = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree`
	rootKey, err := openWinRegKey(syscall.HKEY_LOCAL_MACHINE, treeRoot)
	if err != nil {
		return
	}
	defer func() { _ = syscall.RegCloseKey(rootKey) }()

	visited := 0
	walkTarraskSubtree(rootKey, `HKLM\`+treeRoot, 0, &visited, now, out)
}

func walkTarraskSubtree(key syscall.Handle, fullPath string, depth int, visited *int, now time.Time, out *[]spyware.PersistenceObservation) {
	if depth > maxTarraskDepth || *visited >= maxTarraskTreeEntries || len(*out) >= maxPersistencePerScan {
		return
	}
	ids, idErr := readKeyValueStrings(key, "Id")
	if idErr == nil && len(ids) > 0 && strings.TrimSpace(ids[0]) != "" {
		if !hasRegistryValue(key, "SD") {
			*out = append(*out, spyware.PersistenceObservation{
				Kind:        spyware.PersistenceTarraskTask,
				KeyPath:     fullPath,
				ValueName:   "SD(missing)",
				ValueData:   strings.TrimSpace(ids[0]),
				ObservedUTC: now,
			})
			if len(*out) >= maxPersistencePerScan {
				return
			}
		}
	}
	for index := uint32(0); index < maxTarraskTreeEntries && *visited < maxTarraskTreeEntries; index++ {
		name, err := enumWinSubkey(key, index)
		if err != nil {
			break
		}
		*visited++
		child, err := openWinRegKey(key, name)
		if err != nil {
			continue
		}
		walkTarraskSubtree(child, fullPath+`\`+name, depth+1, visited, now, out)
		_ = syscall.RegCloseKey(child)
	}
}

func hasRegistryValue(key syscall.Handle, valueName string) bool {
	ptr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return false
	}
	var valType, size uint32
	return syscall.RegQueryValueEx(key, ptr, nil, &valType, nil, &size) == nil
}

// scanUserCOMHijacks checks active user hives HKEY_USERS\<SID>\Software\Classes\CLSID
// for InprocServer32 / LocalServer32 / TreatAs hijacks pointing outside canonical
// Windows / Program Files directories.
func scanUserCOMHijacks(now time.Time, out *[]spyware.PersistenceObservation) {
	if out == nil || len(*out) >= maxPersistencePerScan {
		return
	}
	usersRoot, err := openWinRegKey(syscall.HKEY_USERS, "")
	if err != nil {
		return
	}
	defer func() { _ = syscall.RegCloseKey(usersRoot) }()

	scannedSIDs := 0
	for index := uint32(0); index < 64 && scannedSIDs < maxUserSIDsScanned && len(*out) < maxPersistencePerScan; index++ {
		sid, err := enumWinSubkey(usersRoot, index)
		if err != nil {
			break
		}
		lower := strings.ToLower(strings.TrimSpace(sid))
		if !strings.HasPrefix(lower, "s-1-") || strings.HasSuffix(lower, "_classes") ||
			lower == "s-1-5-18" || lower == "s-1-5-19" || lower == "s-1-5-20" {
			continue
		}
		scannedSIDs++
		clsidRootPath := sid + `\Software\Classes\CLSID`
		clsidRoot, err := openWinRegKey(syscall.HKEY_USERS, clsidRootPath)
		if err != nil {
			continue
		}
		for cIdx := uint32(0); cIdx < maxCOMClassesPerSID && len(*out) < maxPersistencePerScan; cIdx++ {
			clsid, err := enumWinSubkey(clsidRoot, cIdx)
			if err != nil {
				break
			}
			for _, sub := range []string{"InprocServer32", "LocalServer32", "TreatAs"} {
				subKey, err := openWinRegKey(clsidRoot, clsid+`\`+sub)
				if err != nil {
					continue
				}
				vals, _ := readKeyValueStrings(subKey, "")
				_ = syscall.RegCloseKey(subKey)
				for _, val := range vals {
					if strings.TrimSpace(val) == "" || !shouldReportUserCOMServer(clsidRoot, clsid, sub, val) {
						continue
					}
					*out = append(*out, spyware.PersistenceObservation{
						Kind:        spyware.PersistenceCOMHijack,
						KeyPath:     filepath.Join(`HKU`, clsidRootPath, clsid, sub),
						ValueName:   "(Default)",
						ValueData:   val,
						ObservedUTC: now,
					})
					if len(*out) >= maxPersistencePerScan {
						break
					}
				}
			}
		}
		_ = syscall.RegCloseKey(clsidRoot)
	}
}

var comSuspiciousInterpreters = map[string]struct{}{
	"powershell.exe": {}, "pwsh.exe": {}, "cmd.exe": {}, "wscript.exe": {},
	"cscript.exe": {}, "mshta.exe": {}, "rundll32.exe": {}, "regsvr32.exe": {},
	"curl.exe": {}, "bitsadmin.exe": {}, "certutil.exe": {}, "wmic.exe": {},
}

// Core OS loader/runtime DLLs have no legitimate reason to be registered as a
// per-user HKCU CLSID InprocServer32/LocalServer32 hijack target (T1546.015).
var comSuspiciousCoreSystemDLLs = map[string]struct{}{
	"kernel32.dll": {}, "kernelbase.dll": {}, "ntdll.dll": {},
	"comsvcs.dll": {}, "advapi32.dll": {}, "msvcrt.dll": {}, "ucrtbase.dll": {},
}

func shouldReportUserCOMServer(clsidRoot syscall.Handle, clsid, sub, val string) bool {
	if strings.EqualFold(sub, "TreatAs") {
		return true
	}
	binPath, hasToastFlag := extractCOMServerBinaryPath(val)
	if binPath == "" {
		return true
	}
	base := strings.ToLower(filepath.Base(binPath))
	if _, lolbin := comSuspiciousInterpreters[base]; lolbin {
		return true
	}
	if _, coreDLL := comSuspiciousCoreSystemDLLs[base]; coreDLL {
		return true
	}
	info, err := os.Stat(binPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		return true
	}
	if info.IsDir() {
		return true
	}
	sig := resolveHostBinarySignature(binPath)
	if sig == "signed" || sig == "catalog" || sig == "embedded" || sig == "microsoft" {
		return false
	}
	if strings.EqualFold(sub, "LocalServer32") && !isRiskyUserCOMDropDir(binPath) &&
		(hasToastFlag || hasCOMCustomActivator(clsidRoot, clsid)) {
		return false
	}
	return true
}

func extractCOMServerBinaryPath(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	hasToast := strings.Contains(lower, "-toastactivated") || strings.Contains(lower, "/toastactivated")
	var candidate string
	if strings.HasPrefix(trimmed, `"`) {
		rest := trimmed[1:]
		if end := strings.IndexByte(rest, '"'); end > 0 {
			candidate = rest[:end]
		}
	}
	if candidate == "" {
		for _, ext := range []string{".exe", ".dll", ".ocx", ".cpl"} {
			if idx := strings.Index(lower, ext); idx > 0 {
				after := idx + len(ext)
				if after == len(trimmed) || trimmed[after] == ' ' || trimmed[after] == '\t' {
					candidate = trimmed[:after]
					break
				}
			}
		}
	}
	if candidate == "" {
		if sep := strings.IndexAny(trimmed, " \t"); sep > 0 {
			candidate = trimmed[:sep]
		} else {
			candidate = trimmed
		}
	}
	candidate = expandSimpleWinEnvVars(strings.TrimSpace(strings.Trim(candidate, `"'`)))
	if candidate == "" {
		return "", hasToast
	}
	return candidate, hasToast
}

func expandSimpleWinEnvVars(path string) string {
	out := path
	for _, key := range []string{"SystemRoot", "WinDir", "ProgramFiles", "ProgramFiles(x86)", "LocalAppData", "AppData", "UserProfile"} {
		val := os.Getenv(key)
		if val == "" {
			continue
		}
		token := "%" + key + "%"
		for {
			idx := strings.Index(strings.ToLower(out), strings.ToLower(token))
			if idx < 0 {
				break
			}
			out = out[:idx] + val + out[idx+len(token):]
		}
	}
	return out
}

func isRiskyUserCOMDropDir(path string) bool {
	clean := strings.ToLower(filepath.Clean(path))
	for _, marker := range []string{`\temp\`, `\downloads\`, `\users\public\`, `\desktop\`, `\appdata\roaming\`} {
		if strings.Contains(clean, marker) {
			return true
		}
	}
	return false
}

func hasCOMCustomActivator(clsidRoot syscall.Handle, clsid string) bool {
	key, err := openWinRegKey(clsidRoot, clsid)
	if err != nil {
		return false
	}
	defer func() { _ = syscall.RegCloseKey(key) }()
	ptr, err := syscall.UTF16PtrFromString("CustomActivator")
	if err != nil {
		return false
	}
	var valType uint32
	var buf [4]byte
	size := uint32(len(buf))
	if err := syscall.RegQueryValueEx(key, ptr, nil, &valType, &buf[0], &size); err != nil {
		return false
	}
	if valType != syscall.REG_DWORD || size != 4 {
		return false
	}
	return binary.LittleEndian.Uint32(buf[:]) != 0
}

// pollPersistenceEventLogs consumes the documented event-driven targets from
// spyware.PersistenceEventLogTargets (WMI EventID 5860/5861, BITS EventID 59).
func pollPersistenceEventLogs(now time.Time, out *[]spyware.PersistenceObservation) {
	if out == nil || len(*out) >= maxPersistencePerScan {
		return
	}
	for _, target := range spyware.PersistenceEventLogTargets() {
		channelPtr, err := syscall.UTF16PtrFromString(target.Channel)
		if err != nil {
			continue
		}
		queryPtr, err := syscall.UTF16PtrFromString(target.XPath)
		if err != nil {
			continue
		}
		handle, _, _ := procEvtQuery.Call(
			0,
			uintptr(unsafe.Pointer(channelPtr)),
			uintptr(unsafe.Pointer(queryPtr)),
			evtQueryChannelPath|evtQueryReverseDirection,
		)
		if handle == 0 {
			continue
		}
		var handles [maxPersLogEvents]uintptr
		var returned uint32
		rNext, _, _ := procEvtNext.Call(
			handle,
			uintptr(len(handles)),
			uintptr(unsafe.Pointer(&handles[0])),
			0, 0,
			uintptr(unsafe.Pointer(&returned)),
		)
		_, _, _ = procEvtClose.Call(handle)
		if rNext == 0 || returned == 0 {
			continue
		}
		if int(returned) > len(handles) {
			returned = uint32(len(handles))
		}
		for i := uint32(0); i < returned && len(*out) < maxPersistencePerScan; i++ {
			eh := handles[i]
			if eh == 0 {
				continue
			}
			xmlText := renderLSASSEventXML(eh)
			_, _, _ = procEvtClose.Call(eh)
			if xmlText == "" {
				continue
			}
			obs, dedupeKey, ok := parsePersistenceEventXML(target.Channel, xmlText, now)
			if !ok {
				continue
			}
			persLogMu.Lock()
			if len(persLogSeen) > 2048 {
				persLogSeen = make(map[string]struct{}, 256)
			}
			_, dup := persLogSeen[dedupeKey]
			if !dup {
				persLogSeen[dedupeKey] = struct{}{}
			}
			persLogMu.Unlock()
			if !dup {
				*out = append(*out, obs)
			}
		}
	}
}

func parsePersistenceEventXML(channel, xmlText string, now time.Time) (spyware.PersistenceObservation, string, bool) {
	recID := extractXMLTagText(xmlText, "EventRecordID")
	lowerChan := strings.ToLower(channel)
	if strings.Contains(lowerChan, "wmi-activity") {
		consumer := extractXMLDataValue(xmlText, "Consumer")
		if consumer == "" {
			consumer = extractXMLDataValue(xmlText, "Operation")
		}
		if consumer == "" {
			return spyware.PersistenceObservation{}, "", false
		}
		return spyware.PersistenceObservation{
			Kind:        spyware.PersistenceWMISubscription,
			KeyPath:     channel,
			ValueName:   "Consumer",
			ValueData:   consumer,
			ObservedUTC: now,
		}, "wmi|" + recID + "|" + consumer, true
	}
	if strings.Contains(lowerChan, "bits-client") {
		cmd := extractXMLDataValue(xmlText, "notifyCmdLine")
		if cmd == "" {
			cmd = extractXMLDataValue(xmlText, "url")
		}
		if cmd == "" {
			return spyware.PersistenceObservation{}, "", false
		}
		return spyware.PersistenceObservation{
			Kind:        spyware.PersistenceBITSCallback,
			KeyPath:     channel,
			ValueName:   "notifyCmdLine",
			ValueData:   cmd,
			ObservedUTC: now,
		}, "bits|" + recID + "|" + cmd, true
	}
	return spyware.PersistenceObservation{}, "", false
}
