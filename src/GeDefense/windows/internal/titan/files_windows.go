// STATUS: DIAMANT VGT SUPREME
//go:build windows

package titan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

const (
	maxHashBytes             = 64 << 20
	maxPendingChanges        = 4096
	fileDebounce             = 750 * time.Millisecond
	fileIngressDebounce      = 40 * time.Millisecond
	fileReadDegradedPrefix   = "Dateizustand nicht lesbar"
	transientLockRetryDelay  = 80 * time.Millisecond
	transientLockMaxRetries  = 4
	errSharingViolation      = syscall.Errno(32)
	errLockViolation         = syscall.Errno(33)
	errVirusInfected         = syscall.Errno(225)
	errVirusDeleted          = syscall.Errno(226)
)

type fileSensor struct {
	engine             *Engine
	mu                 sync.Mutex
	pending            map[string]*time.Timer
	actions            map[string]uint32
	dropped            uint64
	lastOverflowNotice time.Time
}

func newFileSensor(engine *Engine) *fileSensor {
	return &fileSensor{engine: engine, pending: make(map[string]*time.Timer), actions: make(map[string]uint32)}
}

func (s *fileSensor) schedule(path string, action uint32) {
	if path == "" {
		return
	}
	s.mu.Lock()
	if timer, exists := s.pending[path]; exists {
		// Coalesce: an already pending path keeps its slot and only refreshes the
		// debounce/action instead of being dropped under flood pressure.
		timer.Stop()
		s.actions[path] = action
		s.pending[path] = s.newTimerLocked(path)
		s.mu.Unlock()
		return
	}
	if len(s.pending) >= maxPendingChanges {
		s.dropped++
		notify := s.lastOverflowNotice.IsZero() || time.Since(s.lastOverflowNotice) > 10*time.Second
		if notify {
			s.lastOverflowNotice = time.Now()
		}
		dropped := s.dropped
		s.mu.Unlock()
		s.engine.setWatcherOverflows(1)
		// A silent drop is a detection gap: emit a bounded security observation
		// (rate-limited to one per ten seconds) instead of only counting it.
		if notify {
			s.engine.reportWatcherLoss("WATCHER_SPOOL_DROP", path,
				fmt.Sprintf("%d Pfadereignisse verworfen; Backpressure-Grenze %d", dropped, maxPendingChanges))
		}
		return
	}
	s.actions[path] = action
	s.pending[path] = s.newTimerLocked(path)
	s.mu.Unlock()
}

func (s *fileSensor) newTimerLocked(path string) *time.Timer {
	delay := debounceForPath(path)
	return time.AfterFunc(delay, func() {
		s.mu.Lock()
		lastAction := s.actions[path]
		delete(s.actions, path)
		delete(s.pending, path)
		s.mu.Unlock()
		s.engine.processFileChange(path, lastAction)
	})
}

func debounceForPath(path string) time.Duration {
	if classifyPath(path) != RiskIngress {
		return fileDebounce
	}
	ft := classifyFile(path)
	if isRiskyType(ft) || ft == "ARCHIVE" {
		return fileIngressDebounce
	}
	lower := strings.ToLower(filepath.Clean(path))
	if strings.HasPrefix(lower, `c:\programdata\`) && !strings.HasSuffix(lower, ".tmp") {
		return fileIngressDebounce
	}
	return fileDebounce
}

func (e *Engine) reportWatcherLoss(kind, path, detail string) {
	e.emit(Observation{
		Type: EventSensorHealth, Severity: SeverityHigh,
		Object: Object{Kind: ObjectSensor, Path: "titan://sensors/files", Name: kind},
		Source: "titan-file-watch", Health: "DEGRADED",
		Detail: detail + " (" + path + ")",
	})
}

// inspectTitanFile hashes a file through the reparse-safe handle primitive and
// rejects files that changed while being read. A path-based Lstat/open pair is
// never used for a security-relevant hash (DP-FIND-007). For bounded small
// files and archives it performs zero-TOCTOU malware signature and nested-ZIP
// inspection on the exact bytes hashed from the same handle.
func inspectTitanFile(path, fileType string) (hash string, size int64, modified time.Time, tooLarge bool, malwareSig string, err error) {
	file, metadata, err := winapi.OpenRegularFileNoReparse(path)
	if err != nil {
		return "", 0, time.Time{}, false, "", err
	}
	defer func() { _ = file.Close() }()
	modified = time.Unix(0, metadata.ModifiedUnixNano).UTC()
	if metadata.Size < 0 || metadata.Size > maxHashBytes {
		return "", metadata.Size, modified, true, "", nil
	}
	digest := sha256.New()
	var inspectBuf *bytes.Buffer
	var sink io.Writer = digest
	if shouldBufferForMalwareInspect(metadata.Size, fileType) {
		inspectBuf = bytes.NewBuffer(make([]byte, 0, metadata.Size))
		sink = io.MultiWriter(digest, inspectBuf)
	}
	written, err := io.Copy(sink, io.LimitReader(file, maxHashBytes+1))
	if err != nil {
		return "", 0, time.Time{}, false, "", err
	}
	if written > maxHashBytes {
		return "", metadata.Size, modified, true, "", nil
	}
	after, err := file.Stat()
	if err != nil {
		return "", 0, time.Time{}, false, "", err
	}
	if !after.Mode().IsRegular() || after.Size() != metadata.Size {
		return "", 0, time.Time{}, false, "", errors.New("file changed while hashing")
	}
	if inspectBuf != nil {
		if matched, sig := inspectMalwareBytes(inspectBuf.Bytes(), fileType); matched {
			malwareSig = sig
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), metadata.Size, modified, false, malwareSig, nil
}

func (e *Engine) processFileChange(path string, action uint32) {
	now := time.Now().UTC()
	fileType := classifyFile(path)
	if isKnownTelemetryNoise(path, fileType) {
		return
	}
	eventType := EventFileModified
	switch action {
	case 1, 5:
		eventType = EventFileCreated
	case 2, 4:
		eventType = EventFileDeleted
	}
	// A deletion leaves no payload to verify. For temporary build/test paths the
	// creation/modification event is the meaningful observation; suppressing the
	// trailing deletion avoids turning compiler cleanup into high-risk findings.
	if eventType == EventFileDeleted && isTemporaryPath(path) {
		return
	}
	// ReadDirectoryChangesW emits modification notifications for parent directory
	// containers (e.g. drivers\etc when hosts is replaced). Opening a directory
	// via OpenRegularFileNoReparse without BACKUP_SEMANTICS fails with
	// ERROR_ACCESS_DENIED and must not latch the files sensor DEGRADED.
	if info, statErr := os.Lstat(path); statErr == nil && info.IsDir() && !isReparseFileInfo(info) {
		e.recoverFileReadSensor()
		return
	}
	hash, size, modified, tooLarge, malwareSig, err := inspectTitanFileWithRetry(path, fileType)
	if err != nil {
		if isVirusBlockedError(err) {
			// Windows Defender / AV minifilter confirmed the file is infected and
			// blocked reading (ERROR_VIRUS_INFECTED=225) or already deleted it
			// (ERROR_VIRUS_DELETED=226). Never degrade the files sensor for an OS
			// malware block; record a CRITICAL detection and immediately remove the
			// infected file outside observe-only mode because encrypted vault reads
			// cannot open a 225-blocked handle.
			e.recoverFileReadSensor()
			resp := Response{Action: "ALERT", State: "OS_VIRUS_BLOCKED"}
			detail := fmt.Sprintf("OS-/Defender-Filter hat Malware-Datei blockiert (%v)", err)
			if eventType != EventFileDeleted && !errors.Is(err, errVirusDeleted) && e.policy.Current().Mode != ModeObserve {
				if remErr := removeRegularInfectedFile(path); remErr == nil {
					resp = Response{Action: "DELETE_INFECTED", State: "REMOVED", Detail: "Infizierte Datei sofort entfernt (OS-Lesesperre 225)."}
				} else if errors.Is(remErr, os.ErrNotExist) {
					resp = Response{Action: "DELETE_INFECTED", State: "ALREADY_REMOVED", Detail: "Infizierte Datei wurde bereits vom AV-Filter entfernt."}
				} else {
					resp = Response{Action: "DELETE_INFECTED", State: "FAILED", Detail: remErr.Error()}
				}
			}
			e.emit(Observation{
				Type: eventType, Severity: SeverityCritical,
				Object:   Object{Kind: ObjectFile, Path: path, Name: filepath.Base(path), FileType: fileType, Change: malwareSignatureMatchChange},
				Response: resp,
				Source:   "titan-file-watch", Health: "HEALTHY", Detail: detail,
			})
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			if isTransientFileLockError(err) {
				// Transient sharing/lock violations happen during atomic OS/installer
				// writes; skip latching a permanent DEGRADED sensor state.
				return
			}
			e.markSensor("files", SensorDegraded, formatFileReadDegradedDetail(path, err))
			return
		}
		e.recoverFileReadSensor()
		if eventType == EventFileDeleted {
			change := ""
			if isPromotedStagedCIPolicy(path) {
				change = stagedCIPolicyPromotedChange
			}
			e.emit(Observation{Type: EventFileDeleted, Severity: SeverityMedium,
				Object: Object{Kind: ObjectFile, Path: path, Name: filepath.Base(path), FileType: fileType, Change: change},
				Source: "titan-file-watch", Health: "HEALTHY"})
		}
		return
	}
	e.recoverFileReadSensor()
	if tooLarge {
		e.emit(Observation{Type: eventType, Severity: SeverityHigh,
			Object: Object{Kind: ObjectFile, Path: path, Name: filepath.Base(path), Size: size,
				ModifiedUTC: modified, FileType: fileType},
			Source: "titan-file-watch", Health: "DEGRADED", Detail: "Datei überschreitet das vollständige Hash-Budget; nur Metadaten wurden beobachtet."})
		return
	}
	actor, _ := e.processContext(now)
	network := NetworkContext{CorrelationQuality: CorrelationNone}
	if classifyPath(path) == RiskIngress {
		if context, ok := e.networkContext(now); ok {
			network = context
		}
	}
	zone := readZoneIdentifier(path)
	severity := severityForFile(path)
	change := ""
	detail := ""
	if malwareSig != "" {
		severity = SeverityCritical
		change = malwareSignatureMatchChange
		detail = "Signaturtreffer: " + malwareSig
	}
	e.emit(Observation{Type: eventType, Severity: severity, Object: Object{
		Kind: ObjectFile, Path: path, Name: filepath.Base(path), SHA256: hash, Size: size,
		ModifiedUTC: modified, FileType: fileType, ZoneIdentifier: zone, Change: change,
	}, Actor: actor, Network: network, Source: "titan-file-watch", Health: "HEALTHY", Detail: detail})
}

func inspectTitanFileWithRetry(path, fileType string) (hash string, size int64, modified time.Time, tooLarge bool, malwareSig string, err error) {
	for attempt := 0; attempt <= transientLockMaxRetries; attempt++ {
		hash, size, modified, tooLarge, malwareSig, err = inspectTitanFile(path, fileType)
		if err == nil || !isTransientFileLockError(err) || attempt == transientLockMaxRetries {
			return hash, size, modified, tooLarge, malwareSig, err
		}
		time.Sleep(transientLockRetryDelay)
	}
	return hash, size, modified, tooLarge, malwareSig, err
}

func isTransientFileLockError(err error) bool {
	return errors.Is(err, errSharingViolation) || errors.Is(err, errLockViolation)
}

func isVirusBlockedError(err error) bool {
	return errors.Is(err, errVirusInfected) || errors.Is(err, errVirusDeleted)
}

// removeRegularInfectedFile removes a regular non-reparse file that an OS/AV
// minifilter already blocked with ERROR_VIRUS_INFECTED (225). Reparse points
// and directories are refused so a racing swap cannot unlink an unintended target.
func removeRegularInfectedFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || isReparseFileInfo(info) {
		return errors.New("refusing to remove non-regular or reparse target")
	}
	return os.Remove(path)
}

func formatFileReadDegradedDetail(path string, err error) string {
	base := filepath.Base(strings.TrimSpace(path))
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 96 {
		msg = msg[:96]
	}
	if base == "" || base == "." {
		return fileReadDegradedPrefix + ": " + msg
	}
	return fmt.Sprintf("%s (%s): %s", fileReadDegradedPrefix, base, msg)
}

func (e *Engine) recoverFileReadSensor() {
	e.mu.Lock()
	sensor, exists := e.sensors["files"]
	if exists && sensor.State == SensorDegraded && strings.HasPrefix(sensor.Detail, fileReadDegradedPrefix) {
		sensor.State = SensorHealthy
		sensor.Detail = ""
		e.sensors["files"] = sensor
	}
	e.mu.Unlock()
}

// isPromotedStagedCIPolicy verifies on disk that a deleted
// CIPolicies\Staged\{GUID}.CIP now exists as a regular non-reparse file under
// CIPolicies\Active\{GUID}.CIP. Deletions without an active counterpart stay
// unexempted so real policy tampering remains HIGH/UNEXPECTED.
func isPromotedStagedCIPolicy(path string) bool {
	activePath, ok := activeCIPolicyCounterpart(path)
	if !ok {
		return false
	}
	file, _, err := winapi.OpenRegularFileNoReparse(activePath)
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}

// isKnownTelemetryNoise removes high-volume OS/driver telemetry that is not an
// ingress security signal. Executables/scripts in Temp are deliberately NOT
// suppressed: those remain candidates for remote planting.
func isTemporaryPath(path string) bool {
	lower := strings.ToLower(filepath.Clean(path))
	return strings.Contains(lower, `\appdata\local\temp\`) || strings.Contains(lower, `\windows\temp\`)
}

func isKnownTelemetryNoise(path, fileType string) bool {
	lower := strings.ToLower(filepath.Clean(path))
	if strings.Contains(lower, `\windows\system32\drivers\driverdata\`) {
		return true
	}
	// ProgramData contains GeDefense's own evidence/vault store plus high-churn
	// Windows runtime telemetry stores. Exclude them while ALWAYS keeping
	// StartUp persistence and third-party ProgramData drop directories active.
	if strings.Contains(lower, `\programdata\`) && !strings.Contains(lower, `\start menu\programs\startup`) {
		for _, noisy := range []string{
			`\programdata\vgt\`,
			`\programdata\microsoft\windows defender\`,
			`\programdata\microsoft\windows defender advanced threat protection\`,
			`\programdata\microsoft\search\`,
			`\programdata\microsoft\diagnosis\`,
			`\programdata\microsoft\crypto\`,
			`\programdata\microsoft\network\`,
			`\programdata\microsoft\windows\wer\`,
			`\programdata\microsoft\windows\wfp\`,
			`\programdata\microsoft\windows\caches\`,
			`\programdata\microsoft\windows\apprepository\`,
			`\programdata\microsoft\windows\systemdata\`,
			`\programdata\microsoft\windows\models\`,
			`\programdata\microsoft\windows\clipsvc\`,
			`\programdata\microsoft\usoshared\`,
			`\programdata\microsoft\usoprivate\`,
			`\programdata\package cache\`,
			`\programdata\ssh\`,
			`\programdata\oracle\`,
		} {
			if strings.Contains(lower, noisy) {
				return true
			}
		}
	}
	name := strings.ToLower(filepath.Base(lower))
	if strings.Contains(lower, `\appdata\local\temp\`) || strings.Contains(lower, `\windows\temp\`) {
		if strings.HasPrefix(name, "__psscriptpolicytest_") {
			return true
		}
		if fileType == "OTHER" || fileType == "ARCHIVE" {
			return true
		}
	}
	return false
}

func severityForFile(path string) Severity {
	class := classifyPath(path)
	if isRiskyType(classifyFile(path)) {
		switch class {
		case RiskPersistence, RiskSecurity, RiskSystem:
			return SeverityHigh
		default:
			return SeverityMedium
		}
	}
	if class == RiskPersistence || class == RiskSystem {
		return SeverityMedium
	}
	return SeverityLow
}

// readZoneIdentifier reads the bounded Zone.Identifier ADS through a size-capped
// reader. The stream size is enforced while reading, never after the whole
// stream has already been loaded into the SYSTEM process (DP-FIND-009).
func readZoneIdentifier(path string) string {
	file, err := os.Open(path + ":Zone.Identifier")
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "ZoneId=") {
			value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "ZoneId="))
			if len(value) > 16 {
				value = value[:16]
			}
			return value
		}
	}
	return ""
}

func (e *Engine) defaultWatchRoots() []WatchRoot {
	roots := make([]WatchRoot, 0, 64)
	seen := make(map[string]struct{})
	add := func(path string, class RiskClass, shallow bool) {
		cleaned := filepath.Clean(path)
		if cleaned == "" || !filepath.IsAbs(cleaned) {
			return
		}
		key := strings.ToLower(cleaned)
		if _, exists := seen[key]; exists {
			return
		}
		if _, err := os.Stat(cleaned); err != nil {
			return
		}
		seen[key] = struct{}{}
		roots = append(roots, WatchRoot{Path: cleaned, Class: class, Active: true, Shallow: shallow})
	}
	windowsRoot := os.Getenv("WINDIR")
	if windowsRoot == "" {
		windowsRoot = `C:\Windows`
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	add(filepath.Join(windowsRoot, `System32\Tasks`), RiskPersistence, false)
	add(filepath.Join(windowsRoot, `System32\GroupPolicy`), RiskPersistence, false)
	add(filepath.Join(windowsRoot, `System32\drivers`), RiskSystem, false)
	add(filepath.Join(windowsRoot, `System32\CodeIntegrity`), RiskSystem, false)
	add(filepath.Join(windowsRoot, `Temp`), RiskIngress, false)
	add(filepath.Join(programData, `Microsoft\Windows\Start Menu\Programs\StartUp`), RiskPersistence, false)
	// Watch ProgramData root shallowly (no recursion into Microsoft/ or VGT/)
	// plus up to 12 non-excluded third-party subdirectories recursively. This
	// avoids kernel ReadDirectoryChangesW churn from Defender/Search/VGT while
	// preserving full realtime malware/drop coverage in ProgramData.
	add(programData, RiskIngress, true)
	if pdEntries, err := os.ReadDir(programData); err == nil {
		pdCount := 0
		for _, entry := range pdEntries {
			if pdCount >= 12 || !entry.IsDir() {
				continue
			}
			if isExcludedProgramDataSubdir(entry.Name()) {
				continue
			}
			subPath := filepath.Join(programData, entry.Name())
			if info, lerr := os.Lstat(subPath); lerr != nil || !info.IsDir() || isReparseFileInfo(info) {
				continue
			}
			add(subPath, RiskIngress, false)
			pdCount++
		}
	}
	add(`C:\Users\Public`, RiskIngress, false)
	usersRoot := `C:\Users`
	if systemDrive := os.Getenv("SystemDrive"); systemDrive != "" {
		usersRoot = filepath.Join(systemDrive+`\`, "Users")
	}
	userEntries, err := os.ReadDir(usersRoot)
	if err == nil {
		userCount := 0
		for _, entry := range userEntries {
			if !entry.IsDir() || userCount >= 24 {
				continue
			}
			name := strings.ToLower(entry.Name())
			if name == "public" || name == "default" || name == "default user" || name == "all users" {
				continue
			}
			home := filepath.Join(usersRoot, entry.Name())
			add(filepath.Join(home, `Desktop`), RiskIngress, false)
			add(filepath.Join(home, `Downloads`), RiskIngress, false)
			add(filepath.Join(home, `AppData\Local\Temp`), RiskIngress, false)
			add(filepath.Join(home, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`), RiskPersistence, false)
			userCount++
		}
	}
	if len(roots) > 64 {
		roots = roots[:64]
	}
	sort.Slice(roots, func(left, right int) bool {
		return strings.ToLower(roots[left].Path) < strings.ToLower(roots[right].Path)
	})
	return roots
}

func (e *Engine) runFileSensors(ctx context.Context) {
	roots := e.defaultWatchRoots()
	e.setWatchRoots(roots)
	if len(roots) == 0 {
		e.markSensor("files", SensorUnavailable, "Keine überwachbaren Dateisystemgrenzen vorhanden.")
		return
	}
	sensor := newFileSensor(e)
	for index := range roots {
		root := roots[index]
		if !root.Active {
			continue
		}
		e.sensorWG.Add(1)
		go func(root WatchRoot) {
			defer e.sensorWG.Done()
			e.watchRoot(ctx, root, sensor)
		}(root)
	}
	e.markSensor("files", SensorHealthy, "")
	e.sensorEvent("files")
}

func (e *Engine) watchRoot(ctx context.Context, root WatchRoot, sensor *fileSensor) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		var watcher *winapi.DirectoryWatcher
		var err error
		if root.Shallow {
			watcher, err = winapi.OpenDirectoryWatcherShallow(root.Path)
		} else {
			watcher, err = winapi.OpenDirectoryWatcher(root.Path)
		}
		if err != nil {
			e.markSensor("files", SensorDegraded, "Watch-Root nicht überwachbar: "+root.Path)
			e.setRootError(root.Path, err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		e.setRootActive(root.Path, true, "")
		backoff = time.Second
		for {
			changes, err := watcher.Read(ctx)
			if err != nil {
				_ = watcher.Close()
				if ctx.Err() != nil {
					return
				}
				overflow := errors.Is(err, winapi.ErrDirectoryOverflow) || isWatcherBoundaryError(err)
				if overflow {
					// A record/buffer boundary is a telemetry-loss condition, not a
					// reason to sit in exponential backoff. Surface a security event
					// and restart immediately so the blind window stays minimal.
					e.setWatcherOverflows(1)
					e.markSensor("files", SensorDegraded, "Kernel-Puffer für Dateiereignisse übergelaufen; Beobachtungsfenster neu aufgebaut.")
					e.reportWatcherLoss("WATCHER_OVERFLOW", root.Path, "Kernel-Puffer oder Record-Grenze überschritten; Ereignisse im Fenster gingen verloren.")
					e.setRootActive(root.Path, false, err.Error())
					select {
					case <-ctx.Done():
						return
					case <-time.After(100 * time.Millisecond):
					}
					break
				}
				e.markSensor("files", SensorDegraded, "Datei-Watch-Root wurde neu gestartet: "+root.Path)
				e.reportWatcherLoss("WATCHER_RESTART", root.Path, "Watcher musste nach Lesefehler neu gestartet werden: "+err.Error())
				e.setRootActive(root.Path, false, err.Error())
				break
			}
			for _, change := range changes {
				if root.Shallow && (change.Action == 1 || change.Action == 5) {
					e.maybeAttachProgramDataSubdir(ctx, change.Path, sensor)
				}
				if isKnownTelemetryNoise(change.Path, classifyFile(change.Path)) {
					continue
				}
				sensor.schedule(change.Path, change.Action)
			}
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// isWatcherBoundaryError recognizes the bounded-record watchdog error from the
// watcher parser. That condition is a batch/overflow symptom (events were
// parsed but dropped at the API boundary), so it is handled like a kernel
// overflow instead of producing an exponential restart gap.
func isWatcherBoundaryError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "event boundary exceeded")
}

func (e *Engine) setRootActive(path string, active bool, detail string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for index := range e.watchRoots {
		if strings.EqualFold(e.watchRoots[index].Path, path) {
			e.watchRoots[index].Active = active
			e.watchRoots[index].Error = detail
			return
		}
	}
}

func (e *Engine) setRootError(path, detail string) {
	e.setRootActive(path, false, detail)
}

func isExcludedProgramDataSubdir(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "microsoft", "vgt", "package cache", "packages", "softwaredistribution", "ssh", "oracle",
		"usoshared", "usoprivate", "windowsholographicdevices",
		"application data", "desktop", "documents", "start menu", "templates",
		"intel", "amd", "nvidia", "nvidia corporation", "chocolatey", "sysmon",
		"regid.1991-06.com.microsoft":
		return true
	default:
		return false
	}
}

func (e *Engine) maybeAttachProgramDataSubdir(ctx context.Context, candidatePath string, sensor *fileSensor) {
	cleaned := filepath.Clean(strings.TrimSpace(candidatePath))
	if cleaned == "" || isExcludedProgramDataSubdir(filepath.Base(cleaned)) {
		return
	}
	info, err := os.Lstat(cleaned)
	if err != nil || !info.IsDir() || isReparseFileInfo(info) {
		return
	}
	e.mu.Lock()
	if len(e.watchRoots) >= 64 {
		e.mu.Unlock()
		return
	}
	for _, existing := range e.watchRoots {
		if strings.EqualFold(existing.Path, cleaned) {
			e.mu.Unlock()
			return
		}
	}
	newRoot := WatchRoot{Path: cleaned, Class: RiskIngress, Active: true}
	e.watchRoots = append(e.watchRoots, newRoot)
	e.mu.Unlock()
	e.sensorWG.Add(1)
	go func() {
		defer e.sensorWG.Done()
		e.watchRoot(ctx, newRoot, sensor)
	}()
}
