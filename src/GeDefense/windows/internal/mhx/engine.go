// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/kinetic"
	"github.com/visiongaiatechnology/gedefense/windows/internal/threatintel"
	"github.com/visiongaiatechnology/gedefense/windows/internal/traffic"
)

const (
	maximumAnalyses        = 500
	maximumNetworkFindings = 500
	maximumAttackStories   = 500
	maximumRecentProcesses = 2048
)

type recentProcess struct {
	event    ProcessEvent
	analysis Analysis
	expires  time.Time
}

type Engine struct {
	root                       string
	ledger                     *evidence.Ledger
	feeds                      *threatintel.Manager
	protection                 protectionController
	evaluator                  Evaluator
	mu                         sync.RWMutex
	analyses                   []Analysis
	networkFindings            []NetworkFinding
	attackStories              []AttackStory
	recentProcesses            map[uint32]recentProcess
	mode                       string
	realtime                   bool
	telemetry                  string
	lastTelemetryUTC           time.Time
	lastFault                  string
	networkRealtime            bool
	networkLastUTC             time.Time
	networkLastFault           string
	wfpRealtime                bool
	wfpLastUTC                 time.Time
	wfpLastFault               string
	evaluated                  atomic.Uint64
	blocked                    atomic.Uint64
	knownBenign                atomic.Uint64
	networkObserved            atomic.Uint64
	wfpBlockedObserved         atomic.Uint64
	networkThreatHits          atomic.Uint64
	networkUncorrelated        atomic.Uint64
	kineticMonitor             *kinetic.Monitor
	kineticBlocker             *kineticInboundBlocker
	trafficMonitor             *traffic.Sampler
	kineticArmed               bool
	kineticIncidents           []KineticIncident
	kineticThreatCorrelations  atomic.Uint64
	kineticBlockedCorrelations atomic.Uint64
	kernelEnforcement          atomic.Bool
	policyOnce                 sync.Once
	policyGate                 chan struct{}
	protectionHealth           string
	protectionVerifiedUTC      time.Time
	// protectionReceiptUTCMode/UTC plus defenderConfigEventUTC drive the native
	// reconciliation: the signed transaction runs only when the native read-back
	// cannot prove the complete desired state.
	protectionReceiptMode    string
	protectionReceiptUTC     time.Time
	defenderConfigEventUTC   time.Time
	threatEnforcement        ThreatEnforcementStatus
	threatEnforceMu          sync.Mutex
	kineticRuntime           kineticRuntimeState
	intelligenceWake         chan struct{}
	policyWake               chan struct{}
	policySettings           atomic.Pointer[PolicySettings]
	policySettingsSource     string
	policySettingsWarning    string
	policySettingsUpdatedUTC time.Time
	policySettingsPersisted  bool
	notifications            []Notification
	defenderMu               sync.Mutex
	defenderCache            DefenderTelemetry
	defenderCacheAt          time.Time
	defenderProbe            defenderProbeFunc
	terminate                func(ProcessEvent) error
	sentinelStore            *SentinelStore
	amsiOffset               uintptr
	sentinelLogMu            sync.Mutex
	sentinelLogAt            map[string]time.Time
	threatHits               map[uint32]time.Time
	defenderHits             map[uint32]time.Time
	titanHits                map[uint32]time.Time
	symbiosis                DefenderSymbiosisStatus
	lastTamperHealUTC        time.Time
	defenderOracle           defenderOracleFunc
	containments             []ContainmentRecord
	containmentExec          containmentExecutor
	styx                     *StyxBeaconEngine
	styxCollector            *StyxCollector
	styxIncidents            []StyxIncident
	styxEnforceMu            sync.Mutex
	styxWFP                  styxEnforcer
	styxDesiredMode          string
	styxWhitelist            []string
	dnsTunnel                *DNSTunnelDetector
}

func NewEngine(root, protectionScript, firewallScript, allowScript, denyScript, appControlScript, operationRoot string, ledger *evidence.Ledger) (*Engine, error) {
	if ledger == nil || !filepath.IsAbs(root) {
		return nil, errors.New("invalid MHX engine configuration")
	}
	intelRoot := filepath.Join(root, "intelligence")
	if err := threatintel.EnsureHostFeedAuthority(intelRoot); err != nil {
		return nil, fmt.Errorf("threat intelligence authority provisioning: %w", err)
	}
	feeds, err := threatintel.NewManager(intelRoot)
	if err != nil {
		return nil, err
	}
	protection, err := newProtectionManager(protectionScript, firewallScript, allowScript, denyScript, appControlScript, operationRoot)
	if err != nil {
		return nil, err
	}
	sentinelStore, sentinelErr := OpenSentinelStore(root)
	if sentinelErr != nil {
		// Never disable Killerdom/Paranoia/Ghost Mode silently (fail-open).
		// The API will report Sentinel as unavailable and the evidence ledger
		// keeps a high-visibility record for the operator/forensics.
		_ = ledger.Append("sentinel.unavailable", "Sentinel store could not be opened; Killerdom, Paranoia, strict lineage, AMSI shield and Ghost Mode are DISABLED until repaired", sentinelErr.Error())
	}
	amsiOffset := getAmsiScanBufferOffset()
	engine := &Engine{root: root, ledger: ledger, feeds: feeds, protection: protection, evaluator: Evaluator{}, kineticMonitor: kinetic.NewMonitor(), kineticBlocker: newKineticInboundBlocker(newKineticWFPSyncer()), trafficMonitor: traffic.NewSampler(), analyses: make([]Analysis, 0, maximumAnalyses), networkFindings: make([]NetworkFinding, 0, maximumNetworkFindings), attackStories: make([]AttackStory, 0, maximumAttackStories), recentProcesses: make(map[uint32]recentProcess, 256), mode: "guarded", telemetry: "STARTING", protectionHealth: "STARTING", threatEnforcement: ThreatEnforcementStatus{State: "UNVERIFIED"}, intelligenceWake: make(chan struct{}, 1), policyWake: make(chan struct{}, 1), sentinelStore: sentinelStore, amsiOffset: amsiOffset, dnsTunnel: NewDNSTunnelDetector()}
	_ = engine.loadMode()
	engine.loadKineticState()
	engine.loadPolicySettings()
	engine.startStyxRuntime()
	return engine, nil
}

func (e *Engine) Run(stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	// Boot reconciliation: Ghost Mode must re-prove its OS effects after every
	// restart instead of trusting a persisted flag.
	if e.sentinelStore != nil {
		if err := e.sentinelStore.ReconcileGhostMode(); err != nil {
			_ = e.ledger.Append("sentinel.ghostmode", "reconcile-failed", err.Error())
		}
	}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		e.closeStyxWFP()
		if e.kineticBlocker != nil {
			_ = e.kineticBlocker.Close()
		}
	}()
	go func() { <-stop; cancel() }()
	launch := func(run func()) { workers.Add(1); go func() { defer workers.Done(); run() }() }
	launch(func() { e.intelligenceLoop(stop) })
	launch(func() { e.allowVerificationLoop(stop) })
	launch(func() { e.policyReconciliationLoop(stop) })
	launch(func() { e.initializeAppControlStatus(ctx) })
	events := make(chan ProcessEvent, 64)
	health := make(chan time.Time, 8)
	defenderEvents := make(chan defenderEvent, 32)
	scriptBlockEvents := make(chan scriptBlockEvent, 64)
	networkEvents := make(chan networkEvent, 128)
	networkHealth := make(chan time.Time, 8)
	wfpEvents := make(chan wfpBlockEvent, 128)
	wfpHealth := make(chan time.Time, 8)
	faults := make(chan error, 8)
	networkFaults := make(chan error, 8)
	wfpFaults := make(chan error, 8)
	healthTicker := time.NewTicker(5 * time.Second)
	defer healthTicker.Stop()
	launch(func() { (processWatcher{}).Run(ctx, events, health, faults) })
	launch(func() { (defenderWatcher{}).Run(ctx, defenderEvents, faults) })
	launch(func() { (scriptBlockWatcher{}).Run(ctx, scriptBlockEvents, faults) })
	launch(func() { (networkWatcher{}).Run(ctx, networkEvents, networkHealth, networkFaults) })
	launch(func() { (wfpBlockWatcher{}).Run(ctx, wfpEvents, wfpHealth, wfpFaults) })
	launch(func() { e.styxLoop(ctx) })
	launch(func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				data, err := traffic.ReadInterfaces()
				e.trafficMonitor.Record(data, now.UTC(), err)
			}
		}
	})
	_ = e.ledger.Append("mhx.realtime", "process-telemetry", "started")
	for {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			e.realtime = false
			e.telemetry = "STOPPED"
			e.mu.Unlock()
			return
		case err := <-faults:
			e.mu.Lock()
			e.lastFault = err.Error()
			e.telemetry = "DEGRADED"
			e.mu.Unlock()
			_ = e.ledger.Append("mhx.realtime", "telemetry", "degraded")
		case timestamp := <-health:
			e.mu.Lock()
			e.lastTelemetryUTC = timestamp
			e.realtime = true
			e.telemetry = "SECURITY_4688_PROCESS_CREATION"
			e.mu.Unlock()
		case <-healthTicker.C:
			e.mu.Lock()
			if e.lastTelemetryUTC.IsZero() || time.Since(e.lastTelemetryUTC) > 45*time.Second {
				e.realtime = false
				e.telemetry = "DEGRADED"
			}
			if e.networkLastUTC.IsZero() || time.Since(e.networkLastUTC) > 8*time.Second {
				e.networkRealtime = false
			}
			if e.wfpLastUTC.IsZero() || time.Since(e.wfpLastUTC) > 8*time.Second {
				e.wfpRealtime = false
			}
			e.mu.Unlock()
			// Kinetic never trusts a persisted armed flag. This loop is the only
			// promotion path for a persisted arming intent and the only automatic
			// disarm path for sustained verification loss or an elapsed window.
			e.reconcileKinetic(time.Now().UTC())
		case event := <-events:
			e.evaluate(event)
		case event := <-defenderEvents:
			e.evaluateDefender(event)
		case event := <-scriptBlockEvents:
			e.evaluateScriptBlock(event)
		case event := <-networkEvents:
			e.evaluateNetwork(event)
		case event := <-wfpEvents:
			e.wfpBlockedObserved.Add(1)
			e.evaluateWFPBlock(event)
		case timestamp := <-networkHealth:
			e.mu.Lock()
			e.networkRealtime = true
			e.networkLastUTC = timestamp
			e.networkLastFault = ""
			e.mu.Unlock()
		case err := <-networkFaults:
			e.mu.Lock()
			e.networkRealtime = false
			e.networkLastFault = err.Error()
			e.mu.Unlock()
			_ = e.ledger.Append("mhx.network", "native-tcp-telemetry", "degraded")
		case timestamp := <-wfpHealth:
			e.mu.Lock()
			e.wfpRealtime = true
			e.wfpLastUTC = timestamp
			e.wfpLastFault = ""
			e.mu.Unlock()
		case err := <-wfpFaults:
			e.mu.Lock()
			e.wfpRealtime = false
			e.wfpLastFault = err.Error()
			e.mu.Unlock()
			_ = e.ledger.Append("mhx.network", "wfp-5157-telemetry", "degraded")
		}
	}
}

func (e *Engine) initializeAppControlStatus(ctx context.Context) {
	probe, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := e.acquirePolicy(probe); err != nil {
		_ = e.ledger.Append("mhx.appcontrol", "status", "unavailable")
		return
	}
	defer e.releasePolicy()
	result, err := e.nativeAppControlStatus(probe)
	if err != nil {
		_ = e.ledger.Append("mhx.appcontrol", "status", "unavailable")
		return
	}
	e.kernelEnforcement.Store(result.KernelEnforcement)
}

func (e *Engine) evaluateDefender(event defenderEvent) {
	timestamp, _ := time.Parse(time.RFC3339Nano, event.TimestampUTC)
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	severity, disposition, classification := SeverityMedium, DispositionAudit, "DEFENDER CONFIGURATION"
	detection := "Microsoft Defender security configuration changed"
	switch event.EventID {
	case 1116:
		severity, disposition, classification, detection = SeverityCritical, DispositionBlock, "DEFENDER DETECTION", "Microsoft Defender detected malware or unwanted software"
	case 1117:
		severity, disposition, classification, detection = SeverityInformational, DispositionAllow, "DEFENDER REMEDIATION", "Microsoft Defender completed a protection action"
	case 1118, 1119:
		severity, disposition, classification, detection = SeverityCritical, DispositionBlock, "DEFENDER REMEDIATION FAILED", "Microsoft Defender remediation failed; GeDefense containment escalated"
	case 1121:
		severity, disposition, classification, detection = SeverityCritical, DispositionBlock, "DEFENDER ASR BLOCK", "Microsoft Defender Attack Surface Reduction blocked execution"
	case 1122:
		severity, disposition, classification, detection = SeverityMedium, DispositionAudit, "DEFENDER ASR AUDIT", "Microsoft Defender Attack Surface Reduction audited execution"
	case 1123:
		severity, disposition, classification, detection = SeverityCritical, DispositionBlock, "DEFENDER CFA RANSOMWARE BLOCK", "Microsoft Defender Controlled Folder Access blocked protected-folder write"
	case 1124:
		severity, disposition, classification, detection = SeverityMedium, DispositionAudit, "DEFENDER CFA AUDIT", "Microsoft Defender Controlled Folder Access audited write"
	case 1125:
		severity, disposition, classification, detection = SeverityHigh, DispositionBlock, "DEFENDER NETWORK PROTECTION BLOCK", "Microsoft Defender Network Protection blocked malicious connection"
	case 1126:
		severity, disposition, classification, detection = SeverityMedium, DispositionAudit, "DEFENDER NETWORK PROTECTION AUDIT", "Microsoft Defender Network Protection audited connection"
	case 5001, 5010, 5012:
		severity, disposition, classification, detection = SeverityCritical, DispositionBlock, "DEFENDER PROTECTION DISABLED", "Microsoft Defender protection control was disabled"
	case 5004:
		severity, disposition, classification, detection = SeverityInformational, DispositionAllow, "DEFENDER PROTECTION ENABLED", "Microsoft Defender protection control enabled"
	case 5013:
		severity, disposition, classification, detection = SeverityHigh, DispositionAllow, "DEFENDER TAMPER BLOCKED", "Microsoft Defender Tamper Protection blocked an unauthorized change"
	}
	analysis := Analysis{ID: analysisID(ProcessEvent{ImagePath: "Microsoft Defender", CommandLine: event.Message}, timestamp), TimestampUTC: timestamp, InitialSeverity: severity, EffectiveSeverity: severity, Disposition: disposition, Detection: detection, Classification: classification, Identified: "Microsoft Defender Antivirus", Purpose: "AMSI, ASR, CFA and platform protection symbiosis", ConfidenceBasis: 10000, Image: "MsMpEng.exe", Signals: []string{fmt.Sprintf("defender.event.%d", event.EventID)}}
	e.evaluated.Add(1)
	e.mu.Lock()
	e.analyses = append(e.analyses, analysis)
	if len(e.analyses) > maximumAnalyses {
		e.analyses = append([]Analysis(nil), e.analyses[len(e.analyses)-maximumAnalyses:]...)
	}
	e.mu.Unlock()
	_ = e.ledger.Append("defender.event", detection, fmt.Sprintf("event-%d", event.EventID))
	e.applyDefenderSymbiosis(event, severity, detection, timestamp)
	if disposition == DispositionBlock {
		e.notifyEvent(notificationKindDefender, severity, detection, fmt.Sprintf("Defender event %d", event.EventID))
	}
}

func (e *Engine) evaluateScriptBlock(ev scriptBlockEvent) {
	if isTrackedChild(ev.PID) || (ev.ScriptPath != "" && isGeDefenseBinary(ev.ScriptPath)) {
		return
	}
	var activeSigs map[string]bool
	killerdomEnabled := true
	if e.sentinelStore != nil {
		cfg := e.sentinelStore.Config()
		killerdomEnabled = cfg.KillerdomEnabled
		activeSigs = cfg.ActiveSignatures
	}
	sigMatched, sigID, sigName := false, "", ""
	if killerdomEnabled {
		sigMatched, sigID, sigName = EvaluateKillerdomCLI(ev.ScriptText, activeSigs)
	}
	evRes := e.evaluator.Analyze(ProcessEvent{
		TimestampUTC: ev.TimestampUTC,
		PID:          ev.PID,
		Image:        "powershell.exe",
		CommandLine:  ev.ScriptText,
	})
	if !sigMatched && evRes.Disposition != DispositionBlock {
		return
	}
	e.evaluated.Add(1)
	signals := append([]string{"powershell.scriptblock.4104"}, evRes.Signals...)
	detection := evRes.Detection
	classification := evRes.Classification
	severity := evRes.EffectiveSeverity
	if sigMatched {
		signals = appendUnique(signals, "killerdom."+strings.ToLower(sigID))
		detection = fmt.Sprintf("KILLERDOM SCRIPTBLOCK [%s]: %s (sha256=%s)", sigID, sigName, ev.TextSHA256[:16])
		classification = "Killerdom ScriptBlock Strike"
		if severityRank(severity) < severityRank(SeverityHigh) {
			severity = SeverityHigh
		}
	}
	analysis := Analysis{
		ID:                ev.TextSHA256[:32],
		TimestampUTC:      ev.TimestampUTC,
		InitialSeverity:   severity,
		EffectiveSeverity: severity,
		Disposition:       DispositionBlock,
		Detection:         detection,
		Classification:    classification,
		ConfidenceBasis:   max(evRes.ConfidenceBasis, 9000),
		PID:               ev.PID,
		Image:             "powershell.exe",
		Signals:           signals,
		SignalCategories:  signalCategories(signals),
		ResponseAuthority: sigMatched || evRes.ResponseAuthority,
	}
	mode := e.Mode()
	settings := e.currentPolicySettings()
	shouldKill := analysis.ResponseAuthority && mode != "monitor" && responsePolicyAllows(settings, severity)
	resultTag := "detected"
	if shouldKill {
		if err := terminateScriptBlockHost(ev); err == nil {
			e.blocked.Add(1)
			resultTag = "terminated"
		} else {
			resultTag = "process-exited-or-denied"
		}
	}
	storyResp := "SCRIPTBLOCK_BLOCKED"
	if resultTag == "terminated" {
		storyResp = "SCRIPTBLOCK_TERMINATED"
	}
	story := AttackStory{
		ID:                fmt.Sprintf("sb-%d-%s", ev.RecordID, ev.TextSHA256[:12]),
		StartedUTC:        ev.TimestampUTC,
		UpdatedUTC:        ev.TimestampUTC,
		PID:               ev.PID,
		Image:             "powershell.exe",
		ProcessAnalysisID: analysis.ID,
		Severity:          severity,
		Signals:           append([]string(nil), signals...),
		Response:          storyResp,
	}
	e.mu.Lock()
	e.analyses = append(e.analyses, analysis)
	if len(e.analyses) > maximumAnalyses {
		copy(e.analyses, e.analyses[len(e.analyses)-maximumAnalyses:])
		e.analyses = e.analyses[:maximumAnalyses]
	}
	e.attackStories = append(e.attackStories, story)
	if len(e.attackStories) > maximumAttackStories {
		copy(e.attackStories, e.attackStories[len(e.attackStories)-maximumAttackStories:])
		e.attackStories = e.attackStories[:maximumAttackStories]
	}
	e.mu.Unlock()
	_ = e.ledger.Append("killerdom.scriptblock", fmt.Sprintf("pid=%d; rec=%d; sha256=%s; sig=%s", ev.PID, ev.RecordID, ev.TextSHA256[:16], sigID), resultTag)
	e.notifyEvent(notificationKindBlock, severity, classification, detection)
}

// EvaluateAMSIContent evaluates a decoded AMSI snippet synchronously using
// Killerdom CLI signatures (honoring SentinelStore config) and the MHX
// evaluator, enforcing self-protection exemptions.
func (e *Engine) EvaluateAMSIContent(event ProcessEvent) (Analysis, bool) {
	if isGeDefenseSelfOrChild(event) {
		return Analysis{}, false
	}
	var activeSigs map[string]bool
	killerdomEnabled := true
	if e != nil && e.sentinelStore != nil {
		cfg := e.sentinelStore.Config()
		killerdomEnabled = cfg.KillerdomEnabled
		activeSigs = cfg.ActiveSignatures
	}
	sigMatched, sigID, sigName := false, "", ""
	if killerdomEnabled {
		sigMatched, sigID, sigName = EvaluateKillerdomCLI(event.CommandLine, activeSigs)
	}
	var eval Evaluator
	if e != nil {
		eval = e.evaluator
	}
	evRes := eval.Analyze(event)
	if !sigMatched && (evRes.Disposition != DispositionBlock || !evRes.ResponseAuthority) {
		return Analysis{}, false
	}
	signals := append([]string{"amsi.provider.content"}, evRes.Signals...)
	classification := evRes.Classification
	detection := evRes.Detection
	severity := evRes.EffectiveSeverity
	confidence := evRes.ConfidenceBasis
	if sigMatched {
		signals = appendUnique(signals, "killerdom."+strings.ToLower(sigID))
		classification = "Killerdom AMSI Block"
		detection = fmt.Sprintf("KILLERDOM AMSI [%s]: %s", sigID, sigName)
		if severityRank(severity) < severityRank(SeverityHigh) {
			severity = SeverityHigh
		}
		if confidence < 9500 {
			confidence = 9500
		}
	}
	evRes.EffectiveSeverity = severity
	evRes.InitialSeverity = severity
	evRes.Disposition = DispositionBlock
	evRes.Detection = detection
	evRes.Classification = classification
	evRes.ConfidenceBasis = confidence
	evRes.Signals = signals
	evRes.SignalCategories = signalCategories(signals)
	evRes.ResponseAuthority = true
	return evRes, true
}

// RecordAMSIBlockCounter synchronously increments MHX evaluated/blocked
// counters on the hot AMSI block path (two atomic adds, no locks or I/O) so
// fast process exits never outrun the asynchronous observer goroutine.
func (e *Engine) RecordAMSIBlockCounter() {
	if e == nil {
		return
	}
	e.evaluated.Add(1)
	e.blocked.Add(1)
}

// RecordAMSIBlock records a synchronous AMSI provider block in MHX counters,
// bounded analyses history, and operator notifications.
func (e *Engine) RecordAMSIBlock(pid uint32, reason, contentSHA256 string, signals, categories []string, confidenceBasis int) {
	e.recordAMSIBlock(pid, reason, contentSHA256, signals, categories, confidenceBasis, true)
}

// RecordAMSIBlockDetails records AMSI block analysis, attack story, and
// optional containment when evaluated/blocked counters were already incremented
// synchronously via RecordAMSIBlockCounter.
func (e *Engine) RecordAMSIBlockDetails(pid uint32, reason, contentSHA256 string, signals, categories []string, confidenceBasis int) {
	e.recordAMSIBlock(pid, reason, contentSHA256, signals, categories, confidenceBasis, false)
}

func (e *Engine) recordAMSIBlock(pid uint32, reason, contentSHA256 string, signals, categories []string, confidenceBasis int, countCounters bool) {
	if e == nil {
		return
	}
	now := time.Now().UTC()
	id := contentSHA256
	if len(id) > 32 {
		id = id[:32]
	}
	if id == "" {
		id = fmt.Sprintf("amsi-%d-%d", pid, now.UnixNano())
	}
	sigCopy := append([]string(nil), signals...)
	catCopy := append([]string(nil), categories...)
	if len(catCopy) == 0 && len(sigCopy) > 0 {
		catCopy = signalCategories(sigCopy)
	}
	analysis := Analysis{
		ID:                id,
		TimestampUTC:      now,
		InitialSeverity:   SeverityHigh,
		EffectiveSeverity: SeverityHigh,
		Disposition:       DispositionBlock,
		Detection:         fmt.Sprintf("AMSI PROVIDER BLOCK: %s (sha256=%s)", reason, id),
		Classification:    reason,
		ConfidenceBasis:   max(confidenceBasis, 9000),
		PID:               pid,
		Image:             "powershell.exe",
		Signals:           sigCopy,
		SignalCategories:  catCopy,
		ResponseAuthority: true,
	}
	if countCounters {
		e.evaluated.Add(1)
		e.blocked.Add(1)
	}
	storyResp := "AMSI_BLOCKED"
	mode := e.Mode()
	settings := e.currentPolicySettings()
	if pid > 4 && mode != "monitor" && responsePolicyAllows(settings, SeverityHigh) && isCriticalAMSIBlock(reason, catCopy) {
		if err := terminateAMSIHost(pid, now); err == nil {
			storyResp = "AMSI_BLOCKED_AND_TERMINATED"
			_ = e.ledger.Append("amsi.contain", fmt.Sprintf("pid=%d; reason=%s; sha256=%s", pid, reason, id), "terminated")
		}
	}
	story := AttackStory{
		ID:                "amsi-" + id,
		StartedUTC:        now,
		UpdatedUTC:        now,
		PID:               pid,
		Image:             "powershell.exe",
		ProcessAnalysisID: analysis.ID,
		Severity:          SeverityHigh,
		Signals:           append([]string{"amsi.provider.block"}, sigCopy...),
		Response:          storyResp,
	}
	e.mu.Lock()
	e.analyses = append(e.analyses, analysis)
	if len(e.analyses) > maximumAnalyses {
		copy(e.analyses, e.analyses[len(e.analyses)-maximumAnalyses:])
		e.analyses = e.analyses[:maximumAnalyses]
	}
	e.attackStories = append(e.attackStories, story)
	if len(e.attackStories) > maximumAttackStories {
		copy(e.attackStories, e.attackStories[len(e.attackStories)-maximumAttackStories:])
		e.attackStories = e.attackStories[:maximumAttackStories]
	}
	e.mu.Unlock()
	e.notifyEvent(notificationKindBlock, SeverityHigh, reason, analysis.Detection)
}

func isCriticalAMSIBlock(reason string, categories []string) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(reason)), "mhx:") {
		return true
	}
	for _, cat := range categories {
		switch strings.ToLower(strings.TrimSpace(cat)) {
		case "amsi_tamper", "memory", "credential":
			return true
		}
	}
	return false
}

func (e *Engine) evaluate(event ProcessEvent) {
	// --- VGT 5.3.0 SELF-PROTECTION / SOVEREIGN EXEMPTION ---
	// GeDefense core services, management UI, installers, and any child processes
	// spawned directly or indirectly by GeDefense (e.g. self-healing routines,
	// posture audits, hardening scripts, rollback engines) must NEVER be struck
	// down by Paranoia, Lineage, AMSI, Killerdom signature checks, or auto-terminators.
	if isGeDefenseSelfOrChild(event) {
		return
	}

	// --- VGT 5.3.0 SENTINEL & KILLERDOM EVALUATION PIPELINE ---
	if e.sentinelStore != nil {
		cfg := e.sentinelStore.Config()
		isAllowed, appName, systemApp, allowReason := e.sentinelStore.IsAppAllowedEvent(event)

		// 0. System-app integrity: a curated Windows binary whose live PE
		// provenance contradicts its canonical path is a masquerade, not an app.
		if systemApp && !isAllowed {
			detection := fmt.Sprintf("SYSTEM APP INTEGRITY: %s (%s)", event.Image, allowReason)
			e.strikeAndRecord(event, "sentinel.system_integrity", detection, "System-App Manipulation", SeverityCritical)
			return
		}

		// 1. Paranoia Mode Check: Default Deny for non-whitelisted processes
		if cfg.ParanoiaMode && !isAllowed {
			detection := fmt.Sprintf("PARANOIA STRIKE: %s nicht in Whitelist autorisiert", event.Image)
			e.strikeAndRecord(event, "sentinel.paranoia", detection, "Paranoia Default-Deny", SeverityCritical)
			return
		}

		// 2. Strict Lineage Check
		if cfg.StrictLineageEnforced {
			if breach, reason := CheckLineageBreachEvent(event); breach {
				e.strikeAndRecord(event, "killerdom.lineage", reason, "Killerdom Lineage Breach", SeverityCritical)
				return
			}
		}

		// 3. Real-time AMSI Memory Inspection
		amsiPatched := false
		if cfg.AmsiShieldEnforced && IsTargetLotL(event.Image) {
			patched, err := isAmsiPatched(event, e.amsiOffset)
			if err != nil {
				e.logSentinelThrottled("killerdom.amsi", fmt.Sprintf("AMSI scan failed for %s", event.Image), "scan-error: "+err.Error())
			} else if patched {
				amsiPatched = true
				detection := fmt.Sprintf("KILLERDOM AMSI SHIELD: %s (PID %d) hat manipulierten AMSI-Speicher", event.Image, event.PID)
				e.strikeAndRecord(event, "killerdom.amsi", detection, "Killerdom Memory Evasion", SeverityCritical)
				return
			}
		}

		// 3b. Track-A Deep Memory Integrity Inspection (QueryWorkingSetEx CoW, ETW stub tamper, unbacked threads)
		if cfg.AmsiShieldEnforced && !systemApp && !isAllowed && event.PID > 4 && !event.CreationUTC.IsZero() && IsTargetLotL(event.Image) {
			if memRep, mErr := InspectProcessMemoryIntegrity(event.PID, event.CreationUTC.UnixNano(), event.ImagePath); mErr == nil {
				if memRep.ETWTamperDetected || (memRep.NtdllUnsharedPages >= 2 && memRep.UnbackedThreadCount > 0) {
					detection := fmt.Sprintf("MEMORY TAMPER [%s PID %d]: %s", event.Image, event.PID, strings.Join(memRep.Signals, ", "))
					e.strikeAndRecord(event, "killerdom.memory_tamper", detection, "Memory Evasion / Unhooking", SeverityCritical)
					return
				}
			}
		}

		// 4. Killerdom CLI Signature Check
		sigMatched, sigID, sigName := false, "", ""
		if cfg.KillerdomEnabled {
			sigMatched, sigID, sigName = EvaluateKillerdomCLI(event.CommandLine, cfg.ActiveSignatures)
			if sigMatched && !isAllowed {
				detection := fmt.Sprintf("KILLERDOM STRIKE [%s]: %s -> %s", sigID, sigName, event.Image)
				e.strikeAndRecord(event, "killerdom.strike", detection, "Killerdom Strike", SeverityCritical)
				return
			}
		}

		// 5. Fair Behavioral Scoring for Whitelisted / Observed processes with
		// cross-engine Titan and Microsoft Defender Symbiosis signals.
		if isAllowed {
			threatHit := e.pidHasRecentThreatHit(event.PID)
			titanHit := e.pidHasRecentTitanHit(event.PID)
			defenderHit := e.pidHasRecentDefenderHit(event.PID)
			scoreRes := CalculateFairScoreWithSymbiosis(event, isAllowed, appName, sigMatched, sigID, amsiPatched, false, threatHit, titanHit, defenderHit)
			if scoreRes.StrikeEvent {
				detection := fmt.Sprintf("FAIR SCORE ESCALATION [%d/100]: %s überschritt Sicherheitsgrenze", scoreRes.Score, appName)
				e.strikeAndRecord(event, "sentinel.score_escalation", detection, "Sentinel Score Escalation", SeverityCritical)
				return
			} else if scoreRes.Level == "WARNING" {
				detection := fmt.Sprintf("FAIR SCORE WARNUNG [%d/100]: %s (%s)", scoreRes.Score, appName, strings.Join(scoreRes.Factors, ", "))
				_ = e.ledger.Append("sentinel.score_warning", detection, "recorded")
				e.notifyEvent(notificationKindBlock, SeverityMedium, "Sentinel Whitelist Warnung", detection)
			}
		}
	}

	result := e.evaluator.Analyze(event)
	e.evaluated.Add(1)
	mode := e.Mode()
	settings := e.currentPolicySettings()
	if result.Classification == "KNOWN BENIGN" {
		e.knownBenign.Add(1)
	}
	if result.ResponseAuthority && mode != "monitor" && responsePolicyAllows(settings, result.EffectiveSeverity) {
		if err := e.terminateObserved(event); err == nil {
			e.blocked.Add(1)
			_ = e.ledger.Append("mhx.block", result.Detection, "terminated")
		} else {
			_ = e.ledger.Append("mhx.block", result.Detection, "process-exited-or-denied")
		}
	}
	e.mu.Lock()
	e.purgeRecentProcessesLocked(time.Now().UTC())
	if len(e.recentProcesses) < maximumRecentProcesses {
		e.recentProcesses[event.PID] = recentProcess{event: event, analysis: result, expires: time.Now().UTC().Add(5 * time.Minute)}
	}
	e.analyses = append(e.analyses, result)
	if len(e.analyses) > maximumAnalyses {
		copy(e.analyses, e.analyses[len(e.analyses)-maximumAnalyses:])
		e.analyses = e.analyses[:maximumAnalyses]
	}
	if hasSignal(result.Signals, credentialACLTamperSignal) {
		story := AttackStory{
			ID:                "cred-acl-" + result.ID,
			StartedUTC:        result.TimestampUTC,
			UpdatedUTC:        result.TimestampUTC,
			PID:               event.PID,
			Image:             event.Image,
			ProcessAnalysisID: result.ID,
			Severity:          SeverityMedium,
			Signals:           append([]string(nil), result.Signals...),
			Response:          "CREDENTIAL_ACL_AUDIT",
		}
		e.attackStories = append(e.attackStories, story)
		if len(e.attackStories) > maximumAttackStories {
			copy(e.attackStories, e.attackStories[len(e.attackStories)-maximumAttackStories:])
			e.attackStories = e.attackStories[:maximumAttackStories]
		}
	}
	e.mu.Unlock()
	if hasSignal(result.Signals, credentialACLTamperSignal) {
		_ = e.ledger.Append("mhx.credential_acl", fmt.Sprintf("pid=%d; image=%s", event.PID, event.Image), "audited")
	}
	if result.Disposition == DispositionBlock {
		e.notifyBlockingAnalysis(result)
	}
}

func hasSignal(signals []string, target string) bool {
	for _, s := range signals {
		if s == target {
			return true
		}
	}
	return false
}

// terminateObserved is the single process-termination seam. Tests can replace
// it to verify the auto-response policy gates without terminating a real
// process; production engines always use the PID-reuse protected terminator.
func (e *Engine) terminateObserved(event ProcessEvent) error {
	if isGeDefenseSelfOrChild(event) {
		return errors.New("self-protection: terminating GeDefense core or authorized child process is rejected")
	}
	if e.terminate != nil {
		return e.terminate(event)
	}
	return terminateProcess(event)
}

// responsePolicyAllows applies the operator auto-response policy on top of the
// evaluator's independent response authority. The default policy preserves the
// historical behaviour exactly.
func responsePolicyAllows(settings PolicySettings, severity Severity) bool {
	if !settings.AutoResponse.TerminateProcess {
		return false
	}
	return severityAtLeast(severity, settings.AutoResponse.MinimumSeverity)
}

func severityAtLeast(severity, floor Severity) bool {
	return severityRank(severity) >= severityRank(floor)
}

func severityRank(severity Severity) int {
	switch severity {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInformational:
		return 1
	default:
		return 0
	}
}

func (e *Engine) Analyses(limit int) []Analysis {
	if limit <= 0 || limit > maximumAnalyses {
		limit = 100
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	start := len(e.analyses) - limit
	if start < 0 {
		start = 0
	}
	result := append(make([]Analysis, 0, len(e.analyses)-start), e.analyses[start:]...)
	for left, right := 0, len(result)-1; left < right; left, right = left+1, right-1 {
		result[left], result[right] = result[right], result[left]
	}
	return result
}

func (e *Engine) Status() Status {
	e.mu.RLock()
	realtime, telemetry, mode, lastTelemetryUTC := e.realtime, e.telemetry, e.mode, e.lastTelemetryUTC
	networkRealtime := e.networkRealtime
	wfpRealtime := e.wfpRealtime
	protectionHealth, protectionVerifiedUTC := e.protectionHealth, e.protectionVerifiedUTC
	attackStoryCount := len(e.attackStories)
	threatEnforcement := e.threatEnforcement
	kineticArmed := e.kineticArmed
	kineticIncidents := append([]KineticIncident(nil), e.kineticIncidents...)
	e.mu.RUnlock()
	enforcement := "AUDIT"
	switch mode {
	case "guarded":
		enforcement = "ENRICH_THEN_TERMINATE"
	case "sovereign":
		enforcement = "DEFAULT_DENY"
	}
	appControl := "AUDIT"
	if e.kernelEnforcement.Load() {
		appControl = "ENFORCED"
	}
	kineticSnap := e.kineticMonitor.Snapshot()
	readiness := kinetic.EvaluateReadiness(networkRealtime, wfpRealtime, e.wfpBlockedObserved.Load(), threatEnforcement.State, e.feeds.Status().EnforcementGeneration, threatEnforcement.ActiveGeneration)
	kineticSnap.Mode = "OBSERVE_ONLY"
	if kineticArmed {
		kineticSnap.Mode = "ARMED_TI_CORRELATION"
		readiness.Mode = "ARMED_TI_CORRELATION"
	}
	kineticSettings := e.KineticSettings()
	policySettings := e.PolicySettings()
	var threatIntelPolling threatintel.PollingConfig
	var threatIntelligence threatintel.Status
	if e.feeds != nil {
		threatIntelPolling = e.feeds.PollingConfig()
		threatIntelligence = e.feeds.Status()
	}
	defenderTelemetry := e.cachedDefenderTelemetry()
	symbiosisStatus := e.SymbiosisStatus()
	styxStatus := e.StyxStatus()
	styxCollectorStatus := e.StyxCollectorStatus()
	e.mu.RLock()
	notificationCount := len(e.notifications)
	styxIncidentCount := len(e.styxIncidents)
	e.mu.RUnlock()
	return Status{KineticSources: e.kineticMonitor.SourceSnapshot(250), Traffic: e.trafficMonitor.Snapshot(), KineticArmed: kineticArmed, KineticIncidents: kineticIncidents, KineticThreatCorrelations: e.kineticThreatCorrelations.Load(), KineticBlockedCorrelations: e.kineticBlockedCorrelations.Load(), Kinetic: kineticSnap, KineticReadiness: readiness, UncorrelatedThreatHits: e.networkUncorrelated.Load(), Engine: "VGT MHX 7.1", Realtime: realtime, Telemetry: telemetry, TelemetryHeartbeatUTC: lastTelemetryUTC, Enforcement: enforcement, DefenderBridge: "AMSI + ASR + CFA + ORACLE + SYMBIOSIS STREAM", AppControl: appControl, KernelEnforcement: e.kernelEnforcement.Load(), ProtectionMode: mode, ProtectionHealth: protectionHealth, ProtectionVerifiedUTC: protectionVerifiedUTC, EventsEvaluated: e.evaluated.Load(), EventsBlocked: e.blocked.Load(), KnownBenign: e.knownBenign.Load(), ThreatIntelligence: threatIntelligence, ThreatEnforcement: threatEnforcement, NetworkTelemetry: map[bool]string{true: "NATIVE_TCP_OWNER_PID", false: "DEGRADED"}[networkRealtime], NetworkConnections: e.networkObserved.Load(), WFPBlockTelemetry: map[bool]string{true: "POLLING_5157_AUDIT_UNVERIFIED", false: "DEGRADED"}[wfpRealtime], WFPBlockedEvents: e.wfpBlockedObserved.Load(), ThreatNetworkHits: e.networkThreatHits.Load(), AttackStories: uint64(attackStoryCount), KineticSettings: kineticSettings, PolicySettings: policySettings, ThreatIntelPolling: threatIntelPolling, DefenderTelemetry: defenderTelemetry, DefenderSymbiosis: &symbiosisStatus, NotificationCount: notificationCount, Styx: &styxStatus, StyxCollector: &styxCollectorStatus, StyxIncidents: styxIncidentCount}
}

func (e *Engine) SentinelStore() *SentinelStore {
	return e.sentinelStore
}

// logSentinelThrottled records diagnostic engine errors at most once per
// image/kind per ten minutes. A short-lived process (cmd.exe, powershell.exe)
// can otherwise produce an unbounded ledger flood of identical scan failures.
func (e *Engine) logSentinelThrottled(kind, detail, result string) {
	e.sentinelLogMu.Lock()
	if e.sentinelLogAt == nil {
		e.sentinelLogAt = make(map[string]time.Time)
	}
	key := kind + "|" + detail
	now := time.Now()
	if last, exists := e.sentinelLogAt[key]; exists && now.Sub(last) < 10*time.Minute {
		e.sentinelLogMu.Unlock()
		return
	}
	if len(e.sentinelLogAt) >= 256 {
		for k := range e.sentinelLogAt {
			delete(e.sentinelLogAt, k)
		}
	}
	e.sentinelLogAt[key] = now
	e.sentinelLogMu.Unlock()
	_ = e.ledger.Append(kind, detail, result)
}

// strikeAndRecord performs the kinetic response and records the ACTUAL outcome.
// The previous implementation counted a blocked event and wrote "terminated"
// even when termination failed, producing false-response evidence.
func (e *Engine) strikeAndRecord(event ProcessEvent, ledgerKind, detection, title string, severity Severity) bool {
	if err := e.terminateObserved(event); err != nil {
		_ = e.ledger.Append(ledgerKind, detection, "response-failed: "+err.Error())
		e.notifyEvent(notificationKindBlock, SeverityHigh, title+" (Antwort fehlgeschlagen)", detection)
		return false
	}
	e.blocked.Add(1)
	_ = e.ledger.Append(ledgerKind, detection, "terminated")
	e.notifyEvent(notificationKindBlock, severity, title, detection)
	return true
}

// TerminateTarget executes a kinetic response for another engine. The request
// must carry creation time and image path evidence; the responder re-opens the
// live process and rejects the request when the identity changed (PID reuse),
// when the target is a protected operating-system process, or when the target
// is part of the product's own install tree.
func (e *Engine) TerminateTarget(target TerminationTarget) error {
	reason := trimSentinelText(target.Reason)
	if err := e.terminateTargetVerified(target); err != nil {
		_ = e.ledger.Append("sentinel.terminate_target", reason, fmt.Sprintf("pid-%d-failed: %v", target.PID, err))
		return err
	}
	e.blocked.Add(1)
	_ = e.ledger.Append("sentinel.terminate_target", reason, fmt.Sprintf("pid-%d", target.PID))
	return nil
}
