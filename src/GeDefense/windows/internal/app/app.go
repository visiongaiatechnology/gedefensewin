// STATUS: DIAMANT VGT SUPREME
package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/evaluator"
	"github.com/visiongaiatechnology/gedefense/windows/internal/audit"
	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/hardening"
	"github.com/visiongaiatechnology/gedefense/windows/internal/integrity"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx"
	"github.com/visiongaiatechnology/gedefense/windows/internal/monitor"
	"github.com/visiongaiatechnology/gedefense/windows/internal/security"
	webserver "github.com/visiongaiatechnology/gedefense/windows/internal/server"
	"github.com/visiongaiatechnology/gedefense/windows/internal/settings"
	"github.com/visiongaiatechnology/gedefense/windows/internal/spyware"
	"github.com/visiongaiatechnology/gedefense/windows/internal/startup"
	"github.com/visiongaiatechnology/gedefense/windows/internal/titan"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winexec"
	"github.com/visiongaiatechnology/gedefense/windows/internal/xdr"
)

type App struct {
	server    *http.Server
	monitor   *monitor.Monitor
	mhx       *mhx.Engine
	integrity *integrity.Engine
	hardening *hardening.Engine
	titan     *titan.Engine
	v6        *v6Runtime
	ledger    *evidence.Ledger
	// amsi is the in-process AMSI provider broker. A nil broker or a failed
	// Start is fail-open for provider hosts but is reported honestly through
	// AMSIStatus; it is never silently presented as protected.
	amsi        *amsi.Broker
	amsiInitErr error
}

func New(root, version string) (*App, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" || !filepath.IsAbs(programData) {
		return nil, errors.New("ProgramData is unavailable")
	}
	dataRoot := filepath.Join(programData, "VGT", "GeDefense")
	token, err := security.LoadOrCreateToken(filepath.Join(dataRoot, "dashboard.token"))
	if err != nil {
		return nil, fmt.Errorf("dashboard token: %w", err)
	}
	ledger, err := evidence.Open(filepath.Join(dataRoot, "evidence.jsonl"), filepath.Join(dataRoot, "evidence.key"))
	if err != nil {
		return nil, fmt.Errorf("evidence ledger: %w", err)
	}
	engine, err := hardening.New(filepath.Join(root, "engine", "Invoke-VgtHardening.ps1"), filepath.Join(dataRoot, "operations"), ledger)
	if err != nil {
		return nil, fmt.Errorf("hardening engine: %w", err)
	}
	auditEngine, err := audit.New(filepath.Join(root, "audit", "Invoke-VgtSecurityAudit.ps1"), filepath.Join(dataRoot, "operations"), ledger)
	if err != nil {
		return nil, fmt.Errorf("audit engine: %w", err)
	}
	xdrEngine, err := xdr.New(filepath.Join(root, "xdr", "Invoke-VgtXdrScan.ps1"), filepath.Join(dataRoot, "operations"), ledger)
	if err != nil {
		return nil, fmt.Errorf("XDR engine: %w", err)
	}
	mhxEngine, err := mhx.NewEngine(filepath.Join(dataRoot, "mhx"), filepath.Join(root, "xdr", "Set-VgtMhxProtection.ps1"), filepath.Join(root, "xdr", "Sync-VgtMhxFirewall.ps1"), filepath.Join(root, "xdr", "Set-VgtMhxApplicationAllow.ps1"), filepath.Join(root, "xdr", "Set-VgtMhxApplicationDeny.ps1"), filepath.Join(root, "xdr", "Set-VgtMhxAppControl.ps1"), filepath.Join(dataRoot, "operations"), ledger)
	if err != nil {
		return nil, fmt.Errorf("MHX realtime engine: %w", err)
	}
	integrityEngine, err := integrity.New(filepath.Join(dataRoot, "integrity"), ledger)
	if err != nil {
		return nil, fmt.Errorf("integrity engine: %w", err)
	}
	titanEngine, err := titan.New(filepath.Join(dataRoot, "titan"), version, ledger)
	if err != nil {
		return nil, fmt.Errorf("titan engine: %w", err)
	}
	startupState, err := startup.Open(filepath.Join(dataRoot, "startup-state.json"))
	if err != nil {
		return nil, fmt.Errorf("startup state: %w", err)
	}
	v6 := newV6Runtime(root, dataRoot, version, ledger)
	v6.SetCapabilityAllowlist(mhxEngine.IsPathAllowlisted)
	v6.SetDNSObserver(mhxEngine.RecordStyxDNSAttribution)
	v6.SetSpywareEnforcer(func(finding spyware.Finding) (string, bool) {
		imagePath := extractSpywareTargetPath(finding)
		if imagePath == "" {
			return "ACTIVE_ALERT_ONLY", false
		}
		return mhxEngine.ContainSpywareImage(imagePath, finding.Title)
	})
	settingsService, err := settings.OpenWithOptions(settings.Options{
		Path:     filepath.Join(dataRoot, "settings.json"),
		Evidence: ledger,
		Applier:  &settingsApplier{hardening: engine, mhx: mhxEngine, v6: v6, ledger: ledger},
	})
	if err != nil {
		return nil, fmt.Errorf("settings service: %w", err)
	}
	snapshot := settingsService.Snapshot()
	v6.Restore(v6ConfigFromValues(snapshot.Values[settings.SectionV6]))
	_ = mhxEngine.RestoreStyxWhitelist(styxWhitelistFromValues(snapshot.Values[settings.SectionV6]))
	_ = mhxEngine.RestoreStyxMode(styxModeFromValues(snapshot.Values[settings.SectionV6]))
	// AMSI provider broker: constructed last so no earlier New failure path can
	// leak its pipe resources. Construction performs no I/O; a configuration
	// problem is visible in AMSIStatus while provider hosts stay fail-open.
	// mhx does not import amsi; this adapter is the only coupling direction.
	trustedScripts := loadTrustedAMSIScripts(root)
	amsiBroker, amsiErr := amsi.New(amsi.Config{
		Evaluator: selfProtectedAMSIEvaluator{scripts: trustedScripts, mhx: mhxEngine, next: evaluator.Chain(evaluator.NewContentEvaluator(), mhxAMSIAdapter{engine: mhxEngine})},
		Observer:  amsiObserver{ledger: ledger, mhx: mhxEngine, countersRecordedSync: mhxEngine != nil},
	})
	if amsiErr != nil {
		log.Printf("AMSI provider broker unavailable (hosts fail open): %v", amsiErr)
	}
	handler := webserver.NewWithV6(version, token, engine, auditEngine, xdrEngine, mhxEngine, integrityEngine, ledger, startupState, settingsService, titanEngine, v6)
	return &App{monitor: monitor.New(engine, ledger, 5*time.Minute), mhx: mhxEngine, integrity: integrityEngine, hardening: engine, titan: titanEngine, v6: v6, ledger: ledger, amsi: amsiBroker, amsiInitErr: amsiErr, server: &http.Server{
		Addr:              "127.0.0.1:17831",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      12 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}}, nil
}

// supervise keeps a security worker alive across a panic or an unexpected
// return. SCM recovery restarts the whole service; this inner watchdog protects
// the much more common case where one telemetry worker dies while the web UI
// and the other protections are still healthy. Restarts are bounded by
// exponential backoff and recorded in the evidence chain.
func (a *App) supervise(name string, run func(<-chan struct{}), stop <-chan struct{}) {
	backoff := time.Second
	for {
		select {
		case <-stop:
			return
		default:
		}
		result := make(chan error, 1)
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					result <- fmt.Errorf("worker panic: %v", recovered)
				}
			}()
			run(stop)
			result <- nil
		}()
		select {
		case <-stop:
			return
		case err := <-result:
			if err != nil {
				log.Printf("security worker %s stopped: %v", name, err)
			}
			if a.ledger != nil {
				_ = a.ledger.Append("service.worker", name, "restarted")
			}
			timer := time.NewTimer(backoff)
			select {
			case <-stop:
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}
}

func (a *App) Run(stop <-chan struct{}) error {
	return a.RunWithReady(stop, nil)
}

// RunWithReady binds the loopback control-plane listener and starts all
// security workers before invoking ready so Windows SCM transitions to Running
// only once 127.0.0.1:17831 is accepting connections.
func (a *App) RunWithReady(stop <-chan struct{}, ready func()) error {
	listener, listenErr := net.Listen("tcp", a.server.Addr)
	if listenErr != nil {
		return listenErr
	}

	internalStop := make(chan struct{})
	var stopOnce sync.Once
	stopAll := func() { stopOnce.Do(func() { close(internalStop) }) }
	var workers sync.WaitGroup
	workers.Add(5)
	go func() { defer workers.Done(); a.supervise("monitor", a.monitor.Run, internalStop) }()
	go func() { defer workers.Done(); a.supervise("mhx", a.mhx.Run, internalStop) }()
	go func() { defer workers.Done(); a.supervise("integrity", a.integrity.Run, internalStop) }()
	go func() { defer workers.Done(); a.supervise("titan", a.titan.Run, internalStop) }()
	go func() { defer workers.Done(); a.supervise("v6", a.v6.Run, internalStop) }()
	// The AMSI pipe starts only after the control-plane listener bound. A start
	// failure leaves provider hosts fail-open and is recorded in AMSIStatus.
	if a.amsi != nil {
		if err := a.amsi.Start(); err != nil {
			log.Printf("AMSI provider broker failed to start (hosts fail open): %v", err)
		}
	}
	go func() {
		if programData := os.Getenv("ProgramData"); programData != "" && filepath.IsAbs(programData) {
			verifyAMSIProviderIntegrity(filepath.Join(programData, "VGT", "GeDefense"), a.ledger)
		}
	}()
	// Restore persisted Windows L7 WAF reverse proxy if enabled before restart.
	if starter, ok := a.server.Handler.(interface{ StartWAF() error }); ok {
		go func() {
			if err := starter.StartWAF(); err != nil {
				log.Printf("L7 WAF restore failed: %v", err)
			}
		}()
	}

	serverErr := make(chan error, 1)
	go func() { serverErr <- a.server.Serve(listener) }()
	if ready != nil {
		ready()
	}

	var result error
	select {
	case err := <-serverErr:
		if !errors.Is(err, http.ErrServerClosed) {
			result = err
		}
		stopAll()
	case <-stop:
		stopAll()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		shutdownErr := a.server.Shutdown(ctx)
		cancel()
		if shutdownErr != nil {
			result = shutdownErr
		}
	}

	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(12 * time.Second):
		if result == nil {
			result = errors.New("security worker shutdown timed out")
		}
	}
	if closeErr := a.v6.Close(); closeErr != nil && result == nil {
		result = closeErr
	}
	if a.server != nil {
		if stopper, ok := a.server.Handler.(interface{ StopWAF() error }); ok {
			if closeErr := stopper.StopWAF(); closeErr != nil && result == nil {
				result = closeErr
			}
		}
	}
	if a.amsi != nil {
		if closeErr := a.amsi.Close(); closeErr != nil && result == nil {
			result = closeErr
		}
	}
	if closeErr := a.titan.Close(); closeErr != nil && result == nil {
		result = closeErr
	}
	return result
}

// AMSIStatus reports the AMSI provider broker health. Status.Started is false
// when the pipe is not listening, so the UI can show missing AMSI coverage
// instead of a false protected claim; provider hosts always fail open.
func (a *App) AMSIStatus() amsi.Snapshot {
	if a == nil {
		return amsi.Snapshot{Enabled: false, Error: "AMSI broker unavailable"}
	}
	if a.amsi == nil {
		snapshot := amsi.Snapshot{Enabled: false, Error: "AMSI broker unavailable"}
		if a.amsiInitErr != nil {
			snapshot.Error = a.amsiInitErr.Error()
		}
		return snapshot
	}
	return a.amsi.Snapshot()
}

// mhxAMSIAdapter reuses the mhx behaviour-token and encoded-command analyser
// for AMSI snippets without creating an import cycle (mhx never imports amsi;
// app wires the dependency). The snippet is presented as a command line because
// the mhx normaliser is content-shaped. Only blocks with mhx.ResponseAuthority
// are propagated: a lone command-line-style token inside script text is not
// enough evidence to abort a host script.
// selfProtectedAMSIEvaluator exempts GeDefense's own process and pinned child
// processes before any AMSI evaluator layer (including ContentEvaluator) runs,
// preventing self-blocks on hardening/audit/firewall transactions.
type selfProtectedAMSIEvaluator struct {
	scripts *trustedAMSIScripts
	mhx     *mhx.Engine
	next    amsi.Evaluator
}

func (g selfProtectedAMSIEvaluator) Evaluate(ctx context.Context, request amsi.Request) (amsi.Decision, error) {
	if g.next == nil {
		return amsi.Decision{}, nil
	}
	if request.ClientPID > 4 {
		if int(request.ClientPID) == os.Getpid() || winexec.IsTrackedProcess(int(request.ClientPID)) {
			return amsi.Decision{Reason: "self-protection: tracked gedefense process"}, nil
		}
	}
	if g.scripts != nil && g.scripts.Matches(request) {
		return amsi.Decision{Reason: "self-protection: verified installed gedefense script"}, nil
	}
	decision, err := g.next.Evaluate(ctx, request)
	if decision.Block && g.mhx != nil {
		// Increment atomic counters synchronously before the pipe verdict returns
		// so fast process exits never outrun the async observer goroutine.
		g.mhx.RecordAMSIBlockCounter()
	}
	return decision, err
}

type mhxAMSIAdapter struct {
	engine *mhx.Engine
}

// decodeAMSIUTF16LE decodes amsi.dll UTF-16LE PowerShell payloads matching the
// same heuristic and bounds used by internal/amsi/evaluator.
func decodeAMSIUTF16LE(content []byte) (string, bool) {
	if len(content) < 8 || len(content)%2 != 0 {
		return "", false
	}
	nulls := 0
	for i := 1; i < len(content); i += 2 {
		if content[i] == 0 {
			nulls++
		}
	}
	if nulls*100/(len(content)/2) < 60 {
		return "", false
	}
	units := make([]uint16, len(content)/2)
	for i := range units {
		units[i] = uint16(content[i*2]) | uint16(content[i*2+1])<<8
	}
	return string(utf16.Decode(units)), true
}

func (a mhxAMSIAdapter) Evaluate(ctx context.Context, request amsi.Request) (amsi.Decision, error) {
	if err := ctx.Err(); err != nil {
		return amsi.Decision{}, err
	}
	if request.ClientPID > 4 {
		if int(request.ClientPID) == os.Getpid() || winexec.IsTrackedProcess(int(request.ClientPID)) {
			return amsi.Decision{}, nil
		}
	}
	text := string(request.Content)
	if decoded, ok := decodeAMSIUTF16LE(request.Content); ok {
		text = decoded
	}
	event := mhx.ProcessEvent{
		TimestampUTC: request.ReceivedUTC,
		PID:          request.ClientPID,
		Image:        "powershell.exe",
		CommandLine:  text,
	}
	if a.engine != nil {
		analysis, blocked := a.engine.EvaluateAMSIContent(event)
		if !blocked {
			return amsi.Decision{}, nil
		}
		return amsi.Decision{
			Block:           true,
			Reason:          "mhx:" + analysis.Classification,
			Signals:         analysis.Signals,
			Categories:      analysis.SignalCategories,
			ConfidenceBasis: analysis.ConfidenceBasis,
		}, nil
	}
	analysis := (mhx.Evaluator{}).Analyze(event)
	if analysis.Disposition != mhx.DispositionBlock || !analysis.ResponseAuthority {
		return amsi.Decision{}, nil
	}
	return amsi.Decision{
		Block:           true,
		Reason:          "mhx:" + analysis.Classification,
		Signals:         analysis.Signals,
		Categories:      analysis.SignalCategories,
		ConfidenceBasis: analysis.ConfidenceBasis,
	}, nil
}

// amsiObserver appends blocked-scan evidence to the authenticated ledger and
// updates MHX status counters/analyses. Called from the bounded observer
// goroutine, never in the scan path.
type amsiObserver struct {
	ledger               *evidence.Ledger
	mhx                  *mhx.Engine
	countersRecordedSync bool
}

func (observer amsiObserver) Observe(result amsi.Result) {
	if observer.mhx != nil {
		if observer.countersRecordedSync {
			observer.mhx.RecordAMSIBlockDetails(result.ClientPID, result.DecisionReason, result.ContentSHA256, result.Signals, result.Categories, result.ConfidenceBasis)
		} else {
			observer.mhx.RecordAMSIBlock(result.ClientPID, result.DecisionReason, result.ContentSHA256, result.Signals, result.Categories, result.ConfidenceBasis)
		}
	}
	if observer.ledger == nil {
		return
	}
	appName := filepath.Base(strings.TrimSpace(result.AppName))
	contentName := filepath.Base(strings.TrimSpace(result.ContentName))
	if appName == "." {
		appName = ""
	}
	if contentName == "." {
		contentName = ""
	}
	detail := fmt.Sprintf("pid=%d session=%d app=%s content=%s snippet=%d truncated=%t sha256=%s reason=%s signals=%s",
		result.ClientPID, result.SessionID, appName, contentName, result.SnippetBytes, result.Truncated,
		result.ContentSHA256, result.DecisionReason, strings.Join(result.Signals, ","))
	if err := observer.ledger.Append("amsi.provider", "scan.blocked", detail); err != nil {
		log.Printf("AMSI evidence append failed: %v", err)
	}
}

// Close releases background engines and ledger locks held by App.
func (a *App) Close() error {
	if a == nil {
		return nil
	}
	var firstErr error
	if a.v6 != nil {
		if err := a.v6.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if a.server != nil {
		if stopper, ok := a.server.Handler.(interface{ StopWAF() error }); ok {
			if closeErr := stopper.StopWAF(); closeErr != nil && firstErr == nil {
				firstErr = closeErr
			}
		}
	}
	if a.amsi != nil {
		if err := a.amsi.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if a.titan != nil {
		if err := a.titan.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if a.ledger != nil {
		if err := a.ledger.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
