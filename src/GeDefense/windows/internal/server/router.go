// STATUS: DIAMANT VGT SUPREME
package server

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx"
	"github.com/visiongaiatechnology/gedefense/windows/internal/startup"
	"github.com/visiongaiatechnology/gedefense/windows/internal/titan"
)

//go:embed web/*
var assets embed.FS

// Typed confirmation phrases for security-reducing mutations. They are public
// constants (not secrets); the security property is the server-side enforcement
// of phrase + operator reason + replay guard before the handler runs
// (AN-FIND-005 / UI-FIND-003).
const (
	confirmationHardeningProfile      = "APPLY HARDENING PROFILE"
	confirmationHardeningRollback     = "ROLLBACK HARDENING"
	confirmationHardeningComponent    = "ENABLE HARDENING COMPONENT"
	confirmationIntegrityMonitoring   = "CHANGE INTEGRITY MONITORING"
	confirmationApplicationAllowlist  = "UPDATE APPLICATION ALLOWLIST"
	confirmationAddDevelopmentRoot    = "ADD DEVELOPMENT ROOT"
	confirmationRemoveDevelopmentRoot = "REMOVE DEVELOPMENT ROOT"
	confirmationOwnerProcessImages    = "UPDATE OWNER PROCESS IMAGES"
	confirmationResumeContainment     = "RESUME CONTAINED PROCESS"
	confirmationPurgeQuarantine       = "PURGE TITAN QUARANTINE"
	setupConfirmation                 = "COMPLETE SETUP"
)

func New(version, token string, engine HardeningEngine, auditEngine AuditEngine, xdrEngine XDREngine, mhxEngine MHXEngine, integrityEngine IntegrityEngine, ledger *evidence.Ledger) http.Handler {
	return NewWithStartup(version, token, engine, auditEngine, xdrEngine, mhxEngine, integrityEngine, ledger, nil, nil)
}

func NewWithStartup(version, token string, engine HardeningEngine, auditEngine AuditEngine, xdrEngine XDREngine, mhxEngine MHXEngine, integrityEngine IntegrityEngine, ledger *evidence.Ledger, startupGate *startup.State, settingsService SettingsService) http.Handler {
	_, handler := newServer(version, token, engine, auditEngine, xdrEngine, mhxEngine, integrityEngine, ledger, startupGate, settingsService, nil)
	return handler
}

// NewWithTitan composes the V5 control plane together with the Titan module.
// The existing constructor remains stable for callers that do not expose Titan.
func NewWithTitan(version, token string, engine HardeningEngine, auditEngine AuditEngine, xdrEngine XDREngine, mhxEngine MHXEngine, integrityEngine IntegrityEngine, ledger *evidence.Ledger, startupGate *startup.State, settingsService SettingsService, titanEngine TitanEngine) http.Handler {
	_, handler := newServer(version, token, engine, auditEngine, xdrEngine, mhxEngine, integrityEngine, ledger, startupGate, settingsService, titanEngine)
	return handler
}

// NewWithV6 composes the control plane together with Titan and the V6
// Sovereign anti-spyware and witness provider.
func NewWithV6(version, token string, engine HardeningEngine, auditEngine AuditEngine, xdrEngine XDREngine, mhxEngine MHXEngine, integrityEngine IntegrityEngine, ledger *evidence.Ledger, startupGate *startup.State, settingsService SettingsService, titanEngine TitanEngine, v6 V6Provider) http.Handler {
	_, handler := newServerWithV6(version, token, engine, auditEngine, xdrEngine, mhxEngine, integrityEngine, ledger, startupGate, settingsService, titanEngine, v6)
	return handler
}

// newServer returns the control-plane state and its HTTP handler so tests can
// drive sessions, rotation and rate budgets with a deterministic clock.
func newServer(version, token string, engine HardeningEngine, auditEngine AuditEngine, xdrEngine XDREngine, mhxEngine MHXEngine, integrityEngine IntegrityEngine, ledger *evidence.Ledger, startupGate *startup.State, settingsService SettingsService, titanEngine TitanEngine) (*Server, http.Handler) {
	return newServerWithV6(version, token, engine, auditEngine, xdrEngine, mhxEngine, integrityEngine, ledger, startupGate, settingsService, titanEngine, nil)
}

func newServerWithV6(version, token string, engine HardeningEngine, auditEngine AuditEngine, xdrEngine XDREngine, mhxEngine MHXEngine, integrityEngine IntegrityEngine, ledger *evidence.Ledger, startupGate *startup.State, settingsService SettingsService, titanEngine TitanEngine, v6 V6Provider) (*Server, http.Handler) {
	s := &Server{
		version: version, token: token, engine: engine, audit: auditEngine, xdr: xdrEngine, mhx: mhxEngine,
		integrity: integrityEngine, titan: titanEngine, v6: v6, ledger: ledger, startupGate: startupGate, settings: settingsService,
		replay:               replayGuard{items: make(map[string]time.Time)},
		bootstrapCodes:       make(map[string]bootstrapCode),
		sessions:             make(map[string]*sessionRecord),
		browserRegistrations: make([]browserRegistration, 0, maxBrowserRegistrations),
		rates:                make(map[string]*rateBucket),
		windowCommands:       make(chan string, 1), windowStateVal: "normal",
	}
	if titanEngine != nil && mhxEngine != nil {
		// Adapter between the three engine boundaries: Titan hands over full
		// identity evidence, MHX records cross-engine compromise correlation and
		// executes verified tree termination/freeze, and Defender's scan oracle
		// inspects unexpected file artifacts asynchronously.
		titanEngine.SetKillerdomBridge(func(target titan.KillerdomTarget) error {
			req := mhx.TerminationTarget{
				PID:              target.PID,
				CreationUnixNano: target.CreationUnixNano,
				ImagePath:        target.ImagePath,
				Reason:           target.Reason,
			}
			if correlator, ok := mhxEngine.(interface{ RecordTitanCompromise(mhx.TerminationTarget) }); ok {
				correlator.RecordTitanCompromise(req)
			}
			if treeKiller, ok := mhxEngine.(interface {
				TerminateProcessTree(mhx.TerminationTarget) (int, error)
			}); ok {
				if _, err := treeKiller.TerminateProcessTree(req); err == nil {
					return nil
				}
			}
			return mhxEngine.TerminateTarget(req)
		})
		if oracleSetter, ok := titanEngine.(interface {
			SetArtifactOracle(func(context.Context, string) (bool, string, error))
		}); ok {
			if symbiosis, ok := mhxEngine.(mhxSymbiosisProvider); ok {
				oracleSetter.SetArtifactOracle(func(ctx context.Context, path string) (bool, string, error) {
					res, err := symbiosis.ScanFileWithDefender(ctx, path)
					return res.ThreatFound, res.ThreatName, err
				})
			}
		}
	}
	return s, s.routes()
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	webRoot, err := fs.Sub(assets, "web")
	if err != nil {
		mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
			s.writeError(w, http.StatusInternalServerError, "asset unavailable")
		})
		return s.headers(mux)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(webRoot))))
	mux.HandleFunc("GET /", s.index)

	// Public session establishment. The exchange itself performs origin, replay,
	// rate-limit and process-binding checks. The operator broker is the
	// OS-identity-bound, non-secret replacement for Center/Tray file-token
	// reads; it rejects browsers and non-operator OS tokens fail-closed
	// (UI-FIND-001 / AN-FIND-004).
	mux.HandleFunc("POST /api/v1/session/exchange", s.exchange)
	mux.HandleFunc("POST /api/v1/session/operator", s.operatorBroker)
	mux.HandleFunc("GET /api/v1/session/password/status", s.passwordStatus)
	mux.HandleFunc("POST /api/v1/session/password/login", s.passwordLogin)

	// Break-glass / administrative routes require the file master credential.
	master := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc("POST "+pattern, s.masterAuthorize(handler))
	}
	master("/api/v1/session/bootstrap", s.bootstrap)
	master("/api/v1/admin/sessions", s.adminCreateSession)
	master("/api/v1/admin/sessions/revoke-all", s.revokeAllSessions)
	master("/api/v1/admin/token/reload", s.reloadMasterToken)
	master("/api/v1/admin/token/rotate", s.rotateMasterToken)

	// The privileged browser registration is available to the break-glass
	// credential and to an OS-identity-verified operator broker session.
	mux.HandleFunc("POST /api/v1/session/register-browser", s.operatorAuthorize(s.registerBrowser))

	// Authenticated session lifecycle (cookie or scoped bearer session).
	route := func(method, pattern string, mode routeAuthMode, confirmation string, handler http.HandlerFunc) {
		mux.HandleFunc(method+" "+pattern, s.protected(mode, confirmation, handler))
	}
	route(http.MethodPost, "/api/v1/session/logout", authRead, "", s.sessionLogout)
	route(http.MethodGet, "/api/v1/session/state", authRead, "", s.sessionState)
	route(http.MethodPost, "/api/v1/session/password/config", authPolicy, "", s.passwordConfig)

	// Window host routes: master credential or a window-scoped session.
	window := func(method, pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(method+" "+pattern, s.windowAuthorize(handler))
	}
	window(http.MethodGet, "/api/v1/window/poll", s.windowPoll)
	window(http.MethodPost, "/api/v1/window/ack", s.windowAck)
	window(http.MethodPost, "/api/v1/window/minimize", s.windowMinimize)
	window(http.MethodPost, "/api/v1/window/maximize", s.windowMaximize)
	window(http.MethodPost, "/api/v1/window/drag", s.windowDrag)
	window(http.MethodPost, "/api/v1/window/close", s.windowClose)
	window(http.MethodGet, "/api/v1/window/state", s.windowState)

	read := func(pattern string, handler http.HandlerFunc) {
		route(http.MethodGet, pattern, authRead, "", handler)
	}
	operate := func(pattern string, handler http.HandlerFunc) {
		route(http.MethodPost, pattern, authOperate, "", handler)
	}
	policy := func(pattern string, handler http.HandlerFunc) {
		route(http.MethodPost, pattern, authPolicy, "", handler)
	}
	confirmed := func(pattern, confirmation string, handler http.HandlerFunc) {
		route(http.MethodPost, pattern, authPolicy, confirmation, handler)
	}

	read("/api/v1/health/status", s.healthStatus)
	operate("/api/v1/health/refresh", s.healthRefresh)
	read("/api/v1/startup/state", s.startupStatus)
	read("/api/v1/setup/status", s.setupStatus)
	confirmed("/api/v1/setup/complete", setupConfirmation, s.setupComplete)
	operate("/api/v1/startup/ack", s.startupAcknowledge)
	read("/api/v1/status", s.status)
	read("/api/v1/protection/readiness", s.protectionReadiness)
	read("/api/v1/evidence", s.evidenceSnapshot)
	read("/api/v1/evidence/page", s.evidencePage)
	operate("/api/v1/evidence/verify", s.verifyEvidence)
	read("/api/v1/settings", s.settingsSnapshot)
	read("/api/v1/settings/catalog", s.settingsCatalog)
	policy("/api/v1/settings", s.settingsApply)
	read("/api/v1/settings/profiles", s.settingsProfiles)
	policy("/api/v1/settings/profiles", s.settingsProfileMutation)
	confirmed("/api/v1/hardening/enforce", confirmationHardeningProfile, s.enforce)
	read("/api/v1/hardening/components", s.hardeningComponents)
	read("/api/v1/hardening/catalog", s.hardeningCatalog)
	read("/api/v1/defender/telemetry", s.defenderTelemetry)
	policy("/api/v1/hardening/settings", s.applyHardeningSettings)
	confirmed("/api/v1/hardening/components", confirmationHardeningComponent, s.enforceHardeningComponent)
	confirmed("/api/v1/hardening/rollback", confirmationHardeningRollback, s.rollback)
	operate("/api/v1/audit/run", s.runAudit)
	read("/api/v1/xdr/findings", s.xdrFindings)
	operate("/api/v1/xdr/scan", s.runXDR)
	read("/api/v1/mhx/status", s.mhxStatus)
	read("/api/v1/mhx/settings", s.mhxSettings)
	policy("/api/v1/mhx/settings", s.mhxSetSettings)
	read("/api/v1/kinetic/settings", s.kineticSettings)
	policy("/api/v1/kinetic/settings", s.kineticSetSettings)
	read("/api/v1/threat-intel/status", s.threatIntelStatus)
	policy("/api/v1/threat-intel/settings", s.threatIntelSetSettings)
	read("/api/v1/mhx/threat-intelligence/feed-policy", s.mhxFeedPolicy)
	policy("/api/v1/mhx/threat-intelligence/feed-policy", s.mhxSetFeedPolicy)
	read("/api/v1/notifications", s.notifications)
	read("/api/v1/mhx/geo", s.kineticGeo)
	read("/api/v1/overview/threat-map", s.overviewThreatMap)
	read("/api/v1/overview/program-traffic", s.overviewProgramTraffic)
	policy("/api/v1/mhx/kinetic/mode", s.kineticSetMode)
	read("/api/v1/mhx/analyses", s.mhxAnalyses)
	read("/api/v1/mhx/network", s.mhxNetwork)
	read("/api/v1/mhx/stories", s.mhxStories)
	operate("/api/v1/mhx/feeds/sync", s.mhxSyncFeeds)
	read("/api/v1/mhx/threat-intelligence/protected-networks", s.mhxProtectedNetworks)
	policy("/api/v1/mhx/threat-intelligence/protected-networks", s.mhxSetProtectedNetworks)
	policy("/api/v1/mhx/mode", s.mhxSetMode)
	read("/api/v1/mhx/applications", s.mhxApplications)
	confirmed("/api/v1/mhx/applications", confirmationApplicationAllowlist, s.mhxSetApplication)
	read("/api/v1/mhx/application-denies", s.mhxApplicationDenies)
	policy("/api/v1/mhx/application-denies", s.mhxSetApplicationDeny)
	operate("/api/v1/mhx/policy/reconcile", s.mhxReconcilePolicy)
	read("/api/v1/mhx/symbiosis", s.mhxSymbiosisStatus)
	operate("/api/v1/mhx/defender/scan-file", s.mhxDefenderScanFile)
	policy("/api/v1/mhx/defender/reconcile", s.mhxDefenderReconcile)
	read("/api/v1/mhx/containments", s.mhxContainments)
	confirmed("/api/v1/mhx/containments/{id}/resume", confirmationResumeContainment, s.mhxResumeContainment)
	policy("/api/v1/mhx/containments/{id}/terminate", s.mhxTerminateContainment)
	read("/api/v1/integrity/status", s.integrityStatus)
	read("/api/v1/integrity/changes", s.integrityChanges)
	confirmed("/api/v1/integrity/configuration", confirmationIntegrityMonitoring, s.integrityConfiguration)
	operate("/api/v1/integrity/scan", s.integrityScan)
	operate("/api/v1/integrity/cancel", s.integrityCancel)
	read("/api/v1/titan/status", s.titanStatus)
	read("/api/v1/titan/events", s.titanEvents)
	read("/api/v1/titan/quarantine", s.titanQuarantine)
	policy("/api/v1/titan/events/{id}/quarantine", s.titanQuarantineEvent)
	operate("/api/v1/titan/events/{id}/acknowledge", s.titanAcknowledgeEvent)
	operate("/api/v1/titan/events/acknowledge", s.titanAcknowledgeOpenFindings)
	policy("/api/v1/titan/quarantine/{id}/restore", s.titanRestore)
	policy("/api/v1/titan/quarantine/{id}/review", s.titanReview)
	confirmed("/api/v1/titan/quarantine/purge", confirmationPurgeQuarantine, s.titanPurgeQuarantine)
	read("/api/v1/titan/policy", s.titanPolicy)
	policy("/api/v1/titan/policy", s.titanSetPolicy)
	read("/api/v1/titan/permits", s.titanPermits)
	policy("/api/v1/titan/permits", s.titanCreatePermit)
	policy("/api/v1/titan/permits/{id}/revoke", s.titanRevokePermit)
	confirmed("/api/v1/titan/development-roots", confirmationAddDevelopmentRoot, s.titanAddDevelopmentRoot)
	confirmed("/api/v1/titan/development-roots/remove", confirmationRemoveDevelopmentRoot, s.titanRemoveDevelopmentRoot)
	confirmed("/api/v1/titan/owner-process-images", confirmationOwnerProcessImages, s.titanSetOwnerProcessImages)
	read("/api/v1/titan/checkpoints", s.titanCheckpoints)
	operate("/api/v1/titan/verify", s.titanVerify)
	read("/api/v1/titan/export", s.titanExport)

	// Sentinel & Killerdom routes (5.3.0)
	read("/api/v1/sentinel/status", s.sentinelStatus)
	policy("/api/v1/sentinel/config", s.sentinelUpdateConfig)
	policy("/api/v1/sentinel/signatures/toggle", s.sentinelToggleSignature)
	policy("/api/v1/sentinel/system-apps/toggle", s.sentinelToggleSystemApp)
	policy("/api/v1/sentinel/systemapps/toggle", s.sentinelToggleSystemApp)
	policy("/api/v1/sentinel/whitelist/toggle", s.sentinelToggleWhitelist)
	policy("/api/v1/sentinel/whitelist/add", s.sentinelAddWhitelist)
	policy("/api/v1/sentinel/whitelist/remove", s.sentinelRemoveWhitelist)

	// Plan-compatible v5 aliases (5.3.0 architecture plan §8.2). They are the
	// exact same handlers under the same auth/policy/rate gates, so no second
	// security path exists.
	read("/api/v5/sentinel/status", s.sentinelStatus)
	policy("/api/v5/sentinel/config", s.sentinelUpdateConfig)
	policy("/api/v5/sentinel/signatures/toggle", s.sentinelToggleSignature)
	policy("/api/v5/sentinel/system-apps/toggle", s.sentinelToggleSystemApp)
	policy("/api/v5/sentinel/whitelist/toggle", s.sentinelToggleWhitelist)
	policy("/api/v5/sentinel/whitelist/add", s.sentinelAddWhitelist)
	policy("/api/v5/sentinel/whitelist/remove", s.sentinelRemoveWhitelist)

	// V6 Sovereign telemetry & policy routes.
	read("/api/v1/v6/status", s.v6Status)
	read("/api/v1/v6/spyware/findings", s.v6SpywareFindings)
	read("/api/v1/v6/styx/incidents", s.v6StyxIncidents)
	read("/api/v1/v6/styx/whitelist", s.v6StyxWhitelist)
	policy("/api/v1/v6/styx/whitelist", s.v6SetStyxWhitelist)
	policy("/api/v1/v6/mode", s.v6SetMode)

	// Cross-platform Linux 6.3.0 parity routes (GIEF, SBC Fusion, PermitV1, Review, Chameleon).
	read("/api/v1/gief/capability", s.giefCapabilityHandler)
	read("/api/v1/v6/posture", s.v6ExtendedPostureHandler)
	read("/api/v1/v6/isolation", s.v6IsolationHandler)
	read("/api/v1/xdr/sec-crit", s.xdrSecCritHandler)
	read("/api/v1/xdr/dns-tunnel", s.xdrDNSTunnelHandler)
	read("/api/v1/xdr/sbc", s.xdrSBCReport)
	read("/api/v1/xdr/permits", s.xdrPermitsList)
	policy("/api/v1/xdr/permits", s.xdrPermitIssue)
	route(http.MethodDelete, "/api/v1/xdr/permits/{id}", authPolicy, "", s.xdrPermitDelete)
	read("/api/v1/xdr/review", s.xdrReviewList)
	operate("/api/v1/xdr/review/ack-batch", s.xdrReviewAckBatch)
	operate("/api/v1/xdr/review/{id}/ack", s.xdrReviewAck)
	route(http.MethodDelete, "/api/v1/xdr/review/{id}", authOperate, "", s.xdrReviewDismiss)
	read("/api/v1/chameleon/status", s.chameleonStatusHandler)

	// V7 Guardian read-only PQC companion sender routes (default-off).
	read("/api/v1/guardian/status", s.guardianStatus)
	policy("/api/v1/guardian/config", s.guardianUpdateConfig)
	policy("/api/v1/guardian/pair/start", s.guardianPairStart)
	policy("/api/v1/guardian/pair/download", s.guardianPairDownload)
	policy("/api/v1/guardian/pair/cancel", s.guardianPairCancel)
	policy("/api/v1/guardian/clients/{id}/revoke", s.guardianRevokeClient)
	route(http.MethodDelete, "/api/v1/guardian/clients/{id}", authPolicy, "", s.guardianRevokeClient)

	// V7 12h operator-approved local AI agent leases (Antigravity / DeepSeek, zero MCP).
	read("/api/v1/agent-lease/status", s.agentLeaseStatus)
	policy("/api/v1/agent-lease/grant", s.agentLeaseGrant)
	policy("/api/v1/agent-lease/revoke-all", s.agentLeaseRevokeAll)
	policy("/api/v1/agent-lease/{id}/revoke", s.agentLeaseRevoke)
	route(http.MethodDelete, "/api/v1/agent-lease/{id}", authPolicy, "", s.agentLeaseRevoke)

	// V7 Killerdom-backed Windows L7/WAF reverse proxy & stateless inspector (default-off).
	read("/api/v1/waf/status", s.wafStatus)
	read("/api/v1/waf/events", s.wafEvents)
	policy("/api/v1/waf/config", s.wafUpdateConfig)
	operate("/api/v1/waf/inspect", s.wafInspect)
	return wafLifecycleHandler{Handler: s.headers(mux), server: s}
}

type wafLifecycleHandler struct {
	http.Handler
	server *Server
}

func (h wafLifecycleHandler) StartWAF() error { return h.server.StartWAF() }
func (h wafLifecycleHandler) StopWAF() error  { return h.server.StopWAF() }
