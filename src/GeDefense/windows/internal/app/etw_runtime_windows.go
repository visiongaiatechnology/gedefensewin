// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx"
	"github.com/visiongaiatechnology/gedefense/windows/internal/permits"
	"github.com/visiongaiatechnology/gedefense/windows/internal/spyware"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

const (
	// etwThreatIntelligenceSensor is the bounded sensor-problem family used for
	// the ETW-Ti degradation state.
	etwThreatIntelligenceSensor = "etw-ti"

	// maxThreatIntelligenceEntityChars bounds the SBC/ledger entity derived from
	// kernel payload strings.
	maxThreatIntelligenceEntityChars = 160

	// threatIntelligenceInspectionsPerMinute bounds ETW-Ti triggered memory
	// inspections so kernel threat telemetry can never become an unbounded
	// inspection amplifier.
	threatIntelligenceInspectionsPerMinute = 30
)

// runETWSensor connects winapi.ETWSession for Kernel-Process, CodeIntegrity,
// DNS-Client, WMI-Activity and Microsoft-Windows-Threat-Intelligence directly
// into V6 anti-spyware & StyX telemetry. ETW-Ti is subscribed with the live
// user-mode keyword mask; without a PPL antimalware context the provider is
// simply unavailable, which is reported honestly and never upgraded to a
// capability claim. On restricted accounts where StartTraceW denies access, the
// boundary is reported via noteSensorProblem("etw", err) and the sensor exits.
func (r *v6Runtime) runETWSensor(ctx context.Context) {
	if r == nil || ctx == nil {
		return
	}
	session, err := winapi.NewETWSession(winapi.ETWConfig{
		SessionName: "VGTGeDefenseV6ETW",
		QueueSize:   1024,
		Providers: []winapi.ETWProviderConfig{
			{GUID: winapi.GUIDCodeIntegrity, Level: 4},
			{GUID: winapi.GUIDDNSClient, Level: 4},
			{GUID: winapi.GUIDWMIActivity, Level: 4},
			{GUID: winapi.GUIDKernelProcess, Level: 4, MatchAnyKeyword: 0x10},
			winapi.ThreatIntelligenceProviderConfig(),
		},
	})
	if err != nil {
		r.setETWRunning(false)
		r.setThreatIntelligenceState(false, winapi.ThreatIntelligenceReasonInactive)
		r.noteSensorProblem("etw", err)
		return
	}
	if err := session.Start(ctx); err != nil {
		r.setETWRunning(false)
		r.setThreatIntelligenceState(false, winapi.ThreatIntelligenceReasonUnsupported)
		r.noteSensorProblem("etw", err)
		return
	}
	defer func() {
		_ = session.Close()
		r.setETWRunning(false)
		r.setThreatIntelligenceState(false, winapi.ThreatIntelligenceReasonInactive)
		r.noteSensorProblem(etwThreatIntelligenceSensor, nil)
	}()

	r.setETWRunning(true)
	r.noteSensorProblem("etw", nil)
	r.syncThreatIntelligenceStatus(session)

	budget := mhx.NewThreatIntelligenceInspectionBudget(threatIntelligenceInspectionsPerMinute)
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-session.Events():
			if !ok {
				return
			}
			if winapi.IsThreatIntelligenceProvider(ev.ProviderGUID) {
				r.handleThreatIntelligenceEvent(ev, budget)
				r.syncThreatIntelligenceStatus(session)
				continue
			}
			r.handleETWEvent(ev)
		}
	}
}

// syncThreatIntelligenceStatus records the honest ETW-Ti posture of the live
// session. Capability transitions are written once to the evidence ledger; the
// bounded sensor-problem family names every remaining degradation reason.
func (r *v6Runtime) syncThreatIntelligenceStatus(session *winapi.ETWSession) {
	if r == nil || session == nil {
		return
	}
	status := session.ThreatIntelligenceStatus()
	changed := r.setThreatIntelligenceState(status.Confirmed, status.Reason)
	if changed {
		r.recordThreatIntelligenceTransition(status)
	}
	if status.Confirmed {
		r.noteSensorProblem(etwThreatIntelligenceSensor, nil)
		return
	}
	r.noteSensorProblem(etwThreatIntelligenceSensor, fmt.Errorf("%s", status.Reason))
}

// setThreatIntelligenceState stores the last confirmed ETW-Ti state and reports
// whether it changed.
func (r *v6Runtime) setThreatIntelligenceState(active bool, reason string) bool {
	if r == nil {
		return false
	}
	newReason := boundedV6ReasonText(reason)
	r.mu.Lock()
	changed := r.etwTiActive != active || r.etwTiReason != newReason
	r.etwTiActive = active
	r.etwTiReason = newReason
	r.mu.Unlock()
	return changed
}

func (r *v6Runtime) recordThreatIntelligenceTransition(status winapi.ETWThreatIntelligenceStatus) {
	if r == nil || r.ledger == nil {
		return
	}
	kind := "sensor.etw_ti.degraded"
	detail := status.Reason
	if status.Confirmed {
		kind = "sensor.etw_ti.active"
		detail = fmt.Sprintf("events_observed=%d", status.EventsObserved)
	}
	if err := r.ledger.Append(kind, "etw-ti", boundedV6ReasonText(detail)); err != nil {
		r.noteSensorProblem("etw-ti-ledger", err)
	}
}

// handleThreatIntelligenceEvent correlates one confirmed ETW-Ti record into the
// SBC graph, the PermitV1 review queue and — budgeted — a targeted in-memory
// inspection of the victim process.
func (r *v6Runtime) handleThreatIntelligenceEvent(ev winapi.ETWEvent, budget *mhx.ThreatIntelligenceInspectionBudget) {
	if r == nil {
		return
	}
	ti, ok := winapi.ParseThreatIntelligenceEvent(ev)
	if !ok || ti.Kind == winapi.ThreatIntelligenceKindUnknown {
		return
	}
	targetImage := ""
	if ti.TargetRelevant() {
		targetImage = threatIntelligenceTargetImage(ti.TargetPID)
	}
	entity := threatIntelligenceEntity(ti, targetImage)
	family := gief.ThreatIntelligenceSBCFamily(ti.Kind, targetImage)
	if _, multi := r.observeThreatIntelligenceSBC(entity, ti, targetImage); multi {
		r.enqueueThreatIntelligenceReview(entity, family, ti)
	}
	if !ti.RemoteInjection() || !ti.TargetRelevant() {
		return
	}
	if budget == nil || !budget.Allow(time.Now().UTC()) {
		return
	}
	r.inspectThreatIntelligenceTarget(ti, entity, targetImage)
}

func (r *v6Runtime) observeThreatIntelligenceSBC(entity string, ti winapi.ThreatIntelligenceEvent, targetImage string) (gief.SBCContext, bool) {
	if r == nil {
		return gief.SBCContext{}, false
	}
	r.mu.Lock()
	fusion := r.sbcFusion
	r.mu.Unlock()
	if fusion == nil {
		return gief.SBCContext{}, false
	}
	return fusion.ObserveThreatIntelligence(entity, ti.Kind, targetImage)
}

func (r *v6Runtime) observeKernelSignal(entity, family string, weight float64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	fusion := r.sbcFusion
	r.mu.Unlock()
	if fusion == nil {
		return
	}
	_, _ = fusion.Observe(entity, family, weight)
}

// enqueueThreatIntelligenceReview adds a deterministic, deduplicated review item
// for multi-family kernel evidence. The ID is stable per entity+family so a TI
// storm cannot fill the bounded review queue with duplicates.
func (r *v6Runtime) enqueueThreatIntelligenceReview(entity, family string, ti winapi.ThreatIntelligenceEvent) {
	if r == nil {
		return
	}
	r.mu.Lock()
	broker := r.permitBroker
	r.mu.Unlock()
	if broker == nil {
		return
	}
	broker.AddReview(permits.ReviewItem{
		ID:       "etw-ti:" + entity + ":" + family,
		RuleID:   family,
		Category: "etw-ti",
		Path:     entity,
		Summary:  boundedV6ReasonText("ETW-Ti " + ti.Kind + " against " + entity),
	})
}

// inspectThreatIntelligenceTarget performs one identity-safe memory integrity
// inspection of the victim process. Unreadable/protected targets are expected
// and produce no evidence claim.
func (r *v6Runtime) inspectThreatIntelligenceTarget(ti winapi.ThreatIntelligenceEvent, entity, targetImage string) {
	if targetImage == "" {
		// The target identity could not be verified (protected/terminated), so a
		// PID-only inspection could race PID reuse and is not performed.
		return
	}
	report, err := mhx.InspectProcessMemoryIntegrity(ti.TargetPID, 0, targetImage)
	if err != nil {
		return
	}
	report = mhx.CorrelateThreatIntelligence(report, ti.TargetPID, []winapi.ThreatIntelligenceEvent{ti})
	if report.TIInjectionSignals == 0 {
		return
	}
	if report.PrivateRWXRegions > 0 || report.UnbackedThreadCount > 0 || report.ETWTamperDetected {
		r.observeKernelSignal(entity, gief.SBCFamilyEvasion, 1.0)
	}
	if r.ledger == nil {
		return
	}
	detail := fmt.Sprintf("signals=%d rwx=%d unbacked=%d etw_tamper=%t",
		report.TIInjectionSignals, report.PrivateRWXRegions, report.UnbackedThreadCount, report.ETWTamperDetected)
	if err := r.ledger.Append("xdr.etw_ti.memory_correlation", entity, boundedV6ReasonText(detail)); err != nil {
		r.noteSensorProblem("etw-ti-ledger", err)
	}
}

// threatIntelligenceEntity derives a bounded correlation entity for one TI
// observation: verified victim image path first, then target PID.
func threatIntelligenceEntity(ti winapi.ThreatIntelligenceEvent, targetImage string) string {
	if trimmed := strings.TrimSpace(targetImage); trimmed != "" {
		if len(trimmed) > maxThreatIntelligenceEntityChars {
			return trimmed[:maxThreatIntelligenceEntityChars]
		}
		return trimmed
	}
	if ti.TargetPID > 4 {
		return fmt.Sprintf("pid:%d", ti.TargetPID)
	}
	return fmt.Sprintf("etwti:source:%d", ti.SourcePID)
}

// threatIntelligenceTargetImage resolves the kernel-verified image path of the
// TI target so later inspection is PID-reuse safe. Unreadable targets return "".
func threatIntelligenceTargetImage(pid uint32) string {
	if pid <= 4 {
		return ""
	}
	identity, err := winapi.OpenProcessIdentityAccess(pid, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = identity.Close() }()
	return identity.ImagePath
}

// handleETWEvent routes the pre-existing Track-A providers.
func (r *v6Runtime) handleETWEvent(ev winapi.ETWEvent) {
	switch ev.ProviderGUID {
	case winapi.GUIDDNSClient:
		query := strings.TrimSpace(ev.Properties["QueryName"])
		if query == "" {
			query = strings.TrimSpace(ev.Properties["Name"])
		}
		if ev.PID > 0 && query != "" {
			r.mu.Lock()
			cb := r.dnsObserver
			r.mu.Unlock()
			if cb != nil {
				cb(ev.PID, query)
			}
		}
	case winapi.GUIDCodeIntegrity:
		if ev.EventID == 3004 || ev.EventID == 3033 || ev.EventID == 3077 || ev.EventID == 3089 {
			fileName := strings.TrimSpace(ev.Properties["FileNameBuffer"])
			if fileName == "" {
				fileName = strings.TrimSpace(ev.Properties["FileName"])
			}
			if fileName != "" && r.spyware != nil {
				// The ETW CodeIntegrity event proves a load attempt was blocked,
				// not the host posture. Pass the conservative (all-false) posture
				// instead of fabricating HVCI/blocklist state so classification
				// errs toward suspicion rather than suppressing a finding.
				r.spyware.HandleDriverService(spyware.DriverService{
					Name:      "CodeIntegrity-ETW-" + fmt.Sprintf("%d", ev.EventID),
					ImagePath: fileName,
					Type:      1,
					Signature: "invalid",
				}, spyware.SecurityPosture{})
			}
		}
	case winapi.GUIDWMIActivity:
		if (ev.EventID == 5860 || ev.EventID == 5861) && r.spyware != nil {
			consumer := strings.TrimSpace(ev.Properties["Consumer"])
			if consumer == "" {
				consumer = strings.TrimSpace(ev.Properties["Operation"])
			}
			if consumer != "" {
				r.spyware.HandlePersistence(spyware.PersistenceObservation{
					Kind:        spyware.PersistenceWMISubscription,
					KeyPath:     "ETW:Microsoft-Windows-WMI-Activity",
					ValueName:   fmt.Sprintf("EventID-%d", ev.EventID),
					ValueData:   consumer,
					ObservedUTC: time.Now().UTC(),
				})
			}
		}
	}
}
