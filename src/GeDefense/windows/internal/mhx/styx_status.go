// STATUS: PLATIN VGT SUPREME
package mhx

// Windows V6 Phase 1: the honest, bounded StyX status projection.
//
// The projection is JSON-safe by construction: every list is capped, every
// float is finite and every capability is reported as it is
// (rxObservationAvailable=false when the source cannot prove receive bytes,
// dnsObservationAvailable=false while DNS attribution does not exist).
// "unavailable" and "off" are never presented as "active/OK".

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// styxStatusTopFlows is the hard cap of the status flow list (Linux V6 Top 10).
	styxStatusTopFlows = 10
)

// StyxBeaconSnapshot is the bounded detector view returned by Snapshot.
type StyxBeaconSnapshot struct {
	SensorState    string             `json:"sensorState"`
	Mode           string             `json:"mode"`
	DNSObservation string             `json:"dnsObservation"`
	RxObservation  string             `json:"rxObservation"`
	Flows          int                `json:"flowsTracked"`
	Events         uint64             `json:"eventsTotal"`
	Incidents      uint64             `json:"incidentTotal"`
	Suppressed     uint64             `json:"suppressedTotal"`
	Dropped        uint64             `json:"droppedTotal"`
	Evicted        uint64             `json:"evictedTotal"`
	Overflows      uint64             `json:"overflowTotal"`
	Degraded       bool               `json:"degraded"`
	Top            []StyxFlowSnapshot `json:"top"`
}

// StyxStatus is the operator-facing detector status: the snapshot plus the
// capability projection and the enabled/mode state.
type StyxStatus struct {
	Enabled                    bool               `json:"enabled"`
	Mode                       string             `json:"mode"`
	Enforcing                  bool               `json:"enforcing"`
	WFPActive                  bool               `json:"wfpActive"`
	WFPFilterCount             int                `json:"wfpFilterCount"`
	WFPLastError               string             `json:"wfpLastError,omitempty"`
	SensorState                string             `json:"sensorState"`
	Capability                 string             `json:"capability"`
	FlowsTracked               int                `json:"flowsTracked"`
	FlowsEvicted               uint64             `json:"flowsEvicted"`
	EventsTotal                uint64             `json:"eventsTotal"`
	IncidentTotal              uint64             `json:"incidentTotal"`
	SuppressedTotal            uint64             `json:"suppressedTotal"`
	DroppedTotal               uint64             `json:"droppedTotal"`
	OverflowTotal              uint64             `json:"overflowTotal"`
	Degraded                   bool               `json:"degraded"`
	RxObservationAvailable     bool               `json:"rxObservationAvailable"`
	DNSObservationAvailable    bool               `json:"dnsObservationAvailable"`
	CanaryCorrelationAvailable bool               `json:"canaryCorrelationAvailable"`
	Top                        []StyxFlowSnapshot `json:"top"`
}

// Snapshot returns the bounded detector view. A nil receiver reports an honest
// unavailable state with empty lists instead of panicking.
func (e *StyxBeaconEngine) Snapshot() StyxBeaconSnapshot {
	if e == nil {
		return StyxBeaconSnapshot{
			SensorState:    "unavailable",
			Mode:           StyxModeOff,
			DNSObservation: "unknown",
			RxObservation:  "unknown",
			Top:            []StyxFlowSnapshot{},
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	snapshot := StyxBeaconSnapshot{
		SensorState:    e.sensorStateLocked(),
		Mode:           e.settings.EffectiveMode(),
		DNSObservation: "unknown",
		RxObservation:  "unknown",
		Flows:          e.flows.Len(),
		Events:         e.events,
		Incidents:      e.emittedIncidents,
		Suppressed:     e.suppressed,
		Dropped:        e.dropped,
		Evicted:        e.flows.Evicted(),
		Overflows:      e.overflowRecords,
		Degraded:       e.degraded,
		Top:            e.flows.Top(styxStatusTopFlows),
	}
	if e.dnsObservation {
		snapshot.DNSObservation = "known"
	}
	if e.rxObservation {
		snapshot.RxObservation = "known"
	}
	return snapshot
}

// Status returns the full bounded status projection.
func (e *StyxBeaconEngine) Status() StyxStatus {
	if e == nil {
		return StyxStatus{
			Mode:        StyxModeOff,
			SensorState: "unavailable",
			Capability:  "missing",
			Top:         []StyxFlowSnapshot{},
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	status := StyxStatus{
		Enabled:                    e.settings.Enabled,
		Mode:                       e.settings.EffectiveMode(),
		Enforcing:                  e.settings.IsEnforcing(),
		SensorState:                e.sensorStateLocked(),
		Capability:                 "missing",
		FlowsTracked:               e.flows.Len(),
		FlowsEvicted:               e.flows.Evicted(),
		EventsTotal:                e.events,
		IncidentTotal:              e.emittedIncidents,
		SuppressedTotal:            e.suppressed,
		DroppedTotal:               e.dropped,
		OverflowTotal:              e.overflowRecords,
		Degraded:                   e.degraded,
		RxObservationAvailable:     e.rxObservation,
		DNSObservationAvailable:    e.dnsObservation,
		CanaryCorrelationAvailable: e.canary != nil,
		Top:                        e.flows.Top(styxStatusTopFlows),
	}
	if e.flowCapability {
		status.Capability = "known"
	}
	return status
}

// StyxIncident is one detector finding. It is evidence only: Action is always
// "none" because the Go side never enforces egress policy by itself. It lives
// next to the status projection because findings and status are the only data
// that leave the detector.
type StyxIncident struct {
	ID               string    `json:"id"`
	TimestampUTC     time.Time `json:"timestampUtc"`
	Severity         Severity  `json:"severity"`
	Score            int       `json:"score"`
	ResponseScore    int       `json:"responseScore"`
	PID              int       `json:"pid"`
	Process          string    `json:"process"`
	ProcessPath      string    `json:"processPath,omitempty"`
	LocalPort        uint16    `json:"localPort,omitempty"`
	Remote           string    `json:"remote"`
	EventType        string    `json:"eventType"`
	Category         string    `json:"category"`
	Signals          []string  `json:"signals"`
	RuleIDs          []string  `json:"ruleIds"`
	Decision         string    `json:"decision"`
	Action           string    `json:"action"`
	Outcome          string    `json:"outcome"`
	Summary          string    `json:"summary"`
	TxBytes          uint64    `json:"txBytes"`
	RxBytes          uint64    `json:"rxBytes"`
	PCR              float64   `json:"pcr,omitempty"`
	PCRExfil         bool      `json:"pcrExfil,omitempty"`
	IntervalSamples  int64     `json:"intervalSamples"`
	CanaryCorrelated bool      `json:"canaryCorrelated"`
	Whitelisted      bool      `json:"whitelisted,omitempty"`
}

// StyxProgramDestination aggregates live outbound traffic from a program to
// one remote endpoint (enriched with GeoIP/ASN by the control plane).
type StyxProgramDestination struct {
	IP          string    `json:"ip"`
	Port        uint16    `json:"port"`
	LocalPort   uint16    `json:"localPort,omitempty"`
	TxBytes     uint64    `json:"txBytes"`
	RxBytes     uint64    `json:"rxBytes"`
	Connections int       `json:"connections"`
	LastSeen    time.Time `json:"lastSeen"`
}

// StyxProgramTrafficSummary aggregates live TCP traffic per Windows executable.
type StyxProgramTrafficSummary struct {
	Process      string                   `json:"process"`
	ProcessPath  string                   `json:"processPath,omitempty"`
	PIDs         []int                    `json:"pids"`
	Connections  int                      `json:"connections"`
	TxBytes      uint64                   `json:"txBytes"`
	RxBytes      uint64                   `json:"rxBytes"`
	TotalBytes   uint64                   `json:"totalBytes"`
	LastSeen     time.Time                `json:"lastSeen"`
	Destinations []StyxProgramDestination `json:"destinations"`
}

// buildIncidentLocked renders one finding from a flow aggregate. It never
// includes command lines, credentials or payload bytes; the summary is bounded
// to counters, rule identifiers and the peer tuple.
func (e *StyxBeaconEngine) buildIncidentLocked(aggregate *FlowAggregate, now time.Time, canaryCorrelated bool) StyxIncident {
	key := aggregate.Key
	process := aggregate.Comm
	if process == "" {
		process = "unknown"
	}
	signals := append([]string(nil), aggregate.LastSignals...)
	rules := append([]string(nil), aggregate.LastRules...)
	severity := SeverityHigh
	if aggregate.LastScore >= 250 {
		severity = SeverityCritical
	}
	summary := fmt.Sprintf("Styx beacon/exfiltration evidence: pid=%d comm=%s remote=%s signals=%s tx=%d rx=%d samples=%d score=%d",
		key.PID, process, key.Remote(), strings.Join(signals, "+"), aggregate.TxBytes, aggregate.RxBytes, aggregate.Samples, aggregate.LastScore)
	if !e.rxObservation && slices.Contains(rules, StyxBeaconRuleAsymmetry) {
		summary += " (rx telemetry unavailable; volume+canary correlation, no ratio claim)"
	}
	pcr, pcrExfil := EvaluatePhase2PCR(aggregate.TxBytes, aggregate.RxBytes, e.rxObservation && aggregate.RxObservationAvailable)
	return StyxIncident{
		ID:               fmt.Sprintf("INC-STYX-BEACON-%d-%d", now.UnixNano(), aggregate.LastScore),
		TimestampUTC:     now,
		Severity:         severity,
		Score:            aggregate.LastScore,
		ResponseScore:    aggregate.LastScore,
		PID:              key.PID,
		Process:          sanitizeStyxProcess(process),
		ProcessPath:      aggregate.ProcessPath,
		LocalPort:        aggregate.LocalPort,
		Remote:           key.Remote(),
		EventType:        aggregate.LastEvent,
		Category:         aggregate.LastCategory,
		Signals:          signals,
		RuleIDs:          rules,
		Decision:         aggregate.LastDecision,
		Action:           "none",
		Outcome:          "recorded by the StyX beacon detector; no active response from this sensor",
		Summary:          summary,
		TxBytes:          aggregate.TxBytes,
		RxBytes:          aggregate.RxBytes,
		PCR:              pcr,
		PCRExfil:         pcrExfil,
		IntervalSamples:  aggregate.Samples,
		CanaryCorrelated: canaryCorrelated,
	}
}
