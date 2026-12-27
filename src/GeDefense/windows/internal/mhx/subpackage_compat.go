// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/containment"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/defender"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/network"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/sensor"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/styx"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/telemetry"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
	"net/netip"
	"time"
)

// Subpackage re-exports preserved for zero-churn incremental V7 modularization.
type (
	DNSTunnelIncident = network.DNSTunnelIncident
	DNSTunnelDetector = network.DNSTunnelDetector
)

func NewDNSTunnelDetector() *DNSTunnelDetector {
	return network.NewDNSTunnelDetector()
}

func EvaluatePhase2PCR(txBytes, rxBytes uint64, rxObserved bool) (float64, bool) {
	return styx.EvaluatePhase2PCR(txBytes, rxBytes, rxObserved)
}

func CountsAsQUICConnectionAttempt(dstPort uint16, payload []byte) bool {
	return styx.CountsAsQUICConnectionAttempt(dstPort, payload)
}

func DecodePowerShellCommand(commandLine string) (string, string, bool, error) {
	return containment.DecodePowerShellCommand(commandLine)
}

func isKnownLolbinImage(image string) bool {
	return containment.IsKnownLolbinImage(image)
}

func isTelemetryProcess(imagePath string) bool {
	return telemetry.IsTelemetryProcess(imagePath)
}

func applyGhostModeEffects(enable bool) error {
	return telemetry.ApplyGhostModeEffects(enable)
}

func splitWindowsCommandLine(input string) ([]string, error) {
	return containment.SplitWindowsCommandLine(input)
}

const maxEncodedCommandBytes = containment.MaxEncodedCommandBytes

func isEncodedCommandSwitch(argument string) bool {
	return containment.IsEncodedCommandSwitch(argument)
}

// StyX subpackage re-exports (W2-S2).
const (
	StyxModeOff              = styx.StyxModeOff
	StyxModeObserve          = styx.StyxModeObserve
	StyxModeMonitor          = styx.StyxModeMonitor
	StyxModeEnforce          = styx.StyxModeEnforce
	StyxMaxAllowlistEntries  = styx.StyxMaxAllowlistEntries
	StyxMaxDNSResolvers      = styx.StyxMaxDNSResolvers
	StyxMinBlockPrefixBitsV4 = styx.StyxMinBlockPrefixBitsV4
	StyxMinBlockPrefixBitsV6 = styx.StyxMinBlockPrefixBitsV6
	StyXDNSPlainPort         = styx.StyXDNSPlainPort
	StyXDNSDoTLSPort         = styx.StyXDNSDoTLSPort
)

type (
	StyxBeaconThresholds = styx.StyxBeaconThresholds
	StyxSettings         = styx.StyxSettings
	StyxPolicyVerdict    = styx.StyxPolicyVerdict
	StyxPolicyRequest    = styx.StyxPolicyRequest
	StyxPolicyDecision   = styx.StyxPolicyDecision
	FlowKey              = styx.FlowKey
	StyxFlowSample       = styx.StyxFlowSample
	FlowAggregate        = styx.FlowAggregate
	StyxFlowSnapshot     = styx.StyxFlowSnapshot
	styxEnforceConfig    = styx.EnforceConfig
	styxEnforceState     = styx.EnforceState
	styxEnforcer         = styx.Enforcer
	styxFlowTable        = styx.FlowTable
)

func DefaultStyxBeaconThresholds() StyxBeaconThresholds { return styx.DefaultStyxBeaconThresholds() }
func DefaultStyxSettings() StyxSettings                 { return styx.DefaultStyxSettings() }
func NormalizeStyxSettings(in StyxSettings) (StyxSettings, error) {
	return styx.NormalizeStyxSettings(in)
}
func StyxMetadataVetoPrefixes() []netip.Prefix             { return styx.StyxMetadataVetoPrefixes() }
func StyxCanonicalPrefix(raw string) (netip.Prefix, error) { return styx.StyxCanonicalPrefix(raw) }
func StyxCanonicalAllowPrefix(raw string) (netip.Prefix, error) {
	return styx.StyxCanonicalAllowPrefix(raw)
}
func StyxNormalizeDestination(d netip.Addr) (netip.Addr, error) {
	return styx.StyxNormalizeDestination(d)
}
func StyxMetadataVetoMatch(d netip.Addr) (netip.Prefix, bool) {
	return styx.StyxMetadataVetoMatch(d)
}
func StyxICMPv6NDExempt(proto, icmpType uint8) bool { return styx.StyxICMPv6NDExempt(proto, icmpType) }
func StyxValidateBlockablePrefix(p netip.Prefix) error {
	return styx.StyxValidateBlockablePrefix(p)
}
func StyxBlockableHostPrefix(d netip.Addr) (netip.Prefix, error) {
	return styx.StyxBlockableHostPrefix(d)
}
func StyxEvaluatePolicy(s StyxSettings, r StyxPolicyRequest) StyxPolicyDecision {
	return styx.StyxEvaluatePolicy(s, r)
}
func newStyxEnforcer() styxEnforcer    { return styx.NewEnforcer() }
func newStyxFlowTable() *styxFlowTable { return styx.NewFlowTable() }
func saturatingAdd(l, r uint64) uint64 { return styx.SaturatingAdd(l, r) }

const (
	MaxTrackedBeaconFlows = styx.MaxTrackedBeaconFlows
	MaxFlowsPerPID        = styx.MaxFlowsPerPID
	MaxIncidentsPerMinute = styx.MaxIncidentsPerMinute
	FlowTTL               = styx.FlowTTL
	styxProtoTCP          = styx.ProtoTCP
	styxProtoUDP          = styx.ProtoUDP
	styxProtoICMPv6       = styx.ProtoICMPv6
	styxProtoUnknown      = styx.ProtoUnknown
)

func styxNormalizeMode(mode string) (string, error) {
	return styx.NormalizeMode(mode)
}

// W2-S3 subpackage re-exports.
type (
	TerminationTarget = containment.TerminationTarget
	boundedDedupe     = telemetry.BoundedDedupe
)

func IsProtectedOSProcess(image, path string) bool {
	return containment.IsProtectedOSProcess(image, path)
}

func newBoundedDedupe(capacity int) *boundedDedupe {
	return telemetry.NewBoundedDedupe(capacity)
}

// W2-S4 sensor & defender subpackage re-exports.
const defenderOperationalChannel = defender.OperationalChannel

var defenderEventIDs = defender.EventIDs

type (
	defenderEvent   = defender.Event
	defenderWatcher = defender.Watcher
)

func superviseSensor(ctx context.Context, name string, run func(context.Context) error, faults chan<- error, initial, maximum time.Duration) {
	sensor.SuperviseSensor(ctx, name, run, faults, initial, maximum)
}

func parseDefenderRecord(record winapi.EventLogRecord) (defenderEvent, error) {
	return defender.ParseRecord(record)
}

func eventLogStreamEnded(ctx context.Context, streamFaults <-chan error) error {
	return defender.EventLogStreamEnded(ctx, streamFaults)
}

func truncateEventLogText(value string, maximum int) string {
	return defender.TruncateEventLogText(value, maximum)
}

func isEventLogAccessDeniedError(err error) bool { return sensor.IsEventLogAccessDeniedError(err) }
func isEventLogChannelUnavailableError(err error) bool {
	return sensor.IsEventLogChannelUnavailableError(err)
}
