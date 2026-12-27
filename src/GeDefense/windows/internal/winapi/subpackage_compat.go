// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"syscall"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi/etw"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi/firewall"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi/tpm"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi/window"
)

// Re-exports for zero-churn V7 modularization (W3-S2 / W3-S3).
type (
	BootPosture      = tpm.BootPosture
	RawInputListener = window.RawInputListener
	RECT             = window.RECT

	ETWSession                  = etw.ETWSession
	ThreatIntelligenceEvent     = etw.ThreatIntelligenceEvent
	ETWThreatIntelligenceStatus = etw.ETWThreatIntelligenceStatus
	ETWProviderConfig           = etw.ETWProviderConfig
	ETWConfig                   = etw.ETWConfig
	ETWEvent                    = etw.ETWEvent
	ETWProviderState            = etw.ETWProviderState
	ETWStatus                   = etw.ETWStatus

	FirewallProgramRule     = firewall.FirewallProgramRule
	FirewallRuleState       = firewall.FirewallRuleState
	FirewallDiff            = firewall.FirewallDiff
	FirewallSyncResult      = firewall.FirewallSyncResult
	FirewallProfileActions  = firewall.FirewallProfileActions
	FirewallProfileSnapshot = firewall.FirewallProfileSnapshot
	FirewallEngine          = firewall.FirewallEngine
)

var (
	GUIDKernelProcess      = etw.GUIDKernelProcess
	GUIDKernelFile         = etw.GUIDKernelFile
	GUIDDNSClient          = etw.GUIDDNSClient
	GUIDWMIActivity        = etw.GUIDWMIActivity
	GUIDCodeIntegrity      = etw.GUIDCodeIntegrity
	GUIDThreatIntelligence = etw.GUIDThreatIntelligence
)

const (
	ThreatIntelligenceKindUnknown                = etw.ThreatIntelligenceKindUnknown
	ThreatIntelligenceKindAllocVMRemote          = etw.ThreatIntelligenceKindAllocVMRemote
	ThreatIntelligenceKindWriteVMRemote          = etw.ThreatIntelligenceKindWriteVMRemote
	ThreatIntelligenceKindProtectVMRemote        = etw.ThreatIntelligenceKindProtectVMRemote
	ThreatIntelligenceKindMapViewRemote          = etw.ThreatIntelligenceKindMapViewRemote
	ThreatIntelligenceKindQueueUserAPCRemote     = etw.ThreatIntelligenceKindQueueUserAPCRemote
	ThreatIntelligenceKindSetThreadContextRemote = etw.ThreatIntelligenceKindSetThreadContextRemote
	ThreatIntelligenceKindSuspendThread          = etw.ThreatIntelligenceKindSuspendThread
	ThreatIntelligenceKindDriverEvents           = etw.ThreatIntelligenceKindDriverEvents
	ThreatIntelligenceKindDeviceEvents           = etw.ThreatIntelligenceKindDeviceEvents
	ThreatIntelligenceProviderName               = etw.ThreatIntelligenceProviderName
	ThreatIntelligenceReasonActive               = etw.ThreatIntelligenceReasonActive
	ThreatIntelligenceReasonInactive             = etw.ThreatIntelligenceReasonInactive
	ThreatIntelligenceReasonPending              = etw.ThreatIntelligenceReasonPending
	ThreatIntelligenceReasonUnsupported          = etw.ThreatIntelligenceReasonUnsupported

	SW_HIDE       = window.SW_HIDE
	SW_SHOWNORMAL = window.SW_SHOWNORMAL
	SW_MINIMIZE   = window.SW_MINIMIZE
	SW_MAXIMIZE   = window.SW_MAXIMIZE
	SW_RESTORE    = window.SW_RESTORE
	GWL_STYLE     = window.GWL_STYLE
)

func MeasureBootPosture() (BootPosture, error) { return tpm.MeasureBootPosture() }
func readWinRegDWORD(root syscall.Handle, subkey, name string) (uint32, error) {
	return tpm.ReadWinRegDWORD(root, subkey, name)
}

func EnumerateRawInputListeners() ([]RawInputListener, error) {
	return window.EnumerateRawInputListeners()
}
func ProtectWindowFromCapture(hwnd uintptr) error       { return window.ProtectWindowFromCapture(hwnd) }
func WindowCaptureProtected(hwnd uintptr) (bool, error) { return window.WindowCaptureProtected(hwnd) }
func GetWindowBounds(hwnd Handle) (RECT, error)         { return window.GetWindowBounds(hwnd) }
func FindWindowByPID(pid uint32) (Handle, error)        { return window.FindWindowByPID(pid) }
func FindGeDefenseWindow() (Handle, error)              { return window.FindGeDefenseWindow() }
func FindGeDefenseTrayWindow() (Handle, error)          { return window.FindGeDefenseTrayWindow() }
func ShowWindowState(hwnd Handle, state uint32) error   { return window.ShowWindowState(hwnd, state) }
func MinimizeWindow(hwnd Handle) error                  { return window.MinimizeWindow(hwnd) }
func MaximizeOrRestoreWindow(hwnd Handle) (bool, error) { return window.MaximizeOrRestoreWindow(hwnd) }
func CloseWindow(hwnd Handle) error                     { return window.CloseWindow(hwnd) }
func BringWindowToForeground(hwnd Handle) error         { return window.BringWindowToForeground(hwnd) }
func WindowState(hwnd Handle) (string, error)           { return window.WindowState(hwnd) }

func NewETWSession(cfg ETWConfig) (*ETWSession, error) { return etw.NewETWSession(cfg) }
func IsThreatIntelligenceProvider(guid syscall.GUID) bool {
	return etw.IsThreatIntelligenceProvider(guid)
}
func ThreatIntelligenceProviderConfig() ETWProviderConfig {
	return etw.ThreatIntelligenceProviderConfig()
}
func ClassifyThreatIntelligenceKeyword(keyword uint64) (string, bool) {
	return etw.ClassifyThreatIntelligenceKeyword(keyword)
}
func ParseThreatIntelligenceEvent(ev ETWEvent) (ThreatIntelligenceEvent, bool) {
	return etw.ParseThreatIntelligenceEvent(ev)
}
func ThreatIntelligenceKindIsRemoteByKeyword(keyword uint64) bool {
	return etw.ThreatIntelligenceKindIsRemoteByKeyword(keyword)
}

func NewFirewallEngine() *FirewallEngine { return firewall.NewFirewallEngine() }
func NormalizeFirewallProgram(program string) string {
	return firewall.NormalizeFirewallProgram(program)
}
func BuildFirewallRuleDiff(actual []FirewallRuleState, desired []FirewallProgramRule) (FirewallDiff, error) {
	return firewall.BuildFirewallRuleDiff(actual, desired)
}
func FirewallRuleFingerprint(rules []FirewallRuleState, group string) string {
	return firewall.FirewallRuleFingerprint(rules, group)
}
