// STATUS: PLATIN VGT SUPREME
//go:build windows

package hardening

import (
	"context"
	"syscall"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// Read-only registry locations for the firewall, kernel and policy posture
// checks. Every value is read with the bounded winapi registry helpers.
const (
	firewallPolicyPath       = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	deviceGuardPath          = `SYSTEM\CurrentControlSet\Control\DeviceGuard`
	hvciScenarioPath         = deviceGuardPath + `\Scenarios\HypervisorEnforcedCodeIntegrity`
	credentialGuardPath      = deviceGuardPath + `\Scenarios\CredentialGuard`
	ciConfigPath             = `SYSTEM\CurrentControlSet\Control\CI\Config`
	lsaPath                  = `SYSTEM\CurrentControlSet\Control\Lsa`
	lanmanServerPath         = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	lanmanWorkstationPath    = `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	smb1DriverPath           = `SYSTEM\CurrentControlSet\Services\mrxsmb10`
	usbStoragePath           = `SYSTEM\CurrentControlSet\Services\USBSTOR`
	terminalServerPath       = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	scriptBlockLoggingPath   = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	moduleLoggingPath        = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging`
	uacPolicyPath            = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	firewallServiceName      = "MpsSvc"
	windowsUpdateServiceName = "wuauserv"
)

// auditFirewall reads the three Windows Firewall profiles from the documented
// SharedAccess policy store and corroborates the result with the live MpsSvc
// state. It also fills the DefenderTelemetry firewall section when present.
func (collector *auditCollector) auditFirewall(ctx context.Context) {
	profiles := []struct {
		name string
		path string
	}{
		{name: "Domain", path: firewallPolicyPath + `\DomainProfile`},
		{name: "Private", path: firewallPolicyPath + `\StandardProfile`},
		{name: "Public", path: firewallPolicyPath + `\PublicProfile`},
	}
	report := &FirewallReport{Profiles: make([]FirewallProfile, 0, len(profiles))}
	for _, profile := range profiles {
		field := "Firewall." + profile.name
		key, ok := collector.openRegistry(profile.path, "Firewall")
		if !ok {
			continue
		}
		value, err := key.ReadDWORD("EnableFirewall")
		if err != nil {
			collector.markUnverified(field)
			collector.markUnverified("Firewall")
			collector.closeRegistry(key, "Firewall")
			continue
		}
		enabled := value == 1
		item := FirewallProfile{Name: profile.name, Enabled: auditBoolPointer(enabled)}
		if inbound, inboundErr := key.ReadDWORD("DefaultInboundAction"); inboundErr == nil {
			if name, known := firewallActionName(inbound); known {
				item.DefaultInboundAction = auditStringPointer(name)
			}
		}
		if outbound, outboundErr := key.ReadDWORD("DefaultOutboundAction"); outboundErr == nil {
			if name, known := firewallActionName(outbound); known {
				item.DefaultOutboundAction = auditStringPointer(name)
			}
		}
		if notifications, notifyErr := key.ReadDWORD("DisableNotifications"); notifyErr == nil {
			item.NotifyOnListen = auditBoolPointer(notifications == 0)
		}
		collector.closeRegistry(key, "Firewall")
		report.Profiles = append(report.Profiles, item)
	}
	report.ProfileCount = len(report.Profiles)
	for _, profile := range report.Profiles {
		if profile.Enabled != nil && *profile.Enabled {
			report.EnabledProfileCount++
		}
	}
	report.Available = report.ProfileCount == len(profiles)
	profilesEnabled := report.Available && report.EnabledProfileCount == len(profiles)
	collector.result.Firewall = profilesEnabled
	if !report.Available {
		collector.markUnverified("Firewall")
	}
	// A configured but stopped firewall service is not an active firewall.
	service, serviceErr := winapi.QueryService(ctx, firewallServiceName)
	switch {
	case serviceErr != nil:
		collector.markUnverified("Firewall.Service")
	case !service.Present || !service.Running():
		collector.result.Firewall = false
	}
	if telemetry := collector.result.DefenderTelemetry; telemetry != nil {
		telemetry.Firewall = report
		telemetry.FirewallAvailable = report.Available
	}
}

func firewallActionName(value uint32) (string, bool) {
	switch value {
	case 0:
		return "Allow", true
	case 1:
		return "Block", true
	default:
		return "", false
	}
}

// auditKernelPosture measures Secure Boot and TPM through the existing native
// boot-posture helper and reads the DeviceGuard, code-integrity and LSA policy
// values from the registry. DeviceGuard scenario values are configuration
// state: the matching runtime marker is declared unverified when enabled.
func (collector *auditCollector) auditKernelPosture() {
	boot, err := winapi.MeasureBootPosture()
	if err != nil {
		collector.markUnverified("SecureBoot")
		collector.markUnverified("Tpm")
	} else {
		if boot.SecureBootKnown {
			collector.result.SecureBoot = boot.SecureBootEnabled
		} else {
			collector.markUnverified("SecureBoot")
		}
		if boot.TPMAvailable {
			collector.result.TPM = true
			// TPM presence/reachability is measured; "ready for use" is not.
			collector.markUnverified("Tpm.Ready")
		} else {
			collector.markUnverified("Tpm")
		}
	}
	collector.auditDeviceGuardScenarios()
	collector.auditVulnerableDriverBlocklist()
	collector.auditLSAPosture()
}

func (collector *auditCollector) auditDeviceGuardScenarios() {
	if key, ok := collector.openRegistry(deviceGuardPath, "Vbs"); ok {
		value, err := key.ReadDWORD("EnableVirtualizationBasedSecurity")
		switch {
		case err == nil:
			collector.result.VBS = value == 1
			if value == 1 {
				collector.markUnverified("Vbs.Runtime")
			}
		case winapi.IsRegistryValueMissing(err):
			collector.result.VBS = false
		default:
			collector.markUnverified("Vbs")
		}
		collector.closeRegistry(key, "Vbs")
	}
	if key, ok := collector.openRegistry(hvciScenarioPath, "MemoryIntegrity"); ok {
		value, err := key.ReadDWORD("Enabled")
		switch {
		case err == nil:
			collector.result.MemoryIntegrity = value == 1
			if value == 1 {
				collector.markUnverified("MemoryIntegrity.Runtime")
			}
		case winapi.IsRegistryValueMissing(err):
			collector.result.MemoryIntegrity = false
		default:
			collector.markUnverified("MemoryIntegrity")
		}
		collector.closeRegistry(key, "MemoryIntegrity")
	}
	if key, ok := collector.openRegistry(credentialGuardPath, "CredentialGuard"); ok {
		value, err := key.ReadDWORD("Enabled")
		switch {
		case err == nil:
			collector.result.CredentialGuard = value == 1
			if value == 1 {
				collector.markUnverified("CredentialGuard.Runtime")
			}
		case winapi.IsRegistryValueMissing(err):
			collector.result.CredentialGuard = false
		default:
			collector.markUnverified("CredentialGuard")
		}
		collector.closeRegistry(key, "CredentialGuard")
	}
}

func (collector *auditCollector) auditVulnerableDriverBlocklist() {
	key, ok := collector.openRegistry(ciConfigPath, "VulnerableDriverBlocklist")
	if !ok {
		return
	}
	defer collector.closeRegistry(key, "VulnerableDriverBlocklist")
	value, err := key.ReadDWORD("VulnerableDriverBlocklistEnable")
	if err != nil {
		collector.markUnverified("VulnerableDriverBlocklist")
		return
	}
	collector.result.VulnerableDriverBlocklist = value == 1
}

func (collector *auditCollector) auditLSAPosture() {
	key, ok := collector.openRegistry(lsaPath, "LsaProtection")
	if !ok {
		return
	}
	defer collector.closeRegistry(key, "LsaProtection")
	value, err := key.ReadDWORD("RunAsPPL")
	if err != nil {
		if winapi.IsRegistryValueMissing(err) {
			// RunAsPPLBoot is the boot-time companion value on newer builds.
			if bootValue, bootErr := key.ReadDWORD("RunAsPPLBoot"); bootErr == nil {
				collector.result.LSAProtection = bootValue == 1 || bootValue == 2
				return
			}
		}
		collector.markUnverified("LsaProtection")
		return
	}
	collector.result.LSAProtection = value == 1 || value == 2
}

// auditPolicyPosture covers the SMB, PowerShell logging, UAC, USB storage, RDP
// and Windows Update hardening controls. BitLocker volume protection is not
// natively readable without WMI/COM and is therefore declared unverified.
func (collector *auditCollector) auditPolicyPosture(ctx context.Context) {
	collector.auditSMBPosture()
	collector.auditPowerShellLoggingPosture()
	collector.auditUACPosture()
	collector.auditUSBStoragePosture()
	collector.auditRemoteDesktopPosture()
	collector.auditWindowsUpdatePosture(ctx)
	collector.markUnverified("BitLocker")
}

func (collector *auditCollector) auditSMBPosture() {
	known := true
	serverSignature := uint32(0)
	smb1 := uint32(0)
	if key, ok := collector.openRegistry(lanmanServerPath, "SmbHardening"); ok {
		var serverOK, smb1OK bool
		serverSignature, serverOK = collector.readRequiredDWORD(key, "RequireSecuritySignature", "SmbHardening")
		smb1, smb1OK = collector.readRequiredDWORD(key, "SMB1", "SmbHardening")
		known = known && serverOK && smb1OK
		collector.closeRegistry(key, "SmbHardening")
	} else {
		known = false
	}
	clientSignature := uint32(0)
	if key, ok := collector.openRegistry(lanmanWorkstationPath, "SmbHardening"); ok {
		var clientOK bool
		clientSignature, clientOK = collector.readRequiredDWORD(key, "RequireSecuritySignature", "SmbHardening")
		known = known && clientOK
		collector.closeRegistry(key, "SmbHardening")
	} else {
		known = false
	}
	driverDisabled, driverKnown := collector.smb1DriverDisabled()
	known = known && driverKnown
	if !known {
		return
	}
	collector.result.SMBHardening = serverSignature == 1 && clientSignature == 1 && smb1 == 0 && driverDisabled
}

func (collector *auditCollector) smb1DriverDisabled() (bool, bool) {
	key, err := winapi.OpenRegistryKey(syscall.HKEY_LOCAL_MACHINE, smb1DriverPath)
	if err != nil {
		if winapi.IsRegistryKeyMissing(err) {
			// No SMB1 driver service key means the driver is not installed.
			return true, true
		}
		collector.markUnverified("SmbHardening")
		return false, false
	}
	defer collector.closeRegistry(key, "SmbHardening")
	start, ok := collector.readRequiredDWORD(key, "Start", "SmbHardening")
	if !ok {
		return false, false
	}
	return start == 4, true
}

func (collector *auditCollector) readPolicyDWORDValue(path, name, field string) (uint32, bool) {
	key, ok := collector.openRegistry(path, field)
	if !ok {
		return 0, false
	}
	defer collector.closeRegistry(key, field)
	value, err := key.ReadDWORD(name)
	if err != nil {
		if winapi.IsRegistryValueMissing(err) {
			return 0, true // documented "policy not configured" state
		}
		collector.markUnverified(field)
		return 0, false
	}
	return value, true
}

func (collector *auditCollector) auditPowerShellLoggingPosture() {
	scriptBlock, scriptBlockOK := collector.readPolicyDWORDValue(scriptBlockLoggingPath, "EnableScriptBlockLogging", "PowerShellLogging")
	module, moduleOK := collector.readPolicyDWORDValue(moduleLoggingPath, "EnableModuleLogging", "PowerShellLogging")
	if !scriptBlockOK || !moduleOK {
		return
	}
	collector.result.PowerShellLogging = scriptBlock == 1 && module == 1
}

func (collector *auditCollector) auditUACPosture() {
	key, ok := collector.openRegistry(uacPolicyPath, "UACSecureDesktop")
	if !ok {
		return
	}
	defer collector.closeRegistry(key, "UACSecureDesktop")
	enableLUA, luaOK := collector.readRequiredDWORD(key, "EnableLUA", "UACSecureDesktop")
	secureDesktop, desktopOK := collector.readRequiredDWORD(key, "PromptOnSecureDesktop", "UACSecureDesktop")
	consent, consentOK := collector.readRequiredDWORD(key, "ConsentPromptBehaviorAdmin", "UACSecureDesktop")
	if !luaOK || !desktopOK || !consentOK {
		return
	}
	collector.result.UACSecureDesktop = enableLUA == 1 && secureDesktop == 1 && consent == 2
}

func (collector *auditCollector) auditUSBStoragePosture() {
	key, ok := collector.openRegistry(usbStoragePath, "UsbStorageBlocked")
	if !ok {
		return
	}
	defer collector.closeRegistry(key, "UsbStorageBlocked")
	start, startOK := collector.readRequiredDWORD(key, "Start", "UsbStorageBlocked")
	if !startOK {
		return
	}
	collector.result.USBStorageBlocked = start == 4
}

func (collector *auditCollector) auditRemoteDesktopPosture() {
	key, ok := collector.openRegistry(terminalServerPath, "RemoteDesktopDisabled")
	if !ok {
		return
	}
	defer collector.closeRegistry(key, "RemoteDesktopDisabled")
	deny, denyOK := collector.readRequiredDWORD(key, "fDenyTSConnections", "RemoteDesktopDisabled")
	if !denyOK {
		return
	}
	collector.result.RemoteDesktopDisabled = deny == 1
}

func (collector *auditCollector) auditWindowsUpdatePosture(ctx context.Context) {
	service, err := winapi.QueryService(ctx, windowsUpdateServiceName)
	if err != nil {
		collector.markUnverified("WindowsUpdate")
		return
	}
	if !service.Present {
		collector.result.WindowsUpdate = false
		return
	}
	if !service.StartTypeKnown {
		collector.markUnverified("WindowsUpdate")
		return
	}
	collector.result.WindowsUpdate = !service.Disabled()
}
