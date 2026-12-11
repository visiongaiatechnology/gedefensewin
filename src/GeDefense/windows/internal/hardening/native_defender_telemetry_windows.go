// STATUS: PLATIN VGT SUPREME
//go:build windows

package hardening

import (
	"strings"
	"time"
)

// The Defender telemetry names mirror the PowerShell contract in
// engine/Modules/Vgt.Defender.psm1 so the existing UI keeps rendering measured
// values. Unknown raw enum values keep a nil name instead of guessing.
func defenderCloudBlockLevelName(value uint32) (string, bool) {
	switch value {
	case 0:
		return "Default", true
	case 1:
		return "Normal", true
	case 2:
		return "High", true
	case 4:
		return "HighPlus", true
	case 6:
		return "ZeroTolerance", true
	default:
		return "", false
	}
}

func defenderMapsReportingName(value uint32) (string, bool) {
	switch value {
	case 0:
		return "Disabled", true
	case 1:
		return "Basic", true
	case 2:
		return "Advanced", true
	default:
		return "", false
	}
}

func defenderSampleConsentName(value uint32) (string, bool) {
	switch value {
	case 0:
		return "AlwaysPrompt", true
	case 1:
		return "SendSafeSamples", true
	case 2:
		return "NeverSend", true
	case 3:
		return "SendAllSamples", true
	default:
		return "", false
	}
}

func defenderModeName(value uint32) (string, bool) {
	switch value {
	case 0:
		return "Disabled", true
	case 1:
		return "Enabled", true
	case 2:
		return "AuditMode", true
	default:
		return "", false
	}
}

func defenderASRActionName(value uint32) (string, bool) {
	switch value {
	case 0:
		return "Disabled", true
	case 1:
		return "Enabled", true
	case 2:
		return "AuditMode", true
	case 6:
		return "Warn", true
	default:
		return "", false
	}
}

// buildDefenderTelemetry assembles the nullable Defender snapshot from measured
// values only. Sections that this native audit cannot read stay nil and their
// availability flags stay false; nothing is synthesized from product defaults.
func buildDefenderTelemetry(result *Result, data *defenderAuditData) *DefenderTelemetry {
	preferences := &data.preferences
	telemetry := &DefenderTelemetry{
		CapturedUTC: result.TimestampUTC,
		SourcesAttempted: []string{
			"SCM:WinDefend",
			"MpClient:MpManagerStatusQueryEx",
			"Registry:Windows Defender",
			"Registry:Windows Defender Exploit Guard",
			"Registry:Signature Updates",
		},
		Available:                data.managementValid || preferences.available,
		ComputerStatusAvailable:  data.managementValid,
		PreferenceAvailable:      preferences.available,
		ThreatDetectionAvailable: false,
		ThreatQueryAvailable:     false,
		FirewallAvailable:        false,
		Status:                   buildDefenderStatus(result, data),
		Preference:               buildDefenderPreference(preferences),
		AttackSurfaceReduction:   buildDefenderASR(preferences),
		Exclusions:               nil,
		Threats:                  nil,
		Firewall:                 nil,
	}
	return telemetry
}

func buildDefenderStatus(result *Result, data *defenderAuditData) *DefenderStatus {
	status := &DefenderStatus{}
	measured := false
	if data.managementValid {
		status.AntivirusEnabled = auditBoolPointer(result.Defender)
		status.RealTimeProtectionEnabled = auditBoolPointer(result.RealTimeProtection)
		status.BehaviorMonitorEnabled = auditBoolPointer(result.BehaviorProtection)
		status.IoavProtectionEnabled = auditBoolPointer(result.IOAVProtection)
		status.OnAccessProtectionEnabled = auditBoolPointer(data.management.componentEnabled[mpComponentOnAccess])
		status.NISEnabled = auditBoolPointer(data.management.componentEnabled[mpComponentNIS])
		status.DefenderSignaturesOutOfDate = auditBoolPointer(data.management.productStatus&mpStatusDueAVSignature != 0)
		measured = true
	}
	if data.serviceMeasured {
		status.AMServiceEnabled = auditBoolPointer(result.DefenderService)
		measured = true
	}
	preferences := &data.preferences
	if preferences.tamperProtection != nil {
		status.IsTamperProtected = auditBoolPointer(result.TamperProtection)
		measured = true
	}
	if preferences.signatureVersion != nil {
		status.AntivirusSignatureVersion = auditStringPointer(*preferences.signatureVersion)
		measured = true
	}
	if preferences.signatureAgeKnown {
		status.AntivirusSignatureAge = auditIntPointer(preferences.signatureAgeDays)
		if preferences.signatureUpdated != nil {
			status.AntivirusSignatureLastUpdated = auditStringPointer(preferences.signatureUpdated.Format(time.RFC3339))
		}
		measured = true
	}
	if preferences.engineVersion != nil {
		status.AMEngineVersion = auditStringPointer(*preferences.engineVersion)
		measured = true
	}
	if !measured {
		return nil
	}
	return status
}

func buildDefenderPreference(preferences *defenderPreferenceData) *DefenderPrefs {
	report := &DefenderPrefs{}
	measured := false
	if preferences.cloudBlockLevel != nil {
		report.CloudBlockLevelRaw = auditIntPointer(int(*preferences.cloudBlockLevel))
		if name, ok := defenderCloudBlockLevelName(*preferences.cloudBlockLevel); ok {
			report.CloudBlockLevel = auditStringPointer(name)
		}
		measured = true
	}
	if preferences.mapsReporting != nil {
		report.MAPSReportingRaw = auditIntPointer(int(*preferences.mapsReporting))
		if name, ok := defenderMapsReportingName(*preferences.mapsReporting); ok {
			report.MAPSReporting = auditStringPointer(name)
		}
		measured = true
	}
	if preferences.submitSamplesConsent != nil {
		report.SubmitSamplesConsentRaw = auditIntPointer(int(*preferences.submitSamplesConsent))
		if name, ok := defenderSampleConsentName(*preferences.submitSamplesConsent); ok {
			report.SubmitSamplesConsent = auditStringPointer(name)
		}
		measured = true
	}
	if preferences.puaProtection != nil {
		report.PUAProtectionRaw = auditIntPointer(int(*preferences.puaProtection))
		if name, ok := defenderModeName(*preferences.puaProtection); ok {
			report.PUAProtection = auditStringPointer(name)
		}
		measured = true
	}
	if preferences.networkProtection != nil {
		report.NetworkProtectionRaw = auditIntPointer(int(*preferences.networkProtection))
		if name, ok := defenderModeName(*preferences.networkProtection); ok {
			report.NetworkProtection = auditStringPointer(name)
		}
		measured = true
	}
	if preferences.controlledFolderAccess != nil {
		report.ControlledFolderAccessRaw = auditIntPointer(int(*preferences.controlledFolderAccess))
		if name, ok := defenderModeName(*preferences.controlledFolderAccess); ok {
			report.ControlledFolderAccess = auditStringPointer(name)
		}
		measured = true
	}
	if !measured {
		return nil
	}
	return report
}

func buildDefenderASR(preferences *defenderPreferenceData) *ASRTelemetry {
	if !preferences.asrRulesAvailable {
		return nil
	}
	report := &ASRTelemetry{
		Available:        true,
		Rules:            make([]ASRRuleState, 0, len(asrRuleDefinitions)),
		RecommendedCount: len(asrRuleDefinitions),
	}
	for _, definition := range asrRuleDefinitions {
		state := ASRRuleState{ID: definition.ID, Label: auditStringPointer(definition.Label), Recommended: true}
		action, configured := preferences.asrActions[strings.ToLower(definition.ID)]
		if configured {
			state.Configured = true
			state.Action = auditIntPointer(int(action))
			name, known := defenderASRActionName(action)
			if known {
				state.ActionName = auditStringPointer(name)
			}
			switch name {
			case "Enabled":
				report.EnabledCount++
			case "AuditMode":
				report.AuditCount++
			case "Warn":
				report.WarnCount++
			}
		} else {
			report.RecommendedMissing = append(report.RecommendedMissing, definition.ID)
		}
		report.Rules = append(report.Rules, state)
	}
	report.ConfiguredCount = len(preferences.asrActions)
	return report
}
