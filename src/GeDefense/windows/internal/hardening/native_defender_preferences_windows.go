// STATUS: PLATIN VGT SUPREME
//go:build windows

package hardening

import (
	"encoding/binary"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

type defenderPreferenceData struct {
	available              bool
	puaProtection          *uint32
	cloudBlockLevel        *uint32
	mapsReporting          *uint32
	submitSamplesConsent   *uint32
	networkProtection      *uint32
	controlledFolderAccess *uint32
	tamperProtection       *uint32
	signatureVersion       *string
	engineVersion          *string
	signatureUpdated       *time.Time
	signatureAgeDays       int
	signatureAgeKnown      bool
	asrActions             map[string]uint32
	asrRulesAvailable      bool
}

// readDefenderPreferences reads the preference, exploit-guard and signature
// registry values. Missing policy values are treated as "not configured";
// unreadable values mark the matching field unverified.
func (collector *auditCollector) readDefenderPreferences() defenderPreferenceData {
	preferences := defenderPreferenceData{signatureAgeDays: -1}
	collector.readDefenderRootPreferences(&preferences)
	collector.readDefenderSpynetPreferences(&preferences)
	collector.readDefenderEnginePreferences(&preferences)
	collector.readDefenderFeaturePreferences(&preferences)
	collector.readDefenderExploitGuardPreferences(&preferences)
	collector.readDefenderSignatureMetadata(&preferences)
	return preferences
}

func (collector *auditCollector) readDefenderRootPreferences(preferences *defenderPreferenceData) {
	key, ok := collector.openRegistry(defenderRootPath)
	if !ok {
		return
	}
	defer collector.closeRegistry(key)
	if value, err := key.ReadDWORD("PUAProtection"); err == nil {
		preferences.puaProtection = &value
		preferences.available = true
	}
}

func (collector *auditCollector) readDefenderSpynetPreferences(preferences *defenderPreferenceData) {
	key, ok := collector.openRegistry(defenderSpynetPath)
	if !ok {
		return
	}
	defer collector.closeRegistry(key)
	if value, err := key.ReadDWORD("SpyNetReporting"); err == nil {
		preferences.mapsReporting = &value
		preferences.available = true
	}
	if value, err := key.ReadDWORD("SubmitSamplesConsent"); err == nil {
		preferences.submitSamplesConsent = &value
	}
}

func (collector *auditCollector) readDefenderEnginePreferences(preferences *defenderPreferenceData) {
	key, ok := collector.openRegistry(defenderMpEnginePath)
	if !ok {
		return
	}
	defer collector.closeRegistry(key)
	if value, err := key.ReadDWORD("MpCloudBlockLevel"); err == nil {
		preferences.cloudBlockLevel = &value
	}
}

func (collector *auditCollector) readDefenderFeaturePreferences(preferences *defenderPreferenceData) {
	key, ok := collector.openRegistry(defenderFeaturesPath)
	if !ok {
		return
	}
	defer collector.closeRegistry(key)
	if value, err := key.ReadDWORD("TamperProtection"); err == nil {
		preferences.tamperProtection = &value
	}
}

func (collector *auditCollector) readDefenderExploitGuardPreferences(preferences *defenderPreferenceData) {
	if key, ok := collector.openRegistry(defenderCFAPath); ok {
		if value, err := key.ReadDWORD("EnableControlledFolderAccess"); err == nil {
			preferences.controlledFolderAccess = &value
			preferences.available = true
		} else if !winapi.IsRegistryValueMissing(err) {
			collector.markUnverified("ControlledFolderAccess")
		}
		collector.closeRegistry(key)
	}
	if key, ok := collector.openRegistry(defenderNetworkProtectionPath); ok {
		if value, err := key.ReadDWORD("EnableNetworkProtection"); err == nil {
			preferences.networkProtection = &value
			preferences.available = true
		} else if !winapi.IsRegistryValueMissing(err) {
			collector.markUnverified("NetworkProtection")
		}
		collector.closeRegistry(key)
	}
	key, ok := collector.openRegistry(defenderASRRulesPath)
	if !ok {
		return
	}
	defer collector.closeRegistry(key)
	preferences.asrActions = make(map[string]uint32, len(asrRuleDefinitions))
	preferences.asrRulesAvailable = true
	for _, rule := range asrRuleDefinitions {
		action, err := key.ReadDWORD(rule.ID)
		if err != nil {
			if winapi.IsRegistryValueMissing(err) {
				continue
			}
			preferences.asrRulesAvailable = false
			collector.markUnverified("ASRRules")
			return
		}
		preferences.asrActions[strings.ToLower(rule.ID)] = action
	}
}

// readDefenderFileTime accepts the Defender signature timestamp in both
// representations observed on supported builds: REG_QWORD and an 8-byte
// little-endian REG_BINARY FILETIME.
func readDefenderFileTime(key winapi.RegistryKey, name string) (time.Time, bool) {
	valueType, data, err := key.ReadValue(name, 16)
	if err != nil {
		return time.Time{}, false
	}
	switch valueType {
	case winapi.RegistryValueQWORD, winapi.RegistryValueBinary:
		if len(data) != 8 {
			return time.Time{}, false
		}
	default:
		return time.Time{}, false
	}
	return winFileTimeToTime(binary.LittleEndian.Uint64(data))
}

func (collector *auditCollector) readDefenderSignatureMetadata(preferences *defenderPreferenceData) {
	key, ok := collector.openRegistry(defenderSignatureUpdatesPath)
	if !ok {
		return
	}
	defer collector.closeRegistry(key)
	if version, err := key.ReadSZ("AVSignatureVersion", 128); err == nil && version != "" {
		preferences.signatureVersion = &version
		preferences.available = true
	}
	if engineVersion, err := key.ReadSZ("EngineVersion", 128); err == nil && engineVersion != "" {
		preferences.engineVersion = &engineVersion
	}
	updated, ok := readDefenderFileTime(key, "SignaturesLastUpdated")
	if !ok {
		return
	}
	preferences.signatureUpdated = &updated
	if age, valid := signatureAgeDays(updated, time.Now().UTC()); valid {
		preferences.signatureAgeDays = age
		preferences.signatureAgeKnown = true
	}
}
