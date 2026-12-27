// STATUS: DIAMANT VGT SUPREME
package spyware

import (
	"testing"
	"time"
)

func TestBYOVDAllowsDriverStoreRelativeAndPseudoDrivers(t *testing.T) {
	now := time.Now().UTC()
	posture := SecurityPosture{VulnerableDriverBlocklistEnabled: true, HVCIEnabled: true}

	if f := ClassifyDriverService(DriverService{Name: "Ntfs", Type: 2, ImagePath: ""}, posture, now); f != nil {
		t.Fatalf("built-in Ntfs pseudo-driver falsely flagged: %+v", f)
	}
	if f := ClassifyDriverService(DriverService{Name: "i3chost", Type: 1, ImagePath: `C:\WINDOWS\System32\DriverStore\FileRepository\i3chost.inf_amd64_1234\i3chost.sys`, Signature: "embedded"}, posture, now); f != nil {
		t.Fatalf("signed DriverStore driver falsely flagged: %+v", f)
	}
	if !isCanonicalDriverPath(`System32\drivers\tcpip.sys`) {
		t.Fatal("relative System32\\drivers path rejected")
	}
	if !isCanonicalDriverPath(`C:\WINDOWS\System32\DriverStore\FileRepository\foo\bar.sys`) {
		t.Fatal("DriverStore path rejected")
	}
	if isCanonicalDriverPath(`System32\drivers\..\..\Temp\evil.sys`) {
		t.Fatal("traversal path accepted as canonical driver path")
	}

	// Known vulnerable BYOVD must stay CRITICAL even without path.
	vuln := ClassifyDriverService(DriverService{Name: "RTCore64", Type: 1, ImagePath: `C:\Temp\RTCore64.sys`, Signature: "valid"}, posture, now)
	if vuln == nil || vuln.Severity != SeverityCritical {
		t.Fatalf("known vulnerable BYOVD driver escaped CRITICAL: %+v", vuln)
	}
	// Unsigned non-canonical driver must still alert HIGH.
	rogue := ClassifyDriverService(DriverService{Name: "evil", Type: 1, ImagePath: `C:\Temp\evil.sys`, Signature: "unsigned"}, posture, now)
	if rogue == nil || rogue.Severity != SeverityHigh {
		t.Fatalf("unsigned temp driver escaped HIGH: %+v", rogue)
	}
}

func TestIFEOUpdateNotificationSystrayDowngradedOnly(t *testing.T) {
	now := time.Now().UTC()
	tweak := ClassifyPersistence(PersistenceObservation{
		Kind:        PersistenceIFEO,
		KeyPath:     `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sihclient.exe`,
		ValueName:   "Debugger",
		ValueData:   "systray.exe",
		ObservedUTC: now,
	})
	if tweak == nil || tweak.Severity != SeverityInfo {
		t.Fatalf("expected INFO severity for sihclient systray tweak, got %+v", tweak)
	}

	// Security-sensitive IFEO target or custom binary must remain CRITICAL.
	for _, obs := range []PersistenceObservation{
		{
			Kind: PersistenceIFEO, KeyPath: `HKLM\...\Image File Execution Options\utilman.exe`,
			ValueName: "Debugger", ValueData: "systray.exe", ObservedUTC: now,
		},
		{
			Kind: PersistenceIFEO, KeyPath: `HKLM\...\Image File Execution Options\sihclient.exe`,
			ValueName: "Debugger", ValueData: `C:\Temp\evil.exe`, ObservedUTC: now,
		},
		{
			Kind: PersistenceIFEO, KeyPath: `HKLM\...\Image File Execution Options\sihclient.exe`,
			ValueName: "Debugger", ValueData: "systray.exe /c evil", ObservedUTC: now,
		},
	} {
		f := ClassifyPersistence(obs)
		if f == nil || f.Severity != SeverityCritical {
			t.Fatalf("malicious IFEO case downgraded: obs=%+v finding=%+v", obs, f)
		}
	}
}
