// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateServiceNameBoundaries(t *testing.T) {
	valid := []string{"VGTGeDefense", "VGTGeDefense-Windows", "A", strings.Repeat("a", pplMaxServiceNameChars)}
	for _, name := range valid {
		if err := ValidateServiceName(name); err != nil {
			t.Fatalf("ValidateServiceName(%q) rejected a valid name: %v", name, err)
		}
	}
	invalid := []string{
		"",
		strings.Repeat("a", pplMaxServiceNameChars+1),
		"VGT\x00GeDefense",
		`VGT\GeDefense`,
		"VGT/GeDefense",
		"VGT\tGeDefense",
		"VGT\nGeDefense",
	}
	for _, name := range invalid {
		if err := ValidateServiceName(name); err == nil {
			t.Fatalf("ValidateServiceName(%q) accepted an invalid name", name)
		}
	}
}

func TestPPLContextPlausibility(t *testing.T) {
	if (PPLContext{}).Plausible() {
		t.Fatal("empty context must not be plausible")
	}
	partial := PPLContext{ELAMCertificateBound: true, ServiceBinarySigned: true}
	if partial.Plausible() {
		t.Fatal("context without MVI authorization must not be plausible")
	}
	full := PPLContext{ELAMCertificateBound: true, ServiceBinarySigned: true, SignerAuthorizedForMVI: true}
	if !full.Plausible() {
		t.Fatal("fully verified context must be plausible")
	}
}

func TestApplyAntimalwareLightProtectionFailsHonestlyWithoutELAM(t *testing.T) {
	state, err := ApplyAntimalwareLightProtection("VGTGeDefense", PPLContext{})
	if !errors.Is(err, ErrPPLUnavailable) {
		t.Fatalf("expected ErrPPLUnavailable, got %v", err)
	}
	if state != LaunchProtectionNone {
		t.Fatalf("state=%s, want none", state)
	}
	// A rejected context must be reported as a security/availability failure,
	// never as success and never with a fabricated stored state.
	partial := PPLContext{ELAMCertificateBound: true}
	if _, err := ApplyAntimalwareLightProtection("VGTGeDefense", partial); !errors.Is(err, ErrPPLUnavailable) {
		t.Fatalf("partial context must be rejected with ErrPPLUnavailable, got %v", err)
	}
}

func TestApplyAntimalwareLightProtectionValidatesNameBeforeSCM(t *testing.T) {
	full := PPLContext{ELAMCertificateBound: true, ServiceBinarySigned: true, SignerAuthorizedForMVI: true}
	if _, err := ApplyAntimalwareLightProtection("", full); err == nil {
		t.Fatal("empty service name must be rejected")
	}
	if _, err := ApplyAntimalwareLightProtection(strings.Repeat("a", pplMaxServiceNameChars+1), full); err == nil {
		t.Fatal("oversized service name must be rejected")
	}
	if _, err := LaunchProtectionStateOf("VGT\x00GeDefense"); err == nil {
		t.Fatal("NUL service name must be rejected before any SCM call")
	}
	if _, err := DisableLaunchProtection(""); err == nil {
		t.Fatal("empty service name must be rejected for disable")
	}
}

func TestLaunchProtectionStateString(t *testing.T) {
	cases := map[LaunchProtectionState]string{
		LaunchProtectionNone:             "none",
		LaunchProtectionWindows:          "windows",
		LaunchProtectionWindowsLight:     "windows_light",
		LaunchProtectionAntimalwareLight: "antimalware_light",
	}
	for state, want := range cases {
		if got := state.String(); got != want {
			t.Fatalf("state %d rendered %q, want %q", uint32(state), got, want)
		}
	}
	if got := LaunchProtectionState(77).String(); !strings.HasPrefix(got, "unknown_") {
		t.Fatalf("unknown state rendered %q", got)
	}
	if uint32(LaunchProtectionAntimalwareLight) != 3 {
		t.Fatal("SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT must be 3 (winsvc.h)")
	}
	if pplServiceConfigLaunchProtected != 12 {
		t.Fatal("SERVICE_CONFIG_LAUNCH_PROTECTED must be 12 (winsvc.h)")
	}
}
