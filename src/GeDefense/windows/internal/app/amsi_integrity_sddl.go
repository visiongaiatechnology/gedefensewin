// STATUS: DIAMANT VGT SUPREME
package app

import (
	"strconv"
	"strings"
)

// hasWeakAMSIProviderDACL checks an SDDL DACL string for allow ACEs granting
// write, modify, delete, full control, or ownership rights to low-privilege
// principals (Everyone, Users, Authenticated Users, App Packages, Anonymous,
// Guests, Interactive).
func hasWeakAMSIProviderDACL(sddl string) (bool, string) {
	idx := strings.Index(sddl, "D:")
	if idx < 0 {
		return true, "missing DACL"
	}
	rest := sddl[idx+2:]
	if sIdx := strings.Index(rest, "S:"); sIdx >= 0 {
		rest = rest[:sIdx]
	}
	untrusted := map[string]bool{
		"WD": true, // Everyone
		"BU": true, // Builtin Users
		"AU": true, // Authenticated Users
		"IU": true, // Interactive
		"AN": true, // Anonymous
		"BG": true, // Guests
		"AC": true, // All Application Packages
		"S-1-15-2-2": true, // All Restricted Application Packages
	}
	const dangerousMask uint64 = 0x10000000 | // GENERIC_ALL
		0x40000000 | // GENERIC_WRITE
		0x00010000 | // DELETE
		0x00040000 | // WRITE_DAC
		0x00080000 | // WRITE_OWNER
		0x00000002 | // FILE_WRITE_DATA
		0x00000004 | // FILE_APPEND_DATA
		0x00000010 | // FILE_WRITE_EA
		0x00000100 // FILE_WRITE_ATTRIBUTES
	for _, segment := range strings.Split(rest, "(") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		if end := strings.IndexByte(segment, ')'); end >= 0 {
			segment = segment[:end]
		}
		parts := strings.Split(segment, ";")
		if len(parts) < 6 {
			continue
		}
		if parts[0] != "A" && parts[0] != "OA" {
			continue
		}
		trustee := strings.ToUpper(strings.TrimSpace(parts[5]))
		if !untrusted[trustee] {
			continue
		}
		rights := strings.ToUpper(strings.TrimSpace(parts[2]))
		if strings.HasPrefix(rights, "0X") {
			if mask, err := strconv.ParseUint(rights[2:], 16, 64); err == nil {
				if mask&dangerousMask != 0 {
					return true, "untrusted trustee " + trustee + " has write mask " + rights
				}
			}
			continue
		}
		for i := 0; i+2 <= len(rights); i += 2 {
			tok := rights[i : i+2]
			switch tok {
			case "FA", "FW", "GA", "GW", "SD", "WD", "WO", "KW", "WP", "CC", "DC":
				return true, "untrusted trustee " + trustee + " has right " + tok
			}
		}
	}
	return false, ""
}
