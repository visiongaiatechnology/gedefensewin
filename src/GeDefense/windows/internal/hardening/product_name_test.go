// STATUS: DIAMANT VGT SUPREME
package hardening

import "testing"

func TestNormalizeWindowsProductName(t *testing.T) {
	cases := []struct {
		name  string
		build string
		want  string
	}{
		{"Windows 10 Enterprise N LTSC 2024", "26100.9711", "Windows 11 Enterprise N LTSC 2024"},
		{"Windows 10 Pro", "22631.4317", "Windows 11 Pro"},
		{"Windows 10 Home", "22000", "Windows 11 Home"},
		{"Windows 10 Enterprise LTSC 2021", "19044.5011", "Windows 10 Enterprise LTSC 2021"},
		{"Windows 10 Pro", "19045.5011", "Windows 10 Pro"},
		{"Windows Server 2025 Standard", "26100.1742", "Windows Server 2025 Standard"},
		{"Windows 10 Server", "26100.1742", "Windows 10 Server"},
		{"Windows 11 Pro", "26100.9711", "Windows 11 Pro"},
		{"", "26100.9711", ""},
	}
	for _, tc := range cases {
		if got := normalizeWindowsProductName(tc.name, tc.build); got != tc.want {
			t.Fatalf("normalizeWindowsProductName(%q, %q) = %q, want %q", tc.name, tc.build, got, tc.want)
		}
	}
}
