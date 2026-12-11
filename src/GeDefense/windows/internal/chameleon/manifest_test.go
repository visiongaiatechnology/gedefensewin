// STATUS: DIAMANT VGT SUPREME
package chameleon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadManifestMissingAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := LoadManifest(filepath.Join(dir, "missing.json"))
	if err != nil || st.Active {
		t.Fatalf("missing manifest expected inert: st=%+v err=%v", st, err)
	}

	corruptPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(corruptPath, []byte(`{"schema":"wrong"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifest(corruptPath); err == nil {
		t.Fatal("expected invalid chameleon manifest to fail closed")
	}

	validPath := filepath.Join(dir, "chameleon.json")
	valid := `{"schema":"vgt-gedefense-chameleon-v1","install_id":"host-alpha-01","service_name":"SvcTelemetryNet","install_dir":"C:\\ProgramData\\SysCache","state_dir":"C:\\ProgramData\\SysState","public_port":27831,"neutral_unit_prefix":"sysdiag"}`
	if err := os.WriteFile(validPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = LoadManifest(validPath)
	if err != nil || !st.Active || st.InstallID != "host-alpha-01" || len(st.ProfileHash) != 64 {
		t.Fatalf("expected valid chameleon manifest, got st=%+v err=%v", st, err)
	}
}
