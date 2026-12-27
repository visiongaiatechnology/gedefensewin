// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package atomic

import (
	"os"
	"path/filepath"
)

// WriteFile commits payload through a 0600 temporary file in the target
// directory and an atomic rename so crashes never leave a partially written
// file.
func WriteFile(path, tempPattern string, payload []byte) error {
	if tempPattern == "" {
		tempPattern = ".vgt-state-*.tmp"
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, tempPattern)
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err = temporary.Chmod(0o600); err == nil {
		_, err = temporary.Write(payload)
	}
	if err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
