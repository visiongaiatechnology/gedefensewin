// STATUS: DIAMANT VGT SUPREME
//go:build windows

package atomic

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/visiongaiatechnology/gedefense/windows/internal/cleanup"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// WriteFile commits payload through a 0600 temporary file in the target
// directory and an atomic MoveFileEx replace so crashes never leave a
// partially written file.
func WriteFile(path, tempPattern string, payload []byte) (err error) {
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
	defer cleanup.RemoveInto(&err, temporaryPath)
	if err = temporary.Chmod(0o600); err == nil {
		_, err = temporary.Write(payload)
	}
	if err == nil {
		err = temporary.Sync()
	}
	err = errors.Join(err, temporary.Close())
	if err != nil {
		return err
	}
	return winapi.MoveFileReplace(temporaryPath, path)
}
