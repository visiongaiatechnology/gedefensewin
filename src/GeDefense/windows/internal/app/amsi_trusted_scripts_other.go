// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package app

import (
	"errors"
	"os"
)

func openTrustedScriptFile(path string) (*os.File, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, 0, errors.New("script must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	return file, info.Size(), nil
}
