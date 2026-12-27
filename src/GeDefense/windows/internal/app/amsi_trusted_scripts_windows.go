// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"os"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

func openTrustedScriptFile(path string) (*os.File, int64, error) {
	file, meta, err := winapi.OpenRegularFileNoReparse(path)
	if err != nil {
		return nil, 0, err
	}
	return file, meta.Size, nil
}
