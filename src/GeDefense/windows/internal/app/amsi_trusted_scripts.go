// STATUS: DIAMANT VGT SUPREME
package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/protocol"
)

const (
	maxTrustedScriptFiles = 64
	maxTrustedScriptBytes = 512 << 10
)

var (
	trustedScriptSubdirs = []string{"engine", "xdr", "audit", "installer"}
	utf8BOMPrefix        = []byte{0xEF, 0xBB, 0xBF}
)

type trustedScriptPrefixEntry struct {
	canonicalPathLower string
	utf16Size          uint64
}

// trustedAMSIScripts holds cryptographic SHA-256 digests of GeDefense's own
// installed PowerShell scripts (.ps1/.psm1). ContentName alone is never
// trusted: non-truncated scripts require an exact full-content digest match,
// while scripts larger than protocol.MaxContentBytes require an exact 64 KiB
// prefix digest, exact declared UTF-16LE byte length, and an exact canonical
// path match against the protected install root.
type trustedAMSIScripts struct {
	fullDigests   map[[sha256.Size]byte]struct{}
	prefixDigests map[[sha256.Size]byte][]trustedScriptPrefixEntry
	count         int
}

func loadTrustedAMSIScripts(root string) *trustedAMSIScripts {
	trimmedRoot := strings.TrimSpace(root)
	if trimmedRoot == "" || !filepath.IsAbs(trimmedRoot) {
		return nil
	}
	cleanRoot := filepath.Clean(trimmedRoot)
	store := &trustedAMSIScripts{
		fullDigests:   make(map[[sha256.Size]byte]struct{}, 32),
		prefixDigests: make(map[[sha256.Size]byte][]trustedScriptPrefixEntry, 8),
	}
	for _, subdir := range trustedScriptSubdirs {
		baseDir := filepath.Join(cleanRoot, subdir)
		info, err := os.Lstat(baseDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		_ = filepath.WalkDir(baseDir, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if store.count >= maxTrustedScriptFiles {
				return filepath.SkipAll
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext != ".ps1" && ext != ".psm1" {
				return nil
			}
			cleanPath := filepath.Clean(path)
			rel, relErr := filepath.Rel(cleanRoot, cleanPath)
			if relErr != nil || rel == "." || strings.HasPrefix(rel, "..") {
				return nil
			}
			if store.addFile(cleanPath) {
				store.count++
			}
			return nil
		})
	}
	if store.count == 0 {
		return nil
	}
	return store
}

func (s *trustedAMSIScripts) addFile(cleanPath string) bool {
	file, size, err := openTrustedScriptFile(cleanPath)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	if size <= 0 || size > maxTrustedScriptBytes {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxTrustedScriptBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxTrustedScriptBytes {
		return false
	}
	if len(raw) <= protocol.MaxContentBytes {
		s.fullDigests[sha256.Sum256(raw)] = struct{}{}
	}
	utf8Text := string(bytes.TrimPrefix(raw, utf8BOMPrefix))
	utf16Bytes := encodeUTF16LEBytes(utf8Text)
	if len(utf16Bytes) == 0 {
		return false
	}
	if len(utf16Bytes) <= protocol.MaxContentBytes {
		s.fullDigests[sha256.Sum256(utf16Bytes)] = struct{}{}
		return true
	}
	prefixDigest := sha256.Sum256(utf16Bytes[:protocol.MaxContentBytes])
	canonical := normalizeCanonicalScriptPath(cleanPath)
	if canonical == "" {
		return false
	}
	s.prefixDigests[prefixDigest] = append(s.prefixDigests[prefixDigest], trustedScriptPrefixEntry{
		canonicalPathLower: canonical,
		utf16Size:          uint64(len(utf16Bytes)),
	})
	return true
}

func (s *trustedAMSIScripts) Matches(request amsi.Request) bool {
	if s == nil || len(request.Content) == 0 || len(request.Content) > protocol.MaxContentBytes {
		return false
	}
	digest := sha256.Sum256(request.Content)
	if !request.Truncated {
		if request.ContentSize != uint64(len(request.Content)) {
			return false
		}
		_, ok := s.fullDigests[digest]
		return ok
	}
	if len(request.Content) != protocol.MaxContentBytes {
		return false
	}
	entries, ok := s.prefixDigests[digest]
	if !ok || len(entries) == 0 {
		return false
	}
	canonical := normalizeCanonicalScriptPath(request.ContentName)
	if canonical == "" {
		return false
	}
	for _, entry := range entries {
		if entry.utf16Size == request.ContentSize && canonical == entry.canonicalPathLower {
			return true
		}
	}
	return false
}

func encodeUTF16LEBytes(text string) []byte {
	units := utf16.Encode([]rune(text))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func normalizeCanonicalScriptPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return ""
	}
	if len(trimmed) > 4 && strings.HasPrefix(trimmed, `\\?\`) {
		trimmed = trimmed[4:]
	}
	if !filepath.IsAbs(trimmed) {
		return ""
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == "" || cleaned == "." {
		return ""
	}
	return strings.ToLower(cleaned)
}
