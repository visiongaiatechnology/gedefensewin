// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// Hard upper bounds for every registry read. A hostile or corrupted registry
// value must never trigger an unbounded allocation, an infinite MULTI_SZ walk or
// a multi-megabyte copy inside the periodic audit.
const (
	registryMaxValueBytes     = 1 << 20 // 1 MiB per generic read
	registryMaxStringChars    = 32 << 10
	registryMaxKeyPathChars   = 512
	registryMaxValueNameChars = 256
	registryMaxMultiEntries   = 256
	registryMaxMultiBytes     = 64 << 10
	registryMaxExpandedChars  = 32 << 10
)

// RegistryValueType mirrors the RegQueryValueExW type codes that this package
// decodes. Unknown types are rejected instead of being reinterpreted.
type RegistryValueType uint32

const (
	RegistryValueNone         RegistryValueType = 0
	RegistryValueString       RegistryValueType = 1
	RegistryValueExpand       RegistryValueType = 2
	RegistryValueBinary       RegistryValueType = 3
	RegistryValueDWORD        RegistryValueType = 4
	RegistryValueMultiSZ      RegistryValueType = 7
	RegistryValueQWORD        RegistryValueType = 11
	registryErrorMoreData     uint32            = 234
	registryErrorNoBuffer     uint32            = 122
	registryErrorNotFound     uint32            = 2
	registryErrorPathNotFound uint32            = 3
	registryKeyReadAccess     uint32            = 0x00020019 // KEY_READ
)

var (
	// ErrRegistryValueMissing is returned (wrapped) when the registry reports
	// that the requested value does not exist. Callers MUST use errors.Is.
	ErrRegistryValueMissing = errors.New("registry value missing")
	// ErrRegistryKeyMissing is returned (wrapped) when the key itself does not
	// exist.
	ErrRegistryKeyMissing = errors.New("registry key missing")
	// ErrRegistryValueRejected is returned when a value violates a type, size,
	// encoding or bound contract. It is never silently truncated.
	ErrRegistryValueRejected = errors.New("registry value rejected")

	advapi32RegistryDLL           = syscall.NewLazyDLL("advapi32.dll")
	kernel32RegistryExpandDLL     = syscall.NewLazyDLL("kernel32.dll")
	procRegOpenKeyExW             = advapi32RegistryDLL.NewProc("RegOpenKeyExW")
	procRegQueryValueExW          = advapi32RegistryDLL.NewProc("RegQueryValueExW")
	procRegCloseKey               = advapi32RegistryDLL.NewProc("RegCloseKey")
	procExpandEnvironmentStringsW = kernel32RegistryExpandDLL.NewProc("ExpandEnvironmentStringsW")
)

// RegistryKey is an owned, read-only registry handle. The zero value is closed.
type RegistryKey struct {
	handle syscall.Handle
}

func registryRootAllowed(root syscall.Handle) bool {
	switch root {
	case syscall.HKEY_LOCAL_MACHINE, syscall.HKEY_CURRENT_USER, syscall.HKEY_CLASSES_ROOT,
		syscall.HKEY_CURRENT_CONFIG, syscall.HKEY_USERS:
		return true
	default:
		return false
	}
}

func registryTextAllowed(value string, maxChars int) bool {
	if len(value) == 0 || len(value) > maxChars {
		return false
	}
	for _, character := range value {
		if character == 0 || character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

// OpenRegistryKey opens a read-only key below one of the well-known roots. The
// root allowlist prevents a caller from smuggling an arbitrary handle value and
// the path is length/control-character bounded.
func OpenRegistryKey(root syscall.Handle, path string) (RegistryKey, error) {
	if !registryRootAllowed(root) {
		return RegistryKey{}, fmt.Errorf("%w: registry root not allowed", ErrRegistryValueRejected)
	}
	if !registryTextAllowed(path, registryMaxKeyPathChars) {
		return RegistryKey{}, fmt.Errorf("%w: registry key path rejected", ErrRegistryValueRejected)
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return RegistryKey{}, fmt.Errorf("%w: registry key path encoding", ErrRegistryValueRejected)
	}
	var handle syscall.Handle
	status, _, _ := procRegOpenKeyExW.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		uintptr(registryKeyReadAccess),
		uintptr(unsafe.Pointer(&handle)),
	)
	runtime.KeepAlive(pathPtr)
	if code := uint32(status); code != 0 {
		if code == registryErrorNotFound || code == registryErrorPathNotFound {
			return RegistryKey{}, fmt.Errorf("RegOpenKeyExW %q: %w", path, ErrRegistryKeyMissing)
		}
		return RegistryKey{}, fmt.Errorf("RegOpenKeyExW: %w", syscall.Errno(code))
	}
	if handle == 0 {
		return RegistryKey{}, fmt.Errorf("%w: RegOpenKeyExW returned no handle", ErrRegistryValueRejected)
	}
	return RegistryKey{handle: handle}, nil
}

// Close releases the registry handle. Calling Close on the zero value is a
// no-op so deferred cleanup remains idempotent.
func (key RegistryKey) Close() error {
	if key.handle == 0 {
		return nil
	}
	status, _, _ := procRegCloseKey.Call(uintptr(key.handle))
	if status != 0 {
		return fmt.Errorf("RegCloseKey: %w", syscall.Errno(uint32(status)))
	}
	return nil
}

func registryStatusError(operation string, status uintptr, subject string) error {
	code := uint32(status)
	switch code {
	case registryErrorNotFound:
		return fmt.Errorf("%s %q: %w", operation, subject, ErrRegistryValueMissing)
	case registryErrorPathNotFound:
		return fmt.Errorf("%s %q: %w", operation, subject, ErrRegistryKeyMissing)
	default:
		return fmt.Errorf("%s: %w", operation, syscall.Errno(code))
	}
}

// ReadValue reads a raw registry value with a hard byte bound. The type code is
// returned untouched so callers can enforce their own exact-type contract.
func (key RegistryKey) ReadValue(name string, maxBytes int) (RegistryValueType, []byte, error) {
	if key.handle == 0 {
		return RegistryValueNone, nil, fmt.Errorf("%w: registry key is closed", ErrRegistryValueRejected)
	}
	if maxBytes <= 0 || maxBytes > registryMaxValueBytes {
		return RegistryValueNone, nil, fmt.Errorf("%w: byte bound out of range", ErrRegistryValueRejected)
	}
	namePtr, err := registryValueNamePointer(name)
	if err != nil {
		return RegistryValueNone, nil, err
	}
	var valueType uint32
	var size uint32
	status, _, _ := procRegQueryValueExW.Call(
		uintptr(key.handle),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	runtime.KeepAlive(namePtr)
	if code := uint32(status); code != 0 && code != registryErrorMoreData && code != registryErrorNoBuffer {
		return RegistryValueNone, nil, registryStatusError("RegQueryValueExW", status, name)
	}
	if size > uint32(maxBytes) {
		return RegistryValueNone, nil, fmt.Errorf("%w: value %q size %d exceeds bound %d", ErrRegistryValueRejected, name, size, maxBytes)
	}
	if size == 0 {
		return RegistryValueType(valueType), nil, nil
	}
	buffer := make([]byte, int(size))
	readSize := size
	status, _, _ = procRegQueryValueExW.Call(
		uintptr(key.handle),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&readSize)),
	)
	runtime.KeepAlive(namePtr)
	if code := uint32(status); code != 0 {
		return RegistryValueNone, nil, registryStatusError("RegQueryValueExW", status, name)
	}
	if readSize > size || int(readSize) > len(buffer) {
		return RegistryValueNone, nil, fmt.Errorf("%w: value %q size changed during read", ErrRegistryValueRejected, name)
	}
	return RegistryValueType(valueType), buffer[:readSize], nil
}

func registryValueNamePointer(name string) (*uint16, error) {
	if len(name) == 0 {
		return nil, nil // default (unnamed) value
	}
	if len(name) > registryMaxValueNameChars {
		return nil, fmt.Errorf("%w: value name too long", ErrRegistryValueRejected)
	}
	for _, character := range name {
		if character == 0 {
			return nil, fmt.Errorf("%w: NUL byte in value name", ErrRegistryValueRejected)
		}
	}
	pointer, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("%w: value name encoding", ErrRegistryValueRejected)
	}
	return pointer, nil
}

// ReadDWORD reads an exact REG_DWORD value.
func (key RegistryKey) ReadDWORD(name string) (uint32, error) {
	valueType, data, err := key.ReadValue(name, 8)
	if err != nil {
		return 0, err
	}
	if valueType != RegistryValueDWORD || len(data) != 4 {
		return 0, fmt.Errorf("%w: value %q is not a DWORD", ErrRegistryValueRejected, name)
	}
	return binary.LittleEndian.Uint32(data), nil
}

// ReadQWORD reads an exact REG_QWORD value.
func (key RegistryKey) ReadQWORD(name string) (uint64, error) {
	valueType, data, err := key.ReadValue(name, 16)
	if err != nil {
		return 0, err
	}
	if valueType != RegistryValueQWORD || len(data) != 8 {
		return 0, fmt.Errorf("%w: value %q is not a QWORD", ErrRegistryValueRejected, name)
	}
	return binary.LittleEndian.Uint64(data), nil
}

// ReadSZ reads a REG_SZ value with a hard character bound.
func (key RegistryKey) ReadSZ(name string, maxChars int) (string, error) {
	if maxChars <= 0 || maxChars > registryMaxStringChars {
		return "", fmt.Errorf("%w: string bound out of range", ErrRegistryValueRejected)
	}
	valueType, data, err := key.ReadValue(name, 2*(maxChars+1))
	if err != nil {
		return "", err
	}
	if valueType != RegistryValueString {
		return "", fmt.Errorf("%w: value %q is not REG_SZ", ErrRegistryValueRejected, name)
	}
	return decodeRegistryUTF16(data, maxChars)
}

// ReadExpandSZ reads a REG_EXPAND_SZ value and expands it with
// ExpandEnvironmentStringsW. The expanded length is bounded separately so an
// environment variable cannot amplify a small registry value into a huge
// string.
func (key RegistryKey) ReadExpandSZ(name string, maxChars int) (string, error) {
	if maxChars <= 0 || maxChars > registryMaxStringChars {
		return "", fmt.Errorf("%w: string bound out of range", ErrRegistryValueRejected)
	}
	valueType, data, err := key.ReadValue(name, 2*(maxChars+1))
	if err != nil {
		return "", err
	}
	if valueType != RegistryValueExpand {
		return "", fmt.Errorf("%w: value %q is not REG_EXPAND_SZ", ErrRegistryValueRejected, name)
	}
	raw, err := decodeRegistryUTF16(data, maxChars)
	if err != nil {
		return "", err
	}
	return expandRegistryString(raw, maxChars)
}

func expandRegistryString(raw string, maxChars int) (string, error) {
	sourcePtr, err := syscall.UTF16PtrFromString(raw)
	if err != nil {
		return "", fmt.Errorf("%w: expandable string encoding", ErrRegistryValueRejected)
	}
	needed, _, _ := procExpandEnvironmentStringsW.Call(uintptr(unsafe.Pointer(sourcePtr)), 0, 0)
	runtime.KeepAlive(sourcePtr)
	if needed == 0 {
		return "", errors.New("ExpandEnvironmentStringsW failed")
	}
	if needed > uintptr(maxChars+1) {
		return "", fmt.Errorf("%w: expanded string exceeds bound %d", ErrRegistryValueRejected, maxChars)
	}
	buffer := make([]uint16, int(needed))
	written, _, _ := procExpandEnvironmentStringsW.Call(
		uintptr(unsafe.Pointer(sourcePtr)),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
	)
	runtime.KeepAlive(sourcePtr)
	if written == 0 || int(written) > len(buffer) {
		return "", errors.New("ExpandEnvironmentStringsW failed")
	}
	return string(utf16.Decode(buffer[:written-1])), nil
}

// ReadMultiSZ reads a REG_MULTI_SZ value with hard entry and byte bounds.
func (key RegistryKey) ReadMultiSZ(name string, maxEntries, maxBytes int) ([]string, error) {
	if maxEntries <= 0 || maxEntries > registryMaxMultiEntries {
		return nil, fmt.Errorf("%w: multi-string entry bound out of range", ErrRegistryValueRejected)
	}
	if maxBytes <= 0 || maxBytes > registryMaxMultiBytes {
		return nil, fmt.Errorf("%w: multi-string byte bound out of range", ErrRegistryValueRejected)
	}
	valueType, data, err := key.ReadValue(name, maxBytes)
	if err != nil {
		return nil, err
	}
	if valueType != RegistryValueMultiSZ {
		return nil, fmt.Errorf("%w: value %q is not REG_MULTI_SZ", ErrRegistryValueRejected, name)
	}
	if len(data)%2 != 0 {
		return nil, fmt.Errorf("%w: value %q has odd UTF-16 length", ErrRegistryValueRejected, name)
	}
	units := make([]uint16, len(data)/2)
	for index := range units {
		units[index] = binary.LittleEndian.Uint16(data[index*2:])
	}
	entries := make([]string, 0, maxEntries)
	var current []uint16
	terminated := false
	for _, unit := range units {
		if unit == 0 {
			if len(current) == 0 {
				terminated = true
				break
			}
			if len(entries) >= maxEntries {
				return nil, fmt.Errorf("%w: value %q exceeds entry bound %d", ErrRegistryValueRejected, name, maxEntries)
			}
			entries = append(entries, string(utf16.Decode(current)))
			current = current[:0]
			continue
		}
		current = append(current, unit)
	}
	if !terminated {
		return nil, fmt.Errorf("%w: value %q is not double-NUL terminated", ErrRegistryValueRejected, name)
	}
	return entries, nil
}

func decodeRegistryUTF16(data []byte, maxChars int) (string, error) {
	if len(data)%2 != 0 {
		return "", fmt.Errorf("%w: odd UTF-16 length", ErrRegistryValueRejected)
	}
	if len(data)/2 > maxChars+1 {
		return "", fmt.Errorf("%w: UTF-16 length exceeds bound", ErrRegistryValueRejected)
	}
	units := make([]uint16, len(data)/2)
	for index := range units {
		units[index] = binary.LittleEndian.Uint16(data[index*2:])
	}
	end := len(units)
	for index, unit := range units {
		if unit != 0 {
			continue
		}
		for trailing := index; trailing < len(units); trailing++ {
			if units[trailing] != 0 {
				return "", fmt.Errorf("%w: embedded NUL in registry string", ErrRegistryValueRejected)
			}
		}
		end = index
		break
	}
	if end > maxChars {
		return "", fmt.Errorf("%w: string exceeds bound %d", ErrRegistryValueRejected, maxChars)
	}
	decoded := string(utf16.Decode(units[:end]))
	if len(decoded) > 4*maxChars {
		return "", fmt.Errorf("%w: decoded string exceeds bound", ErrRegistryValueRejected)
	}
	return decoded, nil
}

// ReadRegistryDWORD is a bounded one-shot read helper that opens and closes its
// own key and honours context cancellation before touching the registry.
func ReadRegistryDWORD(ctx context.Context, root syscall.Handle, path, name string) (uint32, error) {
	key, err := openRegistryKeyContext(ctx, root, path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = key.Close() }()
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("registry read cancelled: %w", err)
	}
	return key.ReadDWORD(name)
}

// ReadRegistryQWORD is the QWORD counterpart of ReadRegistryDWORD.
func ReadRegistryQWORD(ctx context.Context, root syscall.Handle, path, name string) (uint64, error) {
	key, err := openRegistryKeyContext(ctx, root, path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = key.Close() }()
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("registry read cancelled: %w", err)
	}
	return key.ReadQWORD(name)
}

// ReadRegistrySZ is the REG_SZ counterpart of ReadRegistryDWORD.
func ReadRegistrySZ(ctx context.Context, root syscall.Handle, path, name string, maxChars int) (string, error) {
	key, err := openRegistryKeyContext(ctx, root, path)
	if err != nil {
		return "", err
	}
	defer func() { _ = key.Close() }()
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("registry read cancelled: %w", err)
	}
	return key.ReadSZ(name, maxChars)
}

// ReadRegistryExpandSZ is the REG_EXPAND_SZ counterpart of ReadRegistryDWORD.
func ReadRegistryExpandSZ(ctx context.Context, root syscall.Handle, path, name string, maxChars int) (string, error) {
	key, err := openRegistryKeyContext(ctx, root, path)
	if err != nil {
		return "", err
	}
	defer func() { _ = key.Close() }()
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("registry read cancelled: %w", err)
	}
	return key.ReadExpandSZ(name, maxChars)
}

func openRegistryKeyContext(ctx context.Context, root syscall.Handle, path string) (RegistryKey, error) {
	if ctx == nil {
		return RegistryKey{}, errors.New("registry read context required")
	}
	if err := ctx.Err(); err != nil {
		return RegistryKey{}, fmt.Errorf("registry read cancelled: %w", err)
	}
	return OpenRegistryKey(root, path)
}

// IsRegistryValueMissing reports whether err was caused by a missing value.
func IsRegistryValueMissing(err error) bool {
	return errors.Is(err, ErrRegistryValueMissing) || errors.Is(err, ErrRegistryKeyMissing)
}

// IsRegistryKeyMissing reports whether err was caused by a missing key.
func IsRegistryKeyMissing(err error) bool {
	return errors.Is(err, ErrRegistryKeyMissing)
}
