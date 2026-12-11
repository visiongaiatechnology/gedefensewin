// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unicode/utf16"
	"unsafe"
)

// Test-only registry writers. The production wrappers in this package are
// strictly read-only; round-trip tests need create/set/delete, which Go's
// syscall package does not expose, so the three advapi32 entry points are bound
// locally here with unique names.
var (
	testAdvapi32RegistryWriteDLL = syscall.NewLazyDLL("advapi32.dll")
	testRegCreateKeyExWProc      = testAdvapi32RegistryWriteDLL.NewProc("RegCreateKeyExW")
	testRegSetValueExWProc       = testAdvapi32RegistryWriteDLL.NewProc("RegSetValueExW")
	testRegDeleteKeyWProc        = testAdvapi32RegistryWriteDLL.NewProc("RegDeleteKeyW")
)

const (
	testRegistryKeyAllAccess uint32  = 0x000f003f
	testRegistrySuccess      uintptr = 0
)

// newTestRegistryKey creates a unique HKCU test key below the product test
// namespace. Only tests write registry values; production code in this package
// is read-only. The cleanup removes the leaf key and reports failures instead
// of hiding them.
func newTestRegistryKey(t *testing.T) (syscall.Handle, string) {
	t.Helper()
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("generate test key suffix: %v", err)
	}
	path := fmt.Sprintf(`Software\VGT\GeDefense\AuditTests\%s`, hex.EncodeToString(suffix))
	subkey, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("encode test key path: %v", err)
	}
	var handle syscall.Handle
	var disposition uint32
	status, _, callErr := testRegCreateKeyExWProc.Call(
		uintptr(syscall.HKEY_CURRENT_USER),
		uintptr(unsafe.Pointer(subkey)),
		0,
		0,
		0,
		uintptr(testRegistryKeyAllAccess),
		0,
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(&disposition)),
	)
	if status != testRegistrySuccess {
		t.Fatalf("create test registry key (status %d): %v", status, callErr)
	}
	t.Cleanup(func() {
		if err := syscall.RegCloseKey(handle); err != nil {
			t.Logf("registry test cleanup close: %v", err)
		}
		deleteStatus, _, deleteErr := testRegDeleteKeyWProc.Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(subkey)))
		if deleteStatus != testRegistrySuccess {
			t.Logf("registry test cleanup delete (status %d): %v", deleteStatus, deleteErr)
		}
	})
	return handle, path
}

func setTestRegistryValue(t *testing.T, key syscall.Handle, name string, valueType uint32, data []byte) {
	t.Helper()
	namePointer, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		t.Fatalf("encode value name: %v", err)
	}
	var dataPointer *byte
	if len(data) > 0 {
		dataPointer = &data[0]
	}
	status, _, callErr := testRegSetValueExWProc.Call(
		uintptr(key),
		uintptr(unsafe.Pointer(namePointer)),
		0,
		uintptr(valueType),
		uintptr(unsafe.Pointer(dataPointer)),
		uintptr(len(data)),
	)
	if status != testRegistrySuccess {
		t.Fatalf("set registry value %q (status %d): %v", name, status, callErr)
	}
}

func encodeUTF16Z(value string) []byte {
	units := utf16.Encode([]rune(value))
	units = append(units, 0)
	buffer := make([]byte, len(units)*2)
	for index, unit := range units {
		binary.LittleEndian.PutUint16(buffer[index*2:], unit)
	}
	return buffer
}

func encodeMultiSZ(values ...string) []byte {
	var units []uint16
	for _, value := range values {
		units = append(units, utf16.Encode([]rune(value))...)
		units = append(units, 0)
	}
	units = append(units, 0)
	buffer := make([]byte, len(units)*2)
	for index, unit := range units {
		binary.LittleEndian.PutUint16(buffer[index*2:], unit)
	}
	return buffer
}

func openTestRegistryKey(t *testing.T, path string) RegistryKey {
	t.Helper()
	key, err := OpenRegistryKey(syscall.HKEY_CURRENT_USER, path)
	if err != nil {
		t.Fatalf("OpenRegistryKey: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := key.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})
	return key
}

func TestRegistryKeyDWORDAndQWORDRoundTrip(t *testing.T) {
	rawKey, path := newTestRegistryKey(t)
	dword := make([]byte, 4)
	binary.LittleEndian.PutUint32(dword, 0x12345678)
	setTestRegistryValue(t, rawKey, "DwordValue", syscall.REG_DWORD, dword)
	qword := make([]byte, 8)
	binary.LittleEndian.PutUint64(qword, 0x1122334455667788)
	setTestRegistryValue(t, rawKey, "QwordValue", syscall.REG_QWORD, qword)

	key := openTestRegistryKey(t, path)
	gotDWORD, err := key.ReadDWORD("DwordValue")
	if err != nil || gotDWORD != 0x12345678 {
		t.Fatalf("ReadDWORD = %#x, %v", gotDWORD, err)
	}
	gotQWORD, err := key.ReadQWORD("QwordValue")
	if err != nil || gotQWORD != 0x1122334455667788 {
		t.Fatalf("ReadQWORD = %#x, %v", gotQWORD, err)
	}
}

func TestRegistryKeyMissingValueSentinel(t *testing.T) {
	_, path := newTestRegistryKey(t)
	key := openTestRegistryKey(t, path)
	if _, err := key.ReadDWORD("DoesNotExist"); !errors.Is(err, ErrRegistryValueMissing) {
		t.Fatalf("ReadDWORD missing error = %v, want ErrRegistryValueMissing", err)
	}
	if !IsRegistryValueMissing(ErrRegistryValueMissing) {
		t.Fatal("IsRegistryValueMissing must match the sentinel")
	}
	if _, _, err := key.ReadValue("DoesNotExist", 16); !errors.Is(err, ErrRegistryValueMissing) {
		t.Fatalf("ReadValue missing error = %v, want ErrRegistryValueMissing", err)
	}
}

func TestRegistryKeyTypeAndBoundRejection(t *testing.T) {
	rawKey, path := newTestRegistryKey(t)
	setTestRegistryValue(t, rawKey, "StringValue", syscall.REG_SZ, encodeUTF16Z("vgt-audit"))
	setTestRegistryValue(t, rawKey, "BinaryValue", syscall.REG_BINARY, make([]byte, 32))
	setTestRegistryValue(t, rawKey, "LongString", syscall.REG_SZ, encodeUTF16Z(strings.Repeat("x", 100)))

	key := openTestRegistryKey(t, path)
	if _, err := key.ReadDWORD("StringValue"); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("ReadDWORD type mismatch error = %v, want ErrRegistryValueRejected", err)
	}
	if _, err := key.ReadSZ("LongString", 10); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("ReadSZ bound error = %v, want ErrRegistryValueRejected", err)
	}
	if _, _, err := key.ReadValue("BinaryValue", 8); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("ReadValue byte bound error = %v, want ErrRegistryValueRejected", err)
	}
	valueType, data, err := key.ReadValue("BinaryValue", 64)
	if err != nil || valueType != RegistryValueBinary || len(data) != 32 {
		t.Fatalf("ReadValue binary = %v %d, %v", valueType, len(data), err)
	}
}

func TestRegistryKeyStringAndExpansion(t *testing.T) {
	rawKey, path := newTestRegistryKey(t)
	setTestRegistryValue(t, rawKey, "Plain", syscall.REG_SZ, encodeUTF16Z("VGT Audit"))
	setTestRegistryValue(t, rawKey, "Expanded", syscall.REG_EXPAND_SZ, encodeUTF16Z(`%SystemRoot%\System32`))

	key := openTestRegistryKey(t, path)
	plain, err := key.ReadSZ("Plain", 64)
	if err != nil || plain != "VGT Audit" {
		t.Fatalf("ReadSZ = %q, %v", plain, err)
	}
	expanded, err := key.ReadExpandSZ("Expanded", 512)
	if err != nil {
		t.Fatalf("ReadExpandSZ: %v", err)
	}
	if strings.Contains(expanded, "%") || !strings.Contains(strings.ToLower(expanded), "system32") {
		t.Fatalf("expanded value was not expanded within bounds: %q", expanded)
	}
	if _, err := key.ReadExpandSZ("Expanded", 4); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("ReadExpandSZ bound error = %v, want ErrRegistryValueRejected", err)
	}
}

func TestRegistryKeyMultiStringBounds(t *testing.T) {
	rawKey, path := newTestRegistryKey(t)
	setTestRegistryValue(t, rawKey, "Multi", syscall.REG_MULTI_SZ, encodeMultiSZ("alpha", "beta"))

	key := openTestRegistryKey(t, path)
	entries, err := key.ReadMultiSZ("Multi", 8, 256)
	if err != nil || len(entries) != 2 || entries[0] != "alpha" || entries[1] != "beta" {
		t.Fatalf("ReadMultiSZ = %v, %v", entries, err)
	}
	if _, err := key.ReadMultiSZ("Multi", 1, 256); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("ReadMultiSZ entry bound error = %v, want ErrRegistryValueRejected", err)
	}
}

func TestRegistryKeyPathAndRootValidation(t *testing.T) {
	if _, err := OpenRegistryKey(syscall.Handle(0x1234), `SOFTWARE\X`); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("invalid root error = %v", err)
	}
	if _, err := OpenRegistryKey(syscall.HKEY_CURRENT_USER, ""); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("empty path error = %v", err)
	}
	if _, err := OpenRegistryKey(syscall.HKEY_CURRENT_USER, "Software\x00Evil"); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("NUL path error = %v", err)
	}
	if _, err := OpenRegistryKey(syscall.HKEY_CURRENT_USER, strings.Repeat("A", registryMaxKeyPathChars+1)); !errors.Is(err, ErrRegistryValueRejected) {
		t.Fatalf("oversize path error = %v", err)
	}
	if _, err := OpenRegistryKey(syscall.HKEY_CURRENT_USER, `Software\VGT\GeDefense\AuditTests\missing-010203`); !errors.Is(err, ErrRegistryKeyMissing) {
		t.Fatalf("missing key error = %v, want ErrRegistryKeyMissing", err)
	}
}

func TestRegistryKeyReadsHonourContextAndAreRaceFree(t *testing.T) {
	rawKey, path := newTestRegistryKey(t)
	dword := make([]byte, 4)
	binary.LittleEndian.PutUint32(dword, 7)
	setTestRegistryValue(t, rawKey, "Shared", syscall.REG_DWORD, dword)

	key := openTestRegistryKey(t, path)
	var wait sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for iteration := 0; iteration < 16; iteration++ {
				value, err := key.ReadDWORD("Shared")
				if err != nil || value != 7 {
					t.Errorf("concurrent ReadDWORD = %d, %v", value, err)
					return
				}
			}
		}()
	}
	wait.Wait()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadRegistryDWORD(cancelled, syscall.HKEY_CURRENT_USER, path, "Shared"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error = %v, want context.Canceled", err)
	}
	if _, err := ReadRegistryDWORD(nil, syscall.HKEY_CURRENT_USER, path, "Shared"); err == nil {
		t.Fatal("nil context must be rejected")
	}
	value, err := ReadRegistryDWORD(context.Background(), syscall.HKEY_CURRENT_USER, path, "Shared")
	if err != nil || value != 7 {
		t.Fatalf("ReadRegistryDWORD = %d, %v", value, err)
	}
}
