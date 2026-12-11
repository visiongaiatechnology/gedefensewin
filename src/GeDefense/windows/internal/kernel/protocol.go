// STATUS: PLATIN VGT SUPREME
package kernel

import (
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
)

// VgtShield.sys device and protocol identity. The Rust driver uses the same
// constants; docs/KERNEL-VGTSHIELD-DESIGN.md carries the normative table.
const (
	// ProtocolVersion is bumped on every incompatible layout change.
	ProtocolVersion uint32 = 1

	// DeviceKernelPath is the NT device object name.
	DeviceKernelPath = `\Device\VgtShield`
	// DeviceSymbolicLink is the DOS device symlink created by DriverEntry.
	DeviceSymbolicLink = `\??\VgtShield`
	// DeviceUserPath is the Win32 path the Go service opens.
	DeviceUserPath = `\\.\VgtShield`

	// deviceTypeUnknown is FILE_DEVICE_UNKNOWN (0x22).
	deviceTypeUnknown uint32 = 0x00000022
	// methodBuffered is METHOD_BUFFERED.
	methodBuffered uint32 = 0
	// fileReadData / fileWriteData are the required access masks.
	fileReadData  uint32 = 0x0001
	fileWriteData uint32 = 0x0002

	// IOCTL function codes (device type 0x22, buffered, stable ABI).
	functionQueryStatus   uint32 = 0x801
	functionHealthyAck    uint32 = 0x802
	functionPollRequest   uint32 = 0x803
	functionSubmitVerdict uint32 = 0x804
	functionGetBridge     uint32 = 0x806
	functionRegisterSvc   uint32 = 0x807

	// MaxPayloadBytes bounds every user/kernel IOCTL payload.
	MaxPayloadBytes = 4096
	// MaxImagePathUTF16Units bounds one image path in the verdict protocol.
	MaxImagePathUTF16Units = 260
	// StatusResponseSize is the fixed QUERY_STATUS output size.
	StatusResponseSize = 16
	// HealthyAckRequestSize is the fixed HEALTHY_ACK input size.
	HealthyAckRequestSize = 8
	// VerdictRequestHeaderSize is the fixed header size before the path bytes.
	VerdictRequestHeaderSize = 20
	// VerdictResponseSize is the fixed SUBMIT_VERDICT input size.
	VerdictResponseSize = 24

	// Synchronous verdict timeouts: a hung user-mode daemon must never stall
	// kernel I/O. The driver fails safe (cached verdict) after the deadline.
	MinSynchronousVerdictTimeout     = 20 * time.Millisecond
	MaxSynchronousVerdictTimeout     = 50 * time.Millisecond
	DefaultSynchronousVerdictTimeout = 35 * time.Millisecond
	// SharedRingCapacity bounds the lock-free request ring in both directions.
	SharedRingCapacity = 256
)

// Verdict kinds shared with the driver.
const (
	VerdictKindProcessCreate uint32 = 1
	VerdictKindFileWrite     uint32 = 2
	VerdictKindFileSetInfo   uint32 = 3
)

// Verdict results shared with the driver.
const (
	VerdictUnknown uint32 = 0
	VerdictAllow   uint32 = 1
	VerdictDeny    uint32 = 2
)

// Bounded verdict reason codes (operator projection only, never free text).
const (
	VerdictReasonNone          uint32 = 0
	VerdictReasonPolicyAllow   uint32 = 1
	VerdictReasonPolicyDeny    uint32 = 2
	VerdictReasonCacheMiss     uint32 = 3
	VerdictReasonTimeout       uint32 = 4
	VerdictReasonBridgeDown    uint32 = 5
	VerdictReasonInvalidTarget uint32 = 6
)

var (
	iocTLQueryStatus   = CTLCode(deviceTypeUnknown, functionQueryStatus, methodBuffered, fileReadData)
	iocTLHealthyAck    = CTLCode(deviceTypeUnknown, functionHealthyAck, methodBuffered, fileWriteData)
	iocTLPollRequest   = CTLCode(deviceTypeUnknown, functionPollRequest, methodBuffered, fileReadData)
	iocTLSubmitVerdict = CTLCode(deviceTypeUnknown, functionSubmitVerdict, methodBuffered, fileWriteData)
	iocTLGetBridge     = CTLCode(deviceTypeUnknown, functionGetBridge, methodBuffered, fileReadData)
	iocTLRegisterSvc   = CTLCode(deviceTypeUnknown, functionRegisterSvc, methodBuffered, fileWriteData)
)

// CTLCode computes a Windows IOCTL code: (DeviceType<<16)|(Access<<14)|(Function<<2)|Method.
func CTLCode(deviceType, function, method, access uint32) uint32 {
	return (deviceType << 16) | (access << 14) | (function << 2) | method
}

// IOCTL codes exposed read-only for the user-mode client and tests.
func IOCTLQueryStatus() uint32     { return iocTLQueryStatus }
func IOCTLHealthyAck() uint32      { return iocTLHealthyAck }
func IOCTLWaitRequest() uint32     { return iocTLPollRequest }
func IOCTLSubmitVerdict() uint32   { return iocTLSubmitVerdict }
func IOCTLGetBridge() uint32       { return iocTLGetBridge }
func IOCTLRegisterService() uint32 { return iocTLRegisterSvc }

// StatusResponse is the fixed QUERY_STATUS payload.
type StatusResponse struct {
	ProtocolVersion uint32
	BootState       uint32
	Enforcing       uint32
	PendingRequests uint32
}

// EncodeStatusResponse serializes the fixed 16-byte status payload.
func EncodeStatusResponse(status StatusResponse) ([]byte, error) {
	if err := ValidateStatusResponse(status); err != nil {
		return nil, err
	}
	raw := make([]byte, StatusResponseSize)
	binary.LittleEndian.PutUint32(raw[0:4], status.ProtocolVersion)
	binary.LittleEndian.PutUint32(raw[4:8], status.BootState)
	binary.LittleEndian.PutUint32(raw[8:12], status.Enforcing)
	binary.LittleEndian.PutUint32(raw[12:16], status.PendingRequests)
	return raw, nil
}

// DecodeStatusResponse parses the fixed 16-byte status payload with bounds.
func DecodeStatusResponse(raw []byte) (StatusResponse, error) {
	if len(raw) != StatusResponseSize {
		return StatusResponse{}, fmt.Errorf("%w: status payload %d bytes, want %d", ErrInvalidPayload, len(raw), StatusResponseSize)
	}
	status := StatusResponse{
		ProtocolVersion: binary.LittleEndian.Uint32(raw[0:4]),
		BootState:       binary.LittleEndian.Uint32(raw[4:8]),
		Enforcing:       binary.LittleEndian.Uint32(raw[8:12]),
		PendingRequests: binary.LittleEndian.Uint32(raw[12:16]),
	}
	if err := ValidateStatusResponse(status); err != nil {
		return StatusResponse{}, err
	}
	return status, nil
}

// HealthyAckRequest is the fixed HEALTHY_ACK input: boot start timestamp in
// 100 ns units since the Unix epoch.
type HealthyAckRequest struct {
	BootStartedUnixNano int64
}

// EncodeHealthyAck serializes the fixed 8-byte acknowledgement request.
func EncodeHealthyAck(request HealthyAckRequest) ([]byte, error) {
	if request.BootStartedUnixNano <= 0 {
		return nil, fmt.Errorf("%w: invalid boot start timestamp", ErrInvalidRequest)
	}
	raw := make([]byte, HealthyAckRequestSize)
	binary.LittleEndian.PutUint64(raw[0:8], uint64(request.BootStartedUnixNano))
	return raw, nil
}

// DecodeHealthyAck parses the fixed 8-byte acknowledgement request.
func DecodeHealthyAck(raw []byte) (HealthyAckRequest, error) {
	if len(raw) != HealthyAckRequestSize {
		return HealthyAckRequest{}, fmt.Errorf("%w: healthy ack %d bytes, want %d", ErrInvalidPayload, len(raw), HealthyAckRequestSize)
	}
	nanos := int64(binary.LittleEndian.Uint64(raw[0:8]))
	if nanos <= 0 {
		return HealthyAckRequest{}, fmt.Errorf("%w: invalid boot start timestamp", ErrInvalidPayload)
	}
	return HealthyAckRequest{BootStartedUnixNano: nanos}, nil
}

// VerdictRequest is one bounded synchronous policy question from the driver.
type VerdictRequest struct {
	Sequence  uint64
	Kind      uint32
	PID       uint32
	ImagePath string
}

// EncodeVerdictRequest serializes a bounded verdict request.
func EncodeVerdictRequest(request VerdictRequest) ([]byte, error) {
	if err := validateVerdictKind(request.Kind); err != nil {
		return nil, err
	}
	pathUnits, err := boundedImagePathUnits(request.ImagePath)
	if err != nil {
		return nil, err
	}
	total := VerdictRequestHeaderSize + len(pathUnits)*2
	if total > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: verdict request %d bytes exceeds %d", ErrInvalidRequest, total, MaxPayloadBytes)
	}
	raw := make([]byte, total)
	binary.LittleEndian.PutUint64(raw[0:8], request.Sequence)
	binary.LittleEndian.PutUint32(raw[8:12], request.Kind)
	binary.LittleEndian.PutUint32(raw[12:16], request.PID)
	binary.LittleEndian.PutUint32(raw[16:20], uint32(len(pathUnits)))
	offset := VerdictRequestHeaderSize
	for _, unit := range pathUnits {
		binary.LittleEndian.PutUint16(raw[offset:offset+2], unit)
		offset += 2
	}
	return raw, nil
}

// DecodeVerdictRequest parses a verdict request with hard bounds.
func DecodeVerdictRequest(raw []byte) (VerdictRequest, error) {
	if len(raw) < VerdictRequestHeaderSize || len(raw) > MaxPayloadBytes {
		return VerdictRequest{}, fmt.Errorf("%w: verdict request size %d", ErrInvalidPayload, len(raw))
	}
	sequence := binary.LittleEndian.Uint64(raw[0:8])
	kind := binary.LittleEndian.Uint32(raw[8:12])
	pid := binary.LittleEndian.Uint32(raw[12:16])
	units := int(binary.LittleEndian.Uint32(raw[16:20]))
	if units < 0 || units > MaxImagePathUTF16Units {
		return VerdictRequest{}, fmt.Errorf("%w: path unit count %d", ErrInvalidPayload, units)
	}
	if len(raw) != VerdictRequestHeaderSize+units*2 {
		return VerdictRequest{}, fmt.Errorf("%w: path length mismatch", ErrInvalidPayload)
	}
	if err := validateVerdictKind(kind); err != nil {
		return VerdictRequest{}, err
	}
	words := make([]uint16, units)
	for i := 0; i < units; i++ {
		words[i] = binary.LittleEndian.Uint16(raw[VerdictRequestHeaderSize+i*2:])
		if words[i] == 0 {
			return VerdictRequest{}, fmt.Errorf("%w: embedded NUL in image path", ErrInvalidPayload)
		}
	}
	return VerdictRequest{
		Sequence:  sequence,
		Kind:      kind,
		PID:       pid,
		ImagePath: string(utf16.Decode(words)),
	}, nil
}

// VerdictResponse is the bounded user-mode answer to one verdict request.
type VerdictResponse struct {
	Sequence       uint64
	Verdict        uint32
	ReasonCode     uint32
	CacheTTLMillis uint32
}

// EncodeVerdictResponse serializes the fixed 24-byte verdict response.
func EncodeVerdictResponse(response VerdictResponse) ([]byte, error) {
	switch response.Verdict {
	case VerdictAllow, VerdictDeny:
	default:
		return nil, fmt.Errorf("%w: verdict result %d", ErrInvalidRequest, response.Verdict)
	}
	if response.ReasonCode > VerdictReasonInvalidTarget {
		return nil, fmt.Errorf("%w: verdict reason %d", ErrInvalidRequest, response.ReasonCode)
	}
	raw := make([]byte, VerdictResponseSize)
	binary.LittleEndian.PutUint64(raw[0:8], response.Sequence)
	binary.LittleEndian.PutUint32(raw[8:12], response.Verdict)
	binary.LittleEndian.PutUint32(raw[12:16], response.ReasonCode)
	binary.LittleEndian.PutUint32(raw[16:20], response.CacheTTLMillis)
	return raw, nil
}

// DecodeVerdictResponse parses the fixed 24-byte verdict response with bounds.
func DecodeVerdictResponse(raw []byte) (VerdictResponse, error) {
	if len(raw) != VerdictResponseSize {
		return VerdictResponse{}, fmt.Errorf("%w: verdict response %d bytes, want %d", ErrInvalidPayload, len(raw), VerdictResponseSize)
	}
	response := VerdictResponse{
		Sequence:       binary.LittleEndian.Uint64(raw[0:8]),
		Verdict:        binary.LittleEndian.Uint32(raw[8:12]),
		ReasonCode:     binary.LittleEndian.Uint32(raw[12:16]),
		CacheTTLMillis: binary.LittleEndian.Uint32(raw[16:20]),
	}
	switch response.Verdict {
	case VerdictAllow, VerdictDeny:
	default:
		return VerdictResponse{}, fmt.Errorf("%w: verdict result %d", ErrInvalidPayload, response.Verdict)
	}
	return response, nil
}

// ClampVerdictTimeout bounds a synchronous verdict timeout into the only range
// the driver may block: 20-50 ms. Non-positive input falls back to the default.
func ClampVerdictTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return DefaultSynchronousVerdictTimeout
	}
	if requested < MinSynchronousVerdictTimeout {
		return MinSynchronousVerdictTimeout
	}
	if requested > MaxSynchronousVerdictTimeout {
		return MaxSynchronousVerdictTimeout
	}
	return requested
}

func validateVerdictKind(kind uint32) error {
	switch kind {
	case VerdictKindProcessCreate, VerdictKindFileWrite, VerdictKindFileSetInfo:
		return nil
	default:
		return fmt.Errorf("%w: verdict kind %d", ErrInvalidRequest, kind)
	}
}

func boundedImagePathUnits(path string) ([]uint16, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty image path", ErrInvalidRequest)
	}
	if len(path) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: image path too long", ErrInvalidRequest)
	}
	for _, r := range path {
		if r == 0 {
			return nil, fmt.Errorf("%w: NUL in image path", ErrInvalidRequest)
		}
	}
	units := utf16.Encode([]rune(path))
	if len(units) == 0 || len(units) > MaxImagePathUTF16Units {
		return nil, fmt.Errorf("%w: image path has %d UTF-16 units, max %d", ErrInvalidRequest, len(units), MaxImagePathUTF16Units)
	}
	return units, nil
}
