// STATUS: PLATIN VGT SUPREME
package kernel

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCTLCodeABIIsPinned(t *testing.T) {
	// FILE_DEVICE_UNKNOWN 0x22, METHOD_BUFFERED 0, access FILE_READ_DATA (1) /
	// FILE_WRITE_DATA (2). The Rust driver must produce identical values.
	if got := IOCTLQueryStatus(); got != 0x226004 {
		t.Fatalf("IOCTLQueryStatus=0x%08x, want 0x226004", got)
	}
	if got := IOCTLHealthyAck(); got != 0x22A008 {
		t.Fatalf("IOCTLHealthyAck=0x%08x, want 0x22a008", got)
	}
	if got := IOCTLWaitRequest(); got != 0x22600C {
		t.Fatalf("IOCTLWaitRequest=0x%08x, want 0x22600c", got)
	}
	if got := IOCTLSubmitVerdict(); got != 0x22A010 {
		t.Fatalf("IOCTLSubmitVerdict=0x%08x, want 0x22a010", got)
	}
	if got := IOCTLGetBridge(); got != 0x226018 {
		t.Fatalf("IOCTLGetBridge=0x%08x, want 0x226018", got)
	}
	if got := IOCTLRegisterService(); got != 0x22A01C {
		t.Fatalf("IOCTLRegisterService=0x%08x, want 0x22a01c", got)
	}
	if got := CTLCode(deviceTypeUnknown, functionQueryStatus, methodBuffered, fileReadData); got != IOCTLQueryStatus() {
		t.Fatalf("CTLCode formula drifted: 0x%08x", got)
	}
}

func TestStatusResponseRoundTripAndBounds(t *testing.T) {
	status := StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStateActive), Enforcing: 1, PendingRequests: 7}
	raw, err := EncodeStatusResponse(status)
	if err != nil {
		t.Fatalf("EncodeStatusResponse: %v", err)
	}
	if len(raw) != StatusResponseSize {
		t.Fatalf("status payload %d bytes, want %d", len(raw), StatusResponseSize)
	}
	decoded, err := DecodeStatusResponse(raw)
	if err != nil || decoded != status {
		t.Fatalf("roundtrip mismatch: %+v, err=%v", decoded, err)
	}
	if _, err := DecodeStatusResponse(raw[:StatusResponseSize-1]); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("truncated status must be ErrInvalidPayload, got %v", err)
	}
	mismatch := append([]byte(nil), raw...)
	mismatch[0] = byte((ProtocolVersion + 1) & 0xFF)
	if _, err := DecodeStatusResponse(mismatch); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("protocol mismatch must be detected, got %v", err)
	}
	badState := append([]byte(nil), raw...)
	badState[4] = 9
	if _, err := DecodeStatusResponse(badState); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("unknown boot state must be rejected, got %v", err)
	}
	if _, err := EncodeStatusResponse(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStateActive), Enforcing: 5}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("invalid enforcing flag must be rejected, got %v", err)
	}
}

func TestHealthyAckRoundTrip(t *testing.T) {
	request := HealthyAckRequest{BootStartedUnixNano: 1_700_000_000_000_000_000}
	raw, err := EncodeHealthyAck(request)
	if err != nil {
		t.Fatalf("EncodeHealthyAck: %v", err)
	}
	if len(raw) != HealthyAckRequestSize {
		t.Fatalf("healthy ack %d bytes, want %d", len(raw), HealthyAckRequestSize)
	}
	decoded, err := DecodeHealthyAck(raw)
	if err != nil || decoded != request {
		t.Fatalf("roundtrip mismatch: %+v err=%v", decoded, err)
	}
	if _, err := EncodeHealthyAck(HealthyAckRequest{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("zero timestamp must be rejected, got %v", err)
	}
	if _, err := DecodeHealthyAck(raw[:4]); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("short payload must be rejected, got %v", err)
	}
}

func TestVerdictRequestRoundTripAndBounds(t *testing.T) {
	request := VerdictRequest{
		Sequence:  42,
		Kind:      VerdictKindProcessCreate,
		PID:       4711,
		ImagePath: `C:\Program Files\VGT\GeDefense\gedefense-windows.exe`,
	}
	raw, err := EncodeVerdictRequest(request)
	if err != nil {
		t.Fatalf("EncodeVerdictRequest: %v", err)
	}
	if len(raw) > MaxPayloadBytes {
		t.Fatalf("request %d bytes exceeds payload bound", len(raw))
	}
	decoded, err := DecodeVerdictRequest(raw)
	if err != nil || decoded != request {
		t.Fatalf("roundtrip mismatch: %+v err=%v", decoded, err)
	}

	// Unicode path roundtrip.
	unicodeRequest := VerdictRequest{Sequence: 1, Kind: VerdictKindFileWrite, PID: 5, ImagePath: `C:\Temp\Ünïcodé-😀.bin`}
	unicodeRaw, err := EncodeVerdictRequest(unicodeRequest)
	if err != nil {
		t.Fatalf("unicode encode: %v", err)
	}
	unicodeDecoded, err := DecodeVerdictRequest(unicodeRaw)
	if err != nil || unicodeDecoded != unicodeRequest {
		t.Fatalf("unicode roundtrip mismatch: %+v err=%v", unicodeDecoded, err)
	}

	invalid := []VerdictRequest{
		{Sequence: 1, Kind: 99, PID: 1, ImagePath: "x"},
		{Sequence: 1, Kind: VerdictKindFileWrite, PID: 1, ImagePath: ""},
		{Sequence: 1, Kind: VerdictKindFileWrite, PID: 1, ImagePath: "a\x00b"},
		{Sequence: 1, Kind: VerdictKindFileWrite, PID: 1, ImagePath: strings.Repeat("A", MaxImagePathUTF16Units+1)},
	}
	for i, request := range invalid {
		if _, err := EncodeVerdictRequest(request); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("invalid request #%d accepted: %v", i, err)
		}
	}
	if _, err := DecodeVerdictRequest(raw[:len(raw)-1]); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("truncated request must be rejected, got %v", err)
	}
	if _, err := DecodeVerdictRequest(make([]byte, MaxPayloadBytes+1)); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("oversized request must be rejected, got %v", err)
	}
	overlongUnits := append([]byte(nil), raw...)
	overlongUnits[16] = 0xFF
	overlongUnits[17] = 0xFF
	if _, err := DecodeVerdictRequest(overlongUnits); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("overlong unit count must be rejected, got %v", err)
	}
}

func TestVerdictResponseRoundTripAndBounds(t *testing.T) {
	response := VerdictResponse{Sequence: 7, Verdict: VerdictDeny, ReasonCode: VerdictReasonPolicyDeny, CacheTTLMillis: 1500}
	raw, err := EncodeVerdictResponse(response)
	if err != nil {
		t.Fatalf("EncodeVerdictResponse: %v", err)
	}
	if len(raw) != VerdictResponseSize {
		t.Fatalf("verdict response %d bytes, want %d", len(raw), VerdictResponseSize)
	}
	decoded, err := DecodeVerdictResponse(raw)
	if err != nil {
		t.Fatalf("DecodeVerdictResponse: %v", err)
	}
	if decoded.Sequence != response.Sequence || decoded.Verdict != response.Verdict ||
		decoded.ReasonCode != response.ReasonCode || decoded.CacheTTLMillis != response.CacheTTLMillis {
		t.Fatalf("roundtrip mismatch: %+v", decoded)
	}
	if _, err := EncodeVerdictResponse(VerdictResponse{Verdict: VerdictUnknown}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown verdict must be rejected, got %v", err)
	}
	if _, err := EncodeVerdictResponse(VerdictResponse{Verdict: VerdictAllow, ReasonCode: VerdictReasonInvalidTarget + 1}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown reason code must be rejected, got %v", err)
	}
	invalidVerdict := append([]byte(nil), raw...)
	invalidVerdict[8] = 9
	if _, err := DecodeVerdictResponse(invalidVerdict); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("unknown verdict in payload must be rejected, got %v", err)
	}
	if _, err := DecodeVerdictResponse(raw[:8]); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("short payload must be rejected, got %v", err)
	}
}

func TestClampVerdictTimeout(t *testing.T) {
	cases := map[time.Duration]time.Duration{
		0:                            DefaultSynchronousVerdictTimeout,
		-5 * time.Millisecond:        DefaultSynchronousVerdictTimeout,
		1 * time.Millisecond:         MinSynchronousVerdictTimeout,
		MinSynchronousVerdictTimeout: MinSynchronousVerdictTimeout,
		30 * time.Millisecond:        30 * time.Millisecond,
		MaxSynchronousVerdictTimeout: MaxSynchronousVerdictTimeout,
		time.Second:                  MaxSynchronousVerdictTimeout,
	}
	for requested, want := range cases {
		if got := ClampVerdictTimeout(requested); got != want {
			t.Fatalf("ClampVerdictTimeout(%v)=%v, want %v", requested, got, want)
		}
	}
	if MaxSynchronousVerdictTimeout > 50*time.Millisecond || MinSynchronousVerdictTimeout < 20*time.Millisecond {
		t.Fatal("synchronous verdict timeout bounds must stay within 20-50 ms")
	}
}

func TestCapabilityMappingIsHonest(t *testing.T) {
	if got := UserModeOnly(""); got.Mode != ModeUserModeOnly || got.Reason != ReasonDriverAbsent || got.Active() {
		t.Fatalf("default capability dishonest: %+v", got)
	}
	active := FromStatus(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStateActive), Enforcing: 1})
	if !active.Active() || !active.Enforcing() || active.Mode != ModeKernelSynchronous {
		t.Fatalf("active status must map to synchronous: %+v", active)
	}
	notEnforcing := FromStatus(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStateActive), Enforcing: 0})
	if notEnforcing.Mode != ModeKernelPassiveBypass || notEnforcing.Active() || notEnforcing.Reason != ReasonNotEnforcing {
		t.Fatalf("non-enforcing driver must not claim synchronous: %+v", notEnforcing)
	}
	bypass := FromStatus(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStatePassiveBypass), Enforcing: 1})
	if bypass.Mode != ModeKernelPassiveBypass || bypass.Active() || bypass.Reason != ReasonBootBypass {
		t.Fatalf("passive bypass must never report synchronous: %+v", bypass)
	}
	mismatch := FromStatus(StatusResponse{ProtocolVersion: ProtocolVersion + 1, BootState: uint32(BootStateActive), Enforcing: 1})
	if mismatch.Mode != ModeUserModeOnly || mismatch.CommunicationReady || mismatch.Reason != ReasonProtocolMismatch {
		t.Fatalf("protocol mismatch must degrade to user mode: %+v", mismatch)
	}
	uninitialized := FromStatus(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStateUninitialized)})
	if uninitialized.Mode != ModeKernelPassiveBypass || uninitialized.Active() {
		t.Fatalf("uninitialized boot state must not enforce: %+v", uninitialized)
	}
}

func TestValidateStatusResponseBounds(t *testing.T) {
	if err := ValidateStatusResponse(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: uint32(BootStateActive), Enforcing: 1}); err != nil {
		t.Fatalf("valid status rejected: %v", err)
	}
	if err := ValidateStatusResponse(StatusResponse{ProtocolVersion: ProtocolVersion + 1}); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("mismatched protocol must be ErrProtocolMismatch, got %v", err)
	}
	if err := ValidateStatusResponse(StatusResponse{ProtocolVersion: ProtocolVersion, BootState: 42}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("unknown boot state must be ErrInvalidPayload, got %v", err)
	}
	if err := ValidateStatusResponse(StatusResponse{ProtocolVersion: ProtocolVersion, Enforcing: 2}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("invalid enforcing flag must be ErrInvalidPayload, got %v", err)
	}
}
