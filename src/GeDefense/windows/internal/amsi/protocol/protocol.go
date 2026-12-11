// STATUS: DIAMANT VGT SUPREME
// Package protocol defines the strict, bounded wire format spoken between the
// in-process GeDefense AMSI provider (VgtAmsiProvider.dll) and the Go broker.
//
// The host process that loads the provider is untrusted: every field is
// length-prefixed, every length has a hard ceiling and every decoder rejects
// trailing data, unknown versions, reserved flags and invalid string encodings.
// The protocol deliberately carries no client-claimed identity because the
// broker derives the caller PID from the named-pipe handle; a value taken from
// the wire could never be trusted.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// Magic is the little-endian value of the ASCII bytes "VAMS".
	Magic uint32 = 0x534D4156
	// Version is the only accepted protocol version.
	Version uint16 = 1
	// HeaderSize is the size of the fixed request header in bytes.
	HeaderSize = 32
	// LengthPrefixSize is the big-endian-free little-endian u32 frame prefix.
	LengthPrefixSize = 4
	// MaxFrameBytes is the hard upper bound for one request payload. It is
	// larger than the maximum content so future metadata is possible without a
	// decoder change, but small enough to bound per-connection memory.
	MaxFrameBytes = 256 << 10
	// MaxContentBytes is the hard upper bound for the content snippet. The DLL
	// truncates to this value; the broker rejects anything larger.
	MaxContentBytes = 64 << 10
	// MaxAppNameBytes bounds the AMSI application name field (UTF-8).
	MaxAppNameBytes = 256
	// MaxContentNameBytes bounds the AMSI content name field (UTF-8).
	MaxContentNameBytes = 512
	// ResponseSize is the fixed size of the broker verdict frame.
	ResponseSize = 12
)

// Decoder and validation errors. Callers compare them with errors.Is.
var (
	ErrFrameTooSmall     = errors.New("amsi protocol: frame too small")
	ErrFrameTooLarge     = errors.New("amsi protocol: frame exceeds upper bound")
	ErrMagic             = errors.New("amsi protocol: bad magic")
	ErrVersion           = errors.New("amsi protocol: unsupported version")
	ErrReservedFlags     = errors.New("amsi protocol: reserved flags set")
	ErrLengthMismatch    = errors.New("amsi protocol: length fields disagree")
	ErrContentTooLarge   = errors.New("amsi protocol: content exceeds upper bound")
	ErrNameTooLarge      = errors.New("amsi protocol: name exceeds upper bound")
	ErrInvalidName       = errors.New("amsi protocol: name is not valid UTF-8 or contains NUL")
	ErrTrailingData      = errors.New("amsi protocol: trailing data after frame")
	ErrSizeBelowContent  = errors.New("amsi protocol: declared content size below snippet")
	ErrInvalidResponse   = errors.New("amsi protocol: invalid response frame")
	ErrUnknownVerdict    = errors.New("amsi protocol: unknown verdict")
	ErrUnknownReasonCode = errors.New("amsi protocol: unknown reason code")
)

// Request is one decoded scan request. Content references the caller-provided
// frame buffer and must be treated as read-only, untrusted data.
type Request struct {
	// SessionID is the AMSI session attribute. Zero means self-contained
	// content; no session state is persisted by the broker.
	SessionID uint64
	// ContentSize is the full content size reported by the host. It is
	// attacker controlled metadata and only used for the truncated flag.
	ContentSize uint64
	// AppName is the AMSI application name (bounded UTF-8, untrusted).
	AppName string
	// ContentName is the AMSI content name such as a script file name or URL
	// (bounded UTF-8, untrusted).
	ContentName string
	// Content is the bounded content snippet (at most MaxContentBytes).
	Content []byte
	// Truncated reports whether the host content was larger than the
	// transmitted snippet.
	Truncated bool
}

// Verdict is the decision returned to the provider. Only two values are
// acceptable: AMSI_RESULT_CLEAN and AMSI_RESULT_DETECTED (>= 32768).
type Verdict uint16

const (
	// VerdictAllow maps to AMSI_RESULT_CLEAN.
	VerdictAllow Verdict = 0
	// VerdictBlock maps to AMSI_RESULT_DETECTED.
	VerdictBlock Verdict = 1
)

// Reason is an observability code. VerdictBlock always carries
// ReasonDetected; all other reasons instruct the provider to fail open.
type Reason uint16

const (
	ReasonClean       Reason = 0
	ReasonDetected    Reason = 1
	ReasonRateLimited Reason = 2
	ReasonTimeout     Reason = 3
	ReasonOverloaded  Reason = 4
	ReasonInvalid     Reason = 5
	ReasonInternal    Reason = 6
)

// String returns a stable, log-safe reason label.
func (r Reason) String() string {
	switch r {
	case ReasonClean:
		return "clean"
	case ReasonDetected:
		return "detected"
	case ReasonRateLimited:
		return "rate_limited"
	case ReasonTimeout:
		return "timeout"
	case ReasonOverloaded:
		return "overloaded"
	case ReasonInvalid:
		return "invalid"
	case ReasonInternal:
		return "internal"
	default:
		return "unknown"
	}
}

// Response is the broker verdict frame.
type Response struct {
	Verdict Verdict
	Reason  Reason
}

// ValidateFrameLength enforces the hard frame bounds for a length prefix that
// was read from an untrusted peer before any allocation happens.
func ValidateFrameLength(length uint32) error {
	if length < HeaderSize {
		return fmt.Errorf("%w: %d < %d", ErrFrameTooSmall, length, HeaderSize)
	}
	if length > MaxFrameBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, length, MaxFrameBytes)
	}
	return nil
}

// EncodeRequestPayload serialises a request body without the length prefix.
// The returned buffer never exceeds MaxFrameBytes.
func EncodeRequestPayload(request Request) ([]byte, error) {
	if len(request.Content) > MaxContentBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrContentTooLarge, len(request.Content), MaxContentBytes)
	}
	if err := validateName(request.AppName, MaxAppNameBytes); err != nil {
		return nil, fmt.Errorf("app name: %w", err)
	}
	if err := validateName(request.ContentName, MaxContentNameBytes); err != nil {
		return nil, fmt.Errorf("content name: %w", err)
	}
	contentSize := request.ContentSize
	if contentSize == 0 {
		contentSize = uint64(len(request.Content))
	}
	if contentSize < uint64(len(request.Content)) {
		return nil, fmt.Errorf("%w: size=%d snippet=%d", ErrSizeBelowContent, contentSize, len(request.Content))
	}
	total := HeaderSize + len(request.Content) + len(request.AppName) + len(request.ContentName)
	if total > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, total, MaxFrameBytes)
	}
	payload := make([]byte, total)
	binary.LittleEndian.PutUint32(payload[0:4], Magic)
	binary.LittleEndian.PutUint16(payload[4:6], Version)
	binary.LittleEndian.PutUint16(payload[6:8], 0)
	binary.LittleEndian.PutUint64(payload[8:16], request.SessionID)
	binary.LittleEndian.PutUint16(payload[16:18], uint16(len(request.AppName)))
	binary.LittleEndian.PutUint16(payload[18:20], uint16(len(request.ContentName)))
	binary.LittleEndian.PutUint32(payload[20:24], uint32(len(request.Content)))
	binary.LittleEndian.PutUint64(payload[24:32], contentSize)
	offset := HeaderSize
	offset += copy(payload[offset:], request.Content)
	offset += copy(payload[offset:], request.AppName)
	copy(payload[offset:], request.ContentName)
	return payload, nil
}

// EncodeRequestFrame serialises a request with its little-endian u32 length
// prefix, ready for a single named-pipe write.
func EncodeRequestFrame(request Request) ([]byte, error) {
	payload, err := EncodeRequestPayload(request)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, LengthPrefixSize+len(payload))
	binary.LittleEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[LengthPrefixSize:], payload)
	if len(frame) > MaxFrameBytes+LengthPrefixSize {
		return nil, fmt.Errorf("%w: %d", ErrFrameTooLarge, len(frame))
	}
	return frame, nil
}

// DecodeRequestFrame decodes a full length-prefixed frame. The prefix must
// describe the complete buffer; concatenated or truncated frames are rejected.
func DecodeRequestFrame(frame []byte) (Request, error) {
	if len(frame) < LengthPrefixSize {
		return Request{}, fmt.Errorf("%w: %d", ErrFrameTooSmall, len(frame))
	}
	length := binary.LittleEndian.Uint32(frame[0:4])
	if err := ValidateFrameLength(length); err != nil {
		return Request{}, err
	}
	if uint64(len(frame)-LengthPrefixSize) != uint64(length) {
		return Request{}, fmt.Errorf("%w: prefix=%d actual=%d", ErrLengthMismatch, length, len(frame)-LengthPrefixSize)
	}
	return DecodeRequestPayload(frame[LengthPrefixSize:])
}

// DecodeRequestPayload decodes a request body (without the length prefix).
func DecodeRequestPayload(payload []byte) (Request, error) {
	if len(payload) < HeaderSize {
		return Request{}, fmt.Errorf("%w: %d < %d", ErrFrameTooSmall, len(payload), HeaderSize)
	}
	if len(payload) > MaxFrameBytes {
		return Request{}, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFrameBytes)
	}
	if binary.LittleEndian.Uint32(payload[0:4]) != Magic {
		return Request{}, ErrMagic
	}
	if binary.LittleEndian.Uint16(payload[4:6]) != Version {
		return Request{}, fmt.Errorf("%w: %d", ErrVersion, binary.LittleEndian.Uint16(payload[4:6]))
	}
	if binary.LittleEndian.Uint16(payload[6:8]) != 0 {
		return Request{}, ErrReservedFlags
	}
	appLength := int(binary.LittleEndian.Uint16(payload[16:18]))
	nameLength := int(binary.LittleEndian.Uint16(payload[18:20]))
	contentLength := int(binary.LittleEndian.Uint32(payload[20:24]))
	contentSize := binary.LittleEndian.Uint64(payload[24:32])
	if contentLength > MaxContentBytes {
		return Request{}, fmt.Errorf("%w: %d > %d", ErrContentTooLarge, contentLength, MaxContentBytes)
	}
	if appLength > MaxAppNameBytes {
		return Request{}, fmt.Errorf("%w: app=%d > %d", ErrNameTooLarge, appLength, MaxAppNameBytes)
	}
	if nameLength > MaxContentNameBytes {
		return Request{}, fmt.Errorf("%w: content=%d > %d", ErrNameTooLarge, nameLength, MaxContentNameBytes)
	}
	expected := HeaderSize + contentLength + appLength + nameLength
	if len(payload) < expected {
		return Request{}, fmt.Errorf("%w: declared=%d available=%d", ErrFrameTooSmall, expected, len(payload))
	}
	if len(payload) > expected {
		return Request{}, fmt.Errorf("%w: %d trailing bytes", ErrTrailingData, len(payload)-expected)
	}
	if contentSize < uint64(contentLength) {
		return Request{}, fmt.Errorf("%w: size=%d snippet=%d", ErrSizeBelowContent, contentSize, contentLength)
	}
	offset := HeaderSize
	content := payload[offset : offset+contentLength]
	offset += contentLength
	appName := string(payload[offset : offset+appLength])
	offset += appLength
	contentName := string(payload[offset : offset+nameLength])
	if err := validateName(appName, MaxAppNameBytes); err != nil {
		return Request{}, fmt.Errorf("app name: %w", err)
	}
	if err := validateName(contentName, MaxContentNameBytes); err != nil {
		return Request{}, fmt.Errorf("content name: %w", err)
	}
	return Request{
		SessionID:   binary.LittleEndian.Uint64(payload[8:16]),
		ContentSize: contentSize,
		AppName:     appName,
		ContentName: contentName,
		Content:     content,
		Truncated:   contentSize > uint64(contentLength),
	}, nil
}

// EncodeResponse builds the fixed-size verdict frame.
func EncodeResponse(response Response) ([ResponseSize]byte, error) {
	var frame [ResponseSize]byte
	if response.Verdict != VerdictAllow && response.Verdict != VerdictBlock {
		return frame, fmt.Errorf("%w: %d", ErrUnknownVerdict, response.Verdict)
	}
	if response.Reason > ReasonInternal {
		return frame, fmt.Errorf("%w: %d", ErrUnknownReasonCode, response.Reason)
	}
	if response.Verdict == VerdictBlock {
		response.Reason = ReasonDetected
	}
	binary.LittleEndian.PutUint32(frame[0:4], Magic)
	binary.LittleEndian.PutUint16(frame[4:6], Version)
	binary.LittleEndian.PutUint16(frame[6:8], uint16(response.Verdict))
	binary.LittleEndian.PutUint16(frame[8:10], uint16(response.Reason))
	binary.LittleEndian.PutUint16(frame[10:12], 0)
	return frame, nil
}

// DecodeResponse parses and validates a fixed-size verdict frame.
func DecodeResponse(frame []byte) (Response, error) {
	if len(frame) != ResponseSize {
		return Response{}, fmt.Errorf("%w: size=%d", ErrInvalidResponse, len(frame))
	}
	if binary.LittleEndian.Uint32(frame[0:4]) != Magic {
		return Response{}, fmt.Errorf("%w: %w", ErrInvalidResponse, ErrMagic)
	}
	if binary.LittleEndian.Uint16(frame[4:6]) != Version {
		return Response{}, fmt.Errorf("%w: %w", ErrInvalidResponse, ErrVersion)
	}
	verdict := Verdict(binary.LittleEndian.Uint16(frame[6:8]))
	if verdict != VerdictAllow && verdict != VerdictBlock {
		return Response{}, fmt.Errorf("%w: %d", ErrUnknownVerdict, verdict)
	}
	reason := Reason(binary.LittleEndian.Uint16(frame[8:10]))
	if reason > ReasonInternal {
		return Response{}, fmt.Errorf("%w: %d", ErrUnknownReasonCode, reason)
	}
	if binary.LittleEndian.Uint16(frame[10:12]) != 0 {
		return Response{}, fmt.Errorf("%w: %w", ErrInvalidResponse, ErrReservedFlags)
	}
	if verdict == VerdictBlock && reason != ReasonDetected {
		return Response{}, fmt.Errorf("%w: block with reason %d", ErrInvalidResponse, reason)
	}
	return Response{Verdict: verdict, Reason: reason}, nil
}

func validateName(value string, maximum int) error {
	if len(value) > maximum {
		return fmt.Errorf("%w: %d > %d", ErrNameTooLarge, len(value), maximum)
	}
	if !utf8.ValidString(value) {
		return ErrInvalidName
	}
	if strings.IndexByte(value, 0) >= 0 {
		return ErrInvalidName
	}
	return nil
}
