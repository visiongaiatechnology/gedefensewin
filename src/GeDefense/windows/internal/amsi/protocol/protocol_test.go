// STATUS: DIAMANT VGT SUPREME
package protocol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func validRequest() Request {
	return Request{
		SessionID:   0x1122334455667788,
		ContentSize: 4,
		AppName:     "App",
		ContentName: "n.ps1",
		Content:     []byte("test"),
	}
}

// goldenFrame is the cross-language conformance vector. The Rust provider
// (src/GeDefense/amsi-provider/src/protocol.rs) asserts byte equality with this
// exact frame in its own test suite, so a wire-format drift between DLL and
// broker fails on either side.
const goldenFrameHex = "2c000000" + // payload length 44
	"56414d53" + // magic "VAMS"
	"0100" + // version 1
	"0000" + // reserved flags
	"8877665544332211" + // session id little-endian
	"0300" + // app name length 3
	"0500" + // content name length 5
	"04000000" + // content length 4
	"0400000000000000" + // declared content size 4
	"74657374" + // "test"
	"417070" + // "App"
	"6e2e707331" // "n.ps1"

func TestGoldenRequestFrame(t *testing.T) {
	frame, err := EncodeRequestFrame(validRequest())
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	want, err := hex.DecodeString(goldenFrameHex)
	if err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	if !bytes.Equal(frame, want) {
		t.Fatalf("golden frame mismatch:\n got %x\nwant %x", frame, want)
	}
	decoded, err := DecodeRequestFrame(want)
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if decoded.SessionID != 0x1122334455667788 || decoded.ContentSize != 4 || decoded.AppName != "App" || string(decoded.Content) != "test" || decoded.ContentName != "n.ps1" || decoded.Truncated {
		t.Fatalf("unexpected decoded request: %+v", decoded)
	}
}

func TestRequestRoundtrip(t *testing.T) {
	cases := []Request{
		{},
		{SessionID: 1, Content: []byte{}, AppName: "", ContentName: ""},
		{SessionID: ^uint64(0), ContentSize: MaxContentBytes, Content: bytes.Repeat([]byte("A"), MaxContentBytes), AppName: "host.exe", ContentName: fill(200)},
		{SessionID: 9, ContentSize: 1 << 40, Content: []byte("snippet"), AppName: fill(MaxAppNameBytes), ContentName: fill(MaxContentNameBytes)},
	}
	for index, request := range cases {
		frame, err := EncodeRequestFrame(request)
		if err != nil {
			t.Fatalf("case %d encode: %v", index, err)
		}
		if len(frame) > MaxFrameBytes+LengthPrefixSize {
			t.Fatalf("case %d frame exceeds bound: %d", index, len(frame))
		}
		decoded, err := DecodeRequestFrame(frame)
		if err != nil {
			t.Fatalf("case %d decode: %v", index, err)
		}
		wantSize := request.ContentSize
		if wantSize == 0 {
			wantSize = uint64(len(request.Content))
		}
		if decoded.SessionID != request.SessionID || decoded.ContentSize != wantSize ||
			decoded.AppName != request.AppName || decoded.ContentName != request.ContentName ||
			!bytes.Equal(decoded.Content, request.Content) {
			t.Fatalf("case %d mismatch: %+v", index, decoded)
		}
		if decoded.Truncated != (wantSize > uint64(len(request.Content))) {
			t.Fatalf("case %d truncated=%v", index, decoded.Truncated)
		}
	}
}

func TestEncodingRejectsOversizeAndInvalidInput(t *testing.T) {
	if _, err := EncodeRequestFrame(Request{Content: bytes.Repeat([]byte("x"), MaxContentBytes+1)}); !errors.Is(err, ErrContentTooLarge) {
		t.Fatalf("oversize content: %v", err)
	}
	if _, err := EncodeRequestFrame(Request{AppName: fill(MaxAppNameBytes + 1)}); !errors.Is(err, ErrNameTooLarge) {
		t.Fatalf("oversize app name: %v", err)
	}
	if _, err := EncodeRequestFrame(Request{ContentName: fill(MaxContentNameBytes + 1)}); !errors.Is(err, ErrNameTooLarge) {
		t.Fatalf("oversize content name: %v", err)
	}
	if _, err := EncodeRequestFrame(Request{AppName: "a\x00b"}); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("NUL app name: %v", err)
	}
	if _, err := EncodeRequestFrame(Request{AppName: "\xff\xfe"}); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid UTF-8 app name: %v", err)
	}
	if _, err := EncodeRequestFrame(Request{Content: []byte("abc"), ContentSize: 2}); !errors.Is(err, ErrSizeBelowContent) {
		t.Fatalf("size below content: %v", err)
	}
}

func TestDecodeRejectsHostileFrames(t *testing.T) {
	valid, err := EncodeRequestFrame(validRequest())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	payload := valid[LengthPrefixSize:]

	withPrefix := func(prefix uint32, body []byte) []byte {
		frame := make([]byte, 4+len(body))
		frame[0] = byte(prefix)
		frame[1] = byte(prefix >> 8)
		frame[2] = byte(prefix >> 16)
		frame[3] = byte(prefix >> 24)
		copy(frame[4:], body)
		return frame
	}
	mutate := func(offset int, value byte) []byte {
		clone := append([]byte(nil), valid...)
		clone[offset] = value
		return clone
	}

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"empty", nil, ErrFrameTooSmall},
		{"prefix only", []byte{4, 0, 0, 0}, ErrFrameTooSmall},
		{"prefix zero", withPrefix(0, payload), ErrFrameTooSmall},
		{"prefix huge", withPrefix(MaxFrameBytes+1, payload), ErrFrameTooLarge},
		{"prefix mismatch larger", withPrefix(uint32(len(payload)+1), payload), ErrLengthMismatch},
		{"prefix mismatch smaller", withPrefix(uint32(len(payload)-1), payload), ErrLengthMismatch},
		{"bad magic", mutate(4, 'X'), ErrMagic},
		{"bad version", mutate(8, 2), ErrVersion},
		{"reserved flags", mutate(10, 1), ErrReservedFlags},
		{"name length beyond frame", mutate(20, 0xff), ErrFrameTooSmall},
		{"trailing data", append(append([]byte(nil), valid...), 0x00), ErrLengthMismatch},
	}
	for _, testCase := range cases {
		if _, err := DecodeRequestFrame(testCase.data); !errors.Is(err, testCase.want) {
			t.Fatalf("%s: got %v, want %v", testCase.name, err, testCase.want)
		}
	}

	// Length fields that individually fit the bounds but disagree with the
	// transmitted body must be rejected without panicking.
	tampered := append([]byte(nil), valid...)
	tampered[4+20] = 0x40 // content length 64 while body carries 4
	if _, err := DecodeRequestFrame(tampered); err == nil {
		t.Fatal("mismatched content length accepted")
	}
}

func TestDecodeRejectsInvalidNameBytes(t *testing.T) {
	frame, err := EncodeRequestFrame(validRequest())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	// App name starts at HeaderSize + content length inside the payload.
	appOffset := LengthPrefixSize + HeaderSize + 4
	frame[appOffset] = 0xff
	if _, err := DecodeRequestFrame(frame); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid UTF-8 name accepted: %v", err)
	}
	frame[appOffset] = 0x00
	if _, err := DecodeRequestFrame(frame); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("NUL name accepted: %v", err)
	}
}

func TestDecodeNeverPanicsOnMutation(t *testing.T) {
	valid, err := EncodeRequestFrame(validRequest())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	state := uint64(0x9e3779b97f4a7c15)
	for iteration := 0; iteration < 4000; iteration++ {
		clone := append([]byte(nil), valid...)
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		position := int(state % uint64(len(clone)))
		clone[position] ^= byte(state >> 32)
		if _, err := DecodeRequestFrame(clone); err != nil {
			// Rejection is the expected outcome for most mutations; the
			// contract under test is "never panic, never allocate unbounded".
			continue
		}
	}
}

func TestResponseRoundtripAndBounds(t *testing.T) {
	for _, response := range []Response{
		{Verdict: VerdictAllow, Reason: ReasonClean},
		{Verdict: VerdictAllow, Reason: ReasonRateLimited},
		{Verdict: VerdictBlock, Reason: ReasonDetected},
	} {
		frame, err := EncodeResponse(response)
		if err != nil {
			t.Fatalf("encode %+v: %v", response, err)
		}
		decoded, err := DecodeResponse(frame[:])
		if err != nil {
			t.Fatalf("decode %+v: %v", response, err)
		}
		if decoded.Verdict != response.Verdict {
			t.Fatalf("verdict mismatch: %+v", decoded)
		}
		if response.Verdict == VerdictBlock && decoded.Reason != ReasonDetected {
			t.Fatalf("block must carry detected reason: %+v", decoded)
		}
	}
	if _, err := EncodeResponse(Response{Verdict: 7, Reason: ReasonClean}); !errors.Is(err, ErrUnknownVerdict) {
		t.Fatalf("unknown verdict accepted: %v", err)
	}
	if _, err := EncodeResponse(Response{Verdict: VerdictAllow, Reason: 99}); !errors.Is(err, ErrUnknownReasonCode) {
		t.Fatalf("unknown reason accepted: %v", err)
	}
	frame, err := EncodeResponse(Response{Verdict: VerdictBlock, Reason: ReasonDetected})
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if _, err := DecodeResponse(frame[:6]); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("short response accepted: %v", err)
	}
	broken := frame
	broken[6] = 9
	if _, err := DecodeResponse(broken[:]); err == nil {
		t.Fatal("hostile verdict accepted")
	}
}

func fill(length int) string {
	buffer := make([]byte, length)
	for index := range buffer {
		buffer[index] = 'a'
	}
	return string(buffer)
}
