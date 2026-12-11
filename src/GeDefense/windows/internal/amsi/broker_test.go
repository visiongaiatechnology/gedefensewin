// STATUS: DIAMANT VGT SUPREME
package amsi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/protocol"
)

var pipeSequence atomic.Uint64

func testPipeName() string {
	return fmt.Sprintf(`\\.\pipe\vgt-gedefense-amsi-test-%d-%d`, os.Getpid(), pipeSequence.Add(1))
}

type testClient struct {
	handle syscall.Handle
}

func dialBroker(t *testing.T, pipeName string) *testClient {
	t.Helper()
	namePtr, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatalf("encode pipe name: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		handle, err := syscall.CreateFile(namePtr, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
		if err == nil {
			return &testClient{handle: handle}
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial broker: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (client *testClient) close() {
	if client != nil && client.handle != 0 {
		_ = syscall.CloseHandle(client.handle)
		client.handle = 0
	}
}

func (client *testClient) writeAll(buffer []byte) error {
	offset := 0
	for offset < len(buffer) {
		var transferred uint32
		if err := syscall.WriteFile(client.handle, buffer[offset:], &transferred, nil); err != nil {
			return err
		}
		if transferred == 0 {
			return errors.New("zero-byte write")
		}
		offset += int(transferred)
	}
	return nil
}

func (client *testClient) readAll(buffer []byte) error {
	offset := 0
	for offset < len(buffer) {
		var transferred uint32
		if err := syscall.ReadFile(client.handle, buffer[offset:], &transferred, nil); err != nil {
			return err
		}
		if transferred == 0 {
			return errors.New("zero-byte read")
		}
		offset += int(transferred)
	}
	return nil
}

func (client *testClient) scan(t *testing.T, request protocol.Request) protocol.Response {
	t.Helper()
	frame, err := protocol.EncodeRequestFrame(request)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	if err := client.writeAll(frame); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return client.readResponse(t)
}

func (client *testClient) readResponse(t *testing.T) protocol.Response {
	t.Helper()
	var prefix [4]byte
	if err := client.readAll(prefix[:]); err != nil {
		t.Fatalf("read response prefix: %v", err)
	}
	length := binary.LittleEndian.Uint32(prefix[:])
	if length != protocol.ResponseSize {
		t.Fatalf("response length = %d, want %d", length, protocol.ResponseSize)
	}
	frame := make([]byte, length)
	if err := client.readAll(frame); err != nil {
		t.Fatalf("read response frame: %v", err)
	}
	response, err := protocol.DecodeResponse(frame)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return response
}

func newTestBroker(t *testing.T, evaluator amsi.Evaluator, configure func(*amsi.Config)) *amsi.Broker {
	t.Helper()
	config := amsi.Config{
		PipeName:  testPipeName(),
		Evaluator: evaluator,
		Workers:   4,
	}
	if configure != nil {
		configure(&config)
	}
	broker, err := amsi.New(config)
	if err != nil {
		t.Fatalf("amsi.New: %v", err)
	}
	if err := broker.Start(); err != nil {
		_ = broker.Close()
		t.Fatalf("broker.Start: %v", err)
	}
	t.Cleanup(func() { _ = broker.Close() })
	return broker
}

func allowEvaluator() amsi.Evaluator {
	return amsi.EvaluatorFunc(func(context.Context, amsi.Request) (amsi.Decision, error) {
		return amsi.Decision{}, nil
	})
}

func TestBrokerCleanRoundtrip(t *testing.T) {
	broker := newTestBroker(t, allowEvaluator(), nil)
	client := dialBroker(t, testPipeNameOf(broker))
	defer client.close()

	response := client.scan(t, protocol.Request{SessionID: 7, AppName: "powershell.exe", ContentName: "script.ps1", Content: []byte("Get-ChildItem"), ContentSize: 13})
	if response.Verdict != amsi.VerdictAllow || response.Reason != amsi.ReasonClean {
		t.Fatalf("response = %+v, want allow/clean", response)
	}
	snapshot := broker.Snapshot()
	if !snapshot.Enabled || !snapshot.Started {
		t.Fatalf("broker not healthy: %+v", snapshot)
	}
	if snapshot.ScansReceived != 1 || snapshot.ScansAllowed != 1 || snapshot.ScansBlocked != 0 {
		t.Fatalf("unexpected counters: %+v", snapshot)
	}
	if snapshot.LastClientPID != uint32(os.Getpid()) {
		t.Fatalf("LastClientPID = %d, want %d", snapshot.LastClientPID, os.Getpid())
	}
}

func testPipeNameOf(broker *amsi.Broker) string {
	return broker.Snapshot().PipeName
}

func TestBrokerBlockEvidence(t *testing.T) {
	events := make(chan amsi.Result, 4)
	evaluator := amsi.EvaluatorFunc(func(_ context.Context, request amsi.Request) (amsi.Decision, error) {
		if !bytes.Contains(request.Content, []byte("suspicious")) {
			return amsi.Decision{}, nil
		}
		return amsi.Decision{Block: true, Reason: "test-detection", Signals: []string{"test.signal"}, Categories: []string{"test"}, ConfidenceBasis: 9000}, nil
	})
	broker := newTestBroker(t, evaluator, func(config *amsi.Config) {
		config.Observer = amsi.ObserverFunc(func(result amsi.Result) { events <- result })
	})
	client := dialBroker(t, testPipeNameOf(broker))
	defer client.close()

	content := []byte("this is suspicious content")
	response := client.scan(t, protocol.Request{Content: content, ContentSize: uint64(len(content))})
	if response.Verdict != amsi.VerdictBlock || response.Reason != amsi.ReasonDetected {
		t.Fatalf("response = %+v, want block/detected", response)
	}
	select {
	case event := <-events:
		wantDigest := sha256.Sum256(content)
		if event.ContentSHA256 != hex.EncodeToString(wantDigest[:]) {
			t.Fatalf("content digest mismatch: %s", event.ContentSHA256)
		}
		if event.ClientPID != uint32(os.Getpid()) || event.Verdict != amsi.VerdictBlock {
			t.Fatalf("unexpected event: %+v", event)
		}
		if event.DecisionReason != "test-detection" {
			t.Fatalf("decision reason lost: %+v", event)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("observer event not delivered")
	}
	if snapshot := broker.Snapshot(); snapshot.ScansBlocked != 1 || snapshot.ObserverDelivered != 1 {
		t.Fatalf("unexpected counters: %+v", snapshot)
	}
}

func TestBrokerEvaluatorTimeoutFailsOpen(t *testing.T) {
	evaluator := amsi.EvaluatorFunc(func(ctx context.Context, _ amsi.Request) (amsi.Decision, error) {
		<-ctx.Done()
		return amsi.Decision{}, ctx.Err()
	})
	broker := newTestBroker(t, evaluator, func(config *amsi.Config) {
		config.EvaluationTimeout = 20 * time.Millisecond
	})
	client := dialBroker(t, testPipeNameOf(broker))
	defer client.close()
	response := client.scan(t, protocol.Request{Content: []byte("payload")})
	if response.Verdict != amsi.VerdictAllow || response.Reason != amsi.ReasonTimeout {
		t.Fatalf("response = %+v, want allow/timeout", response)
	}
	if snapshot := broker.Snapshot(); snapshot.ScansTimedOut != 1 {
		t.Fatalf("timeout not recorded: %+v", snapshot)
	}
}

func TestBrokerEvaluatorErrorFailsOpen(t *testing.T) {
	evaluator := amsi.EvaluatorFunc(func(context.Context, amsi.Request) (amsi.Decision, error) {
		return amsi.Decision{}, errors.New("injected evaluator failure")
	})
	broker := newTestBroker(t, evaluator, nil)
	client := dialBroker(t, testPipeNameOf(broker))
	defer client.close()
	response := client.scan(t, protocol.Request{Content: []byte("payload")})
	if response.Verdict != amsi.VerdictAllow || response.Reason != amsi.ReasonInternal {
		t.Fatalf("response = %+v, want allow/internal", response)
	}
	if snapshot := broker.Snapshot(); snapshot.ScansFailed != 1 {
		t.Fatalf("failure not recorded: %+v", snapshot)
	}
}

func TestBrokerRateLimitFailsOpen(t *testing.T) {
	broker := newTestBroker(t, allowEvaluator(), func(config *amsi.Config) {
		config.GlobalRatePerSecond = 1
		config.GlobalBurst = 1
	})
	first := dialBroker(t, testPipeNameOf(broker))
	defer first.close()
	if response := first.scan(t, protocol.Request{Content: []byte("one")}); response.Reason != amsi.ReasonClean {
		t.Fatalf("first scan = %+v", response)
	}
	second := dialBroker(t, testPipeNameOf(broker))
	defer second.close()
	response := second.scan(t, protocol.Request{Content: []byte("two")})
	if response.Verdict != amsi.VerdictAllow || response.Reason != amsi.ReasonRateLimited {
		t.Fatalf("rate-limited response = %+v, want allow/rate_limited", response)
	}
	if snapshot := broker.Snapshot(); snapshot.ScansRateLimited != 1 {
		t.Fatalf("rate limit not recorded: %+v", snapshot)
	}
}

func TestBrokerPerProcessRateLimit(t *testing.T) {
	broker := newTestBroker(t, allowEvaluator(), func(config *amsi.Config) {
		config.GlobalRatePerSecond = 1000
		config.GlobalBurst = 1000
		config.PIDRatePerSecond = 1
		config.PIDBurst = 1
	})
	first := dialBroker(t, testPipeNameOf(broker))
	defer first.close()
	if response := first.scan(t, protocol.Request{Content: []byte("one")}); response.Reason != amsi.ReasonClean {
		t.Fatalf("first scan = %+v", response)
	}
	second := dialBroker(t, testPipeNameOf(broker))
	defer second.close()
	if response := second.scan(t, protocol.Request{Content: []byte("two")}); response.Reason != amsi.ReasonRateLimited {
		t.Fatalf("per-pid limit not applied: %+v", response)
	}
}

func TestBrokerRejectsOversizeAndSurvives(t *testing.T) {
	broker := newTestBroker(t, allowEvaluator(), nil)
	pipeName := testPipeNameOf(broker)
	hostile := dialBroker(t, pipeName)
	var prefix [4]byte
	binary.LittleEndian.PutUint32(prefix[:], protocol.MaxFrameBytes+1)
	if err := hostile.writeAll(prefix[:]); err != nil {
		t.Fatalf("hostile write: %v", err)
	}
	// The broker must close the connection without a verdict.
	var junk [4]byte
	if err := hostile.readAll(junk[:]); err == nil {
		t.Fatal("expected the broker to reject the oversize frame and close the pipe")
	}
	hostile.close()
	healthy := dialBroker(t, pipeName)
	defer healthy.close()
	if response := healthy.scan(t, protocol.Request{Content: []byte("still alive")}); response.Reason != amsi.ReasonClean {
		t.Fatalf("broker did not survive hostile frame: %+v", response)
	}
	if snapshot := broker.Snapshot(); snapshot.ReadRejected < 1 {
		t.Fatalf("read rejection not recorded: %+v", snapshot)
	}
}

func TestBrokerRejectsTruncatedFrameAndSurvives(t *testing.T) {
	broker := newTestBroker(t, allowEvaluator(), nil)
	pipeName := testPipeNameOf(broker)
	truncated := dialBroker(t, pipeName)
	frame, err := protocol.EncodeRequestFrame(protocol.Request{Content: []byte("abcdef")})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := truncated.writeAll(frame[:len(frame)-2]); err != nil {
		t.Fatalf("truncated write: %v", err)
	}
	// Keep the peer open so the broker hits its bounded read deadline instead of
	// observing an already-disconnected client (both are handled, but only the
	// deadline proves truncation handling deterministically).
	deadline := time.Now().Add(3 * time.Second)
	for broker.Snapshot().ReadRejected < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("truncation not recorded: %+v", broker.Snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
	truncated.close()
	healthy := dialBroker(t, pipeName)
	defer healthy.close()
	if response := healthy.scan(t, protocol.Request{Content: []byte("ok")}); response.Reason != amsi.ReasonClean {
		t.Fatalf("broker did not survive truncated frame: %+v", response)
	}
}

func TestBrokerConcurrentScans(t *testing.T) {
	broker := newTestBroker(t, allowEvaluator(), nil)
	pipeName := testPipeNameOf(broker)
	const clients = 12
	var waitGroup sync.WaitGroup
	waitGroup.Add(clients)
	failures := make(chan error, clients)
	for index := 0; index < clients; index++ {
		go func(index int) {
			defer waitGroup.Done()
			namePtr, _ := syscall.UTF16PtrFromString(pipeName)
			var handle syscall.Handle
			var err error
			for attempt := 0; attempt < 500; attempt++ {
				handle, err = syscall.CreateFile(namePtr, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
				if err == nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if err != nil {
				failures <- err
				return
			}
			defer func() { _ = syscall.CloseHandle(handle) }()
			requestFrame, err := protocol.EncodeRequestFrame(protocol.Request{Content: []byte(fmt.Sprintf("client-%d", index))})
			if err != nil {
				failures <- err
				return
			}
			offset := 0
			for offset < len(requestFrame) {
				var transferred uint32
				if err := syscall.WriteFile(handle, requestFrame[offset:], &transferred, nil); err != nil {
					failures <- err
					return
				}
				offset += int(transferred)
			}
			var prefix [4]byte
			offset = 0
			for offset < len(prefix) {
				var transferred uint32
				if err := syscall.ReadFile(handle, prefix[offset:], &transferred, nil); err != nil {
					failures <- err
					return
				}
				offset += int(transferred)
			}
			length := binary.LittleEndian.Uint32(prefix[:])
			response := make([]byte, length)
			offset = 0
			for offset < len(response) {
				var transferred uint32
				if err := syscall.ReadFile(handle, response[offset:], &transferred, nil); err != nil {
					failures <- err
					return
				}
				offset += int(transferred)
			}
			if _, err := protocol.DecodeResponse(response); err != nil {
				failures <- err
			}
		}(index)
	}
	waitGroup.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent scan: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for broker.Snapshot().ScansReceived < clients {
		if time.Now().After(deadline) {
			t.Fatalf("not all scans processed: %+v", broker.Snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestBrokerStartFailureIsHonest(t *testing.T) {
	first := newTestBroker(t, allowEvaluator(), nil)
	name := testPipeNameOf(first)
	second, err := amsi.New(amsi.Config{PipeName: name, Evaluator: allowEvaluator()})
	if err != nil {
		t.Fatalf("amsi.New second: %v", err)
	}
	defer func() { _ = second.Close() }()
	if err := second.Start(); err == nil {
		t.Fatal("second broker on the same pipe name must fail to start")
	}
	snapshot := second.Snapshot()
	if snapshot.Started {
		t.Fatalf("failed broker claims Started: %+v", snapshot)
	}
	if snapshot.Error == "" {
		t.Fatalf("failed broker hides its error: %+v", snapshot)
	}
}

func TestBrokerCloseIsBoundedAndIdempotent(t *testing.T) {
	broker, err := amsi.New(amsi.Config{PipeName: testPipeName(), Evaluator: allowEvaluator()})
	if err != nil {
		t.Fatalf("amsi.New: %v", err)
	}
	if err := broker.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	started := time.Now()
	if err := broker.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("Close took too long: %v", elapsed)
	}
	if err := broker.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := broker.Start(); !errors.Is(err, amsi.ErrClosed) {
		t.Fatalf("Start after Close = %v, want ErrClosed", err)
	}
	if snapshot := broker.Snapshot(); snapshot.Started {
		t.Fatalf("closed broker claims Started: %+v", snapshot)
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cases := []amsi.Config{
		{},
		{PipeName: testPipeName()},
		{PipeName: testPipeName(), Evaluator: allowEvaluator(), Workers: 100},
		{PipeName: testPipeName(), Evaluator: allowEvaluator(), ReadTimeout: time.Nanosecond},
		{PipeName: testPipeName(), Evaluator: allowEvaluator(), GlobalBurst: -1},
	}
	for index, config := range cases {
		if _, err := amsi.New(config); err == nil {
			t.Fatalf("case %d: invalid config accepted", index)
		}
	}
	if snapshot := (*amsi.Broker)(nil).Snapshot(); snapshot.Enabled || snapshot.Error == "" {
		t.Fatalf("nil broker snapshot is not honest: %+v", snapshot)
	}
}
