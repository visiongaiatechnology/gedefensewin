// STATUS: DIAMANT VGT SUPREME
package pipe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func testPipeName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\vgt-gedefense-amsi-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

func startTestServer(t *testing.T, config Config) *Server {
	t.Helper()
	if config.Name == "" {
		config.Name = testPipeName(t)
	}
	if config.MaxInstances == 0 {
		config.MaxInstances = 2
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = 500 * time.Millisecond
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = 500 * time.Millisecond
	}
	server, err := NewServer(config)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := server.Start(context.Background()); err != nil {
		server.Close()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func dialTestClient(t *testing.T, server *Server) syscall.Handle {
	t.Helper()
	handle, err := dialRetry(server, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return handle
}

// dialRetry tolerates the deliberate single-listener accept design: a client
// that arrives during the microsecond instance hand-off gets ERROR_PIPE_BUSY
// and retries, exactly like the production DLL within its scan budget.
func dialRetry(server *Server, timeout time.Duration) (syscall.Handle, error) {
	deadline := time.Now().Add(timeout)
	for {
		handle, err := dialPipe(server.namePtr)
		if err == nil {
			return handle, nil
		}
		if time.Now().After(deadline) {
			return 0, err
		}
		time.Sleep(time.Millisecond)
	}
}
func clientWriteFrame(handle syscall.Handle, payload []byte) error {
	frame := make([]byte, lengthPrefixSize+len(payload))
	binary.LittleEndian.PutUint32(frame[:lengthPrefixSize], uint32(len(payload)))
	copy(frame[lengthPrefixSize:], payload)
	return clientWriteAll(handle, frame)
}

func clientWriteAll(handle syscall.Handle, buffer []byte) error {
	offset := 0
	for offset < len(buffer) {
		var transferred uint32
		if err := syscall.WriteFile(handle, buffer[offset:], &transferred, nil); err != nil {
			return err
		}
		if transferred == 0 {
			return errors.New("client write returned zero")
		}
		offset += int(transferred)
	}
	return nil
}

func clientReadFrame(handle syscall.Handle) ([]byte, error) {
	var prefix [lengthPrefixSize]byte
	if err := clientReadAll(handle, prefix[:]); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(prefix[:])
	if length == 0 || length > defaultMaxFrameBytes {
		return nil, fmt.Errorf("client: implausible frame length %d", length)
	}
	payload := make([]byte, length)
	if err := clientReadAll(handle, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func clientReadAll(handle syscall.Handle, buffer []byte) error {
	offset := 0
	for offset < len(buffer) {
		var transferred uint32
		if err := syscall.ReadFile(handle, buffer[offset:], &transferred, nil); err != nil {
			return err
		}
		if transferred == 0 {
			return errors.New("client read returned zero")
		}
		offset += int(transferred)
	}
	return nil
}

func acceptWithTimeout(t *testing.T, server *Server) *Conn {
	t.Helper()
	type result struct {
		connection *Conn
		err        error
	}
	accepted := make(chan result, 1)
	go func() {
		connection, err := server.Accept(context.Background())
		accepted <- result{connection: connection, err: err}
	}()
	select {
	case outcome := <-accepted:
		if outcome.err != nil {
			t.Fatalf("Accept: %v", outcome.err)
		}
		return outcome.connection
	case <-time.After(3 * time.Second):
		t.Fatal("Accept timed out")
		return nil
	}
}

func TestPipeRoundtripAndClientPID(t *testing.T) {
	server := startTestServer(t, Config{})
	client := dialTestClient(t, server)
	defer func() { _ = syscall.CloseHandle(client) }()

	payload := []byte("request-frame-payload")
	if err := clientWriteFrame(client, payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	connection := acceptWithTimeout(t, server)
	defer func() { _ = connection.Close() }()
	if pid := connection.ClientPID(); pid != uint32(os.Getpid()) {
		t.Fatalf("ClientPID = %d, want %d", pid, os.Getpid())
	}
	received, err := connection.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("payload mismatch: %q", received)
	}
	if err := connection.WriteFrame([]byte("verdict")); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	response, err := clientReadFrame(client)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(response) != "verdict" {
		t.Fatalf("response mismatch: %q", response)
	}
}

func TestPipeRejectsOversizedLengthBeforeAllocation(t *testing.T) {
	server := startTestServer(t, Config{MaxFrameBytes: 1024})
	client := dialTestClient(t, server)
	defer func() { _ = syscall.CloseHandle(client) }()

	var prefix [lengthPrefixSize]byte
	binary.LittleEndian.PutUint32(prefix[:], 1025)
	if err := clientWriteAll(client, prefix[:]); err != nil {
		t.Fatalf("client write: %v", err)
	}
	connection := acceptWithTimeout(t, server)
	defer func() { _ = connection.Close() }()
	if _, err := connection.ReadFrame(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadFrame error = %v, want ErrFrameTooLarge", err)
	}
}

func TestPipeRejectsZeroLengthFrame(t *testing.T) {
	server := startTestServer(t, Config{})
	client := dialTestClient(t, server)
	defer func() { _ = syscall.CloseHandle(client) }()
	if err := clientWriteAll(client, []byte{0, 0, 0, 0}); err != nil {
		t.Fatalf("client write: %v", err)
	}
	connection := acceptWithTimeout(t, server)
	defer func() { _ = connection.Close() }()
	if _, err := connection.ReadFrame(); !errors.Is(err, ErrFrameTooSmall) {
		t.Fatalf("ReadFrame error = %v, want ErrFrameTooSmall", err)
	}
}

func TestPipeReadDeadline(t *testing.T) {
	server := startTestServer(t, Config{ReadTimeout: 100 * time.Millisecond})
	client := dialTestClient(t, server)
	defer func() { _ = syscall.CloseHandle(client) }()
	connection := acceptWithTimeout(t, server)
	defer func() { _ = connection.Close() }()
	started := time.Now()
	if _, err := connection.ReadFrame(); !errors.Is(err, ErrTimeout) {
		t.Fatalf("ReadFrame error = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("deadline took too long: %v", elapsed)
	}
}

func TestPipeCloseWakesBlockedAccept(t *testing.T) {
	config := Config{Name: testPipeName(t), MaxInstances: 2}
	server, err := NewServer(config)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := server.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	accepted := make(chan error, 1)
	go func() {
		connection, acceptErr := server.Accept(context.Background())
		if connection != nil {
			_ = connection.Close()
		}
		accepted <- acceptErr
	}()
	time.Sleep(20 * time.Millisecond)
	closed := make(chan error, 1)
	go func() { closed <- server.Close() }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Close hung")
	}
	select {
	case acceptErr := <-accepted:
		if !errors.Is(acceptErr, ErrClosed) {
			t.Fatalf("Accept error = %v, want ErrClosed", acceptErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
	if err := server.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := server.Accept(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Accept after Close = %v, want ErrClosed", err)
	}
}

func TestPipeConcurrentClients(t *testing.T) {
	server := startTestServer(t, Config{MaxInstances: 8})
	const clients = 6
	var waitGroup sync.WaitGroup
	waitGroup.Add(clients)
	failures := make(chan error, 2*clients+2)
	for index := 0; index < clients; index++ {
		go func(index int) {
			defer waitGroup.Done()
			handle, err := dialRetry(server, 2*time.Second)
			if err != nil {
				failures <- fmt.Errorf("client %d dial: %w", index, err)
				return
			}
			defer func() { _ = syscall.CloseHandle(handle) }()
			payload := []byte(fmt.Sprintf("frame-%d", index))
			if err := clientWriteFrame(handle, payload); err != nil {
				failures <- fmt.Errorf("client %d write: %w", index, err)
				return
			}
			response, err := clientReadFrame(handle)
			if err != nil {
				failures <- fmt.Errorf("client %d read: %w", index, err)
				return
			}
			if !bytes.HasPrefix(response, []byte("ack-")) {
				failures <- fmt.Errorf("client %d bad response %q", index, response)
			}
		}(index)
	}
	acknowledged := make(chan struct{}, clients)
	for index := 0; index < clients; index++ {
		connection := acceptWithTimeout(t, server)
		waitGroup.Add(1)
		go func(connection *Conn) {
			defer waitGroup.Done()
			defer func() { _ = connection.Close() }()
			payload, err := connection.ReadFrame()
			if err != nil {
				failures <- fmt.Errorf("server read: %w", err)
				return
			}
			if err := connection.WriteFrame(append([]byte("ack-"), payload...)); err != nil {
				failures <- fmt.Errorf("server write: %w", err)
				return
			}
			acknowledged <- struct{}{}
		}(connection)
	}
	done := make(chan struct{})
	go func() { waitGroup.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent clients timed out")
	}
	close(acknowledged)
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
}

func TestNewServerRejectsHostileConfig(t *testing.T) {
	cases := []Config{
		{Name: ""},
		{Name: `\\.\pipe\`},
		{Name: `\\.\pipe\bad/name`},
		{Name: `\\.\pipe\bad\name`},
		{Name: testPipeNameForConfig(), MaxInstances: 65},
		{Name: testPipeNameForConfig(), ReadTimeout: time.Millisecond, WriteTimeout: 5 * time.Second},
		{Name: testPipeNameForConfig(), MaxFrameBytes: defaultMaxFrameBytes + 1},
		{Name: testPipeNameForConfig(), BufferBytes: 1024},
	}
	for index, config := range cases {
		if _, err := NewServer(config); err == nil {
			t.Fatalf("case %d: invalid config accepted", index)
		}
	}
}

func TestPipeIdleWaitDoesNotLeakOverlappedIRPsOrCorruptHeap(t *testing.T) {
	server := startTestServer(t, Config{MaxInstances: 2})
	// Allocate a pool of live 28..32-byte (sizeclass 4, noscan) strings matching
	// the exact allocation class of syscall.Overlapped on windows/amd64.
	templates := []string{
		`"RealTimeProtectionEnabled":`,
		`"OnAccessProtectionEnabled":`,
		`"AntivirusSignatureVersion":`,
		`"AntivirusSignatureLastUpdated":`,
		`2026-12-26T13:12:37.3005741Z`,
	}
	live := make([]string, 0, 2000)
	for i := 0; i < 400; i++ {
		for _, tpl := range templates {
			// Force distinct heap allocations.
			buf := make([]byte, len(tpl))
			copy(buf, tpl)
			live = append(live, string(buf))
		}
	}

	// Sit idle across >12 connectPollMilliseconds (50ms) cycles while forcing GC.
	// Previously every 50ms timeout leaked a dangling OVERLAPPED pointer into npfs.sys.
	for i := 0; i < 8; i++ {
		time.Sleep(85 * time.Millisecond)
		runtime.GC()
	}

	client := dialTestClient(t, server)
	conn := acceptWithTimeout(t, server)
	_ = syscall.CloseHandle(client)
	_ = conn.Close()
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runtime.GC()
	time.Sleep(25 * time.Millisecond)

	for i, s := range live {
		if strings.IndexByte(s, 0) >= 0 {
			t.Fatalf("heap corruption detected in sizeclass-4 string[%d]: %q", i, s)
		}
	}
}

func testPipeNameForConfig() string {
	return fmt.Sprintf(`\\.\pipe\vgt-gedefense-amsi-test-%d`, os.Getpid())
}
