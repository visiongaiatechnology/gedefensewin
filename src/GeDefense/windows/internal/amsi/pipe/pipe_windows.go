// STATUS: DIAMANT VGT SUPREME
// Package pipe implements the Windows named-pipe transport used by the AMSI
// broker. It is deliberately small and defensive: one listening instance is
// always available, every read/write carries an absolute deadline enforced with
// overlapped I/O, frame lengths are bounded before allocation and Close is
// guaranteed to unblock the accept loop without leaking goroutines or handles.
package pipe

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	pipeAccessDuplex          = 0x00000003
	fileFlagFirstPipeInstance = 0x00080000
	fileFlagOverlapped        = 0x40000000
	pipeTypeByte              = 0x00000000
	pipeReadModeByte          = 0x00000000
	pipeWait                  = 0x00000000
	pipeRejectRemoteClients   = 0x00000008
	pipeMode                  = pipeTypeByte | pipeReadModeByte | pipeWait | pipeRejectRemoteClients
	pipeUnlimitedInstances    = 255
	defaultPipeTimeoutMS      = 500
	connectPollMilliseconds   = 50
	openExisting              = 3
	genericRead               = 0x80000000
	genericWrite              = 0x40000000
	waitObject0               = 0
	waitTimeout               = 258
	errorIOPending            = 997
	errorPipeConnected        = 535
	errorOperationAborted     = 995
	errorNotFound             = 1168
	lengthPrefixSize          = 4
	defaultMaxFrameBytes      = 256 << 10
	defaultMaxInstances       = 8
	defaultPipeTimeout        = 150 * time.Millisecond
	defaultBufferBytes        = 128 << 10
	maxBufferBytes            = 512 << 10
	maxConnTimeout            = 2 * time.Second
)

// Transport errors. Callers map them to fail-open verdicts; none of them is a
// reason to block a host.
var (
	ErrClosed        = errors.New("amsi pipe: server closed")
	ErrTimeout       = errors.New("amsi pipe: i/o deadline exceeded")
	ErrFrameTooSmall = errors.New("amsi pipe: frame below minimum")
	ErrFrameTooLarge = errors.New("amsi pipe: frame exceeds configured bound")
	ErrNoClientPID   = errors.New("amsi pipe: client process id unavailable")
)

// Config controls one broker pipe server. Zero values select the hardened
// defaults; invalid values are rejected by NewServer.
type Config struct {
	// Name is the full pipe path, for example \\.\pipe\vgt-gedefense-amsi.
	Name string
	// MaxInstances bounds the idle connected-instance queue.
	MaxInstances int
	// ReadTimeout bounds one request read (prefix + payload).
	ReadTimeout time.Duration
	// WriteTimeout bounds one verdict write.
	WriteTimeout time.Duration
	// MaxFrameBytes bounds a request payload before allocation.
	MaxFrameBytes uint32
	// BufferBytes is the kernel pipe buffer per direction.
	BufferBytes uint32
}

func (config Config) normalized() (Config, error) {
	if err := validatePipeName(config.Name); err != nil {
		return Config{}, err
	}
	if config.MaxInstances == 0 {
		config.MaxInstances = defaultMaxInstances
	}
	if config.MaxInstances < 1 || config.MaxInstances > 64 {
		return Config{}, errors.New("amsi pipe: MaxInstances must be 1..64")
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = defaultPipeTimeout
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = defaultPipeTimeout
	}
	if config.ReadTimeout < time.Millisecond || config.ReadTimeout > maxConnTimeout ||
		config.WriteTimeout < time.Millisecond || config.WriteTimeout > maxConnTimeout {
		return Config{}, errors.New("amsi pipe: timeouts must be 1ms..2s")
	}
	if config.MaxFrameBytes == 0 {
		config.MaxFrameBytes = defaultMaxFrameBytes
	}
	if config.MaxFrameBytes < 64 || config.MaxFrameBytes > defaultMaxFrameBytes {
		return Config{}, fmt.Errorf("amsi pipe: MaxFrameBytes must be 64..%d", defaultMaxFrameBytes)
	}
	if config.BufferBytes == 0 {
		config.BufferBytes = defaultBufferBytes
	}
	if config.BufferBytes < 4096 || config.BufferBytes > maxBufferBytes {
		return Config{}, fmt.Errorf("amsi pipe: BufferBytes must be 4096..%d", maxBufferBytes)
	}
	return config, nil
}

func validatePipeName(name string) error {
	const prefix = `\\.\pipe\`
	if len(name) <= len(prefix) || len(name) > 200 {
		return errors.New("amsi pipe: invalid pipe name length")
	}
	if name[:len(prefix)] != prefix {
		return errors.New(`amsi pipe: pipe name must start with \\.\pipe\`)
	}
	for _, character := range name[len(prefix):] {
		switch {
		case character >= 'A' && character <= 'Z':
		case character >= 'a' && character <= 'z':
		case character >= '0' && character <= '9':
		case character == '.' || character == '-' || character == '_':
		default:
			return errors.New("amsi pipe: pipe name contains an unsupported character")
		}
	}
	return nil
}

// Server owns the listening pipe instances and the creator goroutine.
type Server struct {
	cfg        Config
	namePtr    *uint16
	attributes *securityAttributes

	instances chan syscall.Handle

	ctx    context.Context
	cancel context.CancelFunc

	connectEvent syscall.Handle
	closed       atomic.Bool
	started      atomic.Bool

	startOnce sync.Once
	startErr  error
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewServer validates the configuration, converts the pipe name and builds the
// restrictive security descriptor. No pipe instance exists before Start.
func NewServer(config Config) (*Server, error) {
	normalized, err := config.normalized()
	if err != nil {
		return nil, err
	}
	namePtr, err := syscall.UTF16PtrFromString(normalized.Name)
	if err != nil {
		return nil, fmt.Errorf("amsi pipe: encode pipe name: %w", err)
	}
	attributes, err := newPipeSecurityAttributes(pipeSDDL)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:        normalized,
		namePtr:    namePtr,
		attributes: attributes,
		instances:  make(chan syscall.Handle, normalized.MaxInstances),
	}, nil
}

// Start creates the first pipe instance with FILE_FLAG_FIRST_PIPE_INSTANCE so a
// pre-squatted pipe name is detected instead of silently joined, then starts the
// creator goroutine. Start is idempotent.
func (server *Server) Start(parent context.Context) error {
	if server == nil {
		return errors.New("amsi pipe: nil server")
	}
	if parent == nil {
		parent = context.Background()
	}
	server.startOnce.Do(func() {
		if server.closed.Load() {
			server.startErr = ErrClosed
			return
		}
		ctx, cancel := context.WithCancel(parent)
		server.ctx, server.cancel = ctx, cancel
		event, err := createEvent()
		if err != nil {
			server.startErr = err
			return
		}
		server.connectEvent = event
		first, err := server.createInstance(true)
		if err != nil {
			server.startErr = fmt.Errorf("amsi pipe: first instance: %w", err)
			return
		}
		server.started.Store(true)
		server.wg.Add(1)
		go server.createLoop(first)
	})
	return server.startErr
}

// createLoop keeps exactly one connected instance queued and one instance
// listening. It never allocates a new goroutine per connection.
func (server *Server) createLoop(pending syscall.Handle) {
	defer server.wg.Done()
	backoff := 5 * time.Millisecond
	for {
		if server.closed.Load() || server.ctx.Err() != nil {
			closeHandle(pending)
			return
		}
		if pending == 0 {
			handle, err := server.createInstance(false)
			if err != nil {
				if !server.sleep(backoff) {
					return
				}
				if backoff < 200*time.Millisecond {
					backoff *= 2
				}
				continue
			}
			pending = handle
			backoff = 5 * time.Millisecond
		}
		connected, err := server.connect(pending)
		if err != nil || !connected {
			closeHandle(pending)
			pending = 0
			if server.closed.Load() || server.ctx.Err() != nil {
				return
			}
			if !server.sleep(backoff) {
				return
			}
			continue
		}
		if server.closed.Load() || server.ctx.Err() != nil {
			closeHandle(pending)
			return
		}
		ready := pending
		pending = 0
		// Create the next listening instance before handing the connected one
		// off so the window without a listener stays in the microsecond range.
		if next, nextErr := server.createInstance(false); nextErr == nil {
			pending = next
		}
		select {
		case server.instances <- ready:
		case <-server.ctx.Done():
			closeHandle(ready)
			closeHandle(pending)
			return
		}
	}
}

func (server *Server) createInstance(first bool) (syscall.Handle, error) {
	openMode := uint32(pipeAccessDuplex | fileFlagOverlapped)
	if first {
		openMode |= fileFlagFirstPipeInstance
	}
	result, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(server.namePtr)),
		uintptr(openMode),
		uintptr(pipeMode),
		uintptr(pipeUnlimitedInstances),
		uintptr(server.cfg.BufferBytes),
		uintptr(server.cfg.BufferBytes),
		uintptr(defaultPipeTimeoutMS),
		uintptr(unsafe.Pointer(server.attributes)),
	)
	handle := syscall.Handle(result)
	if result == 0 || handle == syscall.InvalidHandle {
		return 0, fmt.Errorf("amsi pipe: CreateNamedPipeW: %w", callError(callErr))
	}
	return handle, nil
}

// connect waits for a client using a single pending overlapped IRP so Wait
// timeouts never leak dangling OVERLAPPED pointers into the kernel named-pipe
// driver (npfs.sys). On cancellation or unexpected wait errors the IRP is
// explicitly cancelled and reaped before this function returns.
func (server *Server) connect(handle syscall.Handle) (bool, error) {
	if server.closed.Load() || server.ctx.Err() != nil {
		return false, nil
	}
	if err := resetEvent(server.connectEvent); err != nil {
		return false, err
	}
	var overlapped syscall.Overlapped
	overlapped.HEvent = server.connectEvent
	result, _, callErr := procConnectNamedPipe.Call(uintptr(handle), uintptr(unsafe.Pointer(&overlapped)))
	if result != 0 {
		runtime.KeepAlive(&overlapped)
		return true, nil
	}
	err := callError(callErr)
	if errors.Is(err, syscall.Errno(errorPipeConnected)) {
		runtime.KeepAlive(&overlapped)
		return true, nil
	}
	if !errors.Is(err, syscall.Errno(errorIOPending)) {
		runtime.KeepAlive(&overlapped)
		return false, fmt.Errorf("amsi pipe: ConnectNamedPipe: %w", err)
	}
	for {
		if server.closed.Load() || server.ctx.Err() != nil {
			_ = cancelAndReapOverlapped(handle, &overlapped)
			runtime.KeepAlive(&overlapped)
			return false, nil
		}
		event, waitErr := syscall.WaitForSingleObject(server.connectEvent, connectPollMilliseconds)
		if waitErr != nil {
			_ = cancelAndReapOverlapped(handle, &overlapped)
			runtime.KeepAlive(&overlapped)
			return false, fmt.Errorf("amsi pipe: wait for client: %w", waitErr)
		}
		if event == waitObject0 {
			var transferred uint32
			resultErr := getOverlappedResult(handle, &overlapped, &transferred)
			runtime.KeepAlive(&overlapped)
			if resultErr != nil {
				return false, fmt.Errorf("amsi pipe: connect result: %w", resultErr)
			}
			return true, nil
		}
		if event != waitTimeout {
			_ = cancelAndReapOverlapped(handle, &overlapped)
			runtime.KeepAlive(&overlapped)
			return false, fmt.Errorf("amsi pipe: unexpected wait state %d", event)
		}
	}
}

// wake connects one loopback client so a creator blocked in ConnectNamedPipe
// observes the closed state and exits. The client handle is closed immediately.
func (server *Server) wake() {
	for attempt := 0; attempt < 25; attempt++ {
		handle, err := dialPipe(server.namePtr)
		if err == nil {
			_ = syscall.CloseHandle(handle)
			return
		}
		if !server.sleep(2 * time.Millisecond) {
			return
		}
	}
}

func (server *Server) sleep(duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-server.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Accept blocks until a connected pipe instance is available or the server is
// closed. The caller owns the returned connection and must Close it.
func (server *Server) Accept(ctx context.Context) (*Conn, error) {
	if server == nil || server.ctx == nil {
		return nil, ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case handle := <-server.instances:
		return newConn(handle, server.cfg)
	case <-server.ctx.Done():
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close stops the creator, closes idle instances and frees the security
// descriptor. It is idempotent and safe to call without a successful Start.
func (server *Server) Close() error {
	if server == nil {
		return nil
	}
	server.closeOnce.Do(func() {
		server.closed.Store(true)
		if server.cancel != nil {
			server.cancel()
		}
		if server.started.Load() {
			server.wake()
		}
		server.wg.Wait()
	drain:
		for {
			select {
			case handle := <-server.instances:
				closeHandle(handle)
			default:
				break drain
			}
		}
		closeHandle(server.connectEvent)
		server.connectEvent = 0
		server.attributes.free()
	})
	return nil
}
