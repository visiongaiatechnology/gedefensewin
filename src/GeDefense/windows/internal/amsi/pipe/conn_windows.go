// STATUS: DIAMANT VGT SUPREME
package pipe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// Conn is one accepted pipe connection. It is not safe for concurrent use.
type Conn struct {
	handle       syscall.Handle
	event        syscall.Handle
	clientPID    uint32
	readTimeout  time.Duration
	writeTimeout time.Duration
	maxFrame     uint32
}

func newConn(handle syscall.Handle, config Config) (*Conn, error) {
	event, err := createEvent()
	if err != nil {
		closeHandle(handle)
		return nil, err
	}
	connection := &Conn{
		handle:       handle,
		event:        event,
		readTimeout:  config.ReadTimeout,
		writeTimeout: config.WriteTimeout,
		maxFrame:     config.MaxFrameBytes,
	}
	var clientPID uint32
	result, _, _ := procGetNamedPipeClientProcess.Call(uintptr(handle), uintptr(unsafe.Pointer(&clientPID)))
	if result != 0 {
		connection.clientPID = clientPID
	}
	return connection, nil
}

// ClientPID returns the peer process id derived from the pipe handle. It is the
// only trustworthy client identity available to the broker; the wire protocol
// carries no self-claimed PID.
func (connection *Conn) ClientPID() uint32 {
	if connection == nil {
		return 0
	}
	return connection.clientPID
}

// ReadFrame reads one length-prefixed frame. The prefix is validated against
// the configured bound before the payload buffer is allocated.
func (connection *Conn) ReadFrame() ([]byte, error) {
	if connection == nil || connection.handle == 0 {
		return nil, ErrClosed
	}
	deadline := time.Now().Add(connection.readTimeout)
	var prefix [lengthPrefixSize]byte
	if err := connection.readExact(prefix[:], deadline); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(prefix[:])
	if length == 0 {
		return nil, ErrFrameTooSmall
	}
	if length > connection.maxFrame {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, length, connection.maxFrame)
	}
	payload := make([]byte, length)
	if err := connection.readExact(payload, deadline); err != nil {
		return nil, err
	}
	return payload, nil
}

// WriteFrame writes one length-prefixed frame.
func (connection *Conn) WriteFrame(payload []byte) error {
	if connection == nil || connection.handle == 0 {
		return ErrClosed
	}
	if len(payload) == 0 || uint32(len(payload)) > connection.maxFrame {
		return fmt.Errorf("%w: %d", ErrFrameTooLarge, len(payload))
	}
	frame := make([]byte, lengthPrefixSize+len(payload))
	binary.LittleEndian.PutUint32(frame[:lengthPrefixSize], uint32(len(payload)))
	copy(frame[lengthPrefixSize:], payload)
	return connection.writeExact(frame, time.Now().Add(connection.writeTimeout))
}

// Close releases the connection handles. No close is attempted while an I/O
// operation is pending: every helper either completes or cancels and reaps it.
func (connection *Conn) Close() error {
	if connection == nil {
		return nil
	}
	var firstErr error
	if connection.handle != 0 {
		if err := syscall.CloseHandle(connection.handle); err != nil {
			firstErr = fmt.Errorf("amsi pipe: close connection: %w", err)
		}
		connection.handle = 0
	}
	if connection.event != 0 {
		if err := syscall.CloseHandle(connection.event); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("amsi pipe: close event: %w", err)
		}
		connection.event = 0
	}
	return firstErr
}

func (connection *Conn) readExact(buffer []byte, deadline time.Time) error {
	offset := 0
	for offset < len(buffer) {
		transferred, err := connection.readSome(buffer[offset:], deadline)
		if err != nil {
			return err
		}
		if transferred == 0 {
			return fmt.Errorf("amsi pipe: zero-byte read: %w", ErrClosed)
		}
		offset += int(transferred)
	}
	return nil
}

func (connection *Conn) writeExact(buffer []byte, deadline time.Time) error {
	offset := 0
	for offset < len(buffer) {
		transferred, err := connection.writeSome(buffer[offset:], deadline)
		if err != nil {
			return err
		}
		if transferred == 0 {
			return fmt.Errorf("amsi pipe: zero-byte write: %w", ErrClosed)
		}
		offset += int(transferred)
	}
	return nil
}

func (connection *Conn) readSome(buffer []byte, deadline time.Time) (uint32, error) {
	var overlapped syscall.Overlapped
	if err := connection.prepare(&overlapped); err != nil {
		return 0, err
	}
	var transferred uint32
	err := syscall.ReadFile(connection.handle, buffer, &transferred, &overlapped)
	if err == nil {
		runtime.KeepAlive(buffer)
		runtime.KeepAlive(&overlapped)
		return transferred, nil
	}
	if !errors.Is(err, syscall.Errno(errorIOPending)) {
		runtime.KeepAlive(buffer)
		runtime.KeepAlive(&overlapped)
		return 0, fmt.Errorf("amsi pipe: ReadFile: %w", err)
	}
	if waitErr := connection.await(&overlapped, deadline); waitErr != nil {
		runtime.KeepAlive(buffer)
		runtime.KeepAlive(&overlapped)
		return 0, waitErr
	}
	n, resErr := connection.result(&overlapped)
	runtime.KeepAlive(buffer)
	runtime.KeepAlive(&overlapped)
	return n, resErr
}

func (connection *Conn) writeSome(buffer []byte, deadline time.Time) (uint32, error) {
	var overlapped syscall.Overlapped
	if err := connection.prepare(&overlapped); err != nil {
		return 0, err
	}
	var transferred uint32
	err := syscall.WriteFile(connection.handle, buffer, &transferred, &overlapped)
	if err == nil {
		runtime.KeepAlive(buffer)
		runtime.KeepAlive(&overlapped)
		return transferred, nil
	}
	if !errors.Is(err, syscall.Errno(errorIOPending)) {
		runtime.KeepAlive(buffer)
		runtime.KeepAlive(&overlapped)
		return 0, fmt.Errorf("amsi pipe: WriteFile: %w", err)
	}
	if waitErr := connection.await(&overlapped, deadline); waitErr != nil {
		runtime.KeepAlive(buffer)
		runtime.KeepAlive(&overlapped)
		return 0, waitErr
	}
	n, resErr := connection.result(&overlapped)
	runtime.KeepAlive(buffer)
	runtime.KeepAlive(&overlapped)
	return n, resErr
}

func (connection *Conn) prepare(overlapped *syscall.Overlapped) error {
	if err := resetEvent(connection.event); err != nil {
		return err
	}
	overlapped.HEvent = connection.event
	return nil
}

func (connection *Conn) await(overlapped *syscall.Overlapped, deadline time.Time) error {
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return connection.cancel(overlapped)
		}
		milliseconds := uint32(remaining / time.Millisecond)
		if milliseconds == 0 {
			milliseconds = 1
		}
		event, err := syscall.WaitForSingleObject(connection.event, milliseconds)
		if err != nil {
			_ = cancelAndReapOverlapped(connection.handle, overlapped)
			return fmt.Errorf("amsi pipe: WaitForSingleObject: %w", err)
		}
		switch event {
		case waitObject0:
			return nil
		case waitTimeout:
			continue
		default:
			_ = cancelAndReapOverlapped(connection.handle, overlapped)
			return fmt.Errorf("amsi pipe: unexpected wait state %d", event)
		}
	}
}

// cancel aborts and synchronously reaps the pending operation so the handle can
// be closed afterwards without leaving kernel I/O referencing the OVERLAPPED
// structure or caller buffer.
func (connection *Conn) cancel(overlapped *syscall.Overlapped) error {
	if err := cancelAndReapOverlapped(connection.handle, overlapped); err != nil {
		return fmt.Errorf("%w: cancel: %v", ErrTimeout, err)
	}
	return ErrTimeout
}

func (connection *Conn) result(overlapped *syscall.Overlapped) (uint32, error) {
	var transferred uint32
	if err := getOverlappedResult(connection.handle, overlapped, &transferred); err != nil {
		return 0, fmt.Errorf("amsi pipe: GetOverlappedResult: %w", err)
	}
	return transferred, nil
}
