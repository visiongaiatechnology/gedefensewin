// STATUS: DIAMANT VGT SUPREME
package amsi

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/pipe"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/protocol"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/ratelimit"
)

// ErrClosed is returned when the broker or its pipe server is already closed.
var ErrClosed = errors.New("amsi: broker closed")

// Broker owns the pipe server, the bounded worker pool, the rate limiters and
// the single observer dispatcher. Construction performs no I/O; Start opens the
// pipe; Close is idempotent and joins every goroutine.
type Broker struct {
	cfg        Config
	pipeServer *pipe.Server
	global     *ratelimit.Bucket
	perPID     *ratelimit.Keyed

	ctx    context.Context
	cancel context.CancelFunc

	events chan Result

	stats *brokerStats

	started atomic.Bool
	closed  atomic.Bool

	startOnce    sync.Once
	startErr     error
	stateMu      sync.Mutex
	startFailure string
	closeOnce    sync.Once

	workers    sync.WaitGroup
	dispatcher sync.WaitGroup
}

// New validates the configuration and prepares the pipe server and limiters. It
// never opens a pipe and never starts a goroutine, so callers (app.New) can
// build the broker before the service control manager reaches RunWithReady.
func New(config Config) (*Broker, error) {
	normalized, err := config.normalized()
	if err != nil {
		return nil, err
	}
	server, err := pipe.NewServer(pipe.Config{
		Name:          normalized.PipeName,
		MaxInstances:  normalized.MaxInstances,
		ReadTimeout:   normalized.ReadTimeout,
		WriteTimeout:  normalized.WriteTimeout,
		MaxFrameBytes: protocol.MaxFrameBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("amsi: create pipe server: %w", err)
	}
	global, err := ratelimit.NewBucket(float64(normalized.GlobalRatePerSecond), normalized.GlobalBurst)
	if err != nil {
		_ = server.Close()
		return nil, fmt.Errorf("amsi: global rate limiter: %w", err)
	}
	perPID, err := ratelimit.NewKeyed(float64(normalized.PIDRatePerSecond), normalized.PIDBurst, normalized.MaxTrackedPIDs)
	if err != nil {
		_ = server.Close()
		return nil, fmt.Errorf("amsi: per-process rate limiter: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Broker{
		cfg:        normalized,
		pipeServer: server,
		global:     global,
		perPID:     perPID,
		ctx:        ctx,
		cancel:     cancel,
		events:     make(chan Result, normalized.ObserverQueue),
		stats:      newBrokerStats(),
	}, nil
}

// Start opens the pipe and launches the fixed worker pool plus the observer
// dispatcher. Failure is reported honestly through error and Snapshot; hosts
// then fail open because no pipe exists. Start is idempotent.
func (broker *Broker) Start() error {
	if broker == nil {
		return errors.New("amsi: nil broker")
	}
	if broker.closed.Load() {
		return ErrClosed
	}
	broker.startOnce.Do(func() {
		if broker.closed.Load() {
			broker.startErr = ErrClosed
			return
		}
		if err := broker.pipeServer.Start(broker.ctx); err != nil {
			broker.startErr = fmt.Errorf("amsi: start pipe server: %w", err)
			broker.stateMu.Lock()
			broker.startFailure = broker.startErr.Error()
			broker.stateMu.Unlock()
			return
		}
		broker.stats.markStarted(time.Now())
		broker.started.Store(true)
		broker.workers.Add(broker.cfg.Workers)
		for worker := 0; worker < broker.cfg.Workers; worker++ {
			go broker.workerLoop()
		}
		broker.dispatcher.Add(1)
		go broker.dispatchEvents()
	})
	return broker.startErr
}

// Close cancels the context, closes the pipe (which wakes the creator and every
// blocked read/write through their absolute deadlines) and joins all
// goroutines. A second call is a no-op.
func (broker *Broker) Close() error {
	if broker == nil {
		return nil
	}
	broker.closeOnce.Do(func() {
		broker.closed.Store(true)
		broker.started.Store(false)
		broker.cancel()
		if err := broker.pipeServer.Close(); err != nil {
			// Pipe close failures only mean already-closed handles; the broker
			// still joins its goroutines and reports Stopped in Snapshot.
			broker.stateMu.Lock()
			broker.startFailure = fmt.Sprintf("amsi: pipe shutdown: %v", err)
			broker.stateMu.Unlock()
		}
		broker.workers.Wait()
		broker.dispatcher.Wait()
	})
	return nil
}

// Snapshot returns a content-free health/statistics view. Enabled is true as
// soon as the object exists; Started is false when New succeeded but Start was
// never reached or failed. Error then carries the real reason.
func (broker *Broker) Snapshot() Snapshot {
	if broker == nil {
		return Snapshot{Enabled: false, Error: "amsi: broker unavailable"}
	}
	snapshot := broker.stats.snapshot()
	broker.stateMu.Lock()
	failure := broker.startFailure
	broker.stateMu.Unlock()
	snapshot.Enabled = true
	snapshot.Started = broker.started.Load()
	snapshot.PipeName = broker.cfg.PipeName
	snapshot.Error = failure
	snapshot.Workers = broker.cfg.Workers
	snapshot.MaxFrameBytes = protocol.MaxFrameBytes
	snapshot.MaxContentBytes = protocol.MaxContentBytes
	snapshot.GlobalRatePerSec = broker.cfg.GlobalRatePerSecond
	snapshot.PIDRatePerSec = broker.cfg.PIDRatePerSecond
	snapshot.EvaluationTimeout = int(broker.cfg.EvaluationTimeout / time.Millisecond)
	return snapshot
}

func (broker *Broker) workerLoop() {
	defer broker.workers.Done()
	for {
		connection, err := broker.pipeServer.Accept(broker.ctx)
		if err != nil {
			if broker.ctx.Err() != nil || errors.Is(err, pipe.ErrClosed) || errors.Is(err, context.Canceled) {
				return
			}
			broker.stats.connectionsDenied.Add(1)
			if !broker.sleep(5 * time.Millisecond) {
				return
			}
			continue
		}
		broker.handleConnection(connection)
	}
}

func (broker *Broker) sleep(duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-broker.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
