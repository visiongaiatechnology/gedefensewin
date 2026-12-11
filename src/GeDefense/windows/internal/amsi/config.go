// STATUS: DIAMANT VGT SUPREME
package amsi

import (
	"errors"
	"fmt"
	"time"
)

const (
	// DefaultPipeName is the machine-local broker endpoint. The DLL uses the
	// same literal (see amsi-provider).
	DefaultPipeName = `\\.\pipe\vgt-gedefense-amsi`
	// DefaultWorkers bounds concurrent request handling.
	DefaultWorkers = 8
	// DefaultMaxInstances bounds queued connected pipe instances.
	DefaultMaxInstances = 8
	// DefaultReadTimeout bounds one request frame read.
	DefaultReadTimeout = 150 * time.Millisecond
	// DefaultWriteTimeout bounds one verdict frame write.
	DefaultWriteTimeout = 100 * time.Millisecond
	// DefaultEvaluationTimeout bounds one evaluator invocation. The DLL
	// abandons the scan after 45 ms, so evaluation must stay well below that.
	DefaultEvaluationTimeout = 25 * time.Millisecond
	// DefaultGlobalRatePerSecond / DefaultGlobalBurst bound total broker load.
	DefaultGlobalRatePerSecond = 2048
	DefaultGlobalBurst         = 4096
	// DefaultPIDRatePerSecond / DefaultPIDBurst bound one local process.
	DefaultPIDRatePerSecond = 512
	DefaultPIDBurst         = 1024
	// DefaultMaxTrackedPIDs bounds the per-process limiter table.
	DefaultMaxTrackedPIDs = 1024
	// DefaultObserverQueue bounds the blocked-event queue.
	DefaultObserverQueue = 256
)

// Config controls one broker. Zero values select the hardened defaults.
// Evaluator is the only mandatory field.
type Config struct {
	// PipeName is the full named-pipe path.
	PipeName string
	// MaxInstances bounds queued connected pipe instances.
	MaxInstances int
	// Workers bounds concurrent request handlers.
	Workers int
	// ReadTimeout bounds one request read.
	ReadTimeout time.Duration
	// WriteTimeout bounds one verdict write.
	WriteTimeout time.Duration
	// EvaluationTimeout bounds one evaluator call.
	EvaluationTimeout time.Duration
	// GlobalRatePerSecond / GlobalBurst bound total request throughput.
	GlobalRatePerSecond int
	GlobalBurst         int
	// PIDRatePerSecond / PIDBurst bound one peer process.
	PIDRatePerSecond int
	PIDBurst         int
	// MaxTrackedPIDs bounds the per-process limiter table.
	MaxTrackedPIDs int
	// Observer receives blocked-verdict events; nil disables evidence output.
	Observer Observer
	// ObserverQueue bounds the blocked-event queue; zero selects the default.
	ObserverQueue int
	// Evaluator is required.
	Evaluator Evaluator
}

func (config Config) normalized() (Config, error) {
	if config.Evaluator == nil {
		return Config{}, errors.New("amsi: evaluator is required")
	}
	if config.PipeName == "" {
		config.PipeName = DefaultPipeName
	}
	if config.MaxInstances == 0 {
		config.MaxInstances = DefaultMaxInstances
	}
	if config.MaxInstances < 1 || config.MaxInstances > 64 {
		return Config{}, errors.New("amsi: MaxInstances must be 1..64")
	}
	if config.Workers == 0 {
		config.Workers = DefaultWorkers
	}
	if config.Workers < 1 || config.Workers > 32 {
		return Config{}, errors.New("amsi: Workers must be 1..32")
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = DefaultReadTimeout
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = DefaultWriteTimeout
	}
	if config.EvaluationTimeout == 0 {
		config.EvaluationTimeout = DefaultEvaluationTimeout
	}
	if config.ReadTimeout < time.Millisecond || config.ReadTimeout > 2*time.Second {
		return Config{}, errors.New("amsi: ReadTimeout must be 1ms..2s")
	}
	if config.WriteTimeout < time.Millisecond || config.WriteTimeout > 2*time.Second {
		return Config{}, errors.New("amsi: WriteTimeout must be 1ms..2s")
	}
	if config.EvaluationTimeout < time.Millisecond || config.EvaluationTimeout > 500*time.Millisecond {
		return Config{}, errors.New("amsi: EvaluationTimeout must be 1ms..500ms")
	}
	if config.GlobalRatePerSecond == 0 {
		config.GlobalRatePerSecond = DefaultGlobalRatePerSecond
	}
	if config.GlobalBurst == 0 {
		config.GlobalBurst = DefaultGlobalBurst
	}
	if config.GlobalRatePerSecond < 1 || config.GlobalRatePerSecond > 1_000_000 ||
		config.GlobalBurst < 1 || config.GlobalBurst > 1_000_000 {
		return Config{}, errors.New("amsi: global rate limits out of range")
	}
	if config.PIDRatePerSecond == 0 {
		config.PIDRatePerSecond = DefaultPIDRatePerSecond
	}
	if config.PIDBurst == 0 {
		config.PIDBurst = DefaultPIDBurst
	}
	if config.PIDRatePerSecond < 1 || config.PIDRatePerSecond > 1_000_000 ||
		config.PIDBurst < 1 || config.PIDBurst > 1_000_000 {
		return Config{}, errors.New("amsi: per-pid rate limits out of range")
	}
	if config.MaxTrackedPIDs == 0 {
		config.MaxTrackedPIDs = DefaultMaxTrackedPIDs
	}
	if config.MaxTrackedPIDs < 1 || config.MaxTrackedPIDs > 65536 {
		return Config{}, errors.New("amsi: MaxTrackedPIDs must be 1..65536")
	}
	if config.ObserverQueue == 0 {
		config.ObserverQueue = DefaultObserverQueue
	}
	if config.ObserverQueue < 1 || config.ObserverQueue > 4096 {
		return Config{}, fmt.Errorf("amsi: ObserverQueue must be 1..4096")
	}
	return config, nil
}
