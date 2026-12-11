// STATUS: DIAMANT VGT SUPREME
package amsi

import (
	"sync"
	"sync/atomic"
	"time"
)

// Snapshot is the honest, content-free broker health view for the UI/server.
// Enabled is true when the broker object exists; Started is true only while the
// pipe is actually listening. Error carries the startup failure instead of a
// false "protected" claim.
type Snapshot struct {
	Enabled    bool   `json:"enabled"`
	Started    bool   `json:"started"`
	PipeName   string `json:"pipeName"`
	Error      string `json:"error,omitempty"`
	StartedUTC string `json:"startedUtc,omitempty"`

	Workers           int `json:"workers"`
	MaxFrameBytes     int `json:"maxFrameBytes"`
	MaxContentBytes   int `json:"maxContentBytes"`
	GlobalRatePerSec  int `json:"globalRatePerSecond"`
	PIDRatePerSec     int `json:"pidRatePerSecond"`
	EvaluationTimeout int `json:"evaluationTimeoutMillis"`

	ScansReceived     uint64 `json:"scansReceived"`
	ScansAllowed      uint64 `json:"scansAllowed"`
	ScansBlocked      uint64 `json:"scansBlocked"`
	ScansRateLimited  uint64 `json:"scansRateLimited"`
	ScansTimedOut     uint64 `json:"scansTimedOut"`
	ScansFailed       uint64 `json:"scansFailed"`
	DecodeRejected    uint64 `json:"decodeRejected"`
	ReadRejected      uint64 `json:"readRejected"`
	ConnectionsDenied uint64 `json:"connectionsDenied"`
	WriteFailed       uint64 `json:"writeFailed"`
	ObserverDelivered uint64 `json:"observerDelivered"`
	ObserverDropped   uint64 `json:"observerDropped"`
	ObserverPanics    uint64 `json:"observerPanics"`
	HandlerPanics     uint64 `json:"handlerPanics"`

	LastScanUTC   string `json:"lastScanUtc,omitempty"`
	LastBlockUTC  string `json:"lastBlockUtc,omitempty"`
	LastClientPID uint32 `json:"lastClientPid,omitempty"`
}

type brokerStats struct {
	scansReceived     atomic.Uint64
	scansAllowed      atomic.Uint64
	scansBlocked      atomic.Uint64
	scansRateLimited  atomic.Uint64
	scansTimedOut     atomic.Uint64
	scansFailed       atomic.Uint64
	decodeRejected    atomic.Uint64
	readRejected      atomic.Uint64
	connectionsDenied atomic.Uint64
	writeFailed       atomic.Uint64
	observerDelivered atomic.Uint64
	observerDropped   atomic.Uint64
	observerPanics    atomic.Uint64
	handlerPanics     atomic.Uint64

	mu            sync.Mutex
	startedUTC    time.Time
	lastScanUTC   time.Time
	lastBlockUTC  time.Time
	lastClientPID uint32
}

func newBrokerStats() *brokerStats {
	return &brokerStats{}
}

func (stats *brokerStats) markStarted(at time.Time) {
	stats.mu.Lock()
	stats.startedUTC = at.UTC()
	stats.mu.Unlock()
}

func (stats *brokerStats) markScan(clientPID uint32) {
	stats.mu.Lock()
	stats.lastScanUTC = time.Now().UTC()
	stats.lastClientPID = clientPID
	stats.mu.Unlock()
}

func (stats *brokerStats) markBlock() {
	stats.mu.Lock()
	stats.lastBlockUTC = time.Now().UTC()
	stats.mu.Unlock()
}

func (stats *brokerStats) snapshot() Snapshot {
	stats.mu.Lock()
	startedUTC := stats.startedUTC
	lastScanUTC := stats.lastScanUTC
	lastBlockUTC := stats.lastBlockUTC
	lastClientPID := stats.lastClientPID
	stats.mu.Unlock()
	snapshot := Snapshot{
		Workers:           0, // static fields are filled by Broker.Snapshot
		ScansReceived:     stats.scansReceived.Load(),
		ScansAllowed:      stats.scansAllowed.Load(),
		ScansBlocked:      stats.scansBlocked.Load(),
		ScansRateLimited:  stats.scansRateLimited.Load(),
		ScansTimedOut:     stats.scansTimedOut.Load(),
		ScansFailed:       stats.scansFailed.Load(),
		DecodeRejected:    stats.decodeRejected.Load(),
		ReadRejected:      stats.readRejected.Load(),
		ConnectionsDenied: stats.connectionsDenied.Load(),
		WriteFailed:       stats.writeFailed.Load(),
		ObserverDelivered: stats.observerDelivered.Load(),
		ObserverDropped:   stats.observerDropped.Load(),
		ObserverPanics:    stats.observerPanics.Load(),
		HandlerPanics:     stats.handlerPanics.Load(),
		LastClientPID:     lastClientPID,
	}
	if !startedUTC.IsZero() {
		snapshot.StartedUTC = startedUTC.Format(time.RFC3339Nano)
	}
	if !lastScanUTC.IsZero() {
		snapshot.LastScanUTC = lastScanUTC.Format(time.RFC3339Nano)
	}
	if !lastBlockUTC.IsZero() {
		snapshot.LastBlockUTC = lastBlockUTC.Format(time.RFC3339Nano)
	}
	return snapshot
}
