// STATUS: DIAMANT VGT SUPREME
package amsi

import (
	"context"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/protocol"
)

// Verdict and Reason alias the wire-level types so consumers (app, server, UI)
// never import the protocol package directly.
type (
	Verdict = protocol.Verdict
	Reason  = protocol.Reason
)

const (
	VerdictAllow = protocol.VerdictAllow
	VerdictBlock = protocol.VerdictBlock

	ReasonClean       = protocol.ReasonClean
	ReasonDetected    = protocol.ReasonDetected
	ReasonRateLimited = protocol.ReasonRateLimited
	ReasonTimeout     = protocol.ReasonTimeout
	ReasonOverloaded  = protocol.ReasonOverloaded
	ReasonInvalid     = protocol.ReasonInvalid
	ReasonInternal    = protocol.ReasonInternal
)

// Request is one fully validated scan request. Content is untrusted data and
// must never be parsed as an instruction, used as a path or logged verbatim.
type Request struct {
	// SessionID is the AMSI session attribute (0 = self-contained content).
	SessionID uint64
	// AppName is the host application name reported by AMSI.
	AppName string
	// ContentName is the script file name, URL or content identifier.
	ContentName string
	// Content is the bounded snippet (at most 64 KiB).
	Content []byte
	// ContentSize is the host-reported full content size (> len(Content) when
	// the snippet was truncated).
	ContentSize uint64
	// Truncated reports whether the host content exceeded the snippet.
	Truncated bool
	// ClientPID is the peer process id derived from the pipe handle. It is
	// authoritative; the wire format carries no self-claimed identity.
	ClientPID uint32
	// ReceivedUTC is the broker receive timestamp.
	ReceivedUTC time.Time
}

// Decision is the evaluator result. Reason and Signals must be short, stable
// labels that never embed raw content bytes, file paths or credentials.
type Decision struct {
	// Block maps to AMSI_RESULT_DETECTED when true.
	Block bool
	// Reason is a bounded, log-safe detection label (for example
	// "heuristic:amsi_tamper+memory").
	Reason string
	// Signals are bounded token labels (for example "memory.writeprocessmemory").
	Signals []string
	// Categories are the independent signal families used for corroboration.
	Categories []string
	// ConfidenceBasis is a 0..10000 basis-point confidence estimate.
	ConfidenceBasis int
}

// Evaluator decides whether a request must be blocked. Implementations must be
// deterministic, allocation-bounded for <=64 KiB input, must respect ctx and
// must return within the configured EvaluationTimeout. Returning an error is
// safe: the broker fails open and records the failure in its snapshot.
type Evaluator interface {
	Evaluate(ctx context.Context, request Request) (Decision, error)
}

// EvaluatorFunc adapts a function to the Evaluator interface.
type EvaluatorFunc func(ctx context.Context, request Request) (Decision, error)

// Evaluate implements Evaluator.
func (function EvaluatorFunc) Evaluate(ctx context.Context, request Request) (Decision, error) {
	return function(ctx, request)
}

// Result is the bounded, content-free event delivered to an Observer for every
// blocked verdict. It intentionally contains a SHA-256 digest instead of the
// snippet so evidence stays privacy-preserving and bounded.
type Result struct {
	TimestampUTC    time.Time `json:"timestampUtc"`
	SessionID       uint64    `json:"sessionId"`
	ClientPID       uint32    `json:"clientPid"`
	AppName         string    `json:"appName,omitempty"`
	ContentName     string    `json:"contentName,omitempty"`
	ContentSize     uint64    `json:"contentSize"`
	SnippetBytes    int       `json:"snippetBytes"`
	Truncated       bool      `json:"truncated"`
	ContentSHA256   string    `json:"contentSha256"`
	Verdict         Verdict   `json:"verdict"`
	Reason          Reason    `json:"reason"`
	DecisionReason  string    `json:"decisionReason,omitempty"`
	Signals         []string  `json:"signals,omitempty"`
	Categories      []string  `json:"categories,omitempty"`
	ConfidenceBasis int       `json:"confidenceBasisPoints,omitempty"`
	DurationMilli   int64     `json:"durationMillis"`
}

// Observer receives blocked-verdict events on a dedicated dispatcher
// goroutine. Implementations must be fast and must not panic; panics are
// contained at the dispatcher boundary. A full event queue drops events and
// increments ObserverDropped in the snapshot instead of blocking scans.
type Observer interface {
	Observe(result Result)
}

// ObserverFunc adapts a function to the Observer interface.
type ObserverFunc func(result Result)

// Observe implements Observer.
func (function ObserverFunc) Observe(result Result) {
	function(result)
}
