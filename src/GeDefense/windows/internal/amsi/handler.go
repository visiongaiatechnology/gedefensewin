// STATUS: DIAMANT VGT SUPREME
package amsi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/pipe"
	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi/protocol"
)

const (
	maxDecisionReasonBytes = 200
	maxResultSignals       = 16
	maxResultCategories    = 8
)

// handleConnection processes exactly one request per connection. Every error
// path closes the connection without blocking the host: a missing verdict means
// AMSI_RESULT_CLEAN on the provider side. The deferred recover is the single
// request boundary allowed to contain panics from injected components.
func (broker *Broker) handleConnection(connection *pipe.Conn) {
	if connection == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			broker.stats.handlerPanics.Add(1)
		}
		_ = connection.Close()
	}()
	clientPID := connection.ClientPID()
	if clientPID == 0 {
		// Without a trustworthy peer PID the per-process limiter cannot work;
		// deny the connection entirely instead of degrading the control.
		broker.stats.connectionsDenied.Add(1)
		return
	}
	payload, err := connection.ReadFrame()
	if err != nil {
		broker.stats.readRejected.Add(1)
		return
	}
	wireRequest, err := protocol.DecodeRequestPayload(payload)
	if err != nil {
		broker.stats.decodeRejected.Add(1)
		broker.respond(connection, protocol.VerdictAllow, protocol.ReasonInvalid)
		return
	}
	broker.stats.scansReceived.Add(1)
	broker.stats.markScan(clientPID)
	if !broker.global.Allow() || !broker.perPID.Allow(clientPID) {
		broker.stats.scansRateLimited.Add(1)
		broker.respond(connection, protocol.VerdictAllow, protocol.ReasonRateLimited)
		return
	}
	request := Request{
		SessionID:   wireRequest.SessionID,
		AppName:     wireRequest.AppName,
		ContentName: wireRequest.ContentName,
		Content:     wireRequest.Content,
		ContentSize: wireRequest.ContentSize,
		Truncated:   wireRequest.Truncated,
		ClientPID:   clientPID,
		ReceivedUTC: time.Now().UTC(),
	}
	started := time.Now()
	decision, evaluateErr := broker.evaluate(request)
	duration := time.Since(started)

	verdict := protocol.VerdictAllow
	reason := protocol.ReasonClean
	switch {
	case decision.Block:
		// A positive detection is authoritative even when another evaluator
		// layer returned an error: never suppress a block.
		verdict = protocol.VerdictBlock
		reason = protocol.ReasonDetected
		broker.stats.scansBlocked.Add(1)
		broker.stats.markBlock()
	case evaluateErr != nil:
		if errors.Is(evaluateErr, context.DeadlineExceeded) {
			reason = protocol.ReasonTimeout
			broker.stats.scansTimedOut.Add(1)
		} else {
			reason = protocol.ReasonInternal
			broker.stats.scansFailed.Add(1)
		}
	default:
		broker.stats.scansAllowed.Add(1)
	}
	if err := broker.respond(connection, verdict, reason); err != nil {
		broker.stats.writeFailed.Add(1)
	}
	if verdict == protocol.VerdictBlock {
		// Evidence is emitted only after the verdict has been written, so a
		// slow ledger can never consume the provider's 45 ms scan budget.
		broker.enqueueResult(buildResult(request, decision, duration))
	}
}

// evaluate runs the injected evaluator under a deadline derived from the broker
// lifecycle context. The evaluator is called synchronously: input is bounded to
// 64 KiB and the Evaluator contract requires a prompt return, so no per-request
// goroutine (and therefore no goroutine leak) is created.
func (broker *Broker) evaluate(request Request) (Decision, error) {
	ctx, cancel := context.WithTimeout(broker.ctx, broker.cfg.EvaluationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	return broker.cfg.Evaluator.Evaluate(ctx, request)
}

func (broker *Broker) respond(connection *pipe.Conn, verdict protocol.Verdict, reason protocol.Reason) error {
	frame, err := protocol.EncodeResponse(protocol.Response{Verdict: verdict, Reason: reason})
	if err != nil {
		return err
	}
	return connection.WriteFrame(frame[:])
}

// buildResult creates the bounded evidence event. It digests the snippet
// instead of forwarding it, so evidence never stores raw hostile script bytes.
func buildResult(request Request, decision Decision, duration time.Duration) Result {
	digest := sha256.Sum256(request.Content)
	return Result{
		TimestampUTC:    request.ReceivedUTC,
		SessionID:       request.SessionID,
		ClientPID:       request.ClientPID,
		AppName:         boundLabel(request.AppName, 128),
		ContentName:     boundLabel(request.ContentName, 256),
		ContentSize:     request.ContentSize,
		SnippetBytes:    len(request.Content),
		Truncated:       request.Truncated,
		ContentSHA256:   hex.EncodeToString(digest[:]),
		Verdict:         VerdictBlock,
		Reason:          ReasonDetected,
		DecisionReason:  boundLabel(decision.Reason, maxDecisionReasonBytes),
		Signals:         boundLabels(decision.Signals, maxResultSignals),
		Categories:      boundLabels(decision.Categories, maxResultCategories),
		ConfidenceBasis: clampConfidence(decision.ConfidenceBasis),
		DurationMilli:   duration.Milliseconds(),
	}
}

func boundLabel(value string, maximum int) string {
	if len(value) <= maximum {
		return value
	}
	// Truncate on a rune boundary so the stored label stays valid UTF-8.
	cut := maximum
	for cut > 0 && value[cut]&0xC0 == 0x80 {
		cut--
	}
	return value[:cut]
}

func boundLabels(values []string, maximum int) []string {
	if len(values) == 0 {
		return nil
	}
	if len(values) > maximum {
		values = values[:maximum]
	}
	bounded := make([]string, 0, len(values))
	for _, value := range values {
		bounded = append(bounded, boundLabel(value, 128))
	}
	return bounded
}

func clampConfidence(value int) int {
	if value < 0 {
		return 0
	}
	if value > 10000 {
		return 10000
	}
	return value
}
