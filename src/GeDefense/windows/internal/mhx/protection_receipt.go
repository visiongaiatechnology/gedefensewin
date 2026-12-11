// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"time"
)

// protectionReceipt records the last full signed MHX protection transaction that
// was verified end-to-end by the PowerShell engine. The native reconciliation
// only skips the signed transaction while this receipt is valid: it proves that
// every OS effect the script applies (including the Defender preference bundle
// that has no reliable native read-back) was verified by the signed engine and
// that no Defender tamper/disable event has invalidated it since.
func (e *Engine) recordProtectionVerification(mode string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.protectionReceiptMode = mode
	e.protectionReceiptUTC = time.Now().UTC()
}

// recordDefenderConfigEvent invalidates the protection receipt. A Defender
// tamper/disable event means the preference bundle may have drifted without a
// native read-back, so the signed transaction has to run again.
func (e *Engine) recordDefenderConfigEvent(timestamp time.Time) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	if timestamp.After(e.defenderConfigEventUTC) {
		e.defenderConfigEventUTC = timestamp
	}
}

// mhxNativeStateVerifier is a test seam for the periodic reconciliation: unit
// tests inject the native verification outcome so the "no PowerShell on the hot
// path" contract can be proven deterministically.
var mhxNativeStateVerifier func(context.Context, string) error

func (e *Engine) verifyNativeStateForReconcile(ctx context.Context, mode string) error {
	if mhxNativeStateVerifier != nil {
		return mhxNativeStateVerifier(ctx, mode)
	}
	return e.verifyNativeProtectionState(ctx, mode)
}

// protectionReceiptValid reports whether mode was fully verified by the signed
// transaction and no Defender configuration event happened afterwards.
func (e *Engine) protectionReceiptValid(mode string) bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.protectionReceiptUTC.IsZero() || e.protectionReceiptMode != mode {
		return false
	}
	return !e.defenderConfigEventUTC.After(e.protectionReceiptUTC)
}
