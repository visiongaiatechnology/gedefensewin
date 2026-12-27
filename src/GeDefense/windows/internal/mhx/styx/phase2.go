// STATUS: DIAMANT VGT SUPREME
package styx

import "math"

const (
	// StyX Phase-2 PCR bounds matching Linux 6.3.0 control/styx_phase2.go
	StyxPhase2MinWindowBytes uint64  = 256 << 10 // 256 KiB
	StyxPhase2PCRThreshold   float64 = 0.60      // tx > 4 * rx
)

// EvaluatePhase2PCR implements the Linux 6.3.0 Producer-Consumer Ratio test:
// PCR = (tx - rx) / (tx + rx) > +0.60. It strictly requires measured receive
// telemetry (rxObserved=true) and refuses to extrapolate rx=0 into an exfil verdict.
func EvaluatePhase2PCR(txBytes, rxBytes uint64, rxObserved bool) (pcr float64, exfil bool) {
	if !rxObserved || txBytes < StyxPhase2MinWindowBytes {
		return 0, false
	}
	total := float64(txBytes + rxBytes)
	if total <= 0 {
		return 0, false
	}
	pcr = (float64(txBytes) - float64(rxBytes)) / total
	pcr = math.Round(pcr*10000) / 10000
	return pcr, pcr > StyxPhase2PCRThreshold
}

// CountsAsQUICConnectionAttempt implements the Linux 6.3.0 HTTP/3 QUIC UDP/443
// kinetic fix: QUIC Short Header datagrams (bit 0x80 == 0 on first payload byte)
// belong to established 1-RTT web flows and must NEVER be counted as new
// connection attempts or rate bursts; only Long Header Initial/Handshake packets
// (bit 0x80 == 1) count as connection attempts on UDP/443.
func CountsAsQUICConnectionAttempt(dstPort uint16, payload []byte) bool {
	if dstPort != 443 {
		return true
	}
	if len(payload) == 0 {
		return false
	}
	return payload[0]&0x80 != 0
}
