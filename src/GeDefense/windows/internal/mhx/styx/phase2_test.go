// STATUS: DIAMANT VGT SUPREME
package styx

import "testing"

func TestEvaluatePhase2PCRAndQUICShortHeaderSafety(t *testing.T) {
	// Without proven rx telemetry, PCR must fail safe to false.
	if _, exfil := EvaluatePhase2PCR(10<<20, 0, false); exfil {
		t.Fatal("PCR must never claim exfiltration when rxObserved=false")
	}
	// Symmetric upload/download (PCR=0) is benign.
	if pcr, exfil := EvaluatePhase2PCR(1<<20, 1<<20, true); exfil || pcr != 0 {
		t.Fatalf("symmetric transfer should not trigger PCR: pcr=%v exfil=%v", pcr, exfil)
	}
	// Heavy asymmetric exfiltration (>4x tx vs rx above 256 KiB) fires.
	if pcr, exfil := EvaluatePhase2PCR(2<<20, 64<<10, true); !exfil || pcr <= StyxPhase2PCRThreshold {
		t.Fatalf("expected PCR > 0.60, got pcr=%v exfil=%v", pcr, exfil)
	}

	// HTTP/3 QUIC 1-RTT Short Header (bit 0x80 == 0) on UDP/443 must not inflate attempt rate.
	if CountsAsQUICConnectionAttempt(443, []byte{0x43, 0x01, 0x02}) {
		t.Fatal("QUIC 1-RTT Short Header on UDP/443 must not count as connection attempt")
	}
	// QUIC Initial Long Header (bit 0x80 == 1) counts.
	if !CountsAsQUICConnectionAttempt(443, []byte{0xC3, 0x00, 0x00, 0x00, 0x01}) {
		t.Fatal("QUIC Long Header Initial on UDP/443 should count as connection attempt")
	}
}
