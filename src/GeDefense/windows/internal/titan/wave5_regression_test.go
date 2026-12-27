// STATUS: DIAMANT VGT SUPREME
package titan

import (
	"testing"
	"time"
)

func TestAtomicHostsTempCleanupNarrowTolerance(t *testing.T) {
	now := time.Now().UTC()
	policy := Policy{Mode: ModeStrict}

	for _, allowedPath := range []string{
		`C:\WINDOWS\System32\drivers\etc\.vgt-hosts-3204114552.tmp`,
		`C:\WINDOWS\System32\drivers\etc\hosts~RF660702c.TMP`,
	} {
		obs := Observation{
			Type:   EventFileDeleted,
			Object: Object{Kind: ObjectFile, Path: allowedPath, FileType: "OTHER"},
		}
		auth := Evaluate(policy, nil, obs, now, 0)
		if auth.Status != TrustTolerated || auth.NeedsReview {
			t.Fatalf("expected atomic hosts temp cleanup tolerated for %s, got %+v", allowedPath, auth)
		}
	}

	// Real hosts deletion or executable/script deletion must NOT be tolerated.
	for _, blockedObs := range []Observation{
		{Type: EventFileDeleted, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\drivers\etc\hosts`, FileType: "OTHER"}},
		{Type: EventFileCreated, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\drivers\etc\.vgt-hosts-123.tmp`, FileType: "OTHER"}},
		{Type: EventFileDeleted, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\drivers\etc\.vgt-hosts-123.tmp.exe`, FileType: "EXECUTABLE"}},
		{Type: EventFileDeleted, Object: Object{Kind: ObjectFile, Path: `C:\Temp\.vgt-hosts-123.tmp`, FileType: "OTHER"}},
	} {
		if isAtomicHostsTempCleanup(blockedObs) {
			t.Fatalf("unsafe hosts temp tolerance matched: %+v", blockedObs)
		}
	}
}

func TestVaultPurgeStaleRespectsAgeTempAndOriginalGone(t *testing.T) {
	v, err := OpenVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mkEntry := func(id, orig string, gone bool, ageDays int, size int64) {
		e := QuarantineEntry{
			ID:           id,
			CreatedUTC:   now.Add(-time.Duration(ageDays) * 24 * time.Hour),
			OriginalPath: orig,
			OriginalName: "sample.py",
			SHA256:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Size:         size,
			FileType:     "SCRIPT",
			OriginalGone: gone,
			State:        "QUARANTINED",
		}
		if err := v.writeMetadata(e); err != nil {
			t.Fatal(err)
		}
	}
	mkEntry("11111111111111111111111111111111", `C:\Users\u\AppData\Local\Temp\old.py`, true, 45, 100)
	mkEntry("22222222222222222222222222222222", `C:\Users\u\AppData\Local\Temp\new.py`, true, 5, 200)
	mkEntry("33333333333333333333333333333333", `C:\Users\u\Downloads\old.py`, true, 60, 300)
	mkEntry("44444444444444444444444444444444", `C:\Users\u\AppData\Local\Temp\stillhere.py`, false, 60, 400)

	purged, reclaimed, err := v.PurgeStale(30, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if purged != 1 || reclaimed != 100 {
		t.Fatalf("expected 1 purged (100 B), got %d (%d B)", purged, reclaimed)
	}
	if len(v.List()) != 3 {
		t.Fatalf("expected 3 entries retained, got %d", len(v.List()))
	}
}

func TestStagedCIPolicyPromotionNarrowTolerance(t *testing.T) {
	now := time.Now().UTC()
	policy := Policy{Mode: ModeStrict}

	promoted := Observation{
		Type: EventFileDeleted,
		Object: Object{
			Kind:     ObjectFile,
			Path:     `C:\WINDOWS\System32\CodeIntegrity\CIPolicies\Staged\{8f9186b5-38f7-4c66-ad18-ff83afd9ec12}.CIP`,
			FileType: "OTHER",
			Change:   stagedCIPolicyPromotedChange,
		},
	}
	auth := Evaluate(policy, nil, promoted, now, 0)
	if auth.Status != TrustTolerated || auth.NeedsReview {
		t.Fatalf("expected promoted staged CI policy tolerated, got %+v", auth)
	}

	// Missing active counterpart proof, non-GUID name, Active deletion, or non-delete event must NOT be tolerated.
	for _, blocked := range []Observation{
		{Type: EventFileDeleted, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\CodeIntegrity\CIPolicies\Staged\{8f9186b5-38f7-4c66-ad18-ff83afd9ec12}.CIP`, FileType: "OTHER"}},
		{Type: EventFileDeleted, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\CodeIntegrity\CIPolicies\Active\{8f9186b5-38f7-4c66-ad18-ff83afd9ec12}.CIP`, FileType: "OTHER", Change: stagedCIPolicyPromotedChange}},
		{Type: EventFileDeleted, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\CodeIntegrity\CIPolicies\Staged\evil.CIP`, FileType: "OTHER", Change: stagedCIPolicyPromotedChange}},
		{Type: EventFileModified, Object: Object{Kind: ObjectFile, Path: `C:\WINDOWS\System32\CodeIntegrity\CIPolicies\Staged\{8f9186b5-38f7-4c66-ad18-ff83afd9ec12}.CIP`, FileType: "OTHER", Change: stagedCIPolicyPromotedChange}},
	} {
		if isStagedCIPolicyPromotion(blocked) {
			t.Fatalf("unsafe CI policy tolerance matched: %+v", blocked)
		}
	}
}
