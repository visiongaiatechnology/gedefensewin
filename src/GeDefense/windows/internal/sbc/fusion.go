// STATUS: DIAMANT VGT SUPREME
package sbc

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
)

const (
	FusionVersion         = "sbc/fusion/v1"
	Capacity              = 2048
	DefaultHalfLifeMin    = 30
	MinHalfLifeMin        = 15
	MaxHalfLifeMin        = 60
	DecayEpsilon          = 0.01
	ContextEpsilon        = 0.0001
	CorroborationMinScore = 0.5
	MaxFamiliesPerEntity  = 8
	ReportTopEntities     = 16
)

type entityFamilyState struct {
	score    float64
	lastSeen time.Time
}

type entityState struct {
	key            string
	families       map[string]entityFamilyState
	corroborations uint64
	lastUpdated    time.Time
}

// Report is the operator-facing projection matching Linux 6.3.0 /api/v1/xdr/sbc.
type Report struct {
	Version         string         `json:"version"`
	HalfLifeMinutes int            `json:"half_life_minutes"`
	Capacity        int            `json:"capacity"`
	TrackedEntities int            `json:"tracked_entities"`
	Corroborations  uint64         `json:"corroborations"`
	TopEntities     []EntityReport `json:"top_entities"`
}

// EntityReport summarizes decayed multi-family signal correlation per entity.
type EntityReport struct {
	Entity          string   `json:"entity"`
	Families        []string `json:"families"`
	DecayedScore    float64  `json:"decayed_score"`
	Corroborations  uint64   `json:"corroborations"`
	MultiDomainGate bool     `json:"multi_domain_gate"`
}

// FusionEngine tracks time-decayed multi-family evidence per entity (image path
// or PID/destination key) without weakening containment safety gates.
type FusionEngine struct {
	mu              sync.Mutex
	halfLifeMinutes int
	entities        map[string]*entityState
	totalEvents     uint64
	corroborations  uint64
	now             func() time.Time
}

// NewFusionEngine constructs a bounded SBC correlation graph engine.
func NewFusionEngine(halfLifeMinutes int) *FusionEngine {
	if halfLifeMinutes < MinHalfLifeMin || halfLifeMinutes > MaxHalfLifeMin {
		halfLifeMinutes = DefaultHalfLifeMin
	}
	return &FusionEngine{
		halfLifeMinutes: halfLifeMinutes,
		entities:        make(map[string]*entityState, 128),
		now:             time.Now,
	}
}

// Observe ingests a validated SBC family weight for entityKey and returns the
// updated multi-family GIEF SBCContext alongside whether multi-domain (>=2)
// corroboration is now reached.
func (f *FusionEngine) Observe(entityKey, family string, weight float64) (gief.SBCContext, bool) {
	if f == nil || !gief.IsValidFamily(family) {
		return gief.SBCContext{}, false
	}
	key := normalizeEntityKey(entityKey)
	if key == "" {
		return gief.SBCContext{}, false
	}
	if weight <= 0 {
		weight = 0.5
	}
	if weight > 4.0 {
		weight = 4.0
	}

	now := f.now().UTC()
	f.mu.Lock()
	defer f.mu.Unlock()

	f.totalEvents++
	if len(f.entities) >= Capacity {
		f.evictOldestLocked(now)
	}
	ent, ok := f.entities[key]
	if !ok {
		ent = &entityState{
			key:         key,
			families:    make(map[string]entityFamilyState, 4),
			lastUpdated: now,
		}
		f.entities[key] = ent
	}

	prevActive := f.activeFamiliesLocked(ent, now)
	cur := ent.families[family]
	decayedPrev := f.decayScore(cur.score, cur.lastSeen, now)
	if len(ent.families) >= MaxFamiliesPerEntity && cur.lastSeen.IsZero() {
		// Keep bounded families per entity.
		return f.contextLocked(ent, now), len(prevActive) >= 2
	}
	ent.families[family] = entityFamilyState{
		score:    decayedPrev + weight,
		lastSeen: now,
	}
	ent.lastUpdated = now

	active := f.activeFamiliesLocked(ent, now)
	if len(active) >= 2 && f.totalScoreLocked(ent, now) >= CorroborationMinScore*2 {
		ent.corroborations++
		f.corroborations++
	}
	ctx := f.contextLocked(ent, now)
	return ctx, len(ctx.Families) >= 2
}

// AllowsAutoContainment returns true only when at least 2 independent SBC
// families remain active above threshold for entityKey.
func (f *FusionEngine) AllowsAutoContainment(entityKey string) bool {
	if f == nil {
		return false
	}
	key := normalizeEntityKey(entityKey)
	if key == "" {
		return false
	}
	now := f.now().UTC()
	f.mu.Lock()
	defer f.mu.Unlock()
	ent, ok := f.entities[key]
	if !ok {
		return false
	}
	return len(f.activeFamiliesLocked(ent, now)) >= 2
}

// SnapshotReport returns the bounded operator projection.
func (f *FusionEngine) SnapshotReport() Report {
	if f == nil {
		return Report{Version: FusionVersion, HalfLifeMinutes: DefaultHalfLifeMin, Capacity: Capacity, TopEntities: []EntityReport{}}
	}
	now := f.now().UTC()
	f.mu.Lock()
	defer f.mu.Unlock()

	items := make([]EntityReport, 0, len(f.entities))
	for _, ent := range f.entities {
		fams := f.activeFamiliesLocked(ent, now)
		if len(fams) == 0 {
			continue
		}
		items = append(items, EntityReport{
			Entity:          ent.key,
			Families:        fams,
			DecayedScore:    math.Round(f.totalScoreLocked(ent, now)*1000) / 1000,
			Corroborations:  ent.corroborations,
			MultiDomainGate: len(fams) >= 2,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].DecayedScore != items[j].DecayedScore {
			return items[i].DecayedScore > items[j].DecayedScore
		}
		return items[i].Entity < items[j].Entity
	})
	if len(items) > ReportTopEntities {
		items = items[:ReportTopEntities]
	}
	return Report{
		Version:         FusionVersion,
		HalfLifeMinutes: f.halfLifeMinutes,
		Capacity:        Capacity,
		TrackedEntities: len(f.entities),
		Corroborations:  f.corroborations,
		TopEntities:     items,
	}
}

func (f *FusionEngine) decayScore(score float64, since, now time.Time) float64 {
	if score <= ContextEpsilon || since.IsZero() || !now.After(since) {
		return score
	}
	elapsedMin := now.Sub(since).Minutes()
	if elapsedMin < 1e-3 {
		return score
	}
	factor := math.Pow(0.5, elapsedMin/float64(f.halfLifeMinutes))
	out := score * factor
	if out < DecayEpsilon {
		return 0
	}
	return out
}

func (f *FusionEngine) activeFamiliesLocked(ent *entityState, now time.Time) []string {
	fams := make([]string, 0, len(ent.families))
	for fam, st := range ent.families {
		if f.decayScore(st.score, st.lastSeen, now) >= CorroborationMinScore {
			fams = append(fams, fam)
		}
	}
	sort.Strings(fams)
	return fams
}

func (f *FusionEngine) totalScoreLocked(ent *entityState, now time.Time) float64 {
	total := 0.0
	for _, st := range ent.families {
		total += f.decayScore(st.score, st.lastSeen, now)
	}
	return total
}

func (f *FusionEngine) contextLocked(ent *entityState, now time.Time) gief.SBCContext {
	return gief.SBCContext{
		Families:        f.activeFamiliesLocked(ent, now),
		DecayedScore:    math.Round(f.totalScoreLocked(ent, now)*1000) / 1000,
		HalfLifeMinutes: f.halfLifeMinutes,
		Corroborations:  ent.corroborations,
	}
}

func (f *FusionEngine) evictOldestLocked(now time.Time) {
	oldestKey := ""
	var oldestTime time.Time
	for k, ent := range f.entities {
		if f.totalScoreLocked(ent, now) <= ContextEpsilon {
			delete(f.entities, k)
			return
		}
		if oldestKey == "" || ent.lastUpdated.Before(oldestTime) {
			oldestKey = k
			oldestTime = ent.lastUpdated
		}
	}
	if oldestKey != "" {
		delete(f.entities, oldestKey)
	}
}

// ObserveThreatIntelligence ingests one confirmed ETW-Ti kernel observation into
// the bounded correlation graph. The kind is mapped onto the closed SBC family
// catalog; unknown kinds are rejected instead of being counted as execution.
// targetImagePath is optional and only used to attribute credential access.
func (f *FusionEngine) ObserveThreatIntelligence(entityKey, kind, targetImagePath string) (gief.SBCContext, bool) {
	if f == nil {
		return gief.SBCContext{}, false
	}
	key := normalizeEntityKey(entityKey)
	if key == "" {
		return gief.SBCContext{}, false
	}
	weight := gief.ThreatIntelligenceWeight(kind)
	if weight <= 0 {
		return gief.SBCContext{}, false
	}
	family := gief.ThreatIntelligenceSBCFamily(kind, targetImagePath)
	return f.Observe(key, family, weight)
}

func normalizeEntityKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}
