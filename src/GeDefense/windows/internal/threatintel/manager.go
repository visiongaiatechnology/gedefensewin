// STATUS: DIAMANT VGT SUPREME
package threatintel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/cleanup"
	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence/secretfs"
	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

const (
	maximumAggregateIndicators = 750000
	minimumRetainedRatio       = 10
)

var ErrSyncInProgress = errors.New("threat intelligence synchronization already in progress")

type Manager struct {
	root              string
	client            *http.Client
	syncMu            sync.Mutex
	statusMu          sync.RWMutex
	pollMu            sync.RWMutex
	pollSetMu         sync.Mutex
	pollEvery         time.Duration
	pollSource        string
	pollUpdatedUTC    time.Time
	pollLoadError     string
	policyMu          sync.RWMutex
	overrides         map[string]FeedPolicyOverride
	policySource      string
	policyUpdatedUTC  time.Time
	policyStoreError  string
	protectedMu       sync.RWMutex
	status            Status
	snapshots         map[string]sourceSnapshot
	protectedPolicy   ProtectedNetworkPolicy
	protectedPrefixes []netip.Prefix
	protectedTrie     prefixTrie
	protectedKey      []byte
	index             atomic.Pointer[Index]

	// Signed feed authority trust anchor and anti-rollback state (DP-FIND-002).
	authorityMu         sync.RWMutex
	authorityKeys       map[string]*pqc.PublicKey
	authorityConfigured bool
	authorityError      string
	authorityState      feedAuthorityState
	hostAuthorityKey    *pqc.PrivateKey

	// Wall-clock trust anchor (DP-FIND-014 / FIND-WIN-015).
	clockMu         sync.RWMutex
	clockHighWater  time.Time
	clockRollback   bool
	clockKey        []byte
	clockStateError string

	// Service-local MAC key for the feed override store (DP-FIND-004).
	feedPolicyKey []byte
}

func NewManager(root string) (*Manager, error) {
	if !filepath.IsAbs(root) {
		return nil, errors.New("threat intelligence root must be absolute")
	}
	if err := os.MkdirAll(filepath.Join(root, "sources"), 0700); err != nil {
		return nil, err
	}
	protectedKey, err := loadOrCreateProtectedPolicyKey(root)
	if err != nil {
		return nil, fmt.Errorf("protected network policy key: %w", err)
	}
	feedPolicyKey, err := secretfs.LoadOrCreateRawKey(filepath.Join(root, "keys", "feed-policy.key"), 32)
	if err != nil {
		return nil, fmt.Errorf("feed policy key: %w", err)
	}
	protectedPolicy, protectedPrefixes, err := loadProtectedPolicy(root, protectedKey)
	if err != nil {
		return nil, fmt.Errorf("protected network policy: %w", err)
	}
	transport := &http.Transport{
		DialContext:            hardenedDialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    2,
		MaxConnsPerHost:        2,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	manager := &Manager{
		root: root,
		client: &http.Client{
			Transport: transport,
			Timeout:   35 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		snapshots:         make(map[string]sourceSnapshot, len(catalog)),
		overrides:         make(map[string]FeedPolicyOverride, len(catalog)),
		policySource:      feedPolicySourceDefault,
		protectedPolicy:   protectedPolicy,
		protectedPrefixes: protectedPrefixes,
		protectedTrie:     buildPrefixTrie(protectedPrefixes),
		protectedKey:      protectedKey,
		feedPolicyKey:     feedPolicyKey,
		pollEvery:         DefaultPollInterval,
		pollSource:        pollingSourceDefault,
		status:            Status{State: "INITIALIZING", Feeds: make([]FeedState, 0, len(catalog)), ProtectedPrefixes: len(protectedPolicy.Prefixes), ProtectionGeneration: protectedPolicy.GenerationSHA256},
	}
	manager.loadFeedAuthority()
	manager.clockKey = feedClockMACKey(feedPolicyKey)
	manager.loadClockState()
	manager.loadPollingConfig()
	manager.loadFeedPolicy()
	manager.loadCached()
	return manager, nil
}

// loadClockState restores the authenticated wall-clock high-water mark
// (FIND-WIN-015). A missing file is a first-run state. A present but invalid
// file is never trusted: it sets an evident error and a fail-closed rollback
// state, and no date from it is adopted. A valid but implausibly far-future value
// is treated as tamper/rollback evidence as well and is not adopted either.
func (m *Manager) loadClockState() {
	highWater, err := loadFeedClock(m.root, m.clockKey)
	if err != nil {
		m.clockMu.Lock()
		m.clockStateError = "feed clock high-water anchor rejected: " + boundedClockError(err)
		m.clockRollback = true
		m.clockHighWater = time.Time{}
		m.clockMu.Unlock()
		return
	}
	if highWater.IsZero() {
		return
	}
	now := time.Now().UTC()
	m.clockMu.Lock()
	defer m.clockMu.Unlock()
	if highWater.After(now.Add(feedClockMaximumFutureSkew)) {
		// Implausible future value: do not adopt it as truth, but treat the state
		// as untrusted so enforcement/freshness fail closed with an evident error.
		m.clockStateError = "feed clock high-water anchor is implausibly far in the future; value was not adopted"
		m.clockRollback = true
		m.clockHighWater = time.Time{}
		return
	}
	if highWater.After(now.Add(feedClockTolerance)) {
		// A plausible future value means the wall clock moved backwards after the
		// mark was written: genuine rollback, fail closed and keep freshness
		// monotonically advancing from the trusted mark.
		m.clockRollback = true
	}
	m.clockHighWater = highWater
}

// boundedClockError keeps the operator-facing clock error bounded.
func boundedClockError(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}

func (m *Manager) Sync(ctx context.Context) error {
	if ctx == nil {
		return errors.New("threat intelligence synchronization requires context")
	}
	if !m.syncMu.TryLock() {
		return ErrSyncInProgress
	}
	defer m.syncMu.Unlock()

	attempt := time.Now().UTC()
	if m.observeClock(attempt) {
		_ = os.Remove(enforcementSnapshotPath(m.root))
		err := errors.New("threat feed synchronization refused: wall-clock rollback detected; feed freshness cannot be established")
		m.fail(attempt, err)
		return err
	}
	candidate := m.loadSnapshotsForRecompile()
	for key, snapshot := range candidate {
		if m.snapshotExpired(snapshot, attempt) {
			delete(candidate, key)
		}
	}
	states := make([]FeedState, len(catalog))
	previousStates := make(map[string]sourceSnapshot, len(catalog))
	blockingTotal := 0
	for index, source := range catalog {
		states[index] = m.newFeedState(source, attempt)
		if previous, exists := candidate[source.Key]; exists {
			previousStates[source.Key] = previous
		}
		if m.effectiveAction(source.Key) == ActionBlock {
			blockingTotal++
		}
	}

	// Feed downloads are independent network operations. Run them with a small
	// bounded worker pool so one slow upstream does not serialize all nine feeds,
	// while the authoritative catalog order and per-feed safety gates stay intact.
	type fetchResult struct {
		index       int
		source      Source
		indicators  []string
		attribution Attribution
		snapshot    sourceSnapshot
		state       FeedState
		err         error
	}
	results := make([]fetchResult, len(catalog))
	var workers sync.WaitGroup
	workers.Add(len(catalog))
	sem := make(chan struct{}, len(catalog))
	for index, source := range catalog {
		previous, hasPrevious := candidate[source.Key]
		go func(index int, source Source, previous sourceSnapshot, hasPrevious bool) {
			defer workers.Done()
			result := fetchResult{index: index, source: source, state: states[index]}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				result.err = ctx.Err()
				results[index] = result
				return
			}
			prefixes, attribution, err := m.fetchSource(ctx, source)
			if err == nil && hasPrevious && suspiciousShrink(len(previous.Indicators), len(prefixes)) {
				err = errors.New("threat feed shrinkage safety gate rejected generation")
			}
			if err == nil {
				indicators := make([]string, 0, len(prefixes))
				for _, prefix := range prefixes {
					indicators = append(indicators, prefix.String())
				}
				sort.Strings(indicators)
				result.indicators = indicators
				result.attribution = attribution
			}
			result.err = err
			results[index] = result
		}(index, source, previous, hasPrevious)
	}
	workers.Wait()

	if m.hostAuthorityActive() {
		toAttest := make(map[string]sourceSnapshot, len(catalog))
		for key, snapshot := range candidate {
			toAttest[key] = snapshot
		}
		fetchedCount := 0
		for index := range results {
			if results[index].err != nil {
				continue
			}
			fetchedCount++
			source := results[index].source
			toAttest[source.Key] = sourceSnapshot{
				SchemaVersion:    SchemaVersion,
				Key:              source.Key,
				GeneratedUTC:     attempt,
				Action:           source.Action,
				Attribution:      results[index].attribution,
				GenerationSHA256: digestIndicators(source.Key, source.Action, results[index].indicators),
				Indicators:       results[index].indicators,
			}
		}
		if fetchedCount > 0 && len(toAttest) > 0 {
			_, _ = m.signAndPersistHostAuthority(attempt, toAttest)
		}
	}

	for index := range results {
		if results[index].err != nil {
			continue
		}
		source := results[index].source
		var previousReference *sourceSnapshot
		var prevIndicators []string
		if previous, hasPrevious := candidate[source.Key]; hasPrevious {
			previousCopy := previous
			previousReference = &previousCopy
			prevIndicators = previous.Indicators
		}
		if _, guardErr := ValidateFeedTransition(prevIndicators, results[index].indicators, source.Action == ActionBlock); guardErr != nil {
			results[index].err = guardErr
			continue
		}
		authorityDocument, authorityErr := m.verifyFetchedAuthority(source, results[index].indicators, previousReference)
		if authorityErr != nil {
			results[index].err = authorityErr
			continue
		}
		snapshot := sourceSnapshot{
			SchemaVersion:    SchemaVersion,
			Key:              source.Key,
			GeneratedUTC:     attempt,
			Action:           source.Action,
			Attribution:      results[index].attribution,
			GenerationSHA256: digestIndicators(source.Key, source.Action, results[index].indicators),
			Indicators:       results[index].indicators,
			Authority:        authorityDocument,
		}
		if writeErr := writeSourceSnapshot(m.root, snapshot); writeErr != nil {
			results[index].err = writeErr
			continue
		}
		results[index].snapshot = snapshot
		m.updateFeedAuthorityState(snapshot.Authority)
	}

	fresh := 0
	blockingReady := 0
	aggregate := 0
	var failedFeeds []string
	for index, source := range catalog {
		result := results[index]
		state := result.state
		effectiveAction := m.effectiveAction(source.Key)
		if result.err == nil {
			candidate[source.Key] = result.snapshot
			state.State = "CURRENT"
			state.Indicators = len(result.snapshot.Indicators)
			state.LastSuccessUTC = attempt
			applyFeedAuthorityState(&state, &result.snapshot)
			fresh++
		} else if previous, hasPrevious := previousStates[source.Key]; hasPrevious && !m.snapshotExpired(previous, attempt) {
			reason := boundedClockError(result.err)
			state.State = "STALE"
			state.Indicators = len(previous.Indicators)
			state.LastSuccessUTC = previous.GeneratedUTC
			state.Error = "last-known-good generation retained: " + reason
			failedFeeds = append(failedFeeds, source.Name+": "+reason)
			applyFeedAuthorityState(&state, &previous)
		} else if previous, hasPrevious := m.snapshots[source.Key]; hasPrevious {
			reason := boundedClockError(result.err)
			state.State = "EXPIRED"
			state.Error = "last-known-good generation expired: " + reason
			failedFeeds = append(failedFeeds, source.Name+": "+reason)
			applyFeedAuthorityState(&state, &previous)
		} else {
			reason := boundedClockError(result.err)
			state.State = "UNAVAILABLE"
			state.Error = reason
			failedFeeds = append(failedFeeds, source.Name+": "+reason)
		}
		if effectiveAction == ActionBlock && state.Indicators > 0 && (state.State == "CURRENT" || state.State == "STALE") {
			blockingReady++
		}
		aggregate += state.Indicators
		if aggregate > maximumAggregateIndicators {
			m.fail(attempt, errors.New("aggregate threat intelligence boundary exceeded"))
			return errors.New("aggregate threat intelligence boundary exceeded")
		}
		states[index] = state
	}

	index := buildIndex(m.applyEffectiveActions(candidate))
	protectedPolicy, protectedPrefixes := m.protectedSnapshot()
	if err := index.compileEnforcement(protectedPrefixes); err != nil {
		m.fail(attempt, err)
		return err
	}
	if index.blocking > maximumEnforcementIndicators {
		err := errors.New("blocking threat intelligence boundary exceeded")
		m.fail(attempt, err)
		return err
	}
	authorityAvailable := m.authorityEnforcementAvailable()
	if !authorityAvailable {
		// FIND-WIN-015: no verified signed-authority key ring, so no unsigned feed
		// may become an enforcement basis. The data stays available for display and
		// audit (ANNOTATE_ONLY); any previously written enforcement projection is
		// withdrawn and the state is explicit.
		_ = os.Remove(enforcementSnapshotPath(m.root))
	} else if index.blocking == 0 {
		// Fail closed: no authenticated/fresh blocking generation exists, so the
		// on-disk enforcement projection must not be reused by any consumer.
		_ = os.Remove(enforcementSnapshotPath(m.root))
		err := errors.New("no validated blocking threat intelligence is available")
		m.fail(attempt, err)
		return err
	}
	if fresh == 0 {
		err := errors.New("no threat intelligence feed refreshed")
		m.fail(attempt, err)
		return err
	}
	if authorityAvailable {
		if err := writeEnforcementSnapshot(m.root, attempt, index, blockingReady, protectedPolicy); err != nil {
			m.fail(attempt, err)
			return err
		}
	}

	m.snapshots = evictSnapshotIndicators(candidate)
	m.index.Store(index)
	clockErr := m.persistFeedClock(attempt)
	if clockErr != nil {
		m.clockMu.Lock()
		m.clockStateError = "feed clock high-water persistence failed: " + boundedClockError(clockErr)
		m.clockMu.Unlock()
	}
	state := "CURRENT"
	errorText := ""
	nextSync := attempt.Add(m.pollInterval())
	if !authorityAvailable {
		state = "DEGRADED"
		_, _, authorityDetail, _, _ := m.authorityStatus()
		errorText = authorityDetail
	}
	if fresh != len(catalog) {
		state = "DEGRADED"
		detail := strings.Join(failedFeeds, "; ")
		if len(detail) > 220 {
			detail = detail[:220] + "..."
		}
		if detail != "" {
			errorText = fmt.Sprintf("%d of %d feeds refreshed (%s); last-known-good data retained where available", fresh, len(catalog), detail)
		} else {
			errorText = fmt.Sprintf("%d of %d feeds refreshed; last-known-good data retained where available", fresh, len(catalog))
		}
		nextSync = attempt.Add(FailureRetryInterval)
	}
	if clockErr != nil && errorText == "" {
		errorText = "feed clock high-water persistence failed; rollback detection is degraded"
	}
	m.setStatus(Status{
		LastAttemptUTC:        attempt,
		LastSuccessUTC:        attempt,
		NextSyncUTC:           nextSync,
		Indicators:            index.indicators,
		BlockingIndicators:    index.blocking,
		BlockingFeedsReady:    blockingReady,
		BlockingFeedsTotal:    blockingTotal,
		CorrelationIndicators: index.correlation,
		AnnotationIndicators:  index.annotation,
		Generation:            index.generation,
		EnforcementGeneration: index.enforcementGeneration,
		ProtectedPrefixes:     len(protectedPolicy.Prefixes),
		ProtectionGeneration:  protectedPolicy.GenerationSHA256,
		State:                 state,
		Error:                 errorText,
		Feeds:                 states,
	})
	return nil
}

func (m *Manager) Lookup(address netip.Addr) Match {
	index := m.index.Load()
	if index == nil {
		return Match{}
	}
	match := index.Lookup(address)
	if !match.Found || !address.IsValid() {
		return match
	}
	address = address.Unmap()
	prefix := netip.PrefixFrom(address, address.BitLen())
	m.protectedMu.RLock()
	_, covered := m.protectedTrie.nodeFor(prefix)
	m.protectedMu.RUnlock()
	match.Protected = covered
	return match
}

func (m *Manager) Contains(address netip.Addr) bool {
	return m.Lookup(address).Found
}

func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	intervalSeconds, pollingSource, pollingUpdatedUTC, pollingLoadError := m.pollingFields()
	minimum, maximum := pollIntervalRange()
	m.statusMu.RLock()
	status := m.status
	status.Feeds = append([]FeedState(nil), m.status.Feeds...)
	m.statusMu.RUnlock()
	status.PollingIntervalSeconds = intervalSeconds
	status.PollingIntervalSource = pollingSource
	status.PollingIntervalMinSeconds = minimum
	status.PollingIntervalMaxSeconds = maximum
	status.PollingIntervalDefaultSeconds = int(DefaultPollInterval / time.Second)
	status.PollingUpdatedUTC = pollingUpdatedUTC
	if pollingLoadError != "" && status.Error == "" {
		status.Error = pollingLoadError
	}
	overrides, policySource, policyUpdatedUTC, policyStoreError := m.feedPolicyView()
	status.Feeds = m.enrichFeedStates(status.Feeds, overrides)
	status.FeedPolicySource = policySource
	status.FeedPolicyUpdatedUTC = policyUpdatedUTC
	status.FeedPolicyOverrides = len(overrides)
	status.FeedPolicyError = policyStoreError
	if len(status.Feeds) > 0 {
		total, ready := 0, 0
		for _, feed := range status.Feeds {
			if feed.EffectiveAction != ActionBlock {
				continue
			}
			total++
			if feed.Indicators > 0 && (feed.State == "CURRENT" || feed.State == "STALE" || feed.State == "CACHED") {
				ready++
			}
		}
		status.BlockingFeedsTotal = total
		status.BlockingFeedsReady = ready
	}
	return m.applyFreshnessAndAuthenticity(status)
}

// effectiveAction resolves a feed key against the override layer and applies the
// central fail-closed enforcement caps (ANNOTATE_ONLY ceiling plus verified
// signed-authority requirement).
func (m *Manager) effectiveAction(key string) Action {
	m.policyMu.RLock()
	defer m.policyMu.RUnlock()
	return m.effectiveActionLocked(key)
}

// applyEffectiveActions clones the last-known-good snapshots and replaces each
// authority with the effective enforcement action before the index is built.
func (m *Manager) applyEffectiveActions(snapshots map[string]sourceSnapshot) map[string]sourceSnapshot {
	overrides, _, _, _ := m.feedPolicyView()
	return applyEffectiveActionsToSnapshots(snapshots, overrides, m.authorityEnforcementAvailable())
}

// newFeedState projects one catalog source together with its effective action.
// The catalog declaration and the operator override stay separately visible;
// EffectiveAction is the authority the compiler actually applies.
func (m *Manager) newFeedState(source Source, attempt time.Time) FeedState {
	state := FeedState{Key: source.Key, Name: source.Name, Action: source.Action, DefaultAction: source.Action, ConfiguredAction: source.Action, ActionSource: feedPolicySourceDefault, LastAttemptUTC: attempt}
	configured := source.Action
	m.policyMu.RLock()
	if override, exists := m.overrides[source.Key]; exists {
		configured = override.Action
		state.ConfiguredAction = override.Action
		state.ActionSource = feedPolicyEntrySource
	}
	m.policyMu.RUnlock()
	state.EffectiveAction = capEnforcementAction(source.Action, configured, m.authorityEnforcementAvailable())
	return state
}

// enrichFeedStates attaches default/configured/effective authority to status
// entries that were built before an override was applied. EffectiveAction is
// recomputed through the central enforcement caps so the status projection can
// never advertise an enforcement authority the compiler would not apply.
func (m *Manager) enrichFeedStates(states []FeedState, overrides map[string]FeedPolicyOverride) []FeedState {
	if len(states) == 0 {
		return states
	}
	authorityAvailable := m.authorityEnforcementAvailable()
	for index := range states {
		source, exists := sourceByKey(states[index].Key)
		if !exists {
			continue
		}
		configured := source.Action
		actionSource := feedPolicySourceDefault
		if override, exists := overrides[states[index].Key]; exists {
			configured = override.Action
			actionSource = feedPolicyEntrySource
		}
		states[index].DefaultAction = source.Action
		states[index].ConfiguredAction = configured
		states[index].EffectiveAction = capEnforcementAction(source.Action, configured, authorityAvailable)
		states[index].ActionSource = actionSource
	}
	return states
}

func (m *Manager) SnapshotPath() string {
	return enforcementSnapshotPath(m.root)
}

func (m *Manager) ProtectedNetworkPolicy() ProtectedNetworkPolicy {
	if m == nil {
		return protectedPolicyFromPrefixes(nil, time.Time{})
	}
	m.protectedMu.RLock()
	defer m.protectedMu.RUnlock()
	policy := m.protectedPolicy
	policy.Prefixes = append([]string(nil), m.protectedPolicy.Prefixes...)
	return policy
}

func (m *Manager) SetProtectedPrefixes(values []string) (ProtectedNetworkPolicy, error) {
	if m == nil {
		return ProtectedNetworkPolicy{}, errors.New("threat intelligence manager unavailable")
	}
	if !m.syncMu.TryLock() {
		return ProtectedNetworkPolicy{}, ErrSyncInProgress
	}
	defer m.syncMu.Unlock()

	prefixes, _, err := normalizeProtectedPrefixes(values)
	if err != nil {
		return ProtectedNetworkPolicy{}, err
	}
	previousPolicy, previousPrefixes := m.protectedSnapshot()
	updatedUTC := time.Now().UTC()
	overrides, _, _, _ := m.feedPolicyView()
	authorityAvailable := m.authorityEnforcementAvailable()
	recompiledSnapshots := m.loadSnapshotsForRecompile()
	index := buildIndex(applyEffectiveActionsToSnapshots(recompiledSnapshots, overrides, authorityAvailable))
	if err := index.compileEnforcement(prefixes); err != nil {
		return ProtectedNetworkPolicy{}, err
	}
	_, blockingReady := effectiveBlockingCoverage(recompiledSnapshots, overrides, authorityAvailable)
	if authorityAvailable && index.indicators > 0 && (index.blocking == 0 || blockingReady == 0) {
		return ProtectedNetworkPolicy{}, errors.New("protected network policy would remove all blocking enforcement indicators")
	}

	persistedPolicy, err := writeProtectedPolicy(m.root, m.protectedKey, prefixes, updatedUTC)
	if err != nil {
		return ProtectedNetworkPolicy{}, err
	}
	if authorityAvailable && index.indicators > 0 {
		if err := writeEnforcementSnapshot(m.root, updatedUTC, index, blockingReady, persistedPolicy); err != nil {
			rollbackErr := restoreProtectedPolicy(m.root, m.protectedKey, previousPolicy, previousPrefixes)
			m.markProtectionPolicyStatus(previousPolicy, err)
			if rollbackErr != nil {
				return previousPolicy, fmt.Errorf("protected network enforcement snapshot failed and policy rollback failed: %w", errors.Join(err, rollbackErr))
			}
			return previousPolicy, err
		}
	}
	if !authorityAvailable {
		// No enforcement projection may survive in annotation-only mode.
		_ = os.Remove(enforcementSnapshotPath(m.root))
	}

	m.protectedMu.Lock()
	m.protectedPolicy = persistedPolicy
	m.protectedPrefixes = append([]netip.Prefix(nil), prefixes...)
	m.protectedTrie = buildPrefixTrie(prefixes)
	m.protectedMu.Unlock()
	if index.indicators > 0 {
		m.index.Store(index)
	}
	m.markProtectionPolicyStatus(persistedPolicy, nil)
	return persistedPolicy, nil
}

func restoreProtectedPolicy(root string, key []byte, policy ProtectedNetworkPolicy, prefixes []netip.Prefix) error {
	if policy.UpdatedUTC.IsZero() && len(policy.Prefixes) == 0 {
		err := os.Remove(protectedPolicyPath(root))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	restored, err := writeProtectedPolicy(root, key, prefixes, policy.UpdatedUTC)
	if err != nil {
		return err
	}
	if !fixedHexEqual(restored.GenerationSHA256, policy.GenerationSHA256) {
		return errors.New("protected network policy rollback generation rejected")
	}
	return nil
}

func (m *Manager) protectedSnapshot() (ProtectedNetworkPolicy, []netip.Prefix) {
	m.protectedMu.RLock()
	defer m.protectedMu.RUnlock()
	policy := m.protectedPolicy
	policy.Prefixes = append([]string(nil), m.protectedPolicy.Prefixes...)
	prefixes := append([]netip.Prefix(nil), m.protectedPrefixes...)
	return policy, prefixes
}

func (m *Manager) markProtectionPolicyStatus(policy ProtectedNetworkPolicy, policyErr error) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.status.ProtectedPrefixes = len(policy.Prefixes)
	m.status.ProtectionGeneration = policy.GenerationSHA256
	if current := m.index.Load(); current != nil {
		m.status.BlockingIndicators = current.blocking
		m.status.EnforcementGeneration = current.enforcementGeneration
	}
	if policyErr != nil {
		m.status.State = "DEGRADED"
		m.status.Error = "protected network policy changed but enforcement reconciliation is incomplete"
		m.status.NextSyncUTC = time.Now().UTC()
	}
}

func (m *Manager) fetchSource(ctx context.Context, source Source) (prefixes []netip.Prefix, attribution Attribution, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return nil, Attribution{}, err
	}
	req.Header.Set("Accept", "application/json, text/json, text/plain, application/octet-stream")
	req.Header.Set("User-Agent", "VGT-GeDefense-Windows-ThreatIntel/4.1")
	response, err := m.client.Do(req)
	if err != nil {
		return nil, Attribution{}, fmt.Errorf("fetch %s: %w", source.Name, err)
	}
	defer cleanup.CloseInto(&err, response.Body)
	if response.StatusCode != http.StatusOK {
		return nil, Attribution{}, fmt.Errorf("fetch %s: HTTP %d", source.Name, response.StatusCode)
	}
	if contentType := strings.TrimSpace(response.Header.Get("Content-Type")); contentType != "" {
		mediaType, _, parseErr := mime.ParseMediaType(contentType)
		if parseErr == nil && strings.EqualFold(mediaType, "text/html") {
			return nil, Attribution{}, errors.New("threat feed returned HTML content")
		}
	}
	limit := source.MaximumBytes
	if limit <= 0 || limit > defaultMaximumFeedBytes {
		limit = defaultMaximumFeedBytes
	}
	if response.ContentLength > limit {
		return nil, Attribution{}, errors.New("threat feed declared size boundary rejected")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, Attribution{}, fmt.Errorf("read %s: %w", source.Name, err)
	}
	if len(body) == 0 || int64(len(body)) > limit {
		return nil, Attribution{}, errors.New("threat feed size boundary rejected")
	}
	trimmed := strings.TrimSpace(string(body[:min(len(body), 256)]))
	if strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") || strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		return nil, Attribution{}, errors.New("threat feed HTML body rejected")
	}
	return parseSource(source, body)
}

func (m *Manager) loadCached() {
	states := make([]FeedState, 0, len(catalog))
	blockingReady := 0
	blockingTotal := 0
	aggregate := 0
	rollback := m.clockRollbackDetected()
	if !rollback && m.hostAuthorityActive() {
		now := m.effectiveNowUTC()
		validCached := make(map[string]sourceSnapshot, len(catalog))
		_, docStatErr := os.Lstat(feedAuthorityDocPath(m.root))
		needsHostAttestation := errors.Is(docStatErr, os.ErrNotExist)
		for _, source := range catalog {
			snapshot, err := readSourceSnapshot(m.root, source)
			if err != nil || m.snapshotExpired(snapshot, now) {
				continue
			}
			validCached[source.Key] = snapshot
			if m.verifyCachedAuthority(&snapshot) != nil {
				needsHostAttestation = true
			}
		}
		if needsHostAttestation && len(validCached) > 0 {
			if document, err := m.signAndPersistHostAuthority(now, validCached); err == nil && document != nil {
				for _, source := range catalog {
					snapshot, exists := validCached[source.Key]
					if !exists {
						continue
					}
					snapshot.Authority = document
					_ = writeSourceSnapshot(m.root, snapshot)
				}
				m.updateFeedAuthorityState(document)
			}
		}
	}
	for _, source := range catalog {
		effectiveAction := m.effectiveAction(source.Key)
		if effectiveAction == ActionBlock {
			blockingTotal++
		}
		state := m.newFeedState(source, time.Time{})
		if rollback {
			state.State = "UNAVAILABLE"
			state.Error = "wall-clock rollback detected; cached generations are not trusted"
			states = append(states, state)
			continue
		}
		snapshot, err := readSourceSnapshot(m.root, source)
		if err != nil {
			state.State = "UNAVAILABLE"
			states = append(states, state)
			continue
		}
		if m.snapshotExpired(snapshot, m.effectiveNowUTC()) {
			state.State = "EXPIRED"
			state.Error = "cached generation exceeded the hard freshness TTL"
			state.Indicators = len(snapshot.Indicators)
			state.LastSuccessUTC = snapshot.GeneratedUTC
			applyFeedAuthorityState(&state, &snapshot)
			states = append(states, state)
			continue
		}
		if authorityErr := m.verifyCachedAuthority(&snapshot); authorityErr != nil {
			state.State = "UNAVAILABLE"
			state.Error = "cached generation rejected by signed feed authority: " + authorityErr.Error()
			states = append(states, state)
			continue
		}
		applyFeedAuthorityState(&state, &snapshot)
		aggregate += len(snapshot.Indicators)
		if aggregate > maximumAggregateIndicators {
			m.snapshots = make(map[string]sourceSnapshot, len(catalog))
			m.setStatus(Status{State: "FAILED", Error: "cached threat intelligence boundary rejected", BlockingFeedsTotal: blockingTotal, Feeds: states})
			return
		}
		m.snapshots[source.Key] = snapshot
		if effectiveAction == ActionBlock {
			blockingReady++
		}
		state.State = "CACHED"
		state.Indicators = len(snapshot.Indicators)
		state.LastSuccessUTC = snapshot.GeneratedUTC
		applyFeedAuthorityState(&state, &snapshot)
		states = append(states, state)
	}
	index := buildIndex(m.applyEffectiveActions(m.snapshots))
	protectedPolicy, protectedPrefixes := m.protectedSnapshot()
	if err := index.compileEnforcement(protectedPrefixes); err != nil {
		m.snapshots = make(map[string]sourceSnapshot, len(catalog))
		m.setStatus(Status{State: "FAILED", Error: "cached protected-network compilation rejected", BlockingFeedsTotal: blockingTotal, ProtectedPrefixes: len(protectedPolicy.Prefixes), ProtectionGeneration: protectedPolicy.GenerationSHA256, Feeds: states})
		return
	}
	if index.blocking > maximumEnforcementIndicators {
		m.snapshots = make(map[string]sourceSnapshot, len(catalog))
		m.setStatus(Status{State: "FAILED", Error: "cached blocking threat intelligence boundary rejected", BlockingFeedsTotal: blockingTotal, Feeds: states})
		return
	}
	// Release raw indicator string slices now that the compact zero-pointer
	// index is compiled; rare recompile paths reload from disk on demand.
	m.snapshots = evictSnapshotIndicators(m.snapshots)
	authorityAvailable := m.authorityEnforcementAvailable()
	if index.indicators == 0 {
		_ = os.Remove(enforcementSnapshotPath(m.root))
		state := "INITIALIZING"
		errorText := ""
		if rollback {
			state = "DEGRADED"
			errorText = "wall-clock rollback detected; cached feed generations were withdrawn"
		}
		m.setStatus(Status{State: state, Error: errorText, BlockingFeedsTotal: blockingTotal, Feeds: states})
		return
	}
	m.index.Store(index)
	latest := latestSnapshotTime(m.snapshots)
	nextSync := latest.Add(m.pollInterval())
	state := "CACHED"
	errorText := ""
	if !authorityAvailable {
		// FIND-WIN-015: cached unsigned generations remain usable for display and
		// audit only. Any enforcement projection is withdrawn and the state is
		// explicit instead of silently blocking on unverified data.
		_ = os.Remove(enforcementSnapshotPath(m.root))
		state = "DEGRADED"
		_, _, authorityDetail, _, _ := m.authorityStatus()
		errorText = authorityDetail
		nextSync = time.Now().UTC()
	} else if blockingReady != blockingTotal || index.blocking == 0 {
		nextSync = time.Now().UTC()
		state = "DEGRADED"
		errorText = "blocking coverage incomplete; immediate synchronization required"
	} else if err := writeEnforcementSnapshot(m.root, latest, index, blockingReady, protectedPolicy); err != nil {
		nextSync = time.Now().UTC()
		state = "DEGRADED"
		errorText = "cached enforcement snapshot could not be reconstructed"
	}
	m.setStatus(Status{
		LastSuccessUTC:        latest,
		NextSyncUTC:           nextSync,
		Indicators:            index.indicators,
		BlockingIndicators:    index.blocking,
		BlockingFeedsReady:    blockingReady,
		BlockingFeedsTotal:    blockingTotal,
		CorrelationIndicators: index.correlation,
		AnnotationIndicators:  index.annotation,
		Generation:            index.generation,
		EnforcementGeneration: index.enforcementGeneration,
		ProtectedPrefixes:     len(protectedPolicy.Prefixes),
		ProtectionGeneration:  protectedPolicy.GenerationSHA256,
		State:                 state,
		Error:                 errorText,
		Feeds:                 states,
	})
}

func (m *Manager) fail(attempt time.Time, err error) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.status.LastAttemptUTC = attempt
	m.status.NextSyncUTC = attempt.Add(FailureRetryInterval)
	if m.status.Indicators > 0 {
		m.status.State = "STALE"
	} else {
		m.status.State = "FAILED"
	}
	reason := boundedClockError(err)
	if reason != "" {
		m.status.Error = fmt.Sprintf("synchronization failed (%s); validated last-known-good data remains active when available", reason)
		return
	}
	m.status.Error = "synchronization failed; validated last-known-good data remains active when available"
}

func (m *Manager) setStatus(status Status) {
	m.statusMu.Lock()
	m.status = status
	m.statusMu.Unlock()
}

func hardenedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("threat feed endpoint rejected")
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, errors.New("threat feed DNS resolution failed")
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	var v4Candidates, v6Candidates []netip.Addr
	for _, resolved := range addresses {
		addr := netip.AddrFrom16(resolved.As16()).Unmap()
		if !validFetchAddress(addr) {
			continue
		}
		if network == "tcp4" && !addr.Is4() {
			continue
		}
		if network == "tcp6" && !addr.Is6() {
			continue
		}
		if addr.Is4() {
			v4Candidates = append(v4Candidates, addr)
		} else {
			v6Candidates = append(v6Candidates, addr)
		}
	}
	ordered := make([]netip.Addr, 0, len(v4Candidates)+len(v6Candidates))
	ordered = append(ordered, v4Candidates...)
	ordered = append(ordered, v6Candidates...)
	var lastErr error
	for _, addr := range ordered {
		connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if dialErr == nil {
			return connection, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, fmt.Errorf("threat feed connection failed: %w", lastErr)
	}
	return nil, errors.New("threat feed DNS resolved only to rejected address space")
}

func validFetchAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	prefix := netip.PrefixFrom(address, address.BitLen())
	for _, selfProtection := range selfProtectionRanges {
		if prefixesOverlap(prefix, selfProtection) {
			return false
		}
	}
	for _, protected := range protectedThreatRanges {
		if prefixesOverlap(prefix, protected) {
			return false
		}
	}
	return true
}

func evictSnapshotIndicators(source map[string]sourceSnapshot) map[string]sourceSnapshot {
	result := make(map[string]sourceSnapshot, len(source))
	for key, snapshot := range source {
		if len(snapshot.Indicators) > 0 {
			snapshot.indicatorCount = len(snapshot.Indicators)
			snapshot.Indicators = nil
		}
		result[key] = snapshot
	}
	return result
}

func (m *Manager) loadSnapshotsForRecompile() map[string]sourceSnapshot {
	result := make(map[string]sourceSnapshot, len(m.snapshots))
	for key, snapshot := range m.snapshots {
		if len(snapshot.Indicators) == 0 && snapshot.indicatorCount > 0 {
			if src, ok := sourceByKey(key); ok {
				if diskSnap, err := readSourceSnapshot(m.root, src); err == nil {
					diskSnap.indicatorCount = len(diskSnap.Indicators)
					result[key] = diskSnap
					continue
				}
			}
		}
		result[key] = snapshot
	}
	return result
}

func cloneSnapshots(source map[string]sourceSnapshot) map[string]sourceSnapshot {
	result := make(map[string]sourceSnapshot, len(source))
	for key, snapshot := range source {
		result[key] = snapshot
	}
	return result
}

func suspiciousShrink(previous, current int) bool {
	if previous < 100 || current >= previous {
		return false
	}
	return current*100 < previous*minimumRetainedRatio
}

func latestSnapshotTime(values map[string]sourceSnapshot) time.Time {
	var latest time.Time
	for _, snapshot := range values {
		if snapshot.GeneratedUTC.After(latest) {
			latest = snapshot.GeneratedUTC
		}
	}
	return latest
}
