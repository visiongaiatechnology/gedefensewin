// STATUS: DIAMANT VGT SUPREME
package waf

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
)

// Engine is GeDefense Windows V7's zero-dependency L7/WAF reverse proxy and
// stateless HTTP request inspector. It defaults to enabled=false (opt-in).
type Engine struct {
	mu           sync.Mutex
	cfg          Config
	rules        []patternRule
	kdRuleCount  int
	limiter      *shardedLimiter
	ledger       *evidence.Ledger
	server       *http.Server
	listener     net.Listener
	listening    bool
	lastErr      string
	events       []Decision
	lastEventUTC time.Time
	lastLedger   map[string]time.Time

	requests    atomic.Uint64
	blocked     atomic.Uint64
	rateLimited atomic.Uint64
	findings    atomic.Uint64
}

// New constructs a validated WAF engine. It does not bind any port until
// Start() or UpdateConfig(enabled=true) is called explicitly.
func New(cfg Config, ledger *evidence.Ledger) (*Engine, error) {
	valid, err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	rules, kdCount, err := compileRules()
	if err != nil {
		return nil, err
	}
	return &Engine{
		cfg:         valid,
		rules:       rules,
		kdRuleCount: kdCount,
		limiter:     newShardedLimiter(MaxTrackedClients),
		ledger:      ledger,
		events:      make([]Decision, 0, MaxEventsRetained),
		lastLedger:  make(map[string]time.Time, 64),
	}, nil
}

// Status returns a consistent snapshot of WAF health and counters.
func (e *Engine) Status() Status {
	if e == nil {
		return Status{}
	}
	e.mu.Lock()
	cfg := e.cfg
	listening := e.listening
	lastErr := e.lastErr
	lastEvent := e.lastEventUTC
	ruleCount := len(e.rules)
	kdCount := e.kdRuleCount
	e.mu.Unlock()
	var allowedCopy []string
	if len(cfg.AllowedUpstreamHosts) > 0 {
		allowedCopy = append([]string(nil), cfg.AllowedUpstreamHosts...)
	}
	return Status{
		Enabled:               cfg.Enabled,
		Listening:             listening,
		ListenAddr:            cfg.ListenAddr,
		UpstreamURL:           cfg.UpstreamURL,
		AllowedUpstreamHosts:  allowedCopy,
		Mode:                  cfg.Mode,
		BlockScore:            cfg.BlockScore,
		MaxBodyBytes:          cfg.MaxBodyBytes,
		ClientRatePerMinute:   cfg.ClientRatePerMinute,
		ClientRateBurst:       cfg.ClientRateBurst,
		RequestTimeoutSeconds: cfg.RequestTimeoutSeconds,
		RequestsTotal:         e.requests.Load(),
		BlockedTotal:          e.blocked.Load(),
		RateLimitedTotal:      e.rateLimited.Load(),
		FindingsTotal:         e.findings.Load(),
		RuleCount:             ruleCount,
		KillerdomRuleCount:    kdCount,
		LastEventUTC:          lastEvent,
		Error:                 lastErr,
	}
}

// Events returns up to limit most recent WAF decisions (newest first).
func (e *Engine) Events(limit int) []Decision {
	if e == nil {
		return nil
	}
	if limit <= 0 || limit > MaxEventsRetained {
		limit = 100
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	n := len(e.events)
	if n == 0 {
		return []Decision{}
	}
	if limit > n {
		limit = n
	}
	out := make([]Decision, limit)
	for i := 0; i < limit; i++ {
		out[i] = e.events[n-1-i]
	}
	return out
}

// Start binds the configured local listener when enabled=true.
func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.Enabled {
		return nil
	}
	if e.listening {
		return nil
	}
	return e.startLocked(e.cfg)
}

// Stop gracefully shuts down the active reverse-proxy listener.
func (e *Engine) Stop() error {
	e.mu.Lock()
	srv := e.server
	e.server = nil
	e.listener = nil
	e.listening = false
	e.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// UpdateConfig validates and atomically transitions the WAF engine/listener.
func (e *Engine) UpdateConfig(next Config) (Status, error) {
	valid, err := next.Validate()
	if err != nil {
		return e.Status(), err
	}
	if err := e.Stop(); err != nil {
		return e.Status(), err
	}
	e.mu.Lock()
	e.cfg = valid
	e.lastErr = ""
	if valid.Enabled {
		if startErr := e.startLocked(valid); startErr != nil {
			e.lastErr = startErr.Error()
			e.mu.Unlock()
			return e.Status(), startErr
		}
	}
	e.mu.Unlock()
	if e.ledger != nil {
		_ = e.ledger.Append("waf.config", valid.ListenAddr, fmt.Sprintf("enabled=%t; mode=%s; upstream=%s", valid.Enabled, valid.Mode, valid.UpstreamURL))
	}
	return e.Status(), nil
}

func (e *Engine) startLocked(cfg Config) error {
	target, err := url.Parse(cfg.UpstreamURL)
	if err != nil {
		return err
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		writeWAFJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream unavailable"})
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("waf listen %s: %w", cfg.ListenAddr, err)
	}
	timeout := time.Duration(cfg.RequestTimeoutSeconds) * time.Second
	srv := &http.Server{
		Handler:           e.Handler(proxy),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    MaxHeaderBytes,
	}
	e.listener = ln
	e.server = srv
	e.listening = true
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			e.mu.Lock()
			e.lastErr = err.Error()
			e.listening = false
			e.mu.Unlock()
		}
	}()
	return nil
}

// Handler wraps an upstream http.Handler with rate-limiting and L7 inspection.
func (e *Engine) Handler(upstream http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		cfg := e.cfg
		e.mu.Unlock()

		remoteIP := peerIP(r.RemoteAddr)
		if !e.limiter.allow(remoteIP, cfg.ClientRatePerMinute, cfg.ClientRateBurst, time.Now().UTC()) {
			e.requests.Add(1)
			e.rateLimited.Add(1)
			dec := Decision{
				RequestID:    newRequestID(),
				TimestampUTC: time.Now().UTC(),
				Method:       r.Method,
				Path:         sanitizeLogPath(r.URL.Path),
				RemoteIP:     remoteIP,
				RateLimited:  true,
				Blocked:      cfg.Mode == ModeBlock,
				Action:       "RATE_LIMIT",
				Findings:     []Finding{},
			}
			e.recordDecision(dec)
			if cfg.Mode == ModeBlock {
				w.Header().Set("Retry-After", "60")
				w.Header().Set("Connection", "close")
				writeWAFJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded", "requestId": dec.RequestID})
				return
			}
		}

		// Bound request body before reading; restore it cleanly for allowed forwards.
		var body []byte
		if r.Body != nil {
			limited := io.LimitReader(r.Body, int64(cfg.MaxBodyBytes)+1)
			readBytes, err := io.ReadAll(limited)
			_ = r.Body.Close()
			if err != nil {
				writeWAFJSON(w, http.StatusBadRequest, map[string]any{"error": "request body unreadable"})
				return
			}
			if len(readBytes) > cfg.MaxBodyBytes {
				writeWAFJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request body exceeds limit"})
				return
			}
			body = readBytes
			r.Body = io.NopCloser(bytes.NewReader(body))
		}

		dec := e.InspectHTTPRequest(r, body)
		e.recordDecision(dec)
		if dec.Blocked {
			writeWAFJSON(w, http.StatusForbidden, map[string]any{
				"error":     "blocked by GeDefense WAF",
				"requestId": dec.RequestID,
				"score":     dec.Score,
			})
			return
		}
		upstream.ServeHTTP(w, r)
	})
}

// InspectInput evaluates a stateless dry-run request descriptor without forwarding.
func (e *Engine) InspectInput(in InspectInput) (Decision, error) {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	uri := strings.TrimSpace(in.URI)
	if uri == "" {
		uri = "/"
	}
	if len(uri) > MaxURIBytes {
		return Decision{}, errors.New("waf: uri exceeds budget")
	}
	e.mu.Lock()
	maxBody := e.cfg.MaxBodyBytes
	e.mu.Unlock()
	if len(in.Body) > maxBody {
		return Decision{}, errors.New("waf: body exceeds budget")
	}
	req, err := http.NewRequest(method, "http://127.0.0.1"+uri, strings.NewReader(in.Body))
	if err != nil {
		return Decision{}, errors.New("waf: invalid inspection uri")
	}
	req.RequestURI = uri
	if ip := strings.TrimSpace(in.RemoteIP); ip != "" {
		req.RemoteAddr = net.JoinHostPort(ip, "0")
	} else {
		req.RemoteAddr = "127.0.0.1:0"
	}
	for k, v := range in.Headers {
		if len(req.Header) >= MaxHeaderCount {
			break
		}
		req.Header.Add(k, v)
	}
	dec := e.InspectHTTPRequest(req, []byte(in.Body))
	e.recordDecision(dec)
	return dec, nil
}

// InspectHTTPRequest evaluates protocol anomalies, OWASP L7 rules, SSRF rules,
// and Killerdom signatures across bounded decoded layers of the request.
func (e *Engine) InspectHTTPRequest(r *http.Request, body []byte) Decision {
	now := time.Now().UTC()
	e.mu.Lock()
	cfg := e.cfg
	rules := e.rules
	e.mu.Unlock()
	e.requests.Add(1)

	findings := make([]Finding, 0, 8)
	// 1. HTTP protocol framing / smuggling checks.
	if r.Method == http.MethodTrace {
		findings = append(findings, makeFinding("WAF.HTTP.TRACE_METHOD", "protocol-anomaly", "medium", 55, 98, "method", r.Method, "HTTP TRACE request observed"))
	}
	if cls := r.Header.Values("Content-Length"); len(cls) > 1 {
		findings = append(findings, makeFinding("WAF.HTTP.DUPLICATE_CONTENT_LENGTH", "protocol-anomaly", "critical", 120, 99, "header.content-length", strings.Join(cls, ","), "Multiple Content-Length headers supplied"))
	}
	if len(r.Header.Values("Content-Length")) > 0 && (len(r.Header.Values("Transfer-Encoding")) > 0 || len(r.TransferEncoding) > 0) {
		findings = append(findings, makeFinding("WAF.HTTP.CL_TE_AMBIGUITY", "protocol-anomaly", "critical", 125, 99, "headers", "cl+te", "Content-Length and Transfer-Encoding ambiguity detected"))
	}
	for _, te := range r.Header.Values("Transfer-Encoding") {
		parts := strings.Split(strings.ToLower(te), ",")
		if len(parts) == 0 || strings.TrimSpace(parts[len(parts)-1]) != "chunked" {
			findings = append(findings, makeFinding("WAF.HTTP.INVALID_TRANSFER_ENCODING", "protocol-anomaly", "high", 90, 95, "header.transfer-encoding", te, "Invalid Transfer-Encoding framing detected"))
			break
		}
	}
	if rawCL := strings.TrimSpace(r.Header.Get("Content-Length")); rawCL != "" {
		if n, err := strconv.ParseInt(rawCL, 10, 64); err != nil || n < 0 {
			findings = append(findings, makeFinding("WAF.HTTP.INVALID_CONTENT_LENGTH", "protocol-anomaly", "critical", 120, 99, "header.content-length", rawCL, "Invalid Content-Length header detected"))
		}
	}
	if len(r.Header) > MaxHeaderCount {
		findings = append(findings, makeFinding("WAF.HTTP.HEADER_COUNT", "protocol-anomaly", "high", 90, 95, "headers", strconv.Itoa(len(r.Header)), "Header count exceeds budget"))
	}
	// Raw Java serialization magic before UTF-8 conversion.
	if len(body) >= 4 && bytes.Contains(body, []byte{0xac, 0xed, 0x00, 0x05}) {
		findings = append(findings, makeFinding("WAF.DESERIALIZE.JAVA", "deserialization", "high", 95, 96, "body.raw", "java-magic", "Raw Java serialized object magic detected"))
	}

	// 2. Build bounded, multi-layer decoded candidate list.
	candidates := make([]candidate, 0, 32)
	addWithLayers := func(loc, val string) {
		if val == "" || len(candidates) >= MaxDecodedLayers*2 {
			return
		}
		clipped := truncateUTF8(val, MaxDecodedValueBytes)
		candidates = append(candidates, candidate{location: loc, value: clipped, depth: 0})
		layers, truncated := expandDecodedLayers(clipped, MaxDecodeDepth, MaxDecodedValueBytes, MaxDecodedLayers)
		for _, l := range layers {
			if len(candidates) >= MaxDecodedLayers*2 {
				break
			}
			candidates = append(candidates, candidate{location: loc + l.label, value: l.value, depth: l.depth})
		}
		if truncated {
			findings = append(findings, makeFinding("WAF.ENCODING.BUDGET_EXCEEDED", "encoding", "high", 90, 92, loc, "decode-budget", "Recursive decode budget exhausted"))
		}
	}

	rawURI := r.RequestURI
	if rawURI == "" && r.URL != nil {
		rawURI = r.URL.RequestURI()
	}
	addWithLayers("uri.path", r.URL.EscapedPath())
	if r.URL.RawQuery != "" {
		addWithLayers("uri.query.raw", r.URL.RawQuery)
		for k, vals := range r.URL.Query() {
			addWithLayers("query.key", k)
			for _, v := range vals {
				addWithLayers("query."+k, v)
			}
		}
	}
	if rawURI != "" && rawURI != r.URL.EscapedPath() {
		addWithLayers("uri.raw", rawURI)
	}
	for _, hName := range []string{"User-Agent", "Referer", "X-Forwarded-Host", "X-Original-Uri"} {
		for _, v := range r.Header.Values(hName) {
			addWithLayers("header."+strings.ToLower(hName), v)
		}
	}
	if len(body) > 0 {
		addWithLayers("body", string(body))
	}

	// 3. Evaluate OWASP L7 + reused Killerdom signatures.
	seenRule := make(map[string]struct{}, len(rules))
	for _, f := range findings {
		seenRule[f.RuleID] = struct{}{}
	}
	for _, c := range candidates {
		for _, rule := range rules {
			if _, dup := seenRule[rule.id]; dup {
				continue
			}
			if rule.category == "sqli" && sqlProseGuard(c.value) {
				continue
			}
			if rule.re.MatchString(c.value) {
				seenRule[rule.id] = struct{}{}
				findings = append(findings, makeFinding(rule.id, rule.category, rule.severity, rule.score, rule.confidence, c.location, c.value, rule.summary))
			}
		}
	}

	// 4. SSRF & dangerous scheme detector.
	findings = append(findings, detectSSRF(candidates)...)

	// 5. Aggregate score across independent categories (matches Linux l7).
	score, conf, unique := aggregateFindings(findings)
	if len(unique) > 0 {
		e.findings.Add(uint64(len(unique)))
	}
	action := "ALLOW"
	blocked := false
	if score >= cfg.BlockScore {
		if cfg.Mode == ModeBlock {
			action = "BLOCK"
			blocked = true
			e.blocked.Add(1)
		} else {
			action = "DETECT"
		}
	} else if len(unique) > 0 {
		action = "DETECT"
	}
	return Decision{
		RequestID:    newRequestID(),
		TimestampUTC: now,
		Method:       r.Method,
		Path:         sanitizeLogPath(r.URL.Path),
		RemoteIP:     peerIP(r.RemoteAddr),
		Score:        score,
		Confidence:   conf,
		Blocked:      blocked,
		Action:       action,
		Findings:     unique,
	}
}

func aggregateFindings(findings []Finding) (int, int, []Finding) {
	if len(findings) == 0 {
		return 0, 0, []Finding{}
	}
	byRule := make(map[string]Finding, len(findings))
	for _, f := range findings {
		if ex, ok := byRule[f.RuleID]; !ok || f.Score > ex.Score {
			byRule[f.RuleID] = f
		}
	}
	unique := make([]Finding, 0, len(byRule))
	catMax := make(map[string]int)
	conf := 0
	for _, f := range byRule {
		unique = append(unique, f)
		if f.Score > catMax[f.Category] {
			catMax[f.Category] = f.Score
		}
		if f.Confidence > conf {
			conf = f.Confidence
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Score == unique[j].Score {
			return unique[i].RuleID < unique[j].RuleID
		}
		return unique[i].Score > unique[j].Score
	})
	scores := make([]int, 0, len(catMax))
	for _, v := range catMax {
		scores = append(scores, v)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(scores)))
	weights := []int{1, 2, 4, 8}
	total := 0
	for i, v := range scores {
		if i >= len(weights) {
			break
		}
		total += v / weights[i]
	}
	if total > 250 {
		total = 250
	}
	return total, conf, unique
}

const wafRateLimitLedgerCooldown = time.Second

func (e *Engine) recordDecision(dec Decision) {
	if len(dec.Findings) == 0 && !dec.RateLimited {
		return
	}
	appendLedger := e.ledger != nil
	e.mu.Lock()
	e.lastEventUTC = dec.TimestampUTC
	if len(e.events) >= MaxEventsRetained {
		copy(e.events, e.events[1:])
		e.events[len(e.events)-1] = dec
	} else {
		e.events = append(e.events, dec)
	}
	// Coalesce high-frequency rate-limit ledger writes per (peer IP, action) so
	// an HTTP flood cannot stall worker goroutines or flood the signed evidence
	// ledger while still preserving exact counters, HTTP 429 responses, and the
	// ring buffer of recent decisions.
	if appendLedger && dec.RateLimited {
		if e.lastLedger == nil {
			e.lastLedger = make(map[string]time.Time, 64)
		}
		key := dec.RemoteIP + "|" + dec.Action
		if last, ok := e.lastLedger[key]; ok && dec.TimestampUTC.Sub(last) < wafRateLimitLedgerCooldown {
			appendLedger = false
		} else {
			if len(e.lastLedger) >= MaxTrackedClients {
				clear(e.lastLedger)
			}
			e.lastLedger[key] = dec.TimestampUTC
		}
	}
	e.mu.Unlock()
	if appendLedger {
		topRule := dec.Action
		if len(dec.Findings) > 0 {
			topRule = dec.Findings[0].RuleID
		}
		_ = e.ledger.Append("waf."+strings.ToLower(dec.Action), fmt.Sprintf("ip=%s; path=%s; score=%d", dec.RemoteIP, dec.Path, dec.Score), topRule)
	}
}

func peerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func sanitizeLogPath(path string) string {
	if len(path) > 256 {
		return path[:256]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, path)
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeWAFJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
