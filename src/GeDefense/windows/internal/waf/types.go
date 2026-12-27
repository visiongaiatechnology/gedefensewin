// STATUS: DIAMANT VGT SUPREME
// Package waf provides a zero-dependency local-first HTTP/L7 Web Application
// Firewall reverse proxy for Windows applications (IIS / local HTTP apps).
// It reuses GeDefense's mhx Killerdom signatures alongside core OWASP L7 rules,
// bounded recursive decoding, English prose false-positive guards, and sharded
// per-peer rate limiting. It defaults to enabled=false (opt-in only).
package waf

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	ModeBlock  = "block"
	ModeDetect = "detect"

	DefaultListenAddr          = "127.0.0.1:18080"
	DefaultUpstreamURL         = "http://127.0.0.1:8080"
	DefaultMaxBodyBytes        = 1 << 20
	HardMaxBodyBytes           = 10 << 20
	DefaultBlockScore          = 85
	DefaultClientRatePerMinute = 240
	DefaultClientRateBurst     = 60
	DefaultTimeoutSeconds      = 15
	MaxEventsRetained          = 500
	MaxHeaderCount             = 100
	MaxHeaderBytes             = 64 << 10
	MaxURIBytes                = 8 << 10
	MaxDecodeDepth             = 4
	MaxDecodedValueBytes       = 32 << 10
	MaxDecodedLayers           = 64
	MaxTrackedClients          = 4096
)

var (
	ErrInvalidConfig    = errors.New("waf: invalid configuration")
	ErrUpstreamRejected = errors.New("waf: upstream host not in allowlist")
)

// Config defines the validated WAF reverse-proxy configuration.
type Config struct {
	Enabled               bool     `json:"enabled"`
	ListenAddr            string   `json:"listenAddr"`
	UpstreamURL           string   `json:"upstreamUrl"`
	AllowedUpstreamHosts  []string `json:"allowedUpstreamHosts,omitempty"`
	Mode                  string   `json:"mode"`
	MaxBodyBytes          int      `json:"maxBodyBytes"`
	BlockScore            int      `json:"blockScore"`
	ClientRatePerMinute   int      `json:"clientRatePerMinute"`
	ClientRateBurst       int      `json:"clientRateBurst"`
	RequestTimeoutSeconds int      `json:"requestTimeoutSeconds"`
}

// DefaultConfig returns a safe, opt-in (enabled=false) default configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:               false,
		ListenAddr:            DefaultListenAddr,
		UpstreamURL:           DefaultUpstreamURL,
		Mode:                  ModeBlock,
		MaxBodyBytes:          DefaultMaxBodyBytes,
		BlockScore:            DefaultBlockScore,
		ClientRatePerMinute:   DefaultClientRatePerMinute,
		ClientRateBurst:       DefaultClientRateBurst,
		RequestTimeoutSeconds: DefaultTimeoutSeconds,
	}
}

// Validate enforces fail-closed bounds and anti-SSRF / anti-open-proxy rules.
func (c Config) Validate() (Config, error) {
	out := c
	if strings.TrimSpace(out.ListenAddr) == "" {
		out.ListenAddr = DefaultListenAddr
	}
	if _, port, err := net.SplitHostPort(out.ListenAddr); err != nil || port == "" {
		return Config{}, fmt.Errorf("%w: listenAddr must be host:port", ErrInvalidConfig)
	}
	if strings.TrimSpace(out.UpstreamURL) == "" {
		out.UpstreamURL = DefaultUpstreamURL
	}
	parsed, err := url.Parse(out.UpstreamURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return Config{}, fmt.Errorf("%w: upstreamUrl must be absolute http(s) URL", ErrInvalidConfig)
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return Config{}, fmt.Errorf("%w: upstreamUrl must not carry credentials or fragment", ErrInvalidConfig)
	}
	upHost := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !isAllowedUpstreamHost(upHost, out.AllowedUpstreamHosts) {
		return Config{}, ErrUpstreamRejected
	}
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if out.Mode == "" {
		out.Mode = ModeBlock
	}
	if out.Mode != ModeBlock && out.Mode != ModeDetect {
		return Config{}, fmt.Errorf("%w: mode must be block or detect", ErrInvalidConfig)
	}
	if out.MaxBodyBytes <= 0 {
		out.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if out.MaxBodyBytes > HardMaxBodyBytes {
		return Config{}, fmt.Errorf("%w: maxBodyBytes exceeds %d", ErrInvalidConfig, HardMaxBodyBytes)
	}
	if out.BlockScore <= 0 {
		out.BlockScore = DefaultBlockScore
	}
	if out.BlockScore > 250 {
		return Config{}, fmt.Errorf("%w: blockScore exceeds 250", ErrInvalidConfig)
	}
	if out.ClientRatePerMinute <= 0 {
		out.ClientRatePerMinute = DefaultClientRatePerMinute
	}
	if out.ClientRatePerMinute > 60000 {
		return Config{}, fmt.Errorf("%w: clientRatePerMinute out of bounds", ErrInvalidConfig)
	}
	if out.ClientRateBurst <= 0 {
		out.ClientRateBurst = DefaultClientRateBurst
	}
	if out.ClientRateBurst > 10000 {
		return Config{}, fmt.Errorf("%w: clientRateBurst out of bounds", ErrInvalidConfig)
	}
	if out.RequestTimeoutSeconds <= 0 {
		out.RequestTimeoutSeconds = DefaultTimeoutSeconds
	}
	if out.RequestTimeoutSeconds > 120 {
		return Config{}, fmt.Errorf("%w: requestTimeoutSeconds out of bounds", ErrInvalidConfig)
	}
	return out, nil
}

func isAllowedUpstreamHost(host string, allowlist []string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, allowed := range allowlist {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(allowed), "."))
		if norm != "" && norm == host {
			return true
		}
	}
	return false
}

// Finding describes one matched rule without reflecting raw secrets/payloads.
type Finding struct {
	RuleID         string `json:"ruleId"`
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	Score          int    `json:"score"`
	Confidence     int    `json:"confidence"`
	Location       string `json:"location"`
	EvidenceSHA256 string `json:"evidenceSha256"`
	Summary        string `json:"summary"`
}

// Decision is the complete, auditable outcome for one HTTP request.
type Decision struct {
	RequestID    string    `json:"requestId"`
	TimestampUTC time.Time `json:"timestampUtc"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	RemoteIP     string    `json:"remoteIp"`
	Score        int       `json:"score"`
	Confidence   int       `json:"confidence"`
	Blocked      bool      `json:"blocked"`
	RateLimited  bool      `json:"rateLimited,omitempty"`
	Action       string    `json:"action"` // ALLOW, DETECT, BLOCK, RATE_LIMIT
	Findings     []Finding `json:"findings"`
}

// Status exposes live WAF health and counters for the control-plane API.
type Status struct {
	Enabled               bool      `json:"enabled"`
	Listening             bool      `json:"listening"`
	ListenAddr            string    `json:"listenAddr"`
	UpstreamURL           string    `json:"upstreamUrl"`
	AllowedUpstreamHosts  []string  `json:"allowedUpstreamHosts,omitempty"`
	Mode                  string    `json:"mode"`
	BlockScore            int       `json:"blockScore"`
	MaxBodyBytes          int       `json:"maxBodyBytes"`
	ClientRatePerMinute   int       `json:"clientRatePerMinute"`
	ClientRateBurst       int       `json:"clientRateBurst"`
	RequestTimeoutSeconds int       `json:"requestTimeoutSeconds"`
	RequestsTotal         uint64    `json:"requestsTotal"`
	BlockedTotal          uint64    `json:"blockedTotal"`
	RateLimitedTotal      uint64    `json:"rateLimitedTotal"`
	FindingsTotal         uint64    `json:"findingsTotal"`
	RuleCount             int       `json:"ruleCount"`
	KillerdomRuleCount    int       `json:"killerdomRuleCount"`
	LastEventUTC          time.Time `json:"lastEventUtc,omitempty"`
	Error                 string    `json:"error,omitempty"`
}

// InspectInput is the stateless dry-run inspection contract.
type InspectInput struct {
	Method   string            `json:"method"`
	URI      string            `json:"uri"`
	RemoteIP string            `json:"remoteIp"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
}

type candidate struct {
	location string
	value    string
	depth    int
}
