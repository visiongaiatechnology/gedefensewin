// STATUS: DIAMANT VGT SUPREME
// Package evaluator contains the bounded, deterministic detection layers that
// the AMSI broker injects. It deliberately duplicates only small, content-shaped
// heuristics; heavy analysis stays in the Go service and never in the DLL.
package evaluator

import (
	"context"
	"errors"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
)

const (
	// maxEvalBytes bounds the evaluated snippet. The broker already enforces
	// the same limit; the evaluator re-checks it because it is injectable.
	maxEvalBytes = 64 << 10
	// maxSignalCount bounds decision metadata that can reach the ledger.
	maxSignalCount = 16
	// maxCategoryCount bounds independent corroboration families.
	maxCategoryCount = 8
)

// ContentEvaluator is the AMSI-specific heuristic layer. It normalises common
// script obfuscation (backticks, carets, string concatenation, case folding),
// matches curated behaviour tokens and blocks only on a critical technique or
// on >= 2 independent corroborating categories. It never performs I/O.
type ContentEvaluator struct{}

// NewContentEvaluator returns the stateless heuristic evaluator.
func NewContentEvaluator() *ContentEvaluator {
	return &ContentEvaluator{}
}

type tokenPattern struct {
	token    string
	signal   string
	category string
	critical bool
}

// tokenPatterns is a curated allowlist of technique tokens, not a general
// suspicious-word list. Every entry is a behaviour primitive that has a clear
// script-level meaning; the surrounding corroboration rule prevents a single
// ambiguous token from producing a block.
var tokenPatterns = []tokenPattern{
	// Decode / in-memory payload construction.
	{"frombase64string", "decode.frombase64", "decode", false},
	{"base64string", "decode.base64", "decode", false},
	{"gzipstream", "decode.gzip", "decode", false},
	{"deflatestream", "decode.deflate", "decode", false},
	{"memorystream", "decode.memorystream", "decode", false},
	{" -encodedcommand", "decode.encoded-command", "decode", true},
	{" -enc ", "decode.encoded-command", "decode", false},

	// Dynamic execution.
	{"invoke-expression", "execute.invoke-expression", "execute", false},
	{" iex ", "execute.iex", "execute", false},
	{"invoke-command", "execute.invoke-command", "execute", false},
	{"createobject", "execute.createobject", "execute", false},
	{"wscript.shell", "execute.wscript-shell", "execute", false},
	{"shell.application", "execute.shell-application", "execute", false},
	{"add-type", "execute.add-type", "execute", false},
	{"reflection.assembly", "execute.reflection-assembly", "execute", false},
	{"dllimport", "execute.pinvoke", "execute", false},
	{"mshta", "execute.mshta", "execute", false},
	{"regsvr32", "execute.regsvr32", "execute", false},
	{"rundll32", "execute.rundll32", "execute", false},

	// Download / staging.
	{"downloadstring", "download.downloadstring", "download", false},
	{"downloadfile", "download.downloadfile", "download", false},
	{"downloaddata", "download.downloaddata", "download", false},
	{"net.webclient", "download.webclient", "download", false},
	{"invoke-webrequest", "download.webrequest", "download", false},
	{" iwr ", "download.webrequest", "download", false},
	{"start-bitstransfer", "download.bits", "download", false},
	{"bitsadmin", "download.bitsadmin", "download", false},
	{"certutil -urlcache", "download.certutil", "download", false},

	// Process/memory injection primitives are critical on their own.
	{"virtualalloc", "memory.virtualalloc", "memory", true},
	{"virtualprotect", "memory.virtualprotect", "memory", true},
	{"writeprocessmemory", "memory.writeprocessmemory", "memory", true},
	{"createremotethread", "memory.createremotethread", "memory", true},
	{"queueuserapc", "memory.queueuserapc", "memory", true},
	{"setthreadcontext", "memory.setthreadcontext", "memory", true},
	{"mapviewofsection", "memory.mapviewofsection", "memory", true},
	{"rtlmovememory", "memory.rtlmovememory", "memory", true},
	{"shellcode", "memory.shellcode", "memory", true},
	{"meterpreter", "memory.meterpreter", "memory", true},

	// Credential access.
	{"mimikatz", "credential.mimikatz", "credential", true},
	{"sekurlsa", "credential.sekurlsa", "credential", true},
	{"minidump", "credential.minidump", "credential", true},
	{"comsvcs.dll", "credential.comsvcs", "credential", true},
	{"lsass", "credential.lsass", "credential", true},

	// AMSI / defence tampering.
	{"amsiutils", "amsi.amsiutils", "amsi_tamper", true},
	{"amsiscanbuffer", "amsi.amsiscanbuffer", "amsi_tamper", true},
	{"amsiinitfailed", "amsi.amsiinitfailed", "amsi_tamper", true},
	{"amsi.dll", "amsi.module-reference", "amsi_tamper", false},

	// Persistence.
	{"schtasks", "persistence.schtasks", "persistence", false},
	{"reg add", "persistence.reg-add", "persistence", false},
	{"new-service", "persistence.new-service", "persistence", false},
	{"currentversion\\run", "persistence.run-key", "persistence", false},
	{"sc create", "persistence.service-create", "persistence", false},
	{"win32_process", "persistence.wmi-process", "persistence", false},
	{"scheduledtask", "persistence.scheduled-task", "persistence", false},

	// Defence evasion / policy tampering.
	{"set-mppreference", "evasion.mppreference", "evasion", false},
	{"add-mppreference", "evasion.mppreference", "evasion", false},
	{"exclusionpath", "evasion.exclusion", "evasion", false},
	{"disableantispyware", "evasion.defender-disable", "evasion", false},
	{"executionpolicy bypass", "evasion.execution-policy", "evasion", false},
	{" -windowstyle hidden", "evasion.hidden-window", "evasion", false},
	{" -w hidden", "evasion.hidden-window", "evasion", false},
	{"invoke-obfuscation", "evasion.obfuscation", "evasion", false},
	{"out-encryptedscript", "evasion.encrypted-script", "evasion", false},
}

// asciiCriticalTokens is the binary fallback list for content that is not valid
// UTF-8 (for example a .NET assembly or a serialized payload). Two independent
// critical tokens are required because a single byte match in an arbitrary
// binary image is not evidence.
var asciiCriticalTokens = []string{
	"amsiscanbuffer",
	"amsiinitfailed",
	"writeprocessmemory",
	"createremotethread",
	"virtualallocex",
	"queueuserapc",
	"setthreadcontext",
	"mimikatz",
	"sekurlsa",
	"minidumpwritedump",
	"meterpreter",
	"cobaltstrike",
}

var tokenSeparators = strings.NewReplacer(
	"\"", " ", "'", " ",
	"(", " ", ")", " ", "{", " ", "}", " ", "[", " ", "]", " ",
	";", " ", "|", " ", "&", " ", ",", " ", "+", " ", "=", " ",
	":", " ", "<", " ", ">", " ", "!", " ", "?", " ", "@", " ",
	"#", " ", "$", " ", "%", " ", "*", " ", "~", " ",
	"\x00", " ", "\r", " ", "\n", " ", "\t", " ",
)

// Evaluate implements amsi.Evaluator.
func (evaluator *ContentEvaluator) Evaluate(ctx context.Context, request amsi.Request) (amsi.Decision, error) {
	if evaluator == nil {
		return amsi.Decision{}, errors.New("evaluator: nil content evaluator")
	}
	if ctx == nil {
		return amsi.Decision{}, errors.New("evaluator: nil context")
	}
	if err := ctx.Err(); err != nil {
		return amsi.Decision{}, err
	}
	content := request.Content
	if len(content) > maxEvalBytes {
		content = content[:maxEvalBytes]
	}
	if len(content) == 0 {
		return amsi.Decision{Reason: "empty content"}, nil
	}
	rawText := string(content)
	if decoded, ok := decodeUTF16LE(content); ok {
		rawText = decoded
	}
	if isBenignPowerShellModuleManifest(request.ContentName, rawText) {
		return amsi.Decision{Reason: "benign powershell module manifest"}, nil
	}
	normalized, textual := normalizeText(content)
	if !textual {
		return evaluateBinary(content), nil
	}
	return evaluateNormalized(normalized), nil
}

func evaluateNormalized(normalized string) amsi.Decision {
	if normalized == "" {
		return amsi.Decision{Reason: "no script text"}
	}
	matchedSignals := make([]string, 0, maxSignalCount)
	criticalSignals := make([]string, 0, maxSignalCount)
	categorySet := make(map[string]struct{}, maxCategoryCount)
	for _, pattern := range tokenPatterns {
		if !strings.Contains(normalized, pattern.token) {
			continue
		}
		if len(matchedSignals) < maxSignalCount {
			matchedSignals = append(matchedSignals, pattern.signal)
		}
		if pattern.critical && len(criticalSignals) < maxSignalCount {
			criticalSignals = append(criticalSignals, pattern.signal)
		}
		if len(categorySet) < maxCategoryCount {
			categorySet[pattern.category] = struct{}{}
		}
	}
	if len(matchedSignals) == 0 {
		return amsi.Decision{Reason: "no behaviour token"}
	}
	categories := sortedKeys(categorySet)
	block := len(criticalSignals) > 0 || countIndependentCategories(categories) >= 2
	if !block {
		return amsi.Decision{
			Reason:     "single-family signal",
			Signals:    matchedSignals,
			Categories: categories,
		}
	}
	reason := buildReason(categories)
	return amsi.Decision{
		Block:           true,
		Reason:          reason,
		Signals:         matchedSignals,
		Categories:      categories,
		ConfidenceBasis: confidenceFor(criticalSignals, categories),
	}
}

func evaluateBinary(content []byte) amsi.Decision {
	lowered := make([]byte, len(content))
	for index, value := range content {
		if value >= 'A' && value <= 'Z' {
			lowered[index] = value + ('a' - 'A')
			continue
		}
		lowered[index] = value
	}
	matched := make([]string, 0, maxSignalCount)
	seen := make(map[string]struct{}, len(asciiCriticalTokens))
	for _, token := range asciiCriticalTokens {
		if _, exists := seen[token]; exists {
			continue
		}
		if !containsBytes(lowered, token) {
			continue
		}
		seen[token] = struct{}{}
		if len(matched) < maxSignalCount {
			matched = append(matched, "binary."+token)
		}
	}
	if len(matched) < 2 {
		return amsi.Decision{Reason: "binary content without corroboration"}
	}
	return amsi.Decision{
		Block:           true,
		Reason:          "heuristic:binary+critical-tokens",
		Signals:         matched,
		Categories:      []string{"binary"},
		ConfidenceBasis: 8000,
	}
}

func containsBytes(haystack []byte, needle string) bool {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return false
	}
	first := needle[0]
	last := len(haystack) - len(needle)
	for index := 0; index <= last; index++ {
		if haystack[index] != first {
			continue
		}
		matched := true
		for offset := 1; offset < len(needle); offset++ {
			if haystack[index+offset] != needle[offset] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func countIndependentCategories(categories []string) int {
	count := 0
	for _, category := range categories {
		switch category {
		case "decode", "download", "execute", "memory", "credential", "amsi_tamper", "persistence", "evasion":
			count++
		}
	}
	return count
}

func buildReason(categories []string) string {
	if len(categories) == 0 {
		return "heuristic:detected"
	}
	reason := "heuristic:" + strings.Join(categories, "+")
	if len(reason) > 120 {
		reason = reason[:120]
	}
	return reason
}

func confidenceFor(criticalSignals, categories []string) int {
	if len(criticalSignals) > 0 {
		confidence := 8500 + 200*len(criticalSignals)
		if confidence > 9900 {
			confidence = 9900
		}
		return confidence
	}
	confidence := 7000 + 600*(len(categories)-2)
	if confidence > 9400 {
		confidence = 9400
	}
	return confidence
}

func sortedKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// isBenignPowerShellModuleManifest recognizes pure PowerShell module metadata
// files (e.g. Microsoft.PowerShell.Utility.psd1) that merely list cmdlet names
// such as "Add-Type", "Invoke-Expression" and "Invoke-WebRequest" inside
// CmdletsToExport. Every executable construct is strictly forbidden so an
// attacker cannot spoof a malicious script as a manifest.
func isBenignPowerShellModuleManifest(contentName, rawText string) bool {
	if !utf8.ValidString(rawText) {
		return false
	}
	cn := strings.ToLower(strings.TrimSpace(contentName))
	if cn != "" && !strings.HasSuffix(cn, ".psd1") {
		return false
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(rawText, "\ufeff"))
	if !strings.HasPrefix(trimmed, "@{") || !strings.HasSuffix(trimmed, "}") {
		return false
	}
	lower := strings.ToLower(trimmed)
	if !strings.Contains(lower, "moduleversion") || !strings.Contains(lower, "guid") ||
		(!strings.Contains(lower, "cmdletstoexport") && !strings.Contains(lower, "functionstoexport")) {
		return false
	}
	if strings.Count(trimmed, "{") != 1 || strings.Count(trimmed, "}") != 1 {
		return false
	}
	if strings.ContainsAny(trimmed, ";|$`^") {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if lower[i] == '(' && (i == 0 || lower[i-1] != '@') {
			return false
		}
	}
	for _, forbidden := range []string{
		"downloadstring", "downloadfile", "downloaddata", "frombase64string",
		"net.webclient", "amsiutils", "amsiscanbuffer", "amsiinitfailed",
		"writeprocessmemory", "createremotethread", "virtualalloc", "virtualprotect",
		"mimikatz", "sekurlsa", "minidump", "-encodedcommand", " -enc ", "http://",
		"iex ", " iex", "wscript.shell", "createobject", "reg add", "schtasks",
	} {
		if strings.Contains(lower, forbidden) {
			return false
		}
	}
	// Every occurrence of invoke-expression must be strictly quoted as a data literal.
	const tok = "invoke-expression"
	for pos := 0; ; {
		idx := strings.Index(lower[pos:], tok)
		if idx < 0 {
			break
		}
		abs := pos + idx
		end := abs + len(tok)
		if abs == 0 || end >= len(lower) {
			return false
		}
		left, right := lower[abs-1], lower[end]
		if !((left == '"' && right == '"') || (left == '\'' && right == '\'')) {
			return false
		}
		pos = end
	}
	return true
}

// normalizeText returns the canonical space-delimited token form. The second
// return value is false for content that is not valid UTF-8 text; such content
// is evaluated by the binary fallback instead.
func normalizeText(content []byte) (string, bool) {
	text := content
	if decoded, ok := decodeUTF16LE(content); ok {
		text = []byte(decoded)
	}
	if !utf8.Valid(text) {
		return "", false
	}
	normalized := strings.ToLower(string(text))
	normalized = strings.NewReplacer("`", "", "^", "").Replace(normalized)
	normalized = joinQuotedLiterals(normalized)
	normalized = tokenSeparators.Replace(normalized)
	normalized = strings.Join(strings.Fields(normalized), " ")
	if normalized == "" {
		return "", true
	}
	return " " + normalized + " ", true
}

// decodeUTF16LE detects and decodes the common amsi.dll UTF-16LE payload shape.
// The detection ratio and the output length are hard-bounded.
func decodeUTF16LE(content []byte) (string, bool) {
	if len(content) < 8 || len(content)%2 != 0 {
		return "", false
	}
	nulls := 0
	for index := 1; index < len(content); index += 2 {
		if content[index] == 0 {
			nulls++
		}
	}
	if nulls*100/(len(content)/2) < 60 {
		return "", false
	}
	units := make([]uint16, len(content)/2)
	for index := range units {
		units[index] = uint16(content[index*2]) | uint16(content[index*2+1])<<8
	}
	return string(utf16.Decode(units)), true
}

// joinQuotedLiterals removes string-literal quotes and concatenates quoted
// segments joined by '+', so "Invoke-"+"Expression" reads as one token. The
// implementation is single-pass and bounded; malformed input leaves the stray
// delimiter for the separator pass.
func joinQuotedLiterals(text string) string {
	var builder strings.Builder
	builder.Grow(len(text))
	for index := 0; index < len(text); {
		if text[index] != '\'' && text[index] != '"' {
			builder.WriteByte(text[index])
			index++
			continue
		}
		content, next, ok := readQuotedLiteral(text, index)
		if !ok {
			index++
			continue
		}
		builder.WriteString(content)
		index = next
		for {
			probe := index
			for probe < len(text) && (text[probe] == ' ' || text[probe] == '\t') {
				probe++
			}
			if probe >= len(text) || text[probe] != '+' {
				break
			}
			probe++
			for probe < len(text) && (text[probe] == ' ' || text[probe] == '\t') {
				probe++
			}
			if probe >= len(text) || (text[probe] != '\'' && text[probe] != '"') {
				break
			}
			content, next, ok = readQuotedLiteral(text, probe)
			if !ok {
				break
			}
			builder.WriteString(content)
			index = next
		}
	}
	return builder.String()
}

func readQuotedLiteral(text string, start int) (string, int, bool) {
	quote := text[start]
	var builder strings.Builder
	for index := start + 1; index < len(text); index++ {
		if text[index] != quote {
			builder.WriteByte(text[index])
			continue
		}
		if index+1 < len(text) && text[index+1] == quote {
			builder.WriteByte(quote)
			index++
			continue
		}
		return builder.String(), index + 1, true
	}
	return "", 0, false
}
