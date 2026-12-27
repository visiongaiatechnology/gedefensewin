// STATUS: DIAMANT VGT SUPREME
package waf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx"
)

type patternRule struct {
	id         string
	category   string
	summary    string
	severity   string
	score      int
	confidence int
	killerdom  bool
	re         *regexp.Regexp
}

type ruleDef struct {
	id, category, summary, severity, pattern string
	score, confidence                        int
}

// builtinRuleDefs mirrors GeDefense Linux control/internal/l7's core OWASP L7
// rule set. Patterns are compiled once via Go's linear-time RE2 engine.
var builtinRuleDefs = []ruleDef{
	{"WAF.SQLI.UNION_SELECT", "sqli", "SQL UNION-based injection syntax detected", "high", `(?i)(?:\bunion\s+(?:all\s+)?select\b|\bselect\b.{0,160}\bfrom\b.{0,160}(?:--|#|/\*))`, 90, 92},
	{"WAF.SQLI.BOOLEAN_TAUTOLOGY", "sqli", "SQL boolean-tautology injection syntax detected", "high", `(?i)(?:['\"]\s*(?:or|and)\s+(?:['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?|\d+\s*=\s*\d+)|\b(?:or|and)\s+1\s*=\s*1\b|\b\d+\s+(?:or|and)\s+\d+\s*=\s*\d+\b)`, 85, 84},
	{"WAF.SQLI.TIME_DELAY", "sqli", "SQL time-delay primitive detected", "high", `(?i)\b(?:sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay\b)`, 95, 94},
	{"WAF.SQLI.STACKED_QUERY", "sqli", "Stacked SQL statement syntax detected", "high", `(?i);\s*(?:select|insert|update|delete|drop|alter|create|exec(?:ute)?)\b`, 95, 92},
	{"WAF.SQLI.SUBQUERY_PROBE", "sqli", "Parenthesised SQL sub-select detected", "high", `(?i)\(\s*select\b(?:\s*\(|\s+[^()]{0,160}\bfrom\b)`, 95, 92},
	{"WAF.SQLI.SCHEMA_PROBE", "sqli", "SQL schema or file-access function probe detected", "high", `(?i)\b(?:information_schema\s*\.\s*(?:tables|columns|schemata|routines)|group_concat\s*\(|pg_catalog\s*\.|extractvalue\s*\(|updatexml\s*\(|load_file\s*\(|into\s+(?:out|dump)file\b|\bxp_cmdshell\b)`, 95, 92},
	{"WAF.SQLI.COMMENT_OBFUSCATION", "sqli-evasion", "SQL comment token-splitting evasion detected", "medium", `\w\s*/\*|\*/\s*\w`, 60, 80},
	{"WAF.ENCODING.OVERLONG_UTF8", "encoding", "Overlong UTF-8 path/scheme evasion detected", "high", `(?i)(?:%c0%ae|%c0%af|%c1%9c|\xc0\xae|\xc0\xaf|\xc1\x9c)`, 95, 96},
	{"WAF.XSS.SCRIPT_TAG", "xss", "Executable script element detected", "high", `(?i)<\s*script\b`, 95, 97},
	{"WAF.XSS.EVENT_HANDLER", "xss", "Inline browser event handler detected", "high", `(?i)(?:<\s*[a-z][^>]{0,512}\bon[a-z]{3,24}\s*=|(?:^|[\s;"'])["']?\s*on[a-z]{3,24}\s*=\s*(?:["']?\s*(?:alert|confirm|prompt|eval|fetch|document\.|window\.|location|javascript:)))`, 95, 94},
	{"WAF.XSS.ACTIVE_URI", "xss", "Active browser URI scheme detected", "high", `(?i)(?:(?:href|src|action|formaction|data|content|xlink:href)\s*=\s*["']?\s*(?:javascript|vbscript)\s*:|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|fetch|document\.|window\.|location\s*=))`, 95, 95},
	{"WAF.XSS.PROTO_POLLUTION", "xss", "Prototype-pollution gadget detected", "high", `(?i)(?:__proto__\s*[\[.]|constructor\s*\.\s*prototype|(?:^|[?&{,])\s*__proto__\s*[:=])`, 95, 92},
	{"WAF.XSS.IFRAME_SRCDOC", "xss", "Executable iframe srcdoc payload detected", "high", `(?is)<\s*iframe\b[^>]{0,512}\bsrcdoc\s*=`, 95, 95},
	{"WAF.CMD.SHELL_CHAIN", "command-injection", "Shell command chaining syntax detected", "high", `(?i)(?:;|&&|\|\||\|)\s*(?:(?:/bin/)?(?:ba|da|z|k)?sh\b|(?:curl|wget|nc|ncat|socat|python\d*|perl|php|ruby|whoami|id|uname)\b|(?:/usr)?(?:/bin/)?(?:cat|ls|env|rm|chmod|chown|echo|ping|nslookup)\b\s+(?:[/'"$\\-]|\.\.?/|\$\())`, 95, 92},
	{"WAF.CMD.SUBSTITUTION", "command-injection", "Shell command substitution syntax detected", "high", `(?i)(?:\$\([^\r\n]{1,512}\)|` + "`" + `[^\r\n]{1,512}` + "`" + `)`, 90, 90},
	{"WAF.CMD.SHELLSHOCK", "command-injection", "Shellshock function definition detected", "high", `(?i)\(\s*\)\s*\{\s*:\s*;\s*\}\s*;`, 95, 97},
	{"WAF.CMD.WINDOWS_CHAIN", "command-injection", "Windows command-execution chain detected", "high", `(?i)(?:;|&&|\|\||\|)\s*(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s*/c|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|schtasks(?:\.exe)?)\b`, 95, 92},
	{"WAF.PATH.TRAVERSAL", "path-traversal", "Filesystem traversal sequence detected", "high", `(?i)(?:^|[\\/])\.\.(?:[\\/]|$)|(?:/etc/(?:passwd|shadow|hosts)|\\windows\\(?:win\.ini|system\.ini|repair\\sam)|boot\.ini)`, 95, 94},
	{"WAF.PATH.UNC", "path-traversal", "Windows UNC administrative share path detected", "high", `(?i)\\\\[a-z0-9.\[\]:_-]{1,253}\\[a-z]\$(?:\\|$)`, 95, 94},
	{"WAF.FILE.STREAM_WRAPPER", "file-inclusion", "Server-side stream wrapper detected", "high", `(?i)\b(?:php|phar|zip|expect|data)://`, 90, 91},
	{"WAF.SSTI.GADGET", "ssti", "Server-side template injection gadget detected", "high", `(?i)(?:\{\{\s*\d{1,8}\s*[*/+]\s*\d{1,8}\s*\}\}|#\{\s*\d{1,8}\s*[*/+]\s*\d{1,8}\s*\}|\b__class__\b|\bT\s*\(\s*["'](?:java|freemarker))`, 95, 94},
	{"WAF.XXE.DECLARATION", "xxe", "XML external-entity declaration detected", "critical", `(?i)<!\s*(?:DOCTYPE|ENTITY)\b`, 105, 96},
	{"WAF.XXE.EXTERNAL_SYSTEM", "xxe", "XML SYSTEM/PUBLIC external entity detected", "critical", `(?i)\b(?:SYSTEM|PUBLIC)\s+["'][^"']{1,1000}["']`, 105, 94},
	{"WAF.XXE.XINCLUDE", "xxe", "XInclude external include directive detected", "high", `(?i)<(?:xs|xi):include\b`, 95, 94},
	{"WAF.DESERIALIZE.PHP", "deserialization", "PHP serialized object payload detected", "high", `(?s)(?:^|[^A-Za-z0-9])(?:O|C):[0-9]{1,8}:"[^"]{1,512}"`, 95, 95},
	{"WAF.DESERIALIZE.JAVA", "deserialization", "Java serialized object marker detected", "high", `(?:rO0AB|\xac\xed\x00\x05)`, 95, 95},
	{"WAF.CRLF.HEADER_SPLIT", "header-injection", "CRLF response-header injection detected", "high", `(?i)\r?\n(?:set-cookie|location|content-length|transfer-encoding|x-[a-z0-9-]{1,64})\s*:`, 90, 92},
	{"WAF.CODE.PHP_TAG", "code-injection", "PHP execution tag detected", "high", `(?i)<\?(?:php|=)`, 95, 94},
	{"WAF.NOSQL.OPERATOR", "nosql", "NoSQL operator injection detected", "high", `(?i)(?:\$(?:where|ne|gt|gte|lt|lte|in|nin|or|and|not|nor|regex|expr|function)\b["']?\s*[:=]|["']\$(?:where|ne|gt|gte|lt|lte|in|nin|or|and|not|nor|regex|expr|function)\b["'])`, 95, 94},
	{"WAF.SSI.DIRECTIVE", "ssi", "Server-side include directive detected", "critical", `(?i)<!--\s*#\s*(?:exec|include|config|echo|printenv)\b`, 95, 98},
	{"WAF.SCANNER.PROBE", "scanner", "Secret/configuration file probe detected", "high", `(?i)(?:^|[/?&=])(?:\.env(?:\.[A-Za-z0-9_.-]{1,32})?|\.git/(?:HEAD|config)|\.aws/credentials|\.docker/config\.json|wp-config\.php(?:\.(?:bak|old|save|swp|txt|dist))?|web\.config(?:\.(?:bak|old|save|txt))?|\.htpasswd)(?:$|[/?&#;])`, 95, 94},
	{"WAF.SCANNER.SQLMAP_UA", "scanner", "Explicit SQLMap scanner UA detected", "high", `(?i)\bsqlmap/\d+(?:\.\d+)+`, 95, 98},
	{"WAF.SCANNER.OOB_UA", "scanner", "Out-of-band callback domain in request detected", "high", `(?i)\.(?:burpcollaborator\.net|interact\.sh|oast\.(?:pro|online|fun|me|live)|dnslog\.cn)(?:[/:]|$)`, 95, 94},
	{"WAF.SCANNER.USER_AGENT", "scanner", "Known vulnerability scanner user agent detected", "medium", `(?i)\b(?:sqlmap|nikto|nuclei|wpscan|gobuster|dirbuster|wfuzz|zgrab|masscan|acunetix|netsparker|burpsuite|owasp[\s-]?zap|ffuf|feroxbuster)\b`, 55, 86},
}

var ssrfURLPattern = regexp.MustCompile(`(?i)(?:https?|ftp|file|gopher|dict|ldap|ldaps|smb|jar|netdoc)://[^\s<>"']{1,1000}`)

// compileRules combines the built-in OWASP L7 rules with GeDefense's live mhx
// Killerdom signature catalog (zero duplicated regex definitions).
func compileRules() ([]patternRule, int, error) {
	kdSigs := mhx.DefaultKillerdomSignatures()
	rules := make([]patternRule, 0, len(builtinRuleDefs)+len(kdSigs))
	for _, def := range builtinRuleDefs {
		re, err := regexp.Compile(def.pattern)
		if err != nil {
			return nil, 0, fmt.Errorf("compile waf rule %s: %w", def.id, err)
		}
		rules = append(rules, patternRule{
			id: def.id, category: def.category, summary: def.summary,
			severity: def.severity, score: def.score, confidence: def.confidence, re: re,
		})
	}
	kdCount := 0
	for _, sig := range kdSigs {
		if sig.Compiled == nil {
			continue
		}
		score := 90
		conf := 90
		switch strings.ToUpper(sig.Severity) {
		case "CRITICAL":
			score = 105
			conf = 96
		case "HIGH":
			score = 90
			conf = 91
		case "MEDIUM":
			score = 60
			conf = 82
		}
		rules = append(rules, patternRule{
			id:         "WAF.KILLERDOM." + sig.ID,
			category:   "killerdom",
			summary:    "Killerdom: " + sig.Name,
			severity:   strings.ToLower(sig.Severity),
			score:      score,
			confidence: conf,
			killerdom:  true,
			re:         sig.Compiled,
		})
		kdCount++
	}
	return rules, kdCount, nil
}

func makeFinding(id, category, severity string, score, confidence int, location, evidence, summary string) Finding {
	digest := sha256.Sum256([]byte(evidence))
	if score < 0 {
		score = 0
	} else if score > 250 {
		score = 250
	}
	if confidence < 0 {
		confidence = 0
	} else if confidence > 100 {
		confidence = 100
	}
	return Finding{
		RuleID: id, Category: category, Severity: severity,
		Score: score, Confidence: confidence, Location: location,
		EvidenceSHA256: hex.EncodeToString(digest[:]), Summary: summary,
	}
}

func detectSSRF(candidates []candidate) []Finding {
	var findings []Finding
	seenScheme, seenTarget := false, false
	for _, c := range candidates {
		if !strings.Contains(c.value, "://") {
			continue
		}
		for _, raw := range ssrfURLPattern.FindAllString(c.value, 16) {
			parsed, err := url.Parse(raw)
			if err != nil {
				continue
			}
			scheme := strings.ToLower(parsed.Scheme)
			if scheme != "http" && scheme != "https" {
				if !seenScheme {
					seenScheme = true
					findings = append(findings, makeFinding("WAF.SSRF.DANGEROUS_SCHEME", "ssrf", "high", 90, 92, c.location, raw, "Non-HTTP server-side URL scheme detected"))
				}
				continue
			}
			host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
			if host != "" && isSensitiveSSRFHost(host) && !seenTarget {
				seenTarget = true
				findings = append(findings, makeFinding("WAF.SSRF.INTERNAL_TARGET", "ssrf", "high", 90, 94, c.location, raw, "Loopback, link-local, metadata, or private-network URL target detected"))
			}
		}
	}
	return findings
}

func isSensitiveSSRFHost(host string) bool {
	if host == "localhost" || host == "localhost.localdomain" || host == "metadata.google.internal" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if host == "100.100.100.200" || host == "168.63.129.16" || host == "192.0.0.192" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ip = parseFlexibleIPv4(host)
	}
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func parseFlexibleIPv4(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" || len(part) > 10 {
			return nil
		}
		base, digits := 10, part
		if len(part) > 2 && (strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X")) {
			base, digits = 16, part[2:]
		} else if len(part) > 1 && part[0] == '0' {
			base, digits = 8, part[1:]
		}
		if digits == "" {
			digits = "0"
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil {
			return nil
		}
		vals[i] = v
	}
	var num uint64
	switch len(vals) {
	case 1:
		if vals[0] > 0xffffffff {
			return nil
		}
		num = vals[0]
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil
		}
		num = vals[0]<<24 | vals[1]
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil
		}
		num = vals[0]<<24 | vals[1]<<16 | vals[2]
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return nil
			}
		}
		num = vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3]
	}
	return net.IPv4(byte(num>>24), byte(num>>16), byte(num>>8), byte(num))
}
