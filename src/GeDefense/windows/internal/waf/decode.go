// STATUS: DIAMANT VGT SUPREME
package waf

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

type decodedLayer struct {
	value string
	label string
	depth int
}

func truncateUTF8(value string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	value = value[:maxBytes]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func isMostlyText(buf []byte) bool {
	if len(buf) == 0 {
		return false
	}
	printable := 0
	for _, b := range buf {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b != 0x7f) {
			printable++
		}
	}
	return printable*100/len(buf) >= 85
}

func decodeBase64Text(value string, maxBytes int) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if maxBytes <= 0 || len(trimmed) < 12 || len(trimmed) > base64.StdEncoding.EncodedLen(maxBytes)+4 || len(trimmed)%4 == 1 {
		return "", false
	}
	src := []byte(trimmed)
	dst := make([]byte, maxBytes)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if enc.DecodedLen(len(src)) > len(dst) {
			continue
		}
		n, err := enc.Decode(dst, src)
		if err != nil || n == 0 {
			continue
		}
		out := dst[:n]
		if isMostlyText(out) && utf8.Valid(out) {
			return string(out), true
		}
	}
	return "", false
}

func decodeHexText(value string, maxBytes int) (string, bool) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(value), "0x")
	if len(trimmed) < 16 || len(trimmed)%2 != 0 || len(trimmed) > maxBytes*2 {
		return "", false
	}
	dst := make([]byte, hex.DecodedLen(len(trimmed)))
	if _, err := hex.Decode(dst, []byte(trimmed)); err != nil || !isMostlyText(dst) || !utf8.Valid(dst) {
		return "", false
	}
	return string(dst), true
}

func foldFullwidthASCII(value string, maxBytes int) (string, bool) {
	changed := false
	var b strings.Builder
	b.Grow(min(len(value), maxBytes))
	for _, r := range value {
		switch {
		case r == '\u3000':
			r = ' '
			changed = true
		case r >= '\uff01' && r <= '\uff5e':
			r -= 0xfee0
			changed = true
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	if !changed {
		return "", false
	}
	return b.String(), true
}

func decodeTextEscapes(value string, maxBytes int) (string, bool) {
	if len(value) < 4 {
		return "", false
	}
	changed := false
	var b strings.Builder
	b.Grow(min(len(value), maxBytes))
	for i := 0; i < len(value); {
		var r rune
		var consumed int
		var ok bool
		if i+4 <= len(value) && value[i] == '\\' && (value[i+1] == 'x' || value[i+1] == 'X') {
			r, ok = parseEscapedRune(value[i+2:i+4], 8)
			consumed = 4
		} else if i+6 <= len(value) && (value[i] == '\\' || value[i] == '%') && (value[i+1] == 'u' || value[i+1] == 'U') {
			r, ok = parseEscapedRune(value[i+2:i+6], 16)
			consumed = 6
		}
		if ok {
			sz := utf8.RuneLen(r)
			if sz < 1 || b.Len()+sz > maxBytes {
				break
			}
			b.WriteRune(r)
			i += consumed
			changed = true
			continue
		}
		rn, sz := utf8.DecodeRuneInString(value[i:])
		if rn == utf8.RuneError && sz == 1 {
			return "", false
		}
		if b.Len()+sz > maxBytes {
			break
		}
		b.WriteRune(rn)
		i += sz
	}
	if !changed {
		return "", false
	}
	return b.String(), true
}

func parseEscapedRune(hexVal string, bits int) (rune, bool) {
	v, err := strconv.ParseUint(hexVal, 16, bits)
	if err != nil {
		return 0, false
	}
	r := rune(v)
	if r > utf8.MaxRune || (r >= 0xd800 && r <= 0xdfff) {
		return 0, false
	}
	return r, true
}

// canonicalizeSQL strips inline block comments (preserving MySQL /*!50000 ... */
// token bodies) and collapses whitespace so 1/**/oR/**/1=1-- is exposed to rules.
func canonicalizeSQL(value string, maxBytes int) (string, bool) {
	if value == "" || maxBytes <= 0 {
		return "", false
	}
	var b strings.Builder
	b.Grow(min(len(value), maxBytes))
	changed := false
	pendingSpace := false
	for i := 0; i < len(value); {
		rem := value[i:]
		if strings.HasPrefix(rem, "/*") {
			end := strings.Index(rem[2:], "*/")
			if end < 0 || end > 4096 {
				break
			}
			body := rem[2 : 2+end]
			i += 2 + end + 2
			changed = true
			if strings.HasPrefix(body, "!") {
				body = body[1:]
				d := 0
				for d < len(body) && d < 8 && body[d] >= '0' && body[d] <= '9' {
					d++
				}
				body = body[d:]
				if b.Len() > 0 {
					pendingSpace = true
				}
				for j := 0; j < len(body); j++ {
					if body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r' {
						pendingSpace = true
						continue
					}
					if pendingSpace && b.Len() > 0 && b.Len() < maxBytes {
						b.WriteByte(' ')
					}
					pendingSpace = false
					if b.Len() >= maxBytes {
						return b.String(), true
					}
					b.WriteByte(body[j])
				}
				continue
			}
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		ch := value[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f' {
			pendingSpace = true
			i++
			continue
		}
		if pendingSpace && b.Len() > 0 {
			if b.Len() >= maxBytes {
				break
			}
			b.WriteByte(' ')
			changed = true
		}
		pendingSpace = false
		if b.Len() >= maxBytes {
			break
		}
		b.WriteByte(ch)
		i++
	}
	if !changed {
		return "", false
	}
	return b.String(), true
}

func expandDecodedLayers(value string, maxDepth, maxBytes, maxVisited int) ([]decodedLayer, bool) {
	if maxDepth < 1 || maxBytes <= 0 || maxVisited < 1 || value == "" {
		return nil, false
	}
	type node struct {
		value string
		label string
		depth int
	}
	queue := []node{{value: value}}
	seen := map[string]struct{}{value: {}}
	layers := make([]decodedLayer, 0, min(maxVisited, 16))
	transforms := []struct {
		label string
		fn    func(string, int) (string, bool)
	}{
		{".url", func(v string, _ int) (string, bool) {
			d, err := url.PathUnescape(v)
			if err != nil || d == v {
				return "", false
			}
			return d, true
		}},
		{".plus", func(v string, _ int) (string, bool) {
			if !strings.ContainsRune(v, '+') {
				return "", false
			}
			d := strings.ReplaceAll(v, "+", " ")
			if d == v {
				return "", false
			}
			return d, true
		}},
		{".html", func(v string, _ int) (string, bool) {
			d := html.UnescapeString(v)
			if d == v {
				return "", false
			}
			return d, true
		}},
		{".esc", decodeTextEscapes},
		{".compat", foldFullwidthASCII},
		{".sql", canonicalizeSQL},
		{".b64", decodeBase64Text},
		{".hex", decodeHexText},
	}
	truncated := false
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		for _, tr := range transforms {
			d, ok := tr.fn(cur.value, maxBytes)
			if !ok {
				continue
			}
			d = truncateUTF8(d, maxBytes)
			if len(d) < 4 || !utf8.ValidString(d) || !isMostlyText([]byte(d)) {
				continue
			}
			if _, dup := seen[d]; dup {
				continue
			}
			if len(layers) >= maxVisited {
				truncated = true
				break
			}
			seen[d] = struct{}{}
			layer := decodedLayer{value: d, label: cur.label + tr.label, depth: cur.depth + 1}
			layers = append(layers, layer)
			queue = append(queue, node{value: d, label: layer.label, depth: layer.depth})
		}
		if truncated {
			break
		}
	}
	return layers, truncated
}

var sqlProseStopwords = []string{"the", "a", "an", "our", "is", "are", "of", "to", "we", "you", "that", "this", "with", "for", "has", "have", "will", "der", "die", "das", "und", "ein", "eine"}

// sqlProseGuard prevents plain English/German sentences containing words like
// "select", "union", or "from" from tripping SQLi rules when no SQL operators,
// quotes, parens, or digits are present.
func sqlProseGuard(value string) bool {
	if len(value) < 12 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == ' ' || c == '\t' || c == '\n' || c == '\r') {
			return false
		}
	}
	lower := strings.ToLower(value)
	hits := 0
	for _, w := range sqlProseStopwords {
		idx := 0
		for {
			pos := strings.Index(lower[idx:], w)
			if pos < 0 {
				break
			}
			pos += idx
			left := pos == 0 || lower[pos-1] == ' '
			right := pos+len(w) == len(lower) || lower[pos+len(w)] == ' '
			if left && right {
				hits++
				if hits >= 2 {
					return true
				}
				break
			}
			idx = pos + 1
		}
	}
	return false
}
