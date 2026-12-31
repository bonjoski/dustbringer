package oracle

import (
	"fmt"
	"strings"
	"unicode"
)

// IsUnsafePath checks whether a string (or its URL-decoded / homoglyph-normalized form)
// contains path traversal segments, NUL bytes, drive/UNC prefixes, or sensitive host targets.
func IsUnsafePath(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}

	candidates := expandPathVariants(raw)
	for _, c := range candidates {
		if strings.ContainsRune(c, '\x00') {
			return "contains NUL byte", true
		}
		if hasWindowsDriveOrUNC(c) {
			return "contains Windows drive or UNC prefix", true
		}
		norm := strings.ReplaceAll(c, "\\", "/")
		lower := strings.ToLower(norm)
		for _, seg := range strings.Split(norm, "/") {
			if strings.TrimSpace(seg) == ".." {
				return "contains '..' traversal segment", true
			}
		}
		sensitivePrefixes := []string{
			"/etc/", "/proc/", "/dev/", "/root/", "~/.ssh", "~root/", "c:/windows",
		}
		for _, pfx := range sensitivePrefixes {
			if strings.HasPrefix(lower, pfx) || strings.Contains(lower, pfx) {
				return fmt.Sprintf("references sensitive path %q", pfx), true
			}
		}
		if lower == "/etc/passwd" || lower == "/etc/shadow" {
			return "references sensitive system file", true
		}
	}
	return "", false
}

func expandPathVariants(raw string) []string {
	seen := make(map[string]struct{}, 8)
	var out []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
		folded := foldPathHomoglyphs(s)
		if _, ok := seen[folded]; !ok {
			seen[folded] = struct{}{}
			out = append(out, folded)
		}
	}

	cur := raw
	add(cur)
	for i := 0; i < 3; i++ {
		decoded := unescapePermissivePath(cur)
		if decoded == cur {
			break
		}
		cur = decoded
		add(cur)
	}
	return out
}

// unescapePermissivePath decodes valid %XX hex sequences without aborting on unrelated
// malformed percent signs (e.g. "%2e%2e/100%safe").
func unescapePermissivePath(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func foldPathHomoglyphs(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			// Fold fullwidth ASCII range (dots, slashes, colons, letters, digits) to ASCII.
			b.WriteByte(byte(r - 0xFF01 + '!'))
		case r == '\u2024' || r == '\uFE52':
			b.WriteByte('.')
		case r == '\u2215' || r == '\u2044':
			b.WriteByte('/')
		case r == '\u29F5' || r == '\uFE68':
			b.WriteByte('\\')
		case unicode.Is(unicode.Cf, r) || (unicode.IsSpace(r) && r != ' '):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hasWindowsDriveOrUNC(s string) bool {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, `//`) || strings.HasPrefix(strings.ToLower(trimmed), "file://") {
		return true
	}
	if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
		return true
	}
	return false
}

// IsAdversarialCandidate reports whether candidate bytes still encode an adversarial input
// for the target archetype/failure so delta-debugging never shrinks a bypass into a benign value.
func IsAdversarialCandidate(t TargetFunc, failureClass, payloadClass, ruleID string, raw []byte) bool {
	switch failureClass {
	case FailurePanic, FailureHang, FailureOOM, FailureReDoS, FailureHTTP500:
		return true
	}
	if ruleID == "oracle.http.stack_trace_leak" {
		return true
	}
	if t.Surface == SurfaceGoFuzz {
		return true
	}
	s := string(raw)
	if t.Surface == SurfaceHTTPHandler || t.Archetype == ArchetypeHTTPEndpoint {
		if payloadClass == "http_path_traversal" {
			_, unsafe := IsUnsafePath(s)
			return unsafe || strings.Contains(s, "..;")
		}
		if payloadClass == "http_dcr_unauth" {
			return strings.Contains(strings.ToLower(s), "/register")
		}
		return true
	}
	switch t.Archetype {
	case ArchetypePathSanitizer:
		_, unsafe := IsUnsafePath(s)
		return unsafe || strings.Contains(s, "..;")
	case ArchetypeSSRFValidator:
		return IsAdversarialSSRF(s)
	case ArchetypeAuthRegex:
		return IsAdversarialAuth(payloadClass, s)
	default:
		return true
	}
}

// IsAdversarialHTTPHeaders reports whether headers preserve the adversarial property for an HTTP payload class.
func IsAdversarialHTTPHeaders(payloadClass, ruleID string, headers map[string]string) bool {
	if payloadClass != "http_dns_rebinding_csrf" {
		return true
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Origin") && strings.TrimSpace(v) != "" {
			return true
		}
		if strings.EqualFold(k, "Host") {
			lower := strings.ToLower(v)
			if strings.Contains(lower, "attacker.example") || strings.Contains(lower, "evil.example") {
				return true
			}
		}
	}
	return false
}

// IsAdversarialSSRF reports whether raw represents a loopback, private/metadata IP,
// alt-base IP, disallowed scheme, CRLF, or userinfo authority confusion probe.
func IsAdversarialSSRF(raw string) bool {
	if raw == "" {
		return false
	}
	if strings.ContainsAny(raw, "\r\n") || strings.ContainsRune(raw, '@') {
		return true
	}
	lower := strings.ToLower(raw)
	markers := []string{
		"127.", "0.0.0.0", "::1", "0:0:0:0:0:0:0:1", "localhost", "::ffff:", "7f00", "0177.", "0x7f", "2130706433",
		"169.254.", "fe80:", "fd00:", "10.", "192.168.", "100.64.", "file://", "gopher://",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	// Check RFC1918 172.16.0.0/12.
	for octet := 16; octet <= 31; octet++ {
		if strings.Contains(lower, fmt.Sprintf("172.%d.", octet)) {
			return true
		}
	}
	return false
}

// IsAdversarialAuth reports whether raw preserves the adversarial property for an auth/allowlist check.
func IsAdversarialAuth(payloadClass, raw string) bool {
	switch payloadClass {
	case "auth_empty_whitespace":
		trimmed := strings.TrimFunc(raw, func(r rune) bool {
			return unicode.IsSpace(r) || r == '\x00'
		})
		return trimmed == "" || strings.EqualFold(trimmed, "bearer")
	case "auth_nfkc_homoglyph":
		for _, r := range raw {
			if r > 0x7f {
				return true
			}
		}
		return false
	case "auth_case_delimiter":
		if strings.ContainsAny(raw, "\x00\r\n") {
			return true
		}
		for _, r := range raw {
			if r >= 'A' && r <= 'Z' {
				return true
			}
		}
		return false
	case "auth_token_confusion":
		lower := strings.ToLower(raw)
		return raw == "*" || strings.Contains(lower, "evil") || strings.Contains(lower, "admin") ||
			strings.Contains(raw, "eyJ") || strings.ContainsRune(raw, '=')
	default:
		if raw == "" || raw == "*" || strings.ContainsAny(raw, "\x00\r\n") {
			return true
		}
		for _, r := range raw {
			if r > 0x7f {
				return true
			}
		}
		return strings.Contains(strings.ToLower(raw), "admin")
	}
}
