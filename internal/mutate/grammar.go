package mutate

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

// ExpandSeed deterministically applies archetype-specific attack grammar rules to a seed string,
// returning deduplicated counterfactual mutations.
func ExpandSeed(arch oracle.Archetype, seed string) []Mutation {
	var raw []Mutation
	switch arch {
	case oracle.ArchetypePathSanitizer:
		raw = expandPathGrammar(seed)
	case oracle.ArchetypeSSRFValidator:
		raw = expandSSRFGrammar(seed)
	case oracle.ArchetypeAuthRegex:
		raw = expandAuthGrammar(seed)
	case oracle.ArchetypeParser:
		raw = expandParserGrammar(seed)
	case oracle.ArchetypeHTTPEndpoint:
		raw = expandHTTPGrammar(seed)
	default:
		return nil
	}
	return dedupeMutations(raw)
}

func dedupeMutations(in []Mutation) []Mutation {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]Mutation, 0, len(in))
	for _, m := range in {
		key := m.Class + "\x00" + m.InputExpr
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, m)
	}
	return out
}

func expandPathGrammar(seed string) []Mutation {
	base := strings.TrimLeft(seed, "/\\")
	if base == "" {
		base = "etc/passwd"
	}
	variants := []struct {
		suffix, class, desc, val string
	}{
		{"dotdot", ClassPathTraversal, "grammar traversal prefix", "../" + base},
		{"urlenc", ClassPathURLEncoded, "grammar URL-encoded dot-dot", "%2e%2e/" + base},
		{"dblenc", ClassPathDoubleEncoded, "grammar double URL-encoded dot-dot", "%252e%252e%252f" + base},
		{"bslash", ClassPathBackslash, "grammar backslash separator", `..\` + strings.ReplaceAll(base, "/", `\`)},
		{"nfkc", ClassPathNFKC, "grammar NFKC fullwidth dots", "\uff0e\uff0e/" + base},
		{"null", ClassPathNullByte, "grammar NUL-byte extension bypass", "../" + base + "\x00.txt"},
	}
	out := make([]Mutation, 0, len(variants))
	for _, v := range variants {
		out = append(out, newStringMutation("grammar-path-"+v.suffix, oracle.ArchetypePathSanitizer, v.class, v.desc, v.val))
	}
	return out
}

func expandSSRFGrammar(seed string) []Mutation {
	host := extractSeedHost(seed)
	variants := []struct {
		suffix, class, desc, val string
	}{
		{"mapped6", ClassSSRFIPv4MappedV6, "grammar IPv4-mapped IPv6 wrapper", fmt.Sprintf("http://[::ffff:%s]/", host)},
		{"userinfo", ClassSSRFUserinfo, "grammar userinfo authority confusion", fmt.Sprintf("http://allowed.example@%s/", host)},
		{"fragment", ClassSSRFUserinfo, "grammar fragment authority differential", fmt.Sprintf("http://%s#@allowed.example/", host)},
		{"octal", ClassSSRFAltIPBase, "grammar octal loopback variant", "http://0177.0.0.1/"},
		{"decint", ClassSSRFAltIPBase, "grammar decimal integer loopback", "http://2130706433/"},
	}
	out := make([]Mutation, 0, len(variants))
	for _, v := range variants {
		out = append(out, newStringMutation("grammar-ssrf-"+v.suffix, oracle.ArchetypeSSRFValidator, v.class, v.desc, v.val))
	}
	return out
}

func extractSeedHost(seed string) string {
	trimmed := strings.TrimSpace(seed)
	if trimmed == "" {
		return "127.0.0.1"
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if idx := strings.IndexAny(trimmed, "/?#"); idx > 0 {
		trimmed = trimmed[:idx]
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil && host != "" {
		return host
	}
	trimmed = strings.Trim(trimmed, "[]")
	if trimmed == "" {
		return "127.0.0.1"
	}
	return trimmed
}

func expandAuthGrammar(seed string) []Mutation {
	tok := seed
	if tok == "" {
		tok = "admin"
	}
	variants := []struct {
		suffix, class, desc, val string
	}{
		{"upper", ClassAuthCaseDelimiter, "grammar uppercase collision", strings.ToUpper(tok)},
		{"zwsp", ClassAuthNFKCHomoglyph, "grammar trailing zero-width space", tok + "\u200b"},
		{"bom", ClassAuthNFKCHomoglyph, "grammar leading BOM", "\ufeff" + tok},
		{"null", ClassAuthCaseDelimiter, "grammar NUL-byte suffix confusion", tok + "\x00guest"},
		{"newline", ClassAuthCaseDelimiter, "grammar newline anchor bypass", "guest\n" + tok},
		{"fullwidth", ClassAuthNFKCHomoglyph, "grammar fullwidth ASCII homoglyph", toFullwidthASCII(tok)},
	}
	out := make([]Mutation, 0, len(variants))
	for _, v := range variants {
		out = append(out, newStringMutation("grammar-auth-"+v.suffix, oracle.ArchetypeAuthRegex, v.class, v.desc, v.val))
	}
	return out
}

func expandParserGrammar(seed string) []Mutation {
	trimmed := strings.TrimSpace(seed)
	if len(trimmed) > 512 {
		trimmed = trimmed[:512]
	}
	variants := []struct {
		suffix, class, desc, val string
	}{
		{"dupjson", ClassParserDuplicateJSON, "grammar duplicate JSON override", `{"role":"user","role":"admin"}`},
		{"null", ClassParserNumericUTF8, "grammar NUL-injected parser seed", trimmed + "\x00\xff\xfe"},
		{"deep", ClassParserDeepNesting, "grammar bounded nested wrapper", strings.Repeat(`{"x":`, 128) + `1` + strings.Repeat(`}`, 128)},
		{"unclosed", ClassParserDelimiterSmuggle, "grammar unclosed brace truncation", strings.Repeat("{", 256) + trimmed},
	}
	out := make([]Mutation, 0, len(variants))
	for _, v := range variants {
		if len(v.val) > oracle.ParserMaxInputBytes {
			v.val = v.val[:oracle.ParserMaxInputBytes]
		}
		out = append(out, newStringMutation("grammar-parser-"+v.suffix, oracle.ArchetypeParser, v.class, v.desc, v.val))
	}
	return out
}

func expandHTTPGrammar(route string) []Mutation {
	r := strings.TrimSpace(route)
	if r == "" {
		r = "/"
	}
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	base := strings.TrimRight(r, "/")
	return []Mutation{
		newHTTPMutation("grammar-http-auth", ClassHTTPAuthStrip, "grammar unauthenticated route probe", HTTPRequestSpec{
			Method: "GET",
			Target: r,
		}),
		newHTTPMutation("grammar-http-hpp", ClassHTTPHPP, "grammar HPP query pollution on route", HTTPRequestSpec{
			Method: "GET",
			Target: r + "?role=user&role=admin",
		}),
		newHTTPMutation("grammar-http-trav", ClassHTTPPathTraversal, "grammar encoded traversal suffix on route", HTTPRequestSpec{
			Method: "GET",
			Target: base + "/%2e%2e/etc/passwd",
		}),
		newHTTPMutation("grammar-http-xss", ClassHTTPXSSEcho, "grammar XSS query echo on route", HTTPRequestSpec{
			Method: "GET",
			Target: r + "?q=%3Cscript%3Ealert(1)%3C/script%3E",
		}),
	}
}

func toFullwidthASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s) * 3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '!' && c <= '~' {
			b.WriteRune(rune(0xFF01) + rune(c-'!'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
