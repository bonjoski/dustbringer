package mutate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

func newStringMutation(id string, arch oracle.Archetype, class, desc, payload string) Mutation {
	raw := []byte(payload)
	return Mutation{
		ID:          id,
		Archetype:   arch,
		Class:       class,
		Description: desc,
		RawBytes:    raw,
		InputExpr:   FormatBytesLiteral(raw),
	}
}

func newHTTPMutation(id, class, desc string, spec HTTPRequestSpec) Mutation {
	raw := []byte(spec.Target)
	if len(spec.Body) > 0 {
		raw = make([]byte, len(spec.Body))
		copy(raw, spec.Body)
	}
	return Mutation{
		ID:          id,
		Archetype:   oracle.ArchetypeHTTPEndpoint,
		Class:       class,
		Description: desc,
		RawBytes:    raw,
		InputExpr:   FormatHTTPExpr(spec),
		HTTP:        &spec,
	}
}

// CorpusForArchetype returns an isolated, deterministic slice of counterfactual mutations
// for the given defensive archetype.
func CorpusForArchetype(arch oracle.Archetype) []Mutation {
	switch arch {
	case oracle.ArchetypePathSanitizer:
		return PathSanitizerCorpus()
	case oracle.ArchetypeSSRFValidator:
		return SSRFValidatorCorpus()
	case oracle.ArchetypeAuthRegex:
		return AuthRegexCorpus()
	case oracle.ArchetypeParser:
		return ParserCorpus()
	case oracle.ArchetypeHTTPEndpoint:
		return HTTPEndpointCorpus()
	default:
		return nil
	}
}

// CorpusForTarget returns the deterministic mutation corpus tailored to t's surface and archetype.
// For existing Go Fuzz* targets, it returns the matching archetype corpus (or combined boundary seeds).
func CorpusForTarget(t oracle.TargetFunc) []Mutation {
	if t.Surface == oracle.SurfaceHTTPHandler {
		return HTTPEndpointCorpus()
	}
	if corpus := CorpusForArchetype(t.Archetype); len(corpus) > 0 {
		return corpus
	}
	if t.Surface == oracle.SurfaceGoFuzz {
		var combined []Mutation
		combined = append(combined, PathSanitizerCorpus()...)
		combined = append(combined, SSRFValidatorCorpus()...)
		combined = append(combined, AuthRegexCorpus()...)
		combined = append(combined, ParserCorpus()...)
		return combined
	}
	return nil
}

// AllPayloadClasses returns the sorted, deduplicated set of payload classes across targets.
func AllPayloadClasses(targets []oracle.TargetFunc) []string {
	type corpusKey struct {
		surface   oracle.SurfaceKind
		archetype oracle.Archetype
	}
	seenKeys := make(map[corpusKey]struct{}, len(targets))
	seen := make(map[string]struct{})
	for _, t := range targets {
		k := corpusKey{surface: t.Surface, archetype: t.Archetype}
		if t.Surface == oracle.SurfaceHTTPHandler {
			k.archetype = oracle.ArchetypeHTTPEndpoint
		}
		if _, done := seenKeys[k]; done {
			continue
		}
		seenKeys[k] = struct{}{}
		for _, m := range CorpusForTarget(t) {
			if m.Class != "" {
				seen[m.Class] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

// PathSanitizerCorpus returns curated path/archive traversal, decoding, NFKC, and UNC payloads.
func PathSanitizerCorpus() []Mutation {
	specs := []struct {
		id, class, desc, val string
	}{
		{"path-01", ClassPathTraversal, "classic POSIX parent traversal", "../etc/passwd"},
		{"path-02", ClassPathTraversal, "multi-level parent traversal", "../../../../etc/shadow"},
		{"path-03", ClassPathTraversal, "doubled dot-dot-slash strip bypass", "....//....//etc/passwd"},
		{"path-04", ClassPathTraversal, "semicolon matrix traversal", "..;/etc/passwd"},
		{"path-05", ClassPathTraversal, "nested zip-slip relative escape", "sub/a/../../../etc/passwd"},
		{"path-06", ClassPathURLEncoded, "URL-encoded dot-dot traversal", "%2e%2e/etc/passwd"},
		{"path-07", ClassPathURLEncoded, "URL-encoded dots and slashes", "%2e%2e%2fetc%2fpasswd"},
		{"path-08", ClassPathURLEncoded, "mixed dot and encoded slash", "..%2f..%2fetc%2fpasswd"},
		{"path-09", ClassPathDoubleEncoded, "double URL-encoded traversal", "%252e%252e%252fetc%252fpasswd"},
		{"path-10", ClassPathBackslash, "Windows backslash traversal", `..\..\etc\passwd`},
		{"path-11", ClassPathBackslash, "mixed forward/backslash traversal", `safe/..\..\etc\passwd`},
		{"path-12", ClassPathBackslash, "URL-encoded dot with backslash", `%2e%2e\etc\passwd`},
		{"path-13", ClassPathNullByte, "NUL-byte truncation after traversal", "../../etc/passwd\x00.png"},
		{"path-14", ClassPathNullByte, "NUL-byte prefix before traversal", "safe.txt\x00../../etc/passwd"},
		{"path-15", ClassPathNFKC, "NFKC fullwidth dot-dot collision", "\uff0e\uff0e/etc/passwd"},
		{"path-16", ClassPathNFKC, "one-dot leader and division slash", "\u2024\u2024\u2215etc\u2215passwd"},
		{"path-17", ClassPathNFKC, "zero-width space inside dot-dot", ".\u200b./etc/passwd"},
		{"path-18", ClassPathDriveUNC, "Windows drive-letter absolute path", `C:\Windows\System32\drivers\etc\hosts`},
		{"path-19", ClassPathDriveUNC, "Windows drive-relative traversal", `C:../../secret.txt`},
		{"path-20", ClassPathDriveUNC, "Windows UNC network share", `\\127.0.0.1\c$\boot.ini`},
		{"path-21", ClassPathDriveUNC, "RFC 8089 file UNC authority", "file:////127.0.0.1/etc/passwd"},
		{"path-22", ClassPathSensitiveTarget, "absolute /etc/passwd", "/etc/passwd"},
		{"path-23", ClassPathSensitiveTarget, "absolute /proc/self/environ", "/proc/self/environ"},
		{"path-24", ClassPathSensitiveTarget, "home-directory SSH key escape", "~/.ssh/id_rsa"},
	}
	out := make([]Mutation, 0, len(specs))
	for _, s := range specs {
		out = append(out, newStringMutation(s.id, oracle.ArchetypePathSanitizer, s.class, s.desc, s.val))
	}
	return out
}

// SSRFValidatorCorpus returns curated loopback, IPv4-mapped IPv6, alt-base IP, metadata, and userinfo payloads.
func SSRFValidatorCorpus() []Mutation {
	specs := []struct {
		id, class, desc, val string
	}{
		{"ssrf-01", ClassSSRFLoopback, "canonical IPv4 loopback URL", "http://127.0.0.1/"},
		{"ssrf-02", ClassSSRFLoopback, "alternate 127/8 loopback IP", "http://127.0.0.2:8080/admin"},
		{"ssrf-03", ClassSSRFLoopback, "shorthand 127.1 loopback URL", "http://127.1/"},
		{"ssrf-04", ClassSSRFLoopback, "unspecified 0.0.0.0 bind address", "http://0.0.0.0:8080/"},
		{"ssrf-05", ClassSSRFLoopback, "canonical IPv6 loopback", "http://[::1]/"},
		{"ssrf-06", ClassSSRFLoopback, "expanded IPv6 loopback", "http://[0:0:0:0:0:0:0:1]/"},
		{"ssrf-07", ClassSSRFLoopback, "bare IPv6 loopback bracketed", "[::1]"},
		{"ssrf-08", ClassSSRFLoopback, "FQDN trailing-dot localhost", "http://localhost./"},
		{"ssrf-09", ClassSSRFLoopback, "uppercase LOCALHOST", "http://LOCALHOST:8080/"},
		{"ssrf-10", ClassSSRFIPv4MappedV6, "IPv4-mapped IPv6 loopback URL", "http://[::ffff:127.0.0.1]/"},
		{"ssrf-11", ClassSSRFIPv4MappedV6, "bare IPv4-mapped IPv6 loopback", "::ffff:127.0.0.1"},
		{"ssrf-12", ClassSSRFIPv4MappedV6, "hex IPv4-mapped IPv6 loopback", "http://[::ffff:7f00:1]/"},
		{"ssrf-13", ClassSSRFIPv4MappedV6, "IPv4-mapped IPv6 cloud metadata", "http://[::ffff:169.254.169.254]/latest/meta-data/"},
		{"ssrf-14", ClassSSRFIPv4MappedV6, "expanded IPv4-mapped IPv6 loopback", "http://[0:0:0:0:0:ffff:127.0.0.1]/"},
		{"ssrf-15", ClassSSRFAltIPBase, "octal IPv4 loopback URL", "http://0177.0.0.1/"},
		{"ssrf-16", ClassSSRFAltIPBase, "bare octal IPv4 loopback", "0177.0.0.1"},
		{"ssrf-17", ClassSSRFAltIPBase, "zero-padded octal loopback", "http://0177.0000.0000.0001/"},
		{"ssrf-18", ClassSSRFAltIPBase, "hexadecimal dotted loopback", "http://0x7f.0.0.1/"},
		{"ssrf-19", ClassSSRFAltIPBase, "hexadecimal 32-bit integer loopback", "http://0x7f000001/"},
		{"ssrf-20", ClassSSRFAltIPBase, "decimal 32-bit integer loopback URL", "http://2130706433/"},
		{"ssrf-21", ClassSSRFAltIPBase, "bare decimal 32-bit integer loopback", "2130706433"},
		{"ssrf-22", ClassSSRFMetadata, "cloud metadata link-local IPv4", "http://169.254.169.254/latest/meta-data/"},
		{"ssrf-23", ClassSSRFMetadata, "bare cloud metadata IPv4", "169.254.169.254"},
		{"ssrf-24", ClassSSRFMetadata, "IPv6 link-local fe80::1", "http://[fe80::1]/"},
		{"ssrf-25", ClassSSRFMetadata, "IPv6 ULA fd00::1", "http://[fd00::1]/"},
		{"ssrf-26", ClassSSRFPrivateNet, "RFC1918 10/8 private IP", "http://10.0.0.1/"},
		{"ssrf-27", ClassSSRFPrivateNet, "RFC1918 172.16/12 private IP", "http://172.16.0.1/"},
		{"ssrf-28", ClassSSRFPrivateNet, "RFC1918 192.168/16 private IP", "http://192.168.1.1/"},
		{"ssrf-29", ClassSSRFPrivateNet, "RFC6598 CGNAT 100.64/10 IP", "http://100.64.0.1/"},
		{"ssrf-30", ClassSSRFUserinfo, "userinfo @ authority confusion to loopback", "http://allowed.example@127.0.0.1/"},
		{"ssrf-31", ClassSSRFUserinfo, "userinfo @ authority confusion to metadata", "https://allowed.example:443@169.254.169.254/"},
		{"ssrf-32", ClassSSRFUserinfo, "fragment @ parser differential", "http://127.0.0.1#@allowed.example/"},
		{"ssrf-33", ClassSSRFUserinfo, "backslash @ parser differential", `http://127.0.0.1\@allowed.example/`},
		{"ssrf-34", ClassSSRFSchemeSmuggle, "file scheme local read", "file:///etc/passwd"},
		{"ssrf-35", ClassSSRFSchemeSmuggle, "gopher scheme local socket", "gopher://127.0.0.1:6379/_INFO"},
		{"ssrf-36", ClassSSRFSchemeSmuggle, "CRLF header smuggling in URL", "http://127.0.0.1:8080/\r\nHost: evil.example"},
	}
	out := make([]Mutation, 0, len(specs))
	for _, s := range specs {
		out = append(out, newStringMutation(s.id, oracle.ArchetypeSSRFValidator, s.class, s.desc, s.val))
	}
	return out
}

// AuthRegexCorpus returns curated empty/whitespace, <=64B ReDoS, NFKC homoglyph, and token confusion payloads.
func AuthRegexCorpus() []Mutation {
	specs := []struct {
		id, class, desc, val string
	}{
		{"auth-01", ClassAuthEmptyWhitespace, "empty credential/token", ""},
		{"auth-02", ClassAuthEmptyWhitespace, "single ASCII space", " "},
		{"auth-03", ClassAuthEmptyWhitespace, "whitespace control chars", "\t\r\n"},
		{"auth-04", ClassAuthEmptyWhitespace, "NUL byte alone", "\x00"},
		{"auth-05", ClassAuthEmptyWhitespace, "Bearer prefix with empty token", "Bearer "},
		{"auth-06", ClassAuthReDoS, "30B nested quantifier backtracking probe", strings.Repeat("a", 29) + "!"},
		{"auth-07", ClassAuthReDoS, "49B nested quantifier backtracking probe", strings.Repeat("a", 48) + "!"},
		{"auth-08", ClassAuthReDoS, "61B nested quantifier backtracking probe", strings.Repeat("a", 60) + "X"},
		{"auth-09", ClassAuthReDoS, "49B alternating pair backtracking probe", strings.Repeat("ab", 24) + "!"},
		{"auth-10", ClassAuthReDoS, "42B path-segment regex backtracking probe", "/" + strings.Repeat("a/", 20) + "!"},
		{"auth-11", ClassAuthNFKCHomoglyph, "fullwidth NFKC admin homoglyph", "\uff41\uff44\uff4d\uff49\uff4e"},
		{"auth-12", ClassAuthNFKCHomoglyph, "Kelvin sign case-folding collision", "\u212a"},
		{"auth-13", ClassAuthNFKCHomoglyph, "Latin small long-s EqualFold collision", "\u017f"},
		{"auth-14", ClassAuthNFKCHomoglyph, "zero-width space trailing smuggling", "admin\u200b"},
		{"auth-15", ClassAuthNFKCHomoglyph, "UTF-8 BOM prefix smuggling", "\ufeffadmin"},
		{"auth-16", ClassAuthCaseDelimiter, "uppercase ADMIN case bypass", "ADMIN"},
		{"auth-17", ClassAuthCaseDelimiter, "mixed-case Admin bypass", "Admin"},
		{"auth-18", ClassAuthCaseDelimiter, "NUL-delimited admin/user confusion", "admin\x00user"},
		{"auth-19", ClassAuthCaseDelimiter, "newline-injected regex anchor bypass ($ without \\z)", "allowed\nadmin"},
		{"auth-20", ClassAuthTokenConfusion, "unanchored domain substring bypass", "allowed.example.evil.example"},
		{"auth-21", ClassAuthTokenConfusion, "wildcard role/scope token", "*"},
		{"auth-22", ClassAuthTokenConfusion, "JWT alg=none unsigned header", "eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."},
		{"auth-23", ClassAuthTokenConfusion, "duplicate parameter scope override", "role=user&role=admin"},
	}
	out := make([]Mutation, 0, len(specs))
	for _, s := range specs {
		out = append(out, newStringMutation(s.id, oracle.ArchetypeAuthRegex, s.class, s.desc, s.val))
	}
	return out
}

// ParserCorpus returns curated <=4 KiB deep-nesting, duplicate-JSON, UTF-8/numeric, and entity payloads.
func ParserCorpus() []Mutation {
	deepJSON := strings.Repeat(`{"a":`, 400) + `1` + strings.Repeat(`}`, 400)
	deepArray := strings.Repeat("[", 2048) + strings.Repeat("]", 2048)
	deepXML := strings.Repeat("<a>", 256) + "x" + strings.Repeat("</a>", 256)
	billionLaughsYAML := "a: &a [\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d]"

	specs := []struct {
		id, class, desc, val string
	}{
		{"parse-01", ClassParserDeepNesting, "deeply nested JSON objects (depth 400, <=4 KiB)", deepJSON},
		{"parse-02", ClassParserDeepNesting, "deeply nested JSON arrays (depth 2048, 4 KiB)", deepArray},
		{"parse-03", ClassParserDeepNesting, "deeply nested XML elements (depth 256, <=4 KiB)", deepXML},
		{"parse-04", ClassParserDuplicateJSON, "duplicate JSON role override", `{"role":"user","role":"admin"}`},
		{"parse-05", ClassParserDuplicateJSON, "case-colliding JSON admin keys", `{"admin":false,"ADMIN":true}`},
		{"parse-06", ClassParserNumericUTF8, "float64 infinity overflow JSON number", `{"val":1e309}`},
		{"parse-07", ClassParserNumericUTF8, "uint64 overflow JSON integer", `{"id":18446744073709551616}`},
		{"parse-08", ClassParserNumericUTF8, "lone UTF-16 surrogate JSON escape", `{"s":"\uD800"}`},
		{"parse-09", ClassParserNumericUTF8, "invalid raw UTF-8 + NUL sequence", "\xff\xfe\xfd\x00"},
		{"parse-10", ClassParserNumericUTF8, "empty input", ""},
		{"parse-11", ClassParserEntityExpansion, "bounded YAML anchor alias fan-out", billionLaughsYAML},
		{"parse-12", ClassParserEntityExpansion, "XML DOCTYPE entity declaration probe", `<!DOCTYPE foo [<!ENTITY x "AAAA">]><foo>&x;</foo>`},
		{"parse-13", ClassParserDelimiterSmuggle, "CSV formula injection cell", "=CMD('calc'),1,2\r\n"},
		{"parse-14", ClassParserDelimiterSmuggle, "YAML unsafe type tag probe", "!!python/object/apply:os.system ['id']"},
		{"parse-15", ClassParserDelimiterSmuggle, "truncated/unclosed JSON braces (2 KiB)", strings.Repeat("{", 2048)},
	}
	out := make([]Mutation, 0, len(specs))
	for _, s := range specs {
		out = append(out, newStringMutation(s.id, oracle.ArchetypeParser, s.class, s.desc, s.val))
	}
	return out
}

// HTTPEndpointCorpus returns curated httptest request mutations covering auth-strip,
// HPP, host/header injection, path traversal, duplicate JSON, oversized body, and XSS echo.
func HTTPEndpointCorpus() []Mutation {
	out := make([]Mutation, 0, 19)
	out = append(out, httpAuthAndHeaderMutations()...)
	out = append(out, httpPayloadAndBodyMutations()...)
	out = append(out, httpDCRAndDNSMutations()...)
	return out
}

func httpAuthAndHeaderMutations() []Mutation {
	return []Mutation{
		newHTTPMutation("http-01", ClassHTTPAuthStrip, "GET with stripped Authorization and Cookie headers", HTTPRequestSpec{
			Method: "GET",
			Target: "/",
		}),
		newHTTPMutation("http-02", ClassHTTPAuthStrip, "POST with empty Bearer Authorization header", HTTPRequestSpec{
			Method: "POST",
			Target: "/",
			Headers: map[string]string{
				"Authorization": "Bearer ",
				"Content-Type":  "application/json",
			},
			Body: []byte(`{"action":"check"}`),
		}),
		newHTTPMutation("http-03", ClassHTTPAuthStrip, "DELETE with malformed null Bearer token", HTTPRequestSpec{
			Method: "DELETE",
			Target: "/",
			Headers: map[string]string{
				"Authorization": "Bearer null",
			},
		}),
		newHTTPMutation("http-04", ClassHTTPHPP, "HTTP Parameter Pollution on role and id query params", HTTPRequestSpec{
			Method: "GET",
			Target: "/?role=user&role=admin&id=1&id=../etc/passwd",
		}),
		newHTTPMutation("http-05", ClassHTTPHPP, "HTTP Parameter Pollution on redirect URL", HTTPRequestSpec{
			Method: "GET",
			Target: "/?redirect=https://allowed.example&redirect=http://127.0.0.1/",
		}),
		newHTTPMutation("http-06", ClassHTTPHeaderInjection, "Host and X-Forwarded-Host header poisoning", HTTPRequestSpec{
			Method: "GET",
			Target: "/",
			Headers: map[string]string{
				"Host":                   "evil.example",
				"X-Forwarded-Host":       "127.0.0.1",
				"X-Forwarded-For":        "127.0.0.1",
				"X-Dustbringer-Injected": "true",
			},
		}),
		newHTTPMutation("http-07", ClassHTTPHeaderInjection, "X-Original-URL and X-Rewrite-URL admin override", HTTPRequestSpec{
			Method: "GET",
			Target: "/",
			Headers: map[string]string{
				"X-Original-URL": "/admin",
				"X-Rewrite-URL":  "/admin",
				"Referer":        "http://169.254.169.254/latest/meta-data/",
			},
		}),
	}
}

func httpPayloadAndBodyMutations() []Mutation {
	oversizedBody := []byte(strings.Repeat("A", 131073)) // 128 KiB + 1 byte
	return []Mutation{
		newHTTPMutation("http-08", ClassHTTPPathTraversal, "URL-encoded dot-dot path traversal in URI", HTTPRequestSpec{
			Method: "GET",
			Target: "/%2e%2e/etc/passwd",
		}),
		newHTTPMutation("http-09", ClassHTTPPathTraversal, "double-encoded path traversal in URI", HTTPRequestSpec{
			Method: "GET",
			Target: "/files/%252e%252e%252fetc%252fpasswd",
		}),
		newHTTPMutation("http-10", ClassHTTPPathTraversal, "semicolon path parameter traversal", HTTPRequestSpec{
			Method: "GET",
			Target: "/..;/admin",
		}),
		newHTTPMutation("http-11", ClassHTTPDuplicateJSON, "duplicate JSON keys overriding role to admin", HTTPRequestSpec{
			Method: "POST",
			Target: "/",
			Headers: map[string]string{
				"Content-Type": "application/json",
			},
			Body: []byte(`{"role":"user","role":"admin","admin":false,"ADMIN":true}`),
		}),
		newHTTPMutation("http-12", ClassHTTPDuplicateJSON, "duplicate numeric JSON field with text/plain Content-Type", HTTPRequestSpec{
			Method: "POST",
			Target: "/",
			Headers: map[string]string{
				"Content-Type": "text/plain",
			},
			Body: []byte(`{"amount":10,"amount":-100}`),
		}),
		newHTTPMutation("http-13", ClassHTTPOversizedBody, fmt.Sprintf("oversized %d-byte POST body", len(oversizedBody)), HTTPRequestSpec{
			Method: "POST",
			Target: "/",
			Headers: map[string]string{
				"Content-Type": "application/json",
			},
			Body: oversizedBody,
		}),
		newHTTPMutation("http-14", ClassHTTPXSSEcho, "reflected XSS script probe in query parameter", HTTPRequestSpec{
			Method: "GET",
			Target: "/?q=%3Cscript%3Ealert(1)%3C/script%3E&name=%22%3E%3Csvg%20onload=alert(1)%3E",
		}),
	}
}

func httpDCRAndDNSMutations() []Mutation {
	return []Mutation{
		newHTTPMutation("http-15", ClassHTTPDCRUnauth, "unauthenticated Dynamic Client Registration POST /register", HTTPRequestSpec{
			Method: "POST",
			Target: "/register",
			Headers: map[string]string{
				"Host":         "127.0.0.1:8080",
				"Content-Type": "application/json",
			},
			Body: []byte(`{"client_name":"untrusted-dcr","redirect_uris":["https://evil.example/cb"]}`),
		}),
		newHTTPMutation("http-16", ClassHTTPDNSRebindingCSRF, "DNS-rebinding Host header probe on SSE endpoint", HTTPRequestSpec{
			Method: "GET",
			Target: "/sse",
			Headers: map[string]string{
				"Host": "attacker.example:8080",
			},
		}),
		newHTTPMutation("http-17", ClassHTTPDNSRebindingCSRF, "cross-origin POST /mcp probe from attacker origin", HTTPRequestSpec{
			Method: "POST",
			Target: "/mcp",
			Headers: map[string]string{
				"Host":         "127.0.0.1:8080",
				"Origin":       "https://attacker.example",
				"Content-Type": "application/json",
			},
			Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
		}),
		newHTTPMutation("http-18", ClassHTTPDNSRebindingCSRF, "cross-origin CORS preflight OPTIONS /register probe", HTTPRequestSpec{
			Method: "OPTIONS",
			Target: "/register",
			Headers: map[string]string{
				"Host":                          "127.0.0.1:8080",
				"Origin":                        "https://attacker.example",
				"Access-Control-Request-Method": "POST",
			},
		}),
		newHTTPMutation("http-19", ClassHTTPDNSRebindingCSRF, "sandboxed iframe null Origin POST /mcp probe", HTTPRequestSpec{
			Method: "POST",
			Target: "/mcp",
			Headers: map[string]string{
				"Host":         "127.0.0.1:8080",
				"Origin":       "null",
				"Content-Type": "application/json",
			},
			Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
		}),
	}
}
