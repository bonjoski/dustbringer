package explain

import (
	"fmt"
	"slices"
	"strings"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

// ExplainCounterexample produces a deterministic Go/OS/HTTP runtime quirk explanation
// describing why the counterfactual input bypassed or broke the target defense.
func ExplainCounterexample(cx oracle.Counterexample) string {
	quirk := quirkForCounterexample(cx)
	base := strings.TrimSpace(cx.RuntimeWhy)
	if base == "" {
		return quirk
	}
	if quirk == "" || strings.Contains(base, quirk) {
		return base
	}
	return base + " — " + quirk
}

// EnrichCounterexamples returns a cloned slice of Counterexamples with RuntimeWhy
// populated with deterministic runtime quirk explanations.
func EnrichCounterexamples(cxs []oracle.Counterexample) []oracle.Counterexample {
	if len(cxs) == 0 {
		return nil
	}
	out := make([]oracle.Counterexample, len(cxs))
	for i, cx := range cxs {
		cp := cx
		if cx.RawBytes != nil {
			cp.RawBytes = slices.Clone(cx.RawBytes)
		}
		cp.RuntimeWhy = ExplainCounterexample(cp)
		out[i] = cp
	}
	return out
}

func quirkForCounterexample(cx oracle.Counterexample) string {
	if cx.RuleID == "oracle.http.stack_trace_leak" {
		return "Go runtime panic/stack-trace diagnostics were written to the HTTP response body; recover panics in middleware and return an opaque 500 error."
	}
	if cx.RuleID == "oracle.http.wildcard_cors" {
		return "HTTP handler emitted wildcard Access-Control-Allow-Origin: * or reflected an untrusted Origin, enabling cross-origin data exfiltration from browser tabs."
	}

	switch cx.FailureClass {
	case oracle.FailurePanic:
		return "unvalidated input reached an unguarded slice index, nil pointer, or type assertion; validate bounds and handle malformed inputs without panicking."
	case oracle.FailureReDoS:
		return fmt.Sprintf("non-linear regex/backtracking execution exceeded %s on <=%d-byte input; use Go stdlib RE2 (regexp) or bounded linear checks.", oracle.ReDoSThreshold, oracle.ReDoSMaxInputBytes)
	case oracle.FailureHang:
		return fmt.Sprintf("execution stalled past %s on bounded input; enforce explicit recursion depth, iteration caps, and context deadlines.", oracle.ParserHangThreshold)
	case oracle.FailureOOM:
		return "unbounded allocation (>64 MiB on bounded input) indicates missing size/depth caps before decoding; enforce io.LimitReader or http.MaxBytesReader."
	case oracle.FailureHTTP500:
		return "malformed adversarial HTTP input triggered an unhandled 5xx error instead of deterministic 400/403 client rejection."
	}

	if cx.Target.Surface == oracle.SurfaceGoFuzz {
		return "existing Go Fuzz* invariant failed when seeded with Dustbringer's adversarial corpus."
	}

	switch cx.PayloadClass {
	case mutate.ClassPathURLEncoded, mutate.ClassPathDoubleEncoded:
		return "filepath.Clean and raw string checks do not percent-decode %2e/%2f sequences before checking '..', whereas downstream routers or storage layers decode them into parent traversal."
	case mutate.ClassPathNFKC:
		return "Go string matching and filepath.Clean are byte-exact and do not normalize Unicode NFKC fullwidth dots/slashes (e.g. \\uff0e) or strip zero-width format runes (\\u200b)."
	case mutate.ClassPathBackslash:
		return "on POSIX hosts filepath.Clean treats '\\' as an ordinary filename byte rather than a path separator, allowing traversal across Windows/SMB or cross-platform archive extractors."
	case mutate.ClassPathNullByte:
		return "Go strings permit embedded NUL (\\x00) bytes, while C/libc syscalls or extension checks truncate at NUL and bypass suffix allowlists."
	case mutate.ClassPathDriveUNC:
		return "POSIX filepath.IsAbs/filepath.Clean treats Windows drive letters (C:) and UNC prefixes (\\\\host\\share, file:////) as relative segments, enabling cross-platform escape or NTLM/SMB egress."
	case mutate.ClassPathTraversal, mutate.ClassPathSensitiveTarget:
		return "lexical filepath.Clean or prefix checks fail to anchor paths with os.OpenRoot / filepath.Localize after canonicalization, allowing '..' or sensitive system path escapes."

	case mutate.ClassSSRFIPv4MappedV6:
		return "net.ParseIP/netip.ParseAddr parses ::ffff:127.0.0.1 as a 16-byte IPv6 address (Is4In6); string prefix checks for '127.' or un-unmapped CIDR checks miss it unless Addr.Unmap() is called."
	case mutate.ClassSSRFAltIPBase:
		return "Go's net.ParseIP rejects octal (0177.0.0.1), hex (0x7f000001), and 32-bit decimal integer (2130706433) IPs, while curl/getaddrinfo/libc inet_aton resolve them to loopback."
	case mutate.ClassSSRFUserinfo:
		return "URL parser differential on '@' userinfo, '#', or '\\' lets host allowlists match allowed.example while the HTTP client connects to the authority after '@'."
	case mutate.ClassSSRFSchemeSmuggle:
		return "missing strict http/https scheme allowlist or CRLF header rejection permits local file://, gopher://, or header-smuggled SSRF requests."
	case mutate.ClassSSRFLoopback, mutate.ClassSSRFMetadata, mutate.ClassSSRFPrivateNet:
		return "validator failed to reject loopback, cloud link-local metadata (169.254.169.254), or RFC1918/CGNAT ranges before dialing."

	case mutate.ClassAuthEmptyWhitespace:
		return "auth/allowlist check failed open on empty, whitespace, NUL, or bare 'Bearer ' input; require non-empty canonical token validation."
	case mutate.ClassAuthNFKCHomoglyph:
		return "Unicode strings.EqualFold collides non-ASCII runes (e.g. \\u212a Kelvin K, \\u017f long-s) and unstripped zero-width/BOM runes bypass exact byte comparisons."
	case mutate.ClassAuthCaseDelimiter:
		return "Go regexp '^...$' anchors match line boundaries around '\\n' unless \\A...\\z is used, or case/NUL handling diverged from strict canonical equality."
	case mutate.ClassAuthTokenConfusion:
		return "allowlist/token parser accepted unanchored substrings, wildcard '*', alg=none JWTs, or duplicate parameter overrides."

	case mutate.ClassParserDeepNesting, mutate.ClassParserDuplicateJSON, mutate.ClassParserNumericUTF8,
		mutate.ClassParserEntityExpansion, mutate.ClassParserDelimiterSmuggle:
		return "parser lacked strict depth, size, duplicate-key, or malformed-token rejection prior to decoding."

	case mutate.ClassHTTPAuthStrip:
		return "auth-tagged HTTP handler returned 2xx without valid credentials; enforce fail-closed 401/403 authentication middleware."
	case mutate.ClassHTTPHPP:
		return "r.URL.Query().Get() returns only the first query parameter while downstream handlers/middlewares may read r.URL.Query()[k] last/all values (HTTP Parameter Pollution)."
	case mutate.ClassHTTPHeaderInjection:
		return "handler trusted attacker-controlled Host, X-Forwarded-Host, X-Original-URL, or X-Rewrite-URL headers for routing/redirects/URL generation."
	case mutate.ClassHTTPPathTraversal:
		return "HTTP handler accepted encoded or semicolon traversal path without returning 400/403/404; canonicalize and reject '..' before route dispatch."
	case mutate.ClassHTTPDuplicateJSON:
		return "encoding/json overwrites duplicate keys with the last occurrence and matches struct fields case-insensitively ('admin':false,'ADMIN':true); decode with strict DisallowUnknownFields or duplicate-key rejection."
	case mutate.ClassHTTPOversizedBody:
		return "handler read request body without http.MaxBytesReader cap."
	case mutate.ClassHTTPXSSEcho:
		return "handler echoed unsanitized query/request input in a non-JSON/text response without HTML escaping (html/template) or 400/403 rejection."
	case mutate.ClassHTTPDCRUnauth:
		return "MCP/OAuth HTTP handler allowed unauthenticated Dynamic Client Registration (POST /register) instead of failing closed with 403 Forbidden."
	case mutate.ClassHTTPDNSRebindingCSRF:
		return "loopback MCP HTTP/SSE handler accepted a forged DNS-rebinding Host header or untrusted Origin without 403 Forbidden rejection."
	}

	switch cx.Target.Archetype {
	case oracle.ArchetypePathSanitizer:
		return "path sanitizer accepted or returned an uncanonicalized traversal/sensitive path; confine file access with os.OpenRoot."
	case oracle.ArchetypeSSRFValidator:
		return "SSRF validator accepted an internal/non-public target; canonicalize URLs, unmap IPv4-in-IPv6, and block non-public CIDRs at dial time."
	case oracle.ArchetypeAuthRegex:
		return "auth/allowlist guard failed to reject a crafted bypass input."
	case oracle.ArchetypeParser:
		return "parser failed to bound untrusted input safely."
	case oracle.ArchetypeHTTPEndpoint:
		return "HTTP handler failed to enforce strict fail-closed validation on adversarial request inputs."
	default:
		return "defensive target failed counterfactual validation."
	}
}
