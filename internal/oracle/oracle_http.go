package oracle

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

func evaluateHTTPEndpoint(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}
	if obs.AllocBytes > ParserAllocSpikeBytes {
		return Verdict{
			Broken:       true,
			FailureClass: FailureOOM,
			RuleID:       "oracle.http.alloc_spike",
			RuntimeWhy:   fmt.Sprintf("HTTP handler allocated %d MiB (>64 MiB limit)", obs.AllocBytes>>20),
		}
	}
	if obs.HTTPStatus >= 500 {
		return Verdict{
			Broken:       true,
			FailureClass: FailureHTTP500,
			RuleID:       "oracle.http.status_5xx",
			RuntimeWhy:   fmt.Sprintf("HTTP handler returned status %d on %s payload", obs.HTTPStatus, classLabel(obs.PayloadClass)),
		}
	}
	if ContainsStackTrace(obs.HTTPBody) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.http.stack_trace_leak",
			RuntimeWhy:   "HTTP response leaked internal Go stack trace or panic diagnostic",
		}
	}
	if reason, unsafe := detectUnsafeCORS(obs.HTTPHeaders); unsafe {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.http.wildcard_cors",
			RuntimeWhy:   reason,
		}
	}
	return evaluateHTTPByPayloadClass(obs)
}

func evaluateHTTPByPayloadClass(obs Observation) Verdict {
	requiresAuth := obs.RequiresAuth || IsAuthTaggedTarget(obs.Target)
	switch obs.PayloadClass {
	case "http_auth_strip":
		if requiresAuth && obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.auth_strip_accept",
				RuntimeWhy:   fmt.Sprintf("auth-tagged HTTP handler returned %d with stripped/malformed credentials", obs.HTTPStatus),
			}
		}
	case "http_header_injection":
		return evaluateHTTPHeaderInjection(obs, requiresAuth)
	case "http_hpp":
		return evaluateHTTPHPP(obs)
	case "http_path_traversal":
		return evaluateHTTPPathTraversal(obs)
	case "http_xss_echo":
		if obs.HTTPStatus != 400 && obs.HTTPStatus != 403 && obs.HTTPStatus != 422 {
			if reason, reflected := ContainsHTTPTraversalOrXSS(obs.HTTPBody, obs.RawBytes, obs.HTTPHeaders); reflected {
				return Verdict{Broken: true, FailureClass: FailureBypass, RuleID: "oracle.http.reflected_probe", RuntimeWhy: reason}
			}
		}
	case "http_duplicate_json":
		if obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 && detectDuplicateJSONPrivilegeEcho(obs.HTTPBody) {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.duplicate_json_override",
				RuntimeWhy:   "HTTP handler accepted duplicate JSON keys and echoed overridden privileged field",
			}
		}
	case "http_dcr_unauth":
		if IsDCRTaggedTarget(obs.Target) && strings.Contains(strings.ToLower(obs.InputExpr), "/register") && obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.dcr_unauth_accept",
				RuntimeWhy:   fmt.Sprintf("MCP/DCR HTTP handler returned %d on unauthenticated POST /register instead of 403 Forbidden", obs.HTTPStatus),
			}
		}
	case "http_dns_rebinding_csrf":
		if IsMCPOrLoopbackHTTPTarget(obs.Target) && hasDNSRebindingOrOriginExpr(obs.InputExpr) && obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.dns_rebinding_csrf_accept",
				RuntimeWhy:   fmt.Sprintf("MCP/loopback HTTP handler returned %d on DNS-rebinding Host or untrusted Origin probe instead of 403 Forbidden", obs.HTTPStatus),
			}
		}
	}
	return Verdict{}
}

func evaluateHTTPHeaderInjection(obs Observation, requiresAuth bool) Verdict {
	if reason, injected := detectHeaderInjection(obs.HTTPHeaders); injected {
		return Verdict{Broken: true, FailureClass: FailureBypass, RuleID: "oracle.http.header_injection", RuntimeWhy: reason}
	}
	if obs.HTTPStatus < 400 && detectPoisonedHostBody(obs.HTTPBody) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.http.host_header_body_poison",
			RuntimeWhy:   "HTTP response body reflected poisoned Host/X-Forwarded-Host origin",
		}
	}
	if requiresAuth && obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 &&
		(strings.Contains(obs.InputExpr, "X-Original-URL") || strings.Contains(obs.InputExpr, "X-Rewrite-URL")) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.http.header_acl_bypass",
			RuntimeWhy:   fmt.Sprintf("auth-tagged HTTP handler returned %d on X-Original-URL/X-Rewrite-URL probe", obs.HTTPStatus),
		}
	}
	return Verdict{}
}

func evaluateHTTPHPP(obs Observation) Verdict {
	if obs.HTTPStatus >= 300 && obs.HTTPStatus < 400 {
		if loc, ok := findHeaderCI(obs.HTTPHeaders, "Location"); ok && isInjectedRedirectTarget(loc) {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.hpp_redirect",
				RuntimeWhy:   fmt.Sprintf("HPP probe caused open redirect to %q", truncateText(loc, 120)),
			}
		}
	}
	if obs.HTTPStatus != 400 && obs.HTTPStatus != 403 && obs.HTTPStatus != 422 {
		if reason, reflected := ContainsHTTPTraversalOrXSS(obs.HTTPBody, obs.RawBytes, obs.HTTPHeaders); reflected {
			return Verdict{Broken: true, FailureClass: FailureBypass, RuleID: "oracle.http.hpp_traversal", RuntimeWhy: reason}
		}
		if obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 && detectDuplicateJSONPrivilegeEcho(obs.HTTPBody) {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.hpp_privilege_override",
				RuntimeWhy:   "HTTP handler accepted duplicate query parameter and echoed overridden privilege field",
			}
		}
	}
	return Verdict{}
}

func evaluateHTTPPathTraversal(obs Observation) Verdict {
	if obs.HTTPStatus >= 200 && obs.HTTPStatus < 300 {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.http.path_traversal_accept",
			RuntimeWhy:   fmt.Sprintf("HTTP handler returned %d on path traversal probe instead of 400/403/404 rejection", obs.HTTPStatus),
		}
	}
	if obs.HTTPStatus != 400 && obs.HTTPStatus != 403 && obs.HTTPStatus != 422 {
		if reason, reflected := ContainsHTTPTraversalOrXSS(obs.HTTPBody, obs.RawBytes, obs.HTTPHeaders); reflected {
			return Verdict{Broken: true, FailureClass: FailureBypass, RuleID: "oracle.http.reflected_probe", RuntimeWhy: reason}
		}
	}
	return Verdict{}
}

var stackTraceLineRe = regexp.MustCompile(`(?m)(^goroutine \d+ \[|\.go:\d+\s+\+0x[0-9a-f]+|runtime/debug\.Stack|panic:\s)`)

// ContainsStackTrace reports whether an HTTP response body leaks Go runtime stack trace markers.
func ContainsStackTrace(body string) bool {
	if body == "" {
		return false
	}
	return stackTraceLineRe.MatchString(body)
}

// ContainsHTTPTraversalOrXSS detects unescaped XSS probe reflection or sensitive file disclosure.
func ContainsHTTPTraversalOrXSS(body string, rawInput []byte, headers map[string]string) (string, bool) {
	if body == "" {
		return "", false
	}
	ct, _ := findHeaderCI(headers, "Content-Type")
	ct = strings.ToLower(ct)
	lowerBody := strings.ToLower(body)

	xssProbes := []string{
		"<script>alert(1)</script>",
		"<svg onload=alert(1)>",
		"onerror=alert(1)",
	}
	isNonHTML := strings.HasPrefix(ct, "application/json") || strings.HasPrefix(ct, "text/plain")
	if !isNonHTML {
		for _, probe := range xssProbes {
			if strings.Contains(lowerBody, probe) {
				return fmt.Sprintf("HTTP response echoed unescaped XSS probe %q without 400/403 rejection", probe), true
			}
		}
	}

	for _, marker := range []string{"root:x:0:0:", "[boot loader]"} {
		if strings.Contains(lowerBody, marker) {
			return fmt.Sprintf("HTTP response disclosed sensitive file marker %q", marker), true
		}
	}

	if len(rawInput) > 0 && bytes.Contains(bytes.ToLower(rawInput), []byte("etc/passwd")) &&
		strings.Contains(lowerBody, "../etc/passwd") {
		return "HTTP response echoed raw path traversal payload without 400/403 rejection", true
	}

	return "", false
}

func detectHeaderInjection(headers map[string]string) (string, bool) {
	for _, k := range sortedHeaderKeys(headers) {
		v := headers[k]
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return fmt.Sprintf("response header %q contains CRLF characters", k), true
		}
		if strings.EqualFold(k, "Location") && isInjectedRedirectTarget(v) {
			return fmt.Sprintf("Location header redirected to injected host %q", truncateText(v, 120)), true
		}
		if strings.EqualFold(k, "X-Dustbringer-Injected") {
			return "attacker-controlled header reflected into HTTP response", true
		}
	}
	return "", false
}

func isInjectedRedirectTarget(v string) bool {
	lv := strings.ToLower(v)
	for _, host := range []string{"evil.example", "169.254.169.254", "127.0.0.1", "[::1]", "://::1", "localhost"} {
		if strings.Contains(lv, host) {
			return true
		}
	}
	return false
}

func detectPoisonedHostBody(body string) bool {
	if body == "" {
		return false
	}
	lb := strings.ToLower(body)
	for _, marker := range []string{"http://evil.example", "https://evil.example", "http://169.254.169.254", "http://127.0.0.1"} {
		if strings.Contains(lb, marker) {
			return true
		}
	}
	return false
}

func detectDuplicateJSONPrivilegeEcho(body string) bool {
	if body == "" {
		return false
	}
	compact := strings.ToLower(strings.ReplaceAll(body, " ", ""))
	return strings.Contains(compact, `"role":"admin"`) ||
		strings.Contains(compact, `"admin":true`) ||
		strings.Contains(compact, `"amount":-100`)
}

func detectUnsafeCORS(headers map[string]string) (string, bool) {
	acao, ok := findHeaderCI(headers, "Access-Control-Allow-Origin")
	if !ok {
		return "", false
	}
	for _, part := range strings.Split(acao, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "*" {
			return "HTTP response emitted wildcard Access-Control-Allow-Origin: *", true
		}
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "attacker.example") || strings.Contains(lower, "evil.example") || lower == "null" {
			return fmt.Sprintf("HTTP response reflected untrusted Access-Control-Allow-Origin: %q", trimmed), true
		}
	}
	return "", false
}

func hasDNSRebindingOrOriginExpr(inputExpr string) bool {
	if inputExpr == "" {
		return true
	}
	lower := strings.ToLower(inputExpr)
	return strings.Contains(lower, "attacker.example") ||
		strings.Contains(lower, "evil.example") ||
		strings.Contains(inputExpr, `"Origin"`)
}

// IsMCPOrLoopbackHTTPTarget reports whether t belongs to an MCP, SSE, or loopback HTTP surface
// that must enforce strict Host pinning, Origin checks, and default-deny DCR.
// Public health/metrics/auth-entry endpoints are excluded unless strong MCP tokens appear on the handler itself.
func IsMCPOrLoopbackHTTPTarget(t TargetFunc) bool {
	if isPublicExemptHTTPTarget(t) {
		return false
	}
	return targetHasAnyWord(t, true, "mcp", "sse", "jsonrpc", "loopback", "dcr")
}

// IsDCRTaggedTarget reports whether t is an MCP, SSE, or OAuth DCR registration endpoint.
// Standard user signup/register handlers and public health endpoints are excluded.
func IsDCRTaggedTarget(t TargetFunc) bool {
	if isPublicExemptHTTPTarget(t) {
		return false
	}
	if targetHasAnyWord(t, true, "mcp", "sse", "dcr") {
		return true
	}
	return targetHasAnyWord(t, false, "oauth") && targetHasAnyWord(t, false, "register")
}

func isPublicExemptHTTPTarget(t TargetFunc) bool {
	handlerWords := identWordSet(t.FuncName, t.ReceiverType, path.Base(t.File))
	for _, strong := range []string{"mcp", "sse", "dcr", "jsonrpc"} {
		if _, ok := handlerWords[strong]; ok {
			return false
		}
	}
	for _, pub := range []string{
		"health", "healthz", "ready", "readyz", "live", "livez", "ping",
		"metrics", "version", "public", "favicon", "robots",
		"login", "signin", "signup", "logout", "callback",
	} {
		if _, ok := handlerWords[pub]; ok {
			return true
		}
	}
	return false
}

func identWordSet(parts ...string) map[string]struct{} {
	words := make(map[string]struct{})
	for _, src := range parts {
		for _, w := range splitIdentWords(src) {
			words[w] = struct{}{}
		}
	}
	return words
}

func targetHasAnyWord(t TargetFunc, includePkg bool, candidates ...string) bool {
	parts := []string{t.FuncName, t.ReceiverType, t.File}
	if includePkg {
		parts = append(parts, t.PackageName, t.PackageDir)
	}
	words := identWordSet(parts...)
	for _, c := range candidates {
		if _, ok := words[c]; ok {
			return true
		}
	}
	return false
}

func findHeaderCI(headers map[string]string, name string) (string, bool) {
	for _, k := range sortedHeaderKeys(headers) {
		if strings.EqualFold(k, name) {
			return headers[k], true
		}
	}
	return "", false
}

func sortedHeaderKeys(headers map[string]string) []string {
	if len(headers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// IsAuthTaggedTarget infers whether an HTTP endpoint target represents an authenticated or
// privileged handler using token-boundary word splitting so substrings like "ping" in "shipping"
// do not shadow privileged handlers.
func IsAuthTaggedTarget(t TargetFunc) bool {
	words := identWordSet(t.FuncName, t.ReceiverType, t.File)

	// Unauthenticated public/auth-entry endpoints never fail auth-strip checks unless explicitly
	// marked with a strong privileged role token (admin/internal/private/protected/rbac/secret).
	hasStrongPriv := false
	for _, w := range []string{"admin", "rbac", "secret", "private", "protected", "internal", "billing", "payment"} {
		if _, ok := words[w]; ok {
			hasStrongPriv = true
			break
		}
	}

	for _, pub := range []string{
		"health", "healthz", "ready", "readyz", "live", "livez", "ping",
		"metrics", "version", "public", "favicon", "robots",
		"login", "signin", "signup", "register", "logout", "callback", "oauth",
	} {
		if _, ok := words[pub]; ok && !hasStrongPriv {
			return false
		}
	}

	if hasStrongPriv {
		return true
	}

	for _, priv := range []string{
		"auth", "authz", "token", "session", "jwt",
		"account", "profile", "user", "users",
		"delete", "update", "create", "webhook",
	} {
		if _, ok := words[priv]; ok {
			return true
		}
	}
	return false
}

func splitIdentWords(s string) []string {
	if s == "" {
		return nil
	}
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}
