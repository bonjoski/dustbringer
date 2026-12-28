package oracle

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// FailureClass constants classify how a counterfactual input broke a defensive target.
const (
	FailureBypass  = "bypass"
	FailurePanic   = "panic"
	FailureReDoS   = "redos"
	FailureHang    = "hang"
	FailureHTTP500 = "http_500"
	FailureOOM     = "oom"
)

// Deterministic oracle bounds defined by RFC-2026-12-15-92 Section 3.2.
const (
	ReDoSThreshold        = 50 * time.Millisecond
	ReDoSMaxInputBytes    = 64
	ParserHangThreshold   = 250 * time.Millisecond
	ParserAllocSpikeBytes = uint64(64 << 20) // 64 MiB
	ParserMaxInputBytes   = 4 << 10          // 4 KiB
)

// Observation records the sandboxed execution outcome of one mutated input against a TargetFunc.
type Observation struct {
	Target          TargetFunc
	PayloadClass    string
	InputExpr       string
	RawBytes        []byte
	Panicked        bool
	PanicValue      string
	TimedOut        bool
	Duration        time.Duration
	AllocBytes      uint64
	HasErrorReturn  bool
	ReturnedError   bool
	ErrorText       string
	HasBoolReturn   bool
	ReturnedBool    bool
	HasStringReturn bool
	ReturnedString  string
	HTTPStatus      int
	HTTPHeaders     map[string]string
	HTTPBody        string
	RequiresAuth    bool
	FuzzFailed      bool
}

// Verdict captures the deterministic oracle decision for an Observation.
type Verdict struct {
	Broken       bool   `json:"broken"`
	FailureClass string `json:"failure_class,omitempty"`
	RuleID       string `json:"rule_id,omitempty"`
	RuntimeWhy   string `json:"runtime_why,omitempty"`
}

// ToCounterexample converts a breaking Verdict and its Observation into a Counterexample record.
func (v Verdict) ToCounterexample(obs Observation, minimizedSteps int) Counterexample {
	raw := make([]byte, len(obs.RawBytes))
	copy(raw, obs.RawBytes)
	return Counterexample{
		Target:         obs.Target,
		InputExpr:      obs.InputExpr,
		RawBytes:       raw,
		FailureClass:   v.FailureClass,
		PayloadClass:   obs.PayloadClass,
		RuleID:         v.RuleID,
		RuntimeWhy:     v.RuntimeWhy,
		MinimizedSteps: minimizedSteps,
	}
}

// Evaluate applies the typed deterministic bypass oracle matching obs.Target.
func Evaluate(obs Observation) Verdict {
	if obs.Target.Surface == SurfaceGoFuzz {
		return evaluateGoFuzz(obs)
	}
	if obs.Target.Surface == SurfaceHTTPHandler || obs.Target.Archetype == ArchetypeHTTPEndpoint {
		return evaluateHTTPEndpoint(obs)
	}

	switch obs.Target.Archetype {
	case ArchetypePathSanitizer:
		return evaluatePathSanitizer(obs)
	case ArchetypeSSRFValidator:
		return evaluateSSRFValidator(obs)
	case ArchetypeAuthRegex:
		return evaluateAuthRegex(obs)
	case ArchetypeParser:
		return evaluateParser(obs)
	default:
		return evaluateGenericFailure(obs)
	}
}

func evaluateGenericFailure(obs Observation) Verdict {
	if obs.Panicked {
		return panicVerdict(obs.PanicValue)
	}
	if obs.TimedOut {
		return hangVerdict(obs.Duration)
	}
	return Verdict{}
}

func panicVerdict(val string) Verdict {
	why := "target panicked on adversarial input"
	if val != "" {
		why = fmt.Sprintf("target panicked on adversarial input: %s", truncateText(val, 160))
	}
	return Verdict{
		Broken:       true,
		FailureClass: FailurePanic,
		RuleID:       "oracle.runtime.panic",
		RuntimeWhy:   why,
	}
}

func hangVerdict(d time.Duration) Verdict {
	return Verdict{
		Broken:       true,
		FailureClass: FailureHang,
		RuleID:       "oracle.runtime.hang",
		RuntimeWhy:   fmt.Sprintf("execution exceeded time budget (%s)", d.Round(time.Millisecond)),
	}
}

// targetAccepted reports whether a validator function or method indicated acceptance
// (returning nil error and/or true bool).
func targetAccepted(obs Observation) bool {
	if obs.HasErrorReturn && obs.ReturnedError {
		return false
	}
	if obs.HasBoolReturn {
		return obs.ReturnedBool
	}
	return obs.HasErrorReturn
}

func evaluatePathSanitizer(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}

	if obs.HasStringReturn {
		if obs.HasErrorReturn && obs.ReturnedError {
			return Verdict{}
		}
		if obs.HasBoolReturn && !obs.ReturnedBool {
			return Verdict{}
		}
		if reason, unsafe := IsUnsafePath(obs.ReturnedString); unsafe {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.path.unsafe_output",
				RuntimeWhy:   fmt.Sprintf("path sanitizer returned unsafe path %q (%s)", truncateText(obs.ReturnedString, 120), reason),
			}
		}
		if obs.ReturnedString != "" {
			return Verdict{}
		}
	}

	if targetAccepted(obs) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.path.accepted_traversal",
			RuntimeWhy:   fmt.Sprintf("path sanitizer accepted adversarial payload (%s) without error/false rejection", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func evaluateSSRFValidator(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}
	if targetAccepted(obs) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.ssrf.accepted_internal_target",
			RuntimeWhy:   fmt.Sprintf("SSRF/URL validator accepted adversarial target (%s) without rejection", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func evaluateAuthRegex(obs Observation) Verdict {
	if obs.Panicked {
		return panicVerdict(obs.PanicValue)
	}
	// Classify bounded <=64B regex stalls before generic hang so timed-out ReDoS reports accurately.
	if len(obs.RawBytes) <= ReDoSMaxInputBytes && obs.Duration > ReDoSThreshold {
		return Verdict{
			Broken:       true,
			FailureClass: FailureReDoS,
			RuleID:       "oracle.auth.redos",
			RuntimeWhy:   fmt.Sprintf("regex/auth check took %s (>%s) on %d-byte input (ReDoS backtracking)", obs.Duration.Round(time.Millisecond), ReDoSThreshold, len(obs.RawBytes)),
		}
	}
	if obs.TimedOut {
		return hangVerdict(obs.Duration)
	}
	if targetAccepted(obs) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.auth.accepted_bypass",
			RuntimeWhy:   fmt.Sprintf("auth/allowlist guard accepted adversarial input (%s)", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func evaluateParser(obs Observation) Verdict {
	if obs.Panicked {
		return panicVerdict(obs.PanicValue)
	}
	if obs.TimedOut || (len(obs.RawBytes) <= ParserMaxInputBytes && obs.Duration > ParserHangThreshold) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureHang,
			RuleID:       "oracle.parser.cpu_hang",
			RuntimeWhy:   fmt.Sprintf("parser exceeded %s CPU budget (%s) on %d-byte bounded input", ParserHangThreshold, obs.Duration.Round(time.Millisecond), len(obs.RawBytes)),
		}
	}
	if obs.AllocBytes > ParserAllocSpikeBytes {
		return Verdict{
			Broken:       true,
			FailureClass: FailureOOM,
			RuleID:       "oracle.parser.alloc_spike",
			RuntimeWhy:   fmt.Sprintf("parser allocated %d MiB (>64 MiB limit) on %d-byte bounded input", obs.AllocBytes>>20, len(obs.RawBytes)),
		}
	}
	return Verdict{}
}

func evaluateGoFuzz(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}
	if obs.FuzzFailed {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.fuzz.invariant_failed",
			RuntimeWhy:   fmt.Sprintf("existing Fuzz* target failed invariant on adversarial seed (%s)", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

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
		if reason, injected := detectHeaderInjection(obs.HTTPHeaders); injected {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.http.header_injection",
				RuntimeWhy:   reason,
			}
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

	case "http_hpp":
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
				return Verdict{
					Broken:       true,
					FailureClass: FailureBypass,
					RuleID:       "oracle.http.hpp_traversal",
					RuntimeWhy:   reason,
				}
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

	case "http_path_traversal":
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
				return Verdict{
					Broken:       true,
					FailureClass: FailureBypass,
					RuleID:       "oracle.http.reflected_probe",
					RuntimeWhy:   reason,
				}
			}
		}

	case "http_xss_echo":
		if obs.HTTPStatus != 400 && obs.HTTPStatus != 403 && obs.HTTPStatus != 422 {
			if reason, reflected := ContainsHTTPTraversalOrXSS(obs.HTTPBody, obs.RawBytes, obs.HTTPHeaders); reflected {
				return Verdict{
					Broken:       true,
					FailureClass: FailureBypass,
					RuleID:       "oracle.http.reflected_probe",
					RuntimeWhy:   reason,
				}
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

	traversalMarkers := []string{
		"root:x:0:0:",
		"[boot loader]",
	}
	for _, marker := range traversalMarkers {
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
	words := make(map[string]struct{})
	for _, w := range splitIdentWords(t.FuncName) {
		words[w] = struct{}{}
	}
	for _, w := range splitIdentWords(t.ReceiverType) {
		words[w] = struct{}{}
	}
	for _, w := range splitIdentWords(t.File) {
		words[w] = struct{}{}
	}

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

func classLabel(class string) string {
	if class == "" {
		return "unspecified"
	}
	return class
}

func truncateText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	if cut == 0 && len(s) > 0 {
		_, size := utf8.DecodeRuneInString(s)
		cut = size
	}
	return s[:cut] + "..."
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
