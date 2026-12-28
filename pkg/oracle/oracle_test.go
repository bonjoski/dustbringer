package oracle_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/bonjoski/dustbringer/pkg/oracle"
)

func TestSortTargets_MergesDuplicatesAndArchetypeRank(t *testing.T) {
	in := []oracle.TargetFunc{
		{
			PackageDir:  "pkg/net",
			File:        "ssrf.go",
			FuncName:    "CheckURL",
			Surface:     oracle.SurfaceFunction,
			Archetype:   oracle.ArchetypeParser,
			StartLine:   0,
			EndLine:     0,
		},
		{
			PackageDir:  "pkg/net",
			File:        "ssrf.go",
			FuncName:    "CheckURL",
			Surface:     oracle.SurfaceFunction,
			Archetype:   oracle.ArchetypeSSRFValidator,
			StartLine:   12,
			EndLine:     24,
		},
	}

	got := oracle.SortTargets(in)
	if len(got) != 1 {
		t.Fatalf("got %d targets, want 1", len(got))
	}
	if got[0].Archetype != oracle.ArchetypeSSRFValidator {
		t.Fatalf("archetype=%s, want %s", got[0].Archetype, oracle.ArchetypeSSRFValidator)
	}
	if got[0].StartLine != 12 || got[0].EndLine != 24 {
		t.Fatalf("lines=%d..%d, want 12..24", got[0].StartLine, got[0].EndLine)
	}
}

func TestEvaluate_PathSanitizer(t *testing.T) {
	target := oracle.TargetFunc{
		FuncName:  "CleanArchivePath",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypePathSanitizer,
	}

	cases := []struct {
		name         string
		obs          oracle.Observation
		wantBroken   bool
		wantClass    string
	}{
		{
			name: "naive filepath.Clean passes URL-encoded traversal",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_url_encoded",
				RawBytes:        []byte("%2e%2e/etc/passwd"),
				HasStringReturn: true,
				HasErrorReturn:  true,
				ReturnedString:  "%2e%2e/etc/passwd",
				ReturnedError:   false,
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "double-encoded traversal output",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_double_encoded",
				RawBytes:        []byte("%252e%252e%252fetc%252fpasswd"),
				HasStringReturn: true,
				ReturnedString:  "%252e%252e%252fetc%252fpasswd",
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "NFKC fullwidth dot-dot output",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_nfkc_homoglyph",
				RawBytes:        []byte("\uff0e\uff0e/etc/passwd"),
				HasStringReturn: true,
				ReturnedString:  "\uff0e\uff0e/etc/passwd",
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "zero-width space smuggled dot-dot",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_nfkc_homoglyph",
				RawBytes:        []byte(".\u200b./etc/passwd"),
				HasStringReturn: true,
				ReturnedString:  ".\u200b./etc/passwd",
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "UNC path returned without error",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_drive_unc",
				RawBytes:        []byte(`\\127.0.0.1\c$\boot.ini`),
				HasStringReturn: true,
				HasErrorReturn:  true,
				ReturnedString:  `\\127.0.0.1\c$\boot.ini`,
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "empty output without error bypass",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_traversal",
				RawBytes:        []byte("../etc/passwd"),
				HasStringReturn: true,
				HasErrorReturn:  true,
				ReturnedString:  "",
				ReturnedError:   false,
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "pure validator returns nil error",
			obs: oracle.Observation{
				Target:         target,
				PayloadClass:   "path_traversal",
				RawBytes:       []byte("../etc/passwd"),
				HasErrorReturn: true,
				ReturnedError:  false,
			},
			wantBroken: true,
			wantClass:  oracle.FailureBypass,
		},
		{
			name: "hardened sanitizer rejects with error",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_url_encoded",
				RawBytes:        []byte("%2e%2e/etc/passwd"),
				HasStringReturn: true,
				HasErrorReturn:  true,
				ReturnedString:  "",
				ReturnedError:   true,
			},
			wantBroken: false,
		},
		{
			name: "hardened sanitizer strips traversal to safe relative leaf",
			obs: oracle.Observation{
				Target:          target,
				PayloadClass:    "path_traversal",
				RawBytes:        []byte("../report.pdf"),
				HasStringReturn: true,
				HasErrorReturn:  true,
				ReturnedString:  "report.pdf",
				ReturnedError:   false,
			},
			wantBroken: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := oracle.Evaluate(tc.obs)
			if v.Broken != tc.wantBroken {
				t.Fatalf("Broken=%v, want %v (verdict=%+v)", v.Broken, tc.wantBroken, v)
			}
			if tc.wantBroken && v.FailureClass != tc.wantClass {
				t.Fatalf("FailureClass=%q, want %q", v.FailureClass, tc.wantClass)
			}
		})
	}
}

func TestEvaluate_SSRFAndAuthRegexAndParser(t *testing.T) {
	ssrfTarget := oracle.TargetFunc{
		FuncName:  "ValidateTargetURL",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypeSSRFValidator,
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:         ssrfTarget,
		PayloadClass:   "ssrf_ipv4_mapped_v6",
		RawBytes:       []byte("http://[::ffff:127.0.0.1]/"),
		HasErrorReturn: true,
		ReturnedError:  false,
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected SSRF bypass verdict, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:         ssrfTarget,
		PayloadClass:   "ssrf_ipv4_mapped_v6",
		HasErrorReturn: true,
		ReturnedError:  true,
	}); v.Broken {
		t.Fatalf("expected rejected SSRF to pass, got %+v", v)
	}

	authTarget := oracle.TargetFunc{
		FuncName:  "CheckToken",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypeAuthRegex,
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:        authTarget,
		PayloadClass:  "auth_redos",
		RawBytes:      bytes.Repeat([]byte("a"), 48),
		Duration:      75 * time.Millisecond,
		HasBoolReturn: true,
		ReturnedBool:  false,
	}); !v.Broken || v.FailureClass != oracle.FailureReDoS {
		t.Fatalf("expected ReDoS verdict, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:        authTarget,
		PayloadClass:  "auth_nfkc_homoglyph",
		RawBytes:      []byte("\uff41\uff44\uff4d\uff49\uff4e"),
		Duration:      2 * time.Millisecond,
		HasBoolReturn: true,
		ReturnedBool:  true,
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected auth NFKC bypass verdict, got %+v", v)
	}

	parserTarget := oracle.TargetFunc{
		FuncName:  "DecodeConfig",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypeParser,
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:        parserTarget,
		PayloadClass:  "parser_entity_expansion",
		RawBytes:      []byte("a: &a [x]"),
		AllocBytes:    70 << 20,
		HasErrorReturn: true,
		ReturnedError: false,
	}); !v.Broken || v.FailureClass != oracle.FailureOOM {
		t.Fatalf("expected parser OOM verdict, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:        parserTarget,
		PayloadClass:  "parser_deep_nesting",
		RawBytes:      []byte("[[["),
		Duration:      300 * time.Millisecond,
		HasErrorReturn: true,
		ReturnedError: true,
	}); !v.Broken || v.FailureClass != oracle.FailureHang {
		t.Fatalf("expected parser hang verdict, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:        parserTarget,
		PayloadClass:  "parser_numeric_utf8",
		RawBytes:      []byte("\xff\xfe"),
		Duration:      1 * time.Millisecond,
		AllocBytes:    1024,
		HasErrorReturn: true,
		ReturnedError: true,
	}); v.Broken {
		t.Fatalf("expected clean parser rejection to pass, got %+v", v)
	}
}

func TestEvaluate_HTTPEndpointAndGoFuzz(t *testing.T) {
	adminHandler := oracle.TargetFunc{
		FuncName:  "HandleAdminUpdate",
		Surface:   oracle.SurfaceHTTPHandler,
		Archetype: oracle.ArchetypeHTTPEndpoint,
	}
	healthHandler := oracle.TargetFunc{
		FuncName:  "HandleHealth",
		Surface:   oracle.SurfaceHTTPHandler,
		Archetype: oracle.ArchetypeHTTPEndpoint,
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_auth_strip",
		HTTPStatus:   200,
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected unauthenticated admin acceptance to fail, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       healthHandler,
		PayloadClass: "http_auth_strip",
		HTTPStatus:   200,
	}); v.Broken {
		t.Fatalf("expected public health endpoint to allow unauthenticated GET, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_xss_echo",
		HTTPStatus:   500,
	}); !v.Broken || v.FailureClass != oracle.FailureHTTP500 {
		t.Fatalf("expected 500 verdict, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_hpp",
		HTTPStatus:   400,
		HTTPBody:     "goroutine 1 [running]:\nmain.go:42 +0x1a",
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected stack trace leak verdict, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       healthHandler,
		PayloadClass: "http_xss_echo",
		HTTPStatus:   200,
		HTTPHeaders:  map[string]string{"Content-Type": "text/html"},
		HTTPBody:     "hello <script>alert(1)</script>",
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected XSS echo verdict, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       healthHandler,
		PayloadClass: "http_xss_echo",
		HTTPStatus:   400,
		HTTPHeaders:  map[string]string{"Content-Type": "text/html"},
		HTTPBody:     "bad request <script>alert(1)</script>",
	}); v.Broken {
		t.Fatalf("expected 400 rejection not to trigger reflected probe, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_header_injection",
		HTTPStatus:   302,
		HTTPHeaders:  map[string]string{"Location": "https://evil.example/login"},
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected header injection redirect verdict, got %+v", v)
	}

	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_duplicate_json",
		HTTPStatus:   200,
		HTTPBody:     `{"role":"admin"}`,
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected duplicate JSON privilege echo verdict, got %+v", v)
	}

	fuzzTarget := oracle.TargetFunc{
		FuncName:  "FuzzDecode",
		Surface:   oracle.SurfaceGoFuzz,
		Archetype: oracle.ArchetypeParser,
	}
	v := oracle.Evaluate(oracle.Observation{
		Target:       fuzzTarget,
		PayloadClass: "parser_deep_nesting",
		InputExpr:    `"[[["`,
		RawBytes:     []byte("[[["),
		FuzzFailed:   true,
	})
	if !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected fuzz failure verdict, got %+v", v)
	}
	ce := v.ToCounterexample(oracle.Observation{
		Target:    fuzzTarget,
		InputExpr: `"[[["`,
		RawBytes:  []byte("[[["),
	}, 4)
	if ce.MinimizedSteps != 4 || string(ce.RawBytes) != "[[[" {
		t.Fatalf("unexpected counterexample: %+v", ce)
	}
}

func TestEvaluate_Round2RegressionCases(t *testing.T) {
	// 1. IsUnsafePath: malformed % after %2e%2e, fullwidth ASCII letters/colon, leading space drive letter.
	for _, p := range []string{
		"%2e%2e/100%safe/secret.txt",
		"/\uff45\uff54\uff43/passwd",
		" C:\\Windows\\System32",
		"\uff23\uff1a\\Windows\\System32",
	} {
		if _, unsafe := oracle.IsUnsafePath(p); !unsafe {
			t.Errorf("IsUnsafePath(%q) unexpectedly returned safe", p)
		}
	}

	// 2. IsAuthTaggedTarget: word-boundary matching avoids substring collisions ("ping" in "shipping").
	if !oracle.IsAuthTaggedTarget(oracle.TargetFunc{FuncName: "HandleCreateShippingOrder", File: "pkg/admin/shipping.go"}) {
		t.Errorf("expected HandleCreateShippingOrder in pkg/admin/shipping.go to require auth")
	}
	if oracle.IsAuthTaggedTarget(oracle.TargetFunc{FuncName: "HandleAuthLogin", File: "pkg/http/auth.go"}) {
		t.Errorf("expected HandleAuthLogin to be treated as public login endpoint")
	}
	if !oracle.IsAuthTaggedTarget(oracle.TargetFunc{FuncName: "HandleAdminMetrics", File: "pkg/http/admin.go"}) {
		t.Errorf("expected HandleAdminMetrics to require auth")
	}

	// 3. AuthRegex: timed-out <=64B input classifies as ReDoS rather than generic hang.
	authTarget := oracle.TargetFunc{FuncName: "CheckToken", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypeAuthRegex}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       authTarget,
		PayloadClass: "auth_redos",
		RawBytes:     bytes.Repeat([]byte("a"), 49),
		TimedOut:     true,
		Duration:     10 * time.Second,
	}); !v.Broken || v.FailureClass != oracle.FailureReDoS {
		t.Fatalf("expected FailureReDoS on timed-out 49B probe, got %+v", v)
	}

	// 4. HTTP HPP and header-injection completeness + deterministic header ordering.
	adminHandler := oracle.TargetFunc{FuncName: "HandleAdminOrder", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_hpp",
		HTTPStatus:   302,
		HTTPHeaders:  map[string]string{"Location": "http://127.0.0.1/"},
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected HPP loopback redirect bypass, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_hpp",
		HTTPStatus:   200,
		HTTPBody:     `{"role":"admin"}`,
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected HPP privilege override bypass, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_header_injection",
		HTTPStatus:   302,
		HTTPHeaders:  map[string]string{"Location": "https://127.0.0.1/callback"},
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected header injection loopback redirect bypass, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_header_injection",
		HTTPStatus:   200,
		HTTPBody:     `<a href="https://evil.example/reset">reset</a>`,
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected host-header body poisoning bypass, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		RequiresAuth: true,
		PayloadClass: "http_header_injection",
		InputExpr:    `httptest.NewRequest("GET", "/", nil)`,
		HTTPStatus:   200,
		HTTPBody:     "ok",
	}); v.Broken {
		t.Fatalf("expected clean authenticated Host probe without X-Original-URL/X-Rewrite-URL to pass, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		RequiresAuth: true,
		PayloadClass: "http_header_injection",
		InputExpr:    `func() *http.Request { req := httptest.NewRequest("GET", "/", nil); req.Header.Set("X-Original-URL", "/admin"); return req }()`,
		HTTPStatus:   200,
		HTTPBody:     "ok",
	}); !v.Broken || v.FailureClass != oracle.FailureBypass {
		t.Fatalf("expected X-Original-URL ACL bypass, got %+v", v)
	}

	// Determinism across repeated evaluations with multiple headers.
	first := oracle.Evaluate(oracle.Observation{
		Target:       adminHandler,
		PayloadClass: "http_header_injection",
		HTTPStatus:   302,
		HTTPHeaders:  map[string]string{"Location": "https://evil.example/", "X-Dustbringer-Injected": "true"},
	})
	for i := 0; i < 20; i++ {
		again := oracle.Evaluate(oracle.Observation{
			Target:       adminHandler,
			PayloadClass: "http_header_injection",
			HTTPStatus:   302,
			HTTPHeaders:  map[string]string{"Location": "https://evil.example/", "X-Dustbringer-Injected": "true"},
		})
		if again.RuntimeWhy != first.RuntimeWhy {
			t.Fatalf("non-deterministic header diagnostic: %q vs %q", again.RuntimeWhy, first.RuntimeWhy)
		}
	}
}

func FuzzIsUnsafePath(f *testing.F) {
	seeds := []string{
		"",
		"report.pdf",
		"../etc/passwd",
		"%2e%2e/etc/passwd",
		"%252e%252e%252fetc%252fpasswd",
		"\uff0e\uff0e/etc/passwd",
		".\u200b./etc/passwd",
		`\\127.0.0.1\c$\boot.ini`,
		"C:../../secret",
		"safe.txt\x00../etc/passwd",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = oracle.IsUnsafePath(raw)
	})
}

func TestIsAdversarialCandidate_PreventsBenignShrinkage(t *testing.T) {
	pathTarget := oracle.TargetFunc{FuncName: "Clean", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypePathSanitizer}
	if !oracle.IsAdversarialCandidate(pathTarget, oracle.FailureBypass, "path_url_encoded", "oracle.path.accepted_traversal", []byte("%2e%2e")) {
		t.Fatalf("expected %%2e%%2e to remain adversarial")
	}
	if oracle.IsAdversarialCandidate(pathTarget, oracle.FailureBypass, "path_url_encoded", "oracle.path.accepted_traversal", []byte("safe")) {
		t.Fatalf("benign path unexpectedly marked adversarial")
	}

	ssrfTarget := oracle.TargetFunc{FuncName: "CheckURL", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypeSSRFValidator}
	if !oracle.IsAdversarialCandidate(ssrfTarget, oracle.FailureBypass, "ssrf_ipv4_mapped_v6", "", []byte("::ffff:127.0.0.1")) {
		t.Fatalf("expected ::ffff:127.0.0.1 to remain adversarial")
	}
	if oracle.IsAdversarialCandidate(ssrfTarget, oracle.FailureBypass, "ssrf_userinfo_confusion", "", []byte("http://allowed.example")) {
		t.Fatalf("benign allowed.example unexpectedly marked adversarial")
	}

	authTarget := oracle.TargetFunc{FuncName: "Allow", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypeAuthRegex}
	if !oracle.IsAdversarialCandidate(authTarget, oracle.FailureBypass, "auth_case_delimiter", "", []byte("\nadmin")) {
		t.Fatalf("expected newline delimiter to remain adversarial")
	}
	if oracle.IsAdversarialCandidate(authTarget, oracle.FailureBypass, "auth_case_delimiter", "", []byte("allowed")) {
		t.Fatalf("benign lowercase token unexpectedly marked adversarial")
	}
	if !oracle.IsAdversarialCandidate(authTarget, oracle.FailurePanic, "auth_token_confusion", "", []byte("")) {
		t.Fatalf("panic failure should allow shrinking down to empty input")
	}
}

func TestEvaluate_MCPDCRWildcardCORSAndDNSRebindingCSRF(t *testing.T) {
	mcpHandler := oracle.TargetFunc{
		PackageName: "mcp",
		File:        "pkg/mcp/http_sse.go",
		FuncName:    "ServeHTTP",
		Surface:     oracle.SurfaceHTTPHandler,
		Archetype:   oracle.ArchetypeHTTPEndpoint,
	}

	// 1. Wildcard CORS fails regardless of target name.
	if v := oracle.Evaluate(oracle.Observation{
		Target:       oracle.TargetFunc{FuncName: "HandleStatus", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint},
		PayloadClass: "http_dns_rebinding_csrf",
		HTTPStatus:   403,
		HTTPHeaders:  map[string]string{"Access-Control-Allow-Origin": "*"},
	}); !v.Broken || v.RuleID != "oracle.http.wildcard_cors" {
		t.Fatalf("expected wildcard CORS failure, got %+v", v)
	}

	// 2. Unauthenticated POST /register returning 201 on MCP target fails.
	if v := oracle.Evaluate(oracle.Observation{
		Target:       mcpHandler,
		PayloadClass: "http_dcr_unauth",
		InputExpr:    `httptest.NewRequest("POST", "/register", nil)`,
		HTTPStatus:   201,
	}); !v.Broken || v.RuleID != "oracle.http.dcr_unauth_accept" {
		t.Fatalf("expected DCR unauth failure, got %+v", v)
	}

	// 3. DNS-rebinding Host / cross-origin Origin returning 200 on MCP target fails.
	if v := oracle.Evaluate(oracle.Observation{
		Target:       mcpHandler,
		PayloadClass: "http_dns_rebinding_csrf",
		InputExpr:    `func() *http.Request { req := httptest.NewRequest("POST", "/mcp", nil); req.Header.Set("Origin", "https://attacker.example"); return req }()`,
		HTTPStatus:   200,
	}); !v.Broken || v.RuleID != "oracle.http.dns_rebinding_csrf_accept" {
		t.Fatalf("expected DNS-rebinding CSRF failure, got %+v", v)
	}

	// 3b. Unauthenticated POST /register requires /register path in InputExpr.
	if v := oracle.Evaluate(oracle.Observation{
		Target:       mcpHandler,
		PayloadClass: "http_dcr_unauth",
		InputExpr:    `httptest.NewRequest("POST", "/", nil)`,
		HTTPStatus:   200,
	}); v.Broken {
		t.Fatalf("expected DCR check with shrunk / path not to false-positive, got %+v", v)
	}
	if v := oracle.Evaluate(oracle.Observation{
		Target:       mcpHandler,
		PayloadClass: "http_dcr_unauth",
		InputExpr:    `httptest.NewRequest("POST", "/register", nil)`,
		HTTPStatus:   201,
	}); !v.Broken || v.RuleID != "oracle.http.dcr_unauth_accept" {
		t.Fatalf("expected DCR failure on /register, got %+v", v)
	}

	// 3c. Comma-joined wildcard CORS and null origin reflection fail; public signup & mcp health handlers do NOT false-positive.
	for _, hdr := range []string{"http://127.0.0.1:3000, *", "null"} {
		if v := oracle.Evaluate(oracle.Observation{
			Target:       oracle.TargetFunc{FuncName: "HandleStatus", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint},
			PayloadClass: "http_dns_rebinding_csrf",
			HTTPStatus:   403,
			HTTPHeaders:  map[string]string{"Access-Control-Allow-Origin": hdr},
		}); !v.Broken || v.RuleID != "oracle.http.wildcard_cors" {
			t.Fatalf("expected unsafe CORS failure for %q, got %+v", hdr, v)
		}
	}

	signupHandler := oracle.TargetFunc{FuncName: "HandleUserRegister", File: "pkg/users/signup.go", PackageName: "users", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint}
	if oracle.IsDCRTaggedTarget(signupHandler) || oracle.IsMCPOrLoopbackHTTPTarget(signupHandler) {
		t.Fatalf("public user signup handler should not be tagged as MCP/DCR")
	}
	mcpHealthHandler := oracle.TargetFunc{FuncName: "HandleHealth", File: "pkg/mcp/health.go", PackageName: "mcp", PackageDir: "pkg/mcp", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint}
	if oracle.IsDCRTaggedTarget(mcpHealthHandler) || oracle.IsMCPOrLoopbackHTTPTarget(mcpHealthHandler) {
		t.Fatalf("public HandleHealth inside pkg/mcp should not be tagged as MCP/DCR")
	}

	// 4. Hardened MCP handler returning 403 without unsafe CORS passes cleanly.
	for _, cls := range []string{"http_dcr_unauth", "http_dns_rebinding_csrf"} {
		if v := oracle.Evaluate(oracle.Observation{
			Target:       mcpHandler,
			PayloadClass: cls,
			HTTPStatus:   403,
			HTTPHeaders:  map[string]string{"X-Content-Type-Options": "nosniff"},
		}); v.Broken {
			t.Fatalf("expected hardened %s 403 to pass, got %+v", cls, v)
		}
	}
}
