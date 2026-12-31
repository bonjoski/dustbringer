package mutate_test

import (
	"go/parser"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func TestCorpora_DeterminismAndBounds(t *testing.T) {
	archetypes := []oracle.Archetype{
		oracle.ArchetypePathSanitizer,
		oracle.ArchetypeSSRFValidator,
		oracle.ArchetypeAuthRegex,
		oracle.ArchetypeParser,
		oracle.ArchetypeHTTPEndpoint,
	}

	for _, arch := range archetypes {
		first := mutate.CorpusForArchetype(arch)
		second := mutate.CorpusForArchetype(arch)
		if len(first) == 0 {
			t.Fatalf("CorpusForArchetype(%s) returned empty slice", arch)
		}
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("CorpusForArchetype(%s) is non-deterministic", arch)
		}

		seenIDs := make(map[string]struct{}, len(first))
		for _, m := range first {
			if m.ID == "" || m.Class == "" || m.InputExpr == "" {
				t.Fatalf("incomplete mutation in %s: %+v", arch, m)
			}
			if _, dup := seenIDs[m.ID]; dup {
				t.Fatalf("duplicate mutation ID %q in %s", m.ID, arch)
			}
			seenIDs[m.ID] = struct{}{}
			if m.Class == mutate.ClassAuthReDoS && len(m.RawBytes) > oracle.ReDoSMaxInputBytes {
				t.Fatalf("ReDoS payload %s exceeds %dB (%dB)", m.ID, oracle.ReDoSMaxInputBytes, len(m.RawBytes))
			}
			if arch == oracle.ArchetypeParser && len(m.RawBytes) > oracle.ParserMaxInputBytes {
				t.Fatalf("Parser payload %s exceeds %dB (%dB)", m.ID, oracle.ParserMaxInputBytes, len(m.RawBytes))
			}
			if arch == oracle.ArchetypeHTTPEndpoint && m.HTTP == nil {
				t.Fatalf("HTTP mutation %s missing HTTPRequestSpec", m.ID)
			}
		}
	}

	httpCorpus := mutate.HTTPEndpointCorpus()
	wantHTTPClasses := map[string]bool{
		mutate.ClassHTTPAuthStrip:        false,
		mutate.ClassHTTPHPP:              false,
		mutate.ClassHTTPHeaderInjection:  false,
		mutate.ClassHTTPPathTraversal:    false,
		mutate.ClassHTTPDuplicateJSON:    false,
		mutate.ClassHTTPOversizedBody:    false,
		mutate.ClassHTTPXSSEcho:          false,
		mutate.ClassHTTPDCRUnauth:        false,
		mutate.ClassHTTPDNSRebindingCSRF: false,
	}
	for _, m := range httpCorpus {
		if _, ok := wantHTTPClasses[m.Class]; ok {
			wantHTTPClasses[m.Class] = true
		}
	}
	for cls, seen := range wantHTTPClasses {
		if !seen {
			t.Errorf("HTTPEndpointCorpus missing required class %q", cls)
		}
	}
}

func TestCorpusForTarget_GoFuzzAndAllPayloadClasses(t *testing.T) {
	targets := []oracle.TargetFunc{
		{FuncName: "Clean", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypePathSanitizer},
		{FuncName: "ServeHTTP", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint},
		{FuncName: "FuzzAll", Surface: oracle.SurfaceGoFuzz, Archetype: ""},
	}
	classes := mutate.AllPayloadClasses(targets)
	if len(classes) < 10 {
		t.Fatalf("expected combined payload classes across surfaces, got %v", classes)
	}
	for i := 1; i < len(classes); i++ {
		if classes[i-1] >= classes[i] {
			t.Fatalf("AllPayloadClasses not strictly sorted/deduped: %v", classes)
		}
	}
}

func TestExpandSeed_DeterministicGrammar(t *testing.T) {
	p := mutate.ExpandSeed(oracle.ArchetypePathSanitizer, "secret.db")
	if len(p) < 5 {
		t.Fatalf("expected >=5 path grammar variants, got %d", len(p))
	}
	s := mutate.ExpandSeed(oracle.ArchetypeSSRFValidator, "127.0.0.1")
	if len(s) < 4 {
		t.Fatalf("expected >=4 SSRF grammar variants, got %d", len(s))
	}
	a := mutate.ExpandSeed(oracle.ArchetypeAuthRegex, "admin")
	if len(a) < 5 {
		t.Fatalf("expected >=5 auth grammar variants, got %d", len(a))
	}
	h := mutate.ExpandSeed(oracle.ArchetypeHTTPEndpoint, "/api/users")
	if len(h) < 4 || h[0].HTTP == nil {
		t.Fatalf("expected >=4 HTTP grammar variants, got %+v", h)
	}
	pr := mutate.ExpandSeed(oracle.ArchetypeParser, `{"ok":true}`)
	if len(pr) < 4 {
		t.Fatalf("expected >=4 parser grammar variants, got %d", len(pr))
	}

	// URL-seeded and host:port-seeded SSRF grammar extract bare host cleanly.
	ssrfFromURL := mutate.ExpandSeed(oracle.ArchetypeSSRFValidator, "https://api.example.com/v1")
	if strings.Contains(string(ssrfFromURL[0].RawBytes), "https://") {
		t.Fatalf("expected extracted hostname without nested scheme, got %q", string(ssrfFromURL[0].RawBytes))
	}
	ssrfHostPort := mutate.ExpandSeed(oracle.ArchetypeSSRFValidator, "127.0.0.1:8080")
	if string(ssrfHostPort[0].RawBytes) != "http://[::ffff:127.0.0.1]/" {
		t.Fatalf("expected port stripped in IPv6 wrapper, got %q", string(ssrfHostPort[0].RawBytes))
	}

	// FormatHTTPExpr must emit a valid Go expression without block-comment breakout.
	expr := mutate.FormatHTTPExpr(mutate.HTTPRequestSpec{
		Method:  "GET",
		Target:  "/",
		Headers: map[string]string{"X-Test": "*/ panic(1) /*"},
	})
	if strings.Contains(expr, "/* headers:") {
		t.Fatalf("FormatHTTPExpr must not emit block-comment header metadata: %s", expr)
	}
	if _, err := parser.ParseExpr(expr); err != nil {
		t.Fatalf("FormatHTTPExpr returned unparseable Go expression %q: %v", expr, err)
	}
	if !strings.Contains(expr, `req.Header.Set("X-Test", "*/ panic(1) /*")`) {
		t.Fatalf("FormatHTTPExpr missing quoted Header.Set call: %s", expr)
	}
}

func TestCorpora_ConcurrentIsolationN8(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items := mutate.HTTPEndpointCorpus()
			for idx := range items {
				if len(items[idx].RawBytes) > 0 {
					items[idx].RawBytes[0] ^= 0xff
				}
				if items[idx].HTTP != nil && items[idx].HTTP.Headers != nil {
					items[idx].HTTP.Headers["X-Mutated"] = "1"
				}
				cloned := items[idx].Clone()
				if len(cloned.RawBytes) > 0 {
					cloned.RawBytes[0] ^= 0xff
				}
			}
		}()
	}
	wg.Wait()

	fresh := mutate.HTTPEndpointCorpus()
	for _, m := range fresh {
		if m.HTTP != nil && m.HTTP.Headers != nil {
			if _, leaked := m.HTTP.Headers["X-Mutated"]; leaked {
				t.Fatalf("mutated header leaked across corpus calls")
			}
		}
	}
}

func TestEndToEnd_MutatePlusOracleDetectNaiveVsHardened(t *testing.T) {
	// 1. Naive path sanitizer (filepath.Clean only) vs hardened path sanitizer.
	pathTarget := oracle.TargetFunc{
		FuncName:  "CleanArchivePath",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypePathSanitizer,
	}
	naiveClean := func(p string) (string, error) {
		return filepath.Clean(p), nil
	}
	bypasses := 0
	for _, m := range mutate.CorpusForTarget(pathTarget) {
		res, err := naiveClean(string(m.RawBytes))
		v := oracle.Evaluate(oracle.Observation{
			Target:          pathTarget,
			PayloadClass:    m.Class,
			InputExpr:       m.InputExpr,
			RawBytes:        m.RawBytes,
			HasStringReturn: true,
			HasErrorReturn:  true,
			ReturnedString:  res,
			ReturnedError:   err != nil,
		})
		if v.Broken {
			bypasses++
		}
	}
	if bypasses == 0 {
		t.Fatalf("expected naive filepath.Clean to fail counterfactual path oracle")
	}

	// 2. Naive SSRF validator (url.Parse only) catches ::ffff:127.0.0.1 / 0177.0.0.1 bypasses.
	ssrfTarget := oracle.TargetFunc{
		FuncName:  "ValidateURL",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypeSSRFValidator,
	}
	ssrfBypasses := 0
	for _, m := range mutate.CorpusForTarget(ssrfTarget) {
		_, err := url.Parse(string(m.RawBytes))
		v := oracle.Evaluate(oracle.Observation{
			Target:         ssrfTarget,
			PayloadClass:   m.Class,
			InputExpr:      m.InputExpr,
			RawBytes:       m.RawBytes,
			HasErrorReturn: true,
			ReturnedError:  err != nil,
		})
		if v.Broken {
			ssrfBypasses++
		}
	}
	if ssrfBypasses == 0 {
		t.Fatalf("expected naive url.Parse validator to fail SSRF oracle")
	}

	// 3. Naive auth-tagged http.Handler missing auth check and escaping vs hardened handler.
	httpTarget := oracle.TargetFunc{
		FuncName:  "HandleAdminSearch",
		Surface:   oracle.SurfaceHTTPHandler,
		Archetype: oracle.ArchetypeHTTPEndpoint,
	}
	naiveHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("results for " + r.URL.Query().Get("q")))
	})
	hardenedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer secret-") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	var naiveBroken, hardenedBroken int
	for _, m := range mutate.CorpusForTarget(httpTarget) {
		req := httptest.NewRequest(m.HTTP.Method, m.HTTP.Target, strings.NewReader(string(m.HTTP.Body)))
		for k, val := range m.HTTP.Headers {
			req.Header.Set(k, val)
		}

		recNaive := httptest.NewRecorder()
		naiveHandler.ServeHTTP(recNaive, req.Clone(t.Context()))
		if v := oracle.Evaluate(oracle.Observation{
			Target:       httpTarget,
			PayloadClass: m.Class,
			InputExpr:    m.InputExpr,
			RawBytes:     m.RawBytes,
			HTTPStatus:   recNaive.Code,
			HTTPHeaders:  flattenHeader(recNaive.Header()),
			HTTPBody:     recNaive.Body.String(),
		}); v.Broken {
			naiveBroken++
		}

		recHardened := httptest.NewRecorder()
		hardenedHandler.ServeHTTP(recHardened, req.Clone(t.Context()))
		if v := oracle.Evaluate(oracle.Observation{
			Target:       httpTarget,
			PayloadClass: m.Class,
			InputExpr:    m.InputExpr,
			RawBytes:     m.RawBytes,
			HTTPStatus:   recHardened.Code,
			HTTPHeaders:  flattenHeader(recHardened.Header()),
			HTTPBody:     recHardened.Body.String(),
		}); v.Broken {
			hardenedBroken++
		}
	}
	if naiveBroken == 0 {
		t.Fatalf("expected naive admin handler to trigger HTTP bypasses")
	}
	if hardenedBroken != 0 {
		t.Fatalf("expected hardened admin handler to have 0 bypasses, got %d", hardenedBroken)
	}
}

func flattenHeader(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}
