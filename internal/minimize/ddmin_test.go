package minimize_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/internal/minimize"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func TestMinimizeBytes_ShrinksToMinimalCounterexample(t *testing.T) {
	initial := []byte("prefix/sub/a/%2e%2e/etc/passwd?unused=123")
	pathTarget := oracle.TargetFunc{
		FuncName:  "CleanArchivePath",
		Surface:   oracle.SurfaceFunction,
		Archetype: oracle.ArchetypePathSanitizer,
	}

	res, err := minimize.MinimizeBytes(t.Context(), initial, minimize.Options{
		PreFilter: func(cand []byte) bool {
			return oracle.IsAdversarialCandidate(pathTarget, oracle.FailureBypass, mutate.ClassPathURLEncoded, "oracle.path.unsafe_output", cand)
		},
	}, func(_ context.Context, cand []byte) (bool, error) {
		return bytes.Contains(cand, []byte("%2e%2e")), nil
	}, nil)
	if err != nil {
		t.Fatalf("MinimizeBytes: %v", err)
	}
	if string(res.Minimized) != "%2e%2e" {
		t.Fatalf("got minimized=%q, want %q", string(res.Minimized), "%2e%2e")
	}
	if res.Steps == 0 {
		t.Fatalf("expected Steps > 0, got 0")
	}
}

func TestMinimizeBytes_BatchMatchesSequentialAndRespectsBounds(t *testing.T) {
	initial := []byte("aaaaaaNEEDLEbbbbbb")
	batchCalls := 0
	res, err := minimize.MinimizeBytes(t.Context(), initial, minimize.Options{}, nil, func(_ context.Context, cands [][]byte) ([]bool, error) {
		batchCalls++
		out := make([]bool, len(cands))
		for i, c := range cands {
			out[i] = bytes.Contains(c, []byte("NEEDLE"))
		}
		return out, nil
	})
	if err != nil {
		t.Fatalf("MinimizeBytes batch: %v", err)
	}
	if string(res.Minimized) != "NEEDLE" {
		t.Fatalf("got %q, want %q", string(res.Minimized), "NEEDLE")
	}
	if batchCalls > 10 {
		t.Fatalf("expected compact batched ddmin calls, got %d", batchCalls)
	}

	// Empty input fast-path when PreFilter allows.
	resEmpty, err := minimize.MinimizeBytes(t.Context(), []byte("abc"), minimize.Options{}, func(_ context.Context, cand []byte) (bool, error) {
		return true, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resEmpty.Minimized) != 0 {
		t.Fatalf("expected empty minimized slice, got %q", string(resEmpty.Minimized))
	}
}

func TestMinimizeHTTP_ShrinksHeadersBodyAndTarget(t *testing.T) {
	spec := mutate.HTTPRequestSpec{
		Method: "POST",
		Target: "/api/v1/admin?debug=1&q=%3Cscript%3Ealert(1)%3C/script%3E",
		Headers: map[string]string{
			"X-Noise-1":    "abc",
			"X-Noise-2":    "def",
			"Content-Type": "application/json",
		},
		Body: []byte(`{"unused":"noise","role":"user","role":"admin"}`),
	}

	res, err := minimize.MinimizeHTTP(t.Context(), spec, minimize.Options{}, func(_ context.Context, sp mutate.HTTPRequestSpec) (bool, error) {
		return sp.Headers["Content-Type"] == "application/json" &&
			bytes.Contains(sp.Body, []byte(`"role":"admin"`)) &&
			strings.Contains(sp.Target, "alert(1)"), nil
	}, nil)
	if err != nil {
		t.Fatalf("MinimizeHTTP: %v", err)
	}
	if len(res.Spec.Headers) != 1 || res.Spec.Headers["Content-Type"] != "application/json" {
		t.Fatalf("expected only Content-Type header retained, got %+v", res.Spec.Headers)
	}
	if string(res.Spec.Body) != `"role":"admin"` {
		t.Fatalf("got body=%q, want %q", string(res.Spec.Body), `"role":"admin"`)
	}
	if res.Spec.Target != "/alert(1)" {
		t.Fatalf("got target=%q, want %q", res.Spec.Target, "/alert(1)")
	}
}

func TestMinimizeOutcomes_GroupsAndDeduplicates(t *testing.T) {
	target := oracle.TargetFunc{
		PackageDir:  ".",
		PackageName: "app",
		File:        "guard.go",
		FuncName:    "Clean",
		Surface:     oracle.SurfaceFunction,
		Archetype:   oracle.ArchetypePathSanitizer,
	}

	m1 := mutate.Mutation{
		ID:        "p1",
		Archetype: oracle.ArchetypePathSanitizer,
		Class:     mutate.ClassPathURLEncoded,
		RawBytes:  []byte("%2e%2e/etc/passwd"),
		InputExpr: `"%2e%2e/etc/passwd"`,
	}
	m2 := mutate.Mutation{
		ID:        "p2",
		Archetype: oracle.ArchetypePathSanitizer,
		Class:     mutate.ClassPathURLEncoded,
		RawBytes:  []byte("sub/dir/%2e%2e%2fetc%2fpasswd"),
		InputExpr: `"sub/dir/%2e%2e%2fetc%2fpasswd"`,
	}

	outcomes := []minimize.ProbeOutcome{
		{
			Target:      target,
			Mutation:    m1,
			Observation: oracle.Observation{Target: target, PayloadClass: m1.Class, RawBytes: m1.RawBytes, InputExpr: m1.InputExpr},
			Verdict:     oracle.Verdict{Broken: true, FailureClass: oracle.FailureBypass, RuleID: "oracle.path.unsafe_output", RuntimeWhy: "unsafe"},
		},
		{
			Target:      target,
			Mutation:    m2,
			Observation: oracle.Observation{Target: target, PayloadClass: m2.Class, RawBytes: m2.RawBytes, InputExpr: m2.InputExpr},
			Verdict:     oracle.Verdict{Broken: true, FailureClass: oracle.FailureBypass, RuleID: "oracle.path.unsafe_output", RuntimeWhy: "unsafe"},
		},
	}

	prober := minimize.ProberFunc(func(_ context.Context, tg oracle.TargetFunc, muts []mutate.Mutation, _ bool) ([]minimize.ProbeOutcome, error) {
		out := make([]minimize.ProbeOutcome, len(muts))
		for i, m := range muts {
			obs := oracle.Observation{
				Target:          tg,
				PayloadClass:    m.Class,
				InputExpr:       m.InputExpr,
				RawBytes:        m.RawBytes,
				HasStringReturn: true,
				ReturnedString:  string(m.RawBytes),
			}
			out[i] = minimize.ProbeOutcome{
				Target:      tg,
				Mutation:    m,
				Observation: obs,
				Verdict:     oracle.Evaluate(obs),
			}
		}
		return out, nil
	})

	cxs, err := minimize.MinimizeOutcomes(t.Context(), outcomes, prober, minimize.Options{})
	if err != nil {
		t.Fatalf("MinimizeOutcomes: %v", err)
	}
	if len(cxs) != 1 {
		t.Fatalf("expected 1 deduplicated minimized counterexample, got %d: %+v", len(cxs), cxs)
	}
	if string(cxs[0].RawBytes) != "%2e%2e" {
		t.Fatalf("got minimized=%q, want %q", string(cxs[0].RawBytes), "%2e%2e")
	}
	if cxs[0].MinimizedSteps == 0 {
		t.Fatalf("expected MinimizedSteps > 0")
	}
}

func TestMinimizeOutcomes_LockstepMultiClassAndHTTP(t *testing.T) {
	httpTarget := oracle.TargetFunc{
		PackageDir:  ".",
		PackageName: "app",
		File:        "handler.go",
		FuncName:    "ServeAdmin",
		Surface:     oracle.SurfaceHTTPHandler,
		Archetype:   oracle.ArchetypeHTTPEndpoint,
	}

	mXSS := mutate.Mutation{
		ID:        "h1",
		Archetype: oracle.ArchetypeHTTPEndpoint,
		Class:     mutate.ClassHTTPXSSEcho,
		RawBytes:  []byte("/?debug=1&q=%3Cscript%3Ealert(1)%3C/script%3E"),
		InputExpr: mutate.FormatHTTPExpr(mutate.HTTPRequestSpec{
			Method:  "GET",
			Target:  "/?debug=1&q=%3Cscript%3Ealert(1)%3C/script%3E",
			Headers: map[string]string{"X-Unused": "1"},
		}),
		HTTP: &mutate.HTTPRequestSpec{
			Method:  "GET",
			Target:  "/?debug=1&q=%3Cscript%3Ealert(1)%3C/script%3E",
			Headers: map[string]string{"X-Unused": "1"},
		},
	}

	mJSON := mutate.Mutation{
		ID:        "h2",
		Archetype: oracle.ArchetypeHTTPEndpoint,
		Class:     mutate.ClassHTTPDuplicateJSON,
		RawBytes:  []byte(`{"noise":"123","role":"user","role":"admin"}`),
		InputExpr: mutate.FormatHTTPExpr(mutate.HTTPRequestSpec{
			Method:  "POST",
			Target:  "/",
			Headers: map[string]string{"Content-Type": "application/json", "X-Extra": "2"},
			Body:    []byte(`{"noise":"123","role":"user","role":"admin"}`),
		}),
		HTTP: &mutate.HTTPRequestSpec{
			Method:  "POST",
			Target:  "/",
			Headers: map[string]string{"Content-Type": "application/json", "X-Extra": "2"},
			Body:    []byte(`{"noise":"123","role":"user","role":"admin"}`),
		},
	}

	outcomes := []minimize.ProbeOutcome{
		{
			Target:      httpTarget,
			Mutation:    mXSS,
			Observation: oracle.Observation{Target: httpTarget, PayloadClass: mXSS.Class, RawBytes: mXSS.RawBytes, InputExpr: mXSS.InputExpr},
			Verdict:     oracle.Verdict{Broken: true, FailureClass: oracle.FailureBypass, RuleID: "oracle.http.reflected_probe", RuntimeWhy: "xss"},
		},
		{
			Target:      httpTarget,
			Mutation:    mJSON,
			Observation: oracle.Observation{Target: httpTarget, PayloadClass: mJSON.Class, RawBytes: mJSON.RawBytes, InputExpr: mJSON.InputExpr},
			Verdict:     oracle.Verdict{Broken: true, FailureClass: oracle.FailureBypass, RuleID: "oracle.http.duplicate_json_override", RuntimeWhy: "dupjson"},
		},
	}

	probeCalls := 0
	prober := minimize.ProberFunc(func(_ context.Context, tg oracle.TargetFunc, muts []mutate.Mutation, _ bool) ([]minimize.ProbeOutcome, error) {
		probeCalls++
		out := make([]minimize.ProbeOutcome, len(muts))
		for i, m := range muts {
			obs := oracle.Observation{
				Target:       tg,
				PayloadClass: m.Class,
				InputExpr:    m.InputExpr,
				RawBytes:     m.RawBytes,
				HTTPStatus:   200,
			}
			if m.HTTP != nil {
				if strings.Contains(m.HTTP.Target, "%3Cscript%3Ealert(1)%3C/script%3E") {
					obs.HTTPBody = "<script>alert(1)</script>"
				} else if m.HTTP.Headers["Content-Type"] == "application/json" && strings.Contains(string(m.HTTP.Body), `"role":"admin"`) {
					obs.HTTPBody = `{"role":"admin"}`
				}
			}
			out[i] = minimize.ProbeOutcome{
				Target:      tg,
				Mutation:    m,
				Observation: obs,
				Verdict:     oracle.Evaluate(obs),
			}
		}
		return out, nil
	})

	cxs, err := minimize.MinimizeOutcomes(t.Context(), outcomes, prober, minimize.Options{})
	if err != nil {
		t.Fatalf("MinimizeOutcomes HTTP: %v", err)
	}
	if len(cxs) != 2 {
		t.Fatalf("expected 2 minimized HTTP counterexamples, got %d", len(cxs))
	}
	if probeCalls > 15 {
		t.Fatalf("expected lockstep batching to keep probeCalls <= 15, got %d", probeCalls)
	}
	if len(cxs[0].RawBytes) >= len(mXSS.RawBytes) {
		t.Fatalf("expected XSS target shrunk from %q, got %q", mXSS.RawBytes, cxs[0].RawBytes)
	}
	if len(cxs[1].RawBytes) >= len(mJSON.RawBytes) {
		t.Fatalf("expected JSON body shrunk from %q, got %q", mJSON.RawBytes, cxs[1].RawBytes)
	}
}

func TestMinimizeOutcomes_TimeoutTruncationDoesNotStarveSibling(t *testing.T) {
	tg := oracle.TargetFunc{
		PackageDir: ".", PackageName: "app", File: "auth.go", FuncName: "Match",
		Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypeAuthRegex,
	}
	// Two ReDoS outcomes must run in isolated single-item buckets so one timeout
	// does not truncate or advance the sibling item.
	o1 := minimize.ProbeOutcome{
		Target: tg,
		Mutation: mutate.Mutation{
			ID: "r1", Archetype: oracle.ArchetypeAuthRegex, Class: mutate.ClassAuthReDoS,
			RawBytes: []byte("aaaaaaaaaaaa!"), InputExpr: `"aaaaaaaaaaaa!"`,
		},
		Verdict: oracle.Verdict{Broken: true, FailureClass: oracle.FailureReDoS, RuleID: "oracle.auth.redos"},
	}
	o2 := minimize.ProbeOutcome{
		Target: tg,
		Mutation: mutate.Mutation{
			ID: "r2", Archetype: oracle.ArchetypeAuthRegex, Class: mutate.ClassAuthEmptyWhitespace,
			RawBytes: []byte("   "), InputExpr: `"   "`,
		},
		Verdict: oracle.Verdict{Broken: true, FailureClass: oracle.FailureBypass, RuleID: "oracle.auth.accepted_bypass"},
	}

	prober := minimize.ProberFunc(func(_ context.Context, _ oracle.TargetFunc, muts []mutate.Mutation, _ bool) ([]minimize.ProbeOutcome, error) {
		// Simulate early timeout truncation returning empty/partial slice for ReDoS, normal for non-ReDoS.
		if len(muts) > 0 && muts[0].Class == mutate.ClassAuthReDoS {
			return nil, nil
		}
		out := make([]minimize.ProbeOutcome, len(muts))
		for i, m := range muts {
			broken := m.Class == mutate.ClassAuthEmptyWhitespace && len(m.RawBytes) == 0
			v := oracle.Verdict{}
			if broken {
				v = oracle.Verdict{Broken: true, FailureClass: oracle.FailureBypass, RuleID: "oracle.auth.accepted_bypass"}
			}
			out[i] = minimize.ProbeOutcome{Target: tg, Mutation: m, Verdict: v}
		}
		return out, nil
	})

	cxs, err := minimize.MinimizeOutcomes(t.Context(), []minimize.ProbeOutcome{o1, o2}, prober, minimize.Options{})
	if err != nil {
		t.Fatalf("MinimizeOutcomes: %v", err)
	}
	if len(cxs) != 2 {
		t.Fatalf("expected 2 counterexamples, got %d", len(cxs))
	}
	if string(cxs[0].RawBytes) != "aaaaaaaaaaaa!" {
		t.Fatalf("truncated ReDoS should retain original input, got %q", cxs[0].RawBytes)
	}
	if string(cxs[1].RawBytes) != "" {
		t.Fatalf("sibling item should still minimize to empty, got %q", cxs[1].RawBytes)
	}
}
