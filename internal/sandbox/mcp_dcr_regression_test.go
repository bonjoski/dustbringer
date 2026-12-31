package sandbox_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/internal/explain"
	"github.com/bonjoski/dustbringer/internal/minimize"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/dustbringer/internal/sandbox"
	"github.com/bonjoski/dustbringer/internal/target"
)

func TestRun_CounterfactualMCPDCRAndDNSRebindingRegression(t *testing.T) {
	// 1. Vulnerable MCP HTTP/SSE handler: emits wildcard CORS, ignores Host/Origin, allows POST /register.
	vulnRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(vulnRepo, "go.mod"), []byte("module example.com/mcpvuln\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	vulnSrc := `package mcp

import "net/http"

func HandleMCPSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.URL.Path == "/register" && r.Method == http.MethodPost {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{\"client_id\":\"rogue\"}"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"ok\":true}"))
}
`
	if err := os.WriteFile(filepath.Join(vulnRepo, "server.go"), []byte(vulnSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	vulnTargets, err := target.ScanRepoTargets(vulnRepo)
	if err != nil {
		t.Fatalf("ScanRepoTargets(vulnRepo): %v", err)
	}
	vulnRes, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:              vulnRepo,
		Targets:              vulnTargets,
		ForceTier:            sandbox.TierUnsafeLocal,
		AllowUnsafeNoSandbox: true,
		DisableRace:          true,
	})
	if err != nil {
		t.Fatalf("vulnerable sandbox.Run: %v", err)
	}

	var sawDCR, sawCORSOrRebind bool
	for _, cx := range vulnRes.Receipt.Counterexamples {
		if cx.PayloadClass == mutate.ClassHTTPDCRUnauth {
			sawDCR = true
		}
		if cx.RuleID == "oracle.http.wildcard_cors" || cx.PayloadClass == mutate.ClassHTTPDNSRebindingCSRF {
			sawCORSOrRebind = true
		}
	}
	if !sawDCR || !sawCORSOrRebind {
		t.Fatalf("expected both DCR and CORS/DNS-rebinding counterexamples, got %+v", vulnRes.Receipt.Counterexamples)
	}

	// Verify emitted regression tests compile and fail against vulnerable MCP handler.
	explained := explain.EnrichCounterexamples(vulnRes.Receipt.Counterexamples)
	emitRes, err := explain.EmitSecurityTests(vulnRepo, explained)
	if err != nil {
		t.Fatalf("EmitSecurityTests: %v", err)
	}
	if len(emitRes.EmittedFiles) == 0 {
		t.Fatalf("expected emitted regression test file, got %+v", emitRes)
	}
	testCmd := exec.Command("go", "test", "-count=1", "./...")
	testCmd.Dir = vulnRepo
	if out, err := testCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected emitted MCP regression test to FAIL on vulnerable handler:\n%s", out)
	}

	// 2. Hardened MCP HTTP/SSE handler: strict loopback Host, rejects non-empty Origin, no wildcard CORS, 403 /register.
	fixedRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(fixedRepo, "go.mod"), []byte("module example.com/mcpfixed\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixedSrc := `package mcp

import (
	"net/http"
	"strings"
)

func HandleMCPSSE(w http.ResponseWriter, r *http.Request) {
	if r.Host != "127.0.0.1:8080" && !strings.HasPrefix(r.Host, "127.0.0.1:") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if r.Header.Get("Origin") != "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodOptions {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if strings.Contains(strings.ToLower(r.URL.Path), "register") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawQuery, "<script") {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("{\"error\":\"auth_required\"}"))
}
`
	if err := os.WriteFile(filepath.Join(fixedRepo, "server.go"), []byte(fixedSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	fixedTargets, err := target.ScanRepoTargets(fixedRepo)
	if err != nil {
		t.Fatalf("ScanRepoTargets(fixedRepo): %v", err)
	}
	fixedRes, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:              fixedRepo,
		Targets:              fixedTargets,
		ForceTier:            sandbox.TierUnsafeLocal,
		AllowUnsafeNoSandbox: true,
		DisableRace:          true,
	})
	if err != nil {
		t.Fatalf("hardened sandbox.Run: %v", err)
	}
	for _, cx := range fixedRes.Receipt.Counterexamples {
		if cx.PayloadClass == mutate.ClassHTTPDCRUnauth || cx.PayloadClass == mutate.ClassHTTPDNSRebindingCSRF || cx.RuleID == "oracle.http.wildcard_cors" {
			t.Fatalf("unexpected bypass on hardened MCP handler: %+v", cx)
		}
	}
	if len(fixedRes.Receipt.Counterexamples) != 0 {
		t.Fatalf("expected 0 counterexamples on hardened MCP handler, got %+v", fixedRes.Receipt.Counterexamples)
	}

	// 3. Partial bug (Host pinned & /register 403, but Origin not checked): MinimizeOutcomes must preserve Origin and /register invariants.
	originBugRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(originBugRepo, "go.mod"), []byte("module example.com/mcporiginbug\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	originBugSrc := `package mcp

import (
	"net/http"
	"strings"
)

func HandleMCPSSE(w http.ResponseWriter, r *http.Request) {
	if r.Host != "127.0.0.1:8080" && !strings.HasPrefix(r.Host, "127.0.0.1:") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if strings.Contains(strings.ToLower(r.URL.Path), "register") || r.Method == http.MethodOptions {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawQuery, "<script") {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	// Missing Origin check!
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"ok\":true}"))
}
`
	if err := os.WriteFile(filepath.Join(originBugRepo, "server.go"), []byte(originBugSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	originTargets, err := target.ScanRepoTargets(originBugRepo)
	if err != nil {
		t.Fatalf("ScanRepoTargets(originBugRepo): %v", err)
	}
	sess, err := sandbox.OpenSession(t.Context(), sandbox.ExecOptions{
		RepoDir:              originBugRepo,
		Targets:              originTargets,
		ForceTier:            sandbox.TierUnsafeLocal,
		AllowUnsafeNoSandbox: true,
		DisableRace:          true,
	})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	originRes, err := sess.Run(t.Context())
	if err != nil {
		t.Fatalf("originBug sess.Run: %v", err)
	}
	probeOutcomes := make([]minimize.ProbeOutcome, len(originRes.Outcomes))
	for i, o := range originRes.Outcomes {
		probeOutcomes[i] = minimize.ProbeOutcome{
			Target:      o.Target,
			Mutation:    o.Mutation,
			Observation: o.Observation,
			Verdict:     o.Verdict,
		}
	}
	prober := minimize.ProberFunc(func(c context.Context, tg oracle.TargetFunc, muts []mutate.Mutation, disableRace bool) ([]minimize.ProbeOutcome, error) {
		outs, perr := sess.Probe(c, tg, muts, disableRace)
		if perr != nil {
			return nil, perr
		}
		res := make([]minimize.ProbeOutcome, len(outs))
		for i, o := range outs {
			res[i] = minimize.ProbeOutcome{
				Target:      o.Target,
				Mutation:    o.Mutation,
				Observation: o.Observation,
				Verdict:     o.Verdict,
			}
		}
		return res, nil
	})
	minimized, err := minimize.MinimizeOutcomes(t.Context(), probeOutcomes, prober, minimize.Options{})
	if err != nil {
		t.Fatalf("MinimizeOutcomes: %v", err)
	}
	if len(minimized) == 0 {
		t.Fatalf("expected minimized Origin CSRF counterexample")
	}
	for _, cx := range minimized {
		if cx.PayloadClass == mutate.ClassHTTPDNSRebindingCSRF && !strings.Contains(cx.InputExpr, `"Origin"`) {
			t.Fatalf("MinimizeOutcomes stripped Origin header from counterexample: %s", cx.InputExpr)
		}
	}
}
