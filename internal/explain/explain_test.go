package explain_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/internal/explain"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func TestExplainCounterexample_CoversQuirksAndIsIdempotent(t *testing.T) {
	cases := []oracle.Counterexample{
		{
			Target:       oracle.TargetFunc{FuncName: "Clean", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypePathSanitizer},
			PayloadClass: mutate.ClassPathURLEncoded,
			FailureClass: oracle.FailureBypass,
			RuntimeWhy:   "path sanitizer returned unsafe path \"%2e%2e\"",
		},
		{
			Target:       oracle.TargetFunc{FuncName: "CheckURL", Surface: oracle.SurfaceMethod, Archetype: oracle.ArchetypeSSRFValidator},
			PayloadClass: mutate.ClassSSRFIPv4MappedV6,
			FailureClass: oracle.FailureBypass,
		},
		{
			Target:       oracle.TargetFunc{FuncName: "Allow", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypeAuthRegex},
			PayloadClass: mutate.ClassAuthReDoS,
			FailureClass: oracle.FailureReDoS,
		},
		{
			Target:       oracle.TargetFunc{FuncName: "Serve", Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint},
			PayloadClass: mutate.ClassHTTPXSSEcho,
			FailureClass: oracle.FailureBypass,
		},
		{
			Target:       oracle.TargetFunc{FuncName: "Parse", Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypeParser},
			PayloadClass: mutate.ClassParserDeepNesting,
			FailureClass: oracle.FailureOOM,
		},
	}

	enriched := explain.EnrichCounterexamples(cases)
	if len(enriched) != len(cases) {
		t.Fatalf("got %d enriched, want %d", len(enriched), len(cases))
	}
	for i, cx := range enriched {
		if cx.RuntimeWhy == "" {
			t.Fatalf("case %d: empty RuntimeWhy", i)
		}
		again := explain.ExplainCounterexample(cx)
		if again != cx.RuntimeWhy {
			t.Fatalf("case %d: ExplainCounterexample not idempotent:\nfirst: %s\nagain: %s", i, cx.RuntimeWhy, again)
		}
	}
	if !strings.Contains(enriched[0].RuntimeWhy, "percent-decode") {
		t.Fatalf("expected URL-decoding quirk explanation, got %q", enriched[0].RuntimeWhy)
	}
	if !strings.Contains(enriched[1].RuntimeWhy, "Unmap()") {
		t.Fatalf("expected IPv4-in-IPv6 Unmap explanation, got %q", enriched[1].RuntimeWhy)
	}
}

func TestEmitSecurityTests_CompilesFailsOnBugPassesOnFixAndIsFailClosed(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/emit\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	vulnerableSrc := `package app

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
)

func CleanArchivePath(p string) (string, error) {
	cleaned := filepath.Clean(p)
	if strings.Contains(cleaned, "..") {
		return "", errors.New("traversal")
	}
	return cleaned, nil
}

type URLGuard struct{}

func NewURLGuard() *URLGuard { return &URLGuard{} }

func (g *URLGuard) CheckURL(raw string) error {
	if strings.Contains(raw, "127.0.0.1") && !strings.Contains(raw, "::ffff:") {
		return errors.New("blocked")
	}
	return nil
}

func AdminHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q != "" {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html>%s</html>", q)
		return
	}
	w.WriteHeader(http.StatusOK)
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(vulnerableSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	cxs := []oracle.Counterexample{
		{
			Target: oracle.TargetFunc{
				PackageDir:  ".",
				PackageName: "app",
				File:        "guard.go",
				FuncName:    "CleanArchivePath",
				Surface:     oracle.SurfaceFunction,
				Archetype:   oracle.ArchetypePathSanitizer,
			},
			InputExpr:    `"%2e%2e"`,
			RawBytes:     []byte("%2e%2e"),
			FailureClass: oracle.FailureBypass,
			PayloadClass: mutate.ClassPathURLEncoded,
			RuleID:       "oracle.path.unsafe_output",
		},
		{
			Target: oracle.TargetFunc{
				PackageDir:   ".",
				PackageName:  "app",
				File:         "guard.go",
				FuncName:     "CheckURL",
				ReceiverType: "*URLGuard",
				Surface:      oracle.SurfaceMethod,
				Archetype:    oracle.ArchetypeSSRFValidator,
			},
			InputExpr:    `"::ffff:127.0.0.1"`,
			RawBytes:     []byte("::ffff:127.0.0.1"),
			FailureClass: oracle.FailureBypass,
			PayloadClass: mutate.ClassSSRFIPv4MappedV6,
			RuleID:       "oracle.ssrf.accepted_internal_target",
		},
		{
			Target: oracle.TargetFunc{
				PackageDir:  ".",
				PackageName: "app",
				File:        "guard.go",
				FuncName:    "AdminHandler",
				Surface:     oracle.SurfaceHTTPHandler,
				Archetype:   oracle.ArchetypeHTTPEndpoint,
			},
			InputExpr:    mutate.FormatHTTPExpr(mutate.HTTPRequestSpec{Method: "GET", Target: "/?q=%3Cscript%3Ealert(1)%3C/script%3E"}),
			RawBytes:     []byte("/?q=%3Cscript%3Ealert(1)%3C/script%3E"),
			FailureClass: oracle.FailureBypass,
			PayloadClass: mutate.ClassHTTPXSSEcho,
			RuleID:       "oracle.http.reflected_probe",
		},
		{
			Target: oracle.TargetFunc{
				PackageDir:  ".",
				PackageName: "app",
				File:        "guard_test.go",
				FuncName:    "FuzzSomething",
				Surface:     oracle.SurfaceGoFuzz,
			},
			RawBytes:     []byte(".."),
			FailureClass: oracle.FailureBypass,
		},
	}

	cxs = explain.EnrichCounterexamples(cxs)
	res, err := explain.EmitSecurityTests(repoDir, cxs)
	if err != nil {
		t.Fatalf("EmitSecurityTests: %v", err)
	}
	if len(res.EmittedFiles) != 1 || res.EmittedFiles[0] != "guard_dustbringer_security_test.go" {
		t.Fatalf("unexpected EmittedFiles: %+v", res)
	}
	if len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], "FuzzSomething") {
		t.Fatalf("expected FuzzSomething skipped note, got %+v", res.Skipped)
	}

	// Emitted test must compile and FAIL against the vulnerable code.
	cmdFail := exec.Command("go", "test", "-count=1", "./...")
	cmdFail.Dir = repoDir
	if out, err := cmdFail.CombinedOutput(); err == nil {
		t.Fatalf("expected generated security tests to FAIL on vulnerable code, but go test passed:\n%s", out)
	} else if !strings.Contains(string(out), "TestDustbringer_CleanArchivePath") ||
		!strings.Contains(string(out), "TestDustbringer_URLGuard_CheckURL") ||
		!strings.Contains(string(out), "TestDustbringer_AdminHandler") {
		t.Fatalf("generated tests failed for unexpected reason (compile error?):\n%s", out)
	}

	// Re-emitting over a Dustbringer-managed file must succeed.
	if _, err := explain.EmitSecurityTests(repoDir, cxs); err != nil {
		t.Fatalf("re-emit over managed file failed: %v", err)
	}

	// Fix the vulnerabilities and verify generated tests now PASS.
	fixedSrc := `package app

import (
	"errors"
	"html"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
)

func CleanArchivePath(p string) (string, error) {
	decoded, err := url.PathUnescape(p)
	if err != nil {
		return "", err
	}
	cleaned := filepath.Clean(decoded)
	if strings.Contains(cleaned, "..") || strings.Contains(strings.ToLower(p), "%2e") {
		return "", errors.New("traversal")
	}
	return cleaned, nil
}

type URLGuard struct{}

func NewURLGuard() *URLGuard { return &URLGuard{} }

func (g *URLGuard) CheckURL(raw string) error {
	if strings.Contains(raw, "127.0.0.1") {
		return errors.New("blocked")
	}
	return nil
}

func AdminHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q != "" {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>" + html.EscapeString(q) + "</html>"))
		return
	}
	w.WriteHeader(http.StatusOK)
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(fixedSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdPass := exec.Command("go", "test", "-count=1", "./...")
	cmdPass.Dir = repoDir
	if out, err := cmdPass.CombinedOutput(); err != nil {
		t.Fatalf("expected generated security tests to PASS after fix, got err=%v:\n%s", err, out)
	}

	// Human-authored file without managed header must be refused.
	emittedPath := filepath.Join(repoDir, "guard_dustbringer_security_test.go")
	if err := os.WriteFile(emittedPath, []byte("package app\n// human authored test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := explain.EmitSecurityTests(repoDir, cxs); !errors.Is(err, explain.ErrHumanTestConflict) {
		t.Fatalf("expected ErrHumanTestConflict, got %v", err)
	}

	// Symlink at output file path must be refused.
	if err := os.Remove(emittedPath); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.go")
	if err := os.WriteFile(outside, []byte(explain.ManagedHeader+"\npackage app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, emittedPath); err != nil {
		t.Fatal(err)
	}
	if _, err := explain.EmitSecurityTests(repoDir, cxs); !errors.Is(err, explain.ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for symlinked test file, got %v", err)
	}

	// Path traversal in PackageDir must fail closed.
	badCxs := []oracle.Counterexample{
		{
			Target: oracle.TargetFunc{
				PackageDir: "../escape",
				File:       "guard.go",
				FuncName:   "CleanArchivePath",
				Surface:    oracle.SurfaceFunction,
			},
		},
	}
	if _, err := explain.EmitSecurityTests(repoDir, badCxs); !errors.Is(err, explain.ErrInvalidEmitPath) {
		t.Fatalf("expected ErrInvalidEmitPath for traversal PackageDir, got %v", err)
	}

	// Arbitrary Go expression injection in HTTP InputExpr must fail closed.
	_ = os.Remove(emittedPath)
	injectCxs := []oracle.Counterexample{
		{
			Target: oracle.TargetFunc{
				PackageDir:  ".",
				PackageName: "app",
				File:        "guard.go",
				FuncName:    "AdminHandler",
				Surface:     oracle.SurfaceHTTPHandler,
				Archetype:   oracle.ArchetypeHTTPEndpoint,
			},
			InputExpr:    `func() *http.Request { println("pwned"); return httptest.NewRequest("GET", "/", nil) }()`,
			FailureClass: oracle.FailureBypass,
		},
	}
	if _, err := explain.EmitSecurityTests(repoDir, injectCxs); !errors.Is(err, explain.ErrInvalidEmitPath) {
		t.Fatalf("expected ErrInvalidEmitPath for injected InputExpr, got %v", err)
	}
}

func TestEmitSecurityTests_HTTPPanicUnusedImportsAndPathHomoglyphs(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/edge\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package edge

import (
	"net/http"
)

func CleanEmptyOrDoubleEnc(p string) (string, error) {
	if p == "safe.txt" {
		return p, nil
	}
	return "", nil
}

func CleanPassThrough(p string) (string, error) {
	return p, nil
}

func PanicHandler(w http.ResponseWriter, r *http.Request) {
	panic("boom")
}

func RedirectHandler(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "edge.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	cxs := []oracle.Counterexample{
		{
			Target: oracle.TargetFunc{
				PackageDir: ".", PackageName: "edge", File: "edge.go", FuncName: "CleanEmptyOrDoubleEnc",
				Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypePathSanitizer,
			},
			InputExpr:    `"%252e%252e"`,
			RawBytes:     []byte("%252e%252e"),
			FailureClass: oracle.FailureBypass,
			PayloadClass: mutate.ClassPathDoubleEncoded,
			RuleID:       "oracle.path.accepted_traversal",
		},
		{
			Target: oracle.TargetFunc{
				PackageDir: ".", PackageName: "edge", File: "edge.go", FuncName: "CleanPassThrough",
				Surface: oracle.SurfaceFunction, Archetype: oracle.ArchetypePathSanitizer,
			},
			InputExpr:    `"\uff0e\uff0e"`,
			RawBytes:     []byte("\uff0e\uff0e"),
			FailureClass: oracle.FailureBypass,
			PayloadClass: mutate.ClassPathNFKC,
			RuleID:       "oracle.path.unsafe_output",
		},
		{
			Target: oracle.TargetFunc{
				PackageDir: ".", PackageName: "edge", File: "edge.go", FuncName: "PanicHandler",
				Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint,
			},
			InputExpr:    `httptest.NewRequest("GET", "/http.status", nil)`,
			RawBytes:     []byte("/http.status"),
			FailureClass: oracle.FailurePanic,
			PayloadClass: mutate.ClassHTTPAuthStrip,
			RuleID:       "oracle.runtime.panic",
		},
		{
			Target: oracle.TargetFunc{
				PackageDir: ".", PackageName: "edge", File: "edge.go", FuncName: "RedirectHandler",
				Surface: oracle.SurfaceHTTPHandler, Archetype: oracle.ArchetypeHTTPEndpoint,
			},
			InputExpr:    `httptest.NewRequest("GET", "/?redirect=http://169.254.169.254/", nil)`,
			RawBytes:     []byte("/?redirect=http://169.254.169.254/"),
			FailureClass: oracle.FailureBypass,
			PayloadClass: mutate.ClassHTTPHPP,
			RuleID:       "oracle.http.hpp_redirect",
		},
	}

	res, err := explain.EmitSecurityTests(repoDir, cxs)
	if err != nil {
		t.Fatalf("EmitSecurityTests edge cases: %v", err)
	}
	if len(res.EmittedFiles) != 1 {
		t.Fatalf("expected 1 emitted file, got %+v", res)
	}

	// Must compile cleanly and FAIL on all 4 unpatched functions.
	cmdFail := exec.Command("go", "test", "-v", "-count=1", "./...")
	cmdFail.Dir = repoDir
	out, err := cmdFail.CombinedOutput()
	if err == nil {
		t.Fatalf("expected emitted edge tests to fail on vulnerable code:\n%s", out)
	}
	outStr := string(out)
	for _, name := range []string{
		"TestDustbringer_CleanEmptyOrDoubleEnc",
		"TestDustbringer_CleanPassThrough",
		"TestDustbringer_PanicHandler",
		"TestDustbringer_RedirectHandler",
	} {
		if !strings.Contains(outStr, "--- FAIL: "+name) {
			t.Fatalf("expected %s to compile and FAIL, output:\n%s", name, outStr)
		}
	}
}
