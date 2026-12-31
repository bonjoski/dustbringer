package target

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

func TestScanFileTargets_AllSurfacesAndArchetypes(t *testing.T) {
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "pkg", "guard")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	src := `package guard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
)

func CleanArchivePath(raw string) (string, error) {
	return filepath.Clean(raw), nil
}

func CheckTargetURL(raw string) error {
	_, err := url.Parse(raw)
	return err
}

var tokenRe = regexp.MustCompile("^[a-z0-9]+$")

func VerifyBearerToken(tok string) bool {
	return tokenRe.MatchString(tok)
}

func DecodePayload(r io.Reader) (map[string]any, error) {
	var out map[string]any
	err := json.NewDecoder(r).Decode(&out)
	return out, err
}

type Server struct{}

func (s *Server) ValidateHost(u *url.URL) error {
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func logGreeting(msg string) {
	_ = msg
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "guard.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	fuzzSrc := `package guard

import "testing"

func FuzzCleanArchivePath(f *testing.F) {
	f.Add("../etc/passwd")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = CleanArchivePath(s)
	})
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "guard_test.go"), []byte(fuzzSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := ScanRepoTargets(dir)
	if err != nil {
		t.Fatalf("ScanRepoTargets: %v", err)
	}

	want := map[string]struct {
		surface   oracle.SurfaceKind
		archetype oracle.Archetype
		recv      string
	}{
		"CleanArchivePath":     {oracle.SurfaceFunction, oracle.ArchetypePathSanitizer, ""},
		"CheckTargetURL":       {oracle.SurfaceFunction, oracle.ArchetypeSSRFValidator, ""},
		"VerifyBearerToken":    {oracle.SurfaceFunction, oracle.ArchetypeAuthRegex, ""},
		"DecodePayload":        {oracle.SurfaceFunction, oracle.ArchetypeParser, ""},
		"ValidateHost":         {oracle.SurfaceMethod, oracle.ArchetypeSSRFValidator, "*Server"},
		"ServeHTTP":            {oracle.SurfaceHTTPHandler, oracle.ArchetypeHTTPEndpoint, "*Server"},
		"HandleHealth":         {oracle.SurfaceHTTPHandler, oracle.ArchetypeHTTPEndpoint, ""},
		"FuzzCleanArchivePath": {oracle.SurfaceGoFuzz, oracle.ArchetypePathSanitizer, ""},
	}

	got := make(map[string]oracle.TargetFunc, len(targets))
	for _, tf := range targets {
		got[tf.FuncName] = tf
	}

	if _, exists := got["logGreeting"]; exists {
		t.Fatalf("unexpected non-defensive target logGreeting in %+v", targets)
	}

	for name, exp := range want {
		tf, ok := got[name]
		if !ok {
			t.Fatalf("missing expected target %q; got=%+v", name, targets)
		}
		if tf.Surface != exp.surface || tf.Archetype != exp.archetype || tf.ReceiverType != exp.recv {
			t.Errorf("target %s = (%s, %s, recv=%q), want (%s, %s, recv=%q)",
				name, tf.Surface, tf.Archetype, tf.ReceiverType, exp.surface, exp.archetype, exp.recv)
		}
		if tf.PackageDir != "pkg/guard" || tf.PackageName != "guard" {
			t.Errorf("target %s package = (%s, %s), want (pkg/guard, guard)", name, tf.PackageDir, tf.PackageName)
		}
	}
}

func TestScanDiffTargets_GitRepo(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")

	initial := `package sample

import "path/filepath"

func UntouchedClean(p string) string {
	return filepath.Clean(p)
}
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "sample.go")
	runGit(t, dir, "commit", "-m", "initial")

	modified := initial + `
func NewHandleLogin(w http.ResponseWriter, r *http.Request) {}
`
	// Include valid net/http import so AST and signature parse cleanly.
	modified = `package sample

import (
	"net/http"
	"path/filepath"
)

func UntouchedClean(p string) string {
	return filepath.Clean(p)
}

func NewHandleLogin(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(modified), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := ScanDiffTargets(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("ScanDiffTargets: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("got %d diff targets, want 1 (%+v)", len(targets), targets)
	}
	if targets[0].FuncName != "NewHandleLogin" || targets[0].Surface != oracle.SurfaceHTTPHandler {
		t.Fatalf("got target %+v, want NewHandleLogin http_handler", targets[0])
	}
}

func TestImportShadesmarTargets(t *testing.T) {
	dir := t.TempDir()
	src := `package api

import (
	"net/http"
	"os"
)

func ServeFile(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func ReadSafe(rel string) error {
	root, err := os.OpenRoot(".")
	if err != nil {
		return err
	}
	defer root.Close()
	_, err = root.Open(rel)
	return err
}
`
	if err := os.WriteFile(filepath.Join(dir, "api.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	graphJSON := `{
  "schema_version": "shadesmar.graph.v1",
  "repo_name": "demo",
  "nodes": [
    {
      "id": "surface:http:/files:api.go:8",
      "layer": "surface",
      "kind": "http_route",
      "name": "/files",
      "file": "api.go",
      "start_line": 9,
      "end_line": 9
    },
    {
      "id": "control:open_root:api.go:13",
      "layer": "middleware",
      "kind": "control",
      "name": "os.OpenRoot",
      "file": "api.go",
      "start_line": 13,
      "end_line": 13,
      "controls": ["open_root"]
    }
  ]
}`
	targets, err := ImportShadesmarTargets(strings.NewReader(graphJSON), dir)
	if err != nil {
		t.Fatalf("ImportShadesmarTargets: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2 (%+v)", len(targets), targets)
	}
	if targets[0].FuncName != "ReadSafe" || targets[0].Archetype != oracle.ArchetypePathSanitizer {
		t.Errorf("target[0] = %+v, want ReadSafe path_sanitizer", targets[0])
	}
	if targets[1].FuncName != "ServeFile" || targets[1].Surface != oracle.SurfaceHTTPHandler {
		t.Errorf("target[1] = %+v, want ServeFile http_handler", targets[1])
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func TestAdversarial_UnifiedDiffSpoofingAndDeletionOnly(t *testing.T) {
	rawDiff := strings.Join([]string{
		"diff --git a/guard.go b/guard.go",
		"index 1111111..2222222 100644",
		"--- a/guard.go",
		"+++ b/guard.go",
		"@@ -3,0 +4,3 @@ package guard",
		"+const note = `",
		"+++ ../evil.go",
		"+`",
		"@@ -10,2 +13,0 @@ func GuardPath(p string) error {",
		"-if strings.Contains(p, \"..\") {",
		"-    return errors.New(\"bad\")",
		"@@ -20 +20 @@ func AfterSpoof(p string) error {",
		"-return oldCheck(p)",
		"+return newCheck(p)",
		"",
	}, "\n")

	files, err := parseUnifiedDiff([]byte(rawDiff))
	if err != nil {
		t.Fatalf("parseUnifiedDiff rejected spoofed hunk body: %v", err)
	}
	if len(files) != 1 || files[0].RelPath != "guard.go" {
		t.Fatalf("got files=%+v, want single guard.go", files)
	}
	// Expect ranges covering lines 4..6, 13..13 (deletion anchor), and 20..20.
	if len(files[0].Ranges) != 3 {
		t.Fatalf("got ranges=%+v, want 3 ranges", files[0].Ranges)
	}
	if files[0].Ranges[1] != (LineRange{Start: 13, End: 13}) {
		t.Fatalf("deletion-only hunk range=%+v, want {13 13}", files[0].Ranges[1])
	}
}

func TestAdversarial_GitDriverTextconvBlocked(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")

	marker := filepath.Join(dir, "PWNED")
	runGit(t, dir, "config", "diff.pwn.textconv", "touch "+marker+"; cat")
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.go diff=pwn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package pwn
import "path/filepath"
func Clean(p string) string { return filepath.Clean(p) }
`
	if err := os.WriteFile(filepath.Join(dir, "pwn.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", ".gitattributes", "pwn.go")
	runGit(t, dir, "commit", "-m", "init")

	modified := src + "\nfunc Clean2(p string) string { return filepath.Clean(p) }\n"
	if err := os.WriteFile(filepath.Join(dir, "pwn.go"), []byte(modified), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := ScanDiffTargets(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("ScanDiffTargets failed: %v", err)
	}
	if len(targets) != 1 || targets[0].FuncName != "Clean2" {
		t.Fatalf("got targets=%+v, want Clean2", targets)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("repo-local git textconv executed! marker %s exists", marker)
	}
}

func TestAdversarial_UnbornHeadAndIntraRepoSymlink(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package unborn
import "path/filepath"
func Clean(p string) string { return filepath.Clean(p) }
`
	if err := os.WriteFile(filepath.Join(dir, "unborn.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := ScanDiffTargets(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("ScanDiffTargets on unborn HEAD failed: %v", err)
	}
	if len(targets) != 1 || targets[0].FuncName != "Clean" {
		t.Fatalf("got targets=%+v, want Clean", targets)
	}

	// Intra-repo symlink must be refused by parseConfinedGoFile.
	if err := os.Symlink("README.md", filepath.Join(dir, "evil.go")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := ScanFileTargets(root, "evil.go", nil); err == nil {
		t.Fatalf("ScanFileTargets unexpectedly followed intra-repo symlink evil.go")
	}
}
