package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/dustbringer/internal/sandbox"
	"github.com/bonjoski/dustbringer/internal/target"
)

func TestCloneWorkspace_OathgateFallbackAndSymlinkRefusal(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/cow\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc OK() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Test confined fallback clone (works on all platforms even without oathgate).
	ws, err := sandbox.CloneWorkspace(t.Context(), repoDir, sandbox.CloneOptions{DisableOathgate: true})
	if err != nil {
		t.Fatalf("CloneWorkspace fallback: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws.RootDir, "main.go")); err != nil {
		t.Fatalf("cloned main.go missing: %v", err)
	}
	// Mutating clone must not touch source repo.
	if err := os.WriteFile(filepath.Join(ws.RootDir, "ephemeral.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "ephemeral.txt")); !os.IsNotExist(err) {
		t.Fatalf("clone mutation leaked to source repo")
	}
	cloneRoot := ws.RootDir
	if err := ws.Close(); err != nil {
		t.Fatalf("ws.Close: %v", err)
	}
	if _, err := os.Stat(cloneRoot); !os.IsNotExist(err) {
		t.Fatalf("ws.Close did not remove %s", cloneRoot)
	}

	// Test oathgate COW clone if oathgate is installed on PATH.
	if ogPath, err := exec.LookPath("oathgate"); err == nil && ogPath != "" {
		wsOG, err := sandbox.CloneWorkspace(t.Context(), repoDir, sandbox.CloneOptions{})
		if err != nil {
			t.Fatalf("CloneWorkspace oathgate: %v", err)
		}
		if wsOG.Backend != "oathgate" {
			t.Fatalf("got backend=%q, want oathgate", wsOG.Backend)
		}
		_ = wsOG.Close()
	}

	// Escaping symlink must fail closed in both fallback and oathgate modes.
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repoDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}

	if _, err := sandbox.CloneWorkspace(t.Context(), repoDir, sandbox.CloneOptions{DisableOathgate: true}); !errors.Is(err, sandbox.ErrSymlinkRefused) {
		t.Fatalf("fallback symlink escape err=%v, want ErrSymlinkRefused", err)
	}
	if _, err := exec.LookPath("oathgate"); err == nil {
		if _, err := sandbox.CloneWorkspace(t.Context(), repoDir, sandbox.CloneOptions{}); !errors.Is(err, sandbox.ErrSymlinkRefused) {
			t.Fatalf("oathgate symlink escape err=%v, want ErrSymlinkRefused", err)
		}
	}
}

func TestAcquireVMSlot_N8ConcurrencyAndCancellation(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")

	var active atomic.Int32
	var maxSeen atomic.Int32
	var wg sync.WaitGroup
	errCh := make(chan error, 8)

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			slot, err := sandbox.AcquireVMSlot(ctx, stateDir)
			if err != nil {
				errCh <- err
				return
			}
			cur := active.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			// Hold real OS flock across flockPollInterval to force concurrent slot contention.
			time.Sleep(30 * time.Millisecond)
			active.Add(-1)
			if err := slot.Release(); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent AcquireVMSlot error: %v", err)
	}
	if got := maxSeen.Load(); got > sandbox.VMSemaphoreSlots || got < 1 {
		t.Fatalf("max concurrent VM slots=%d, want 1..%d", got, sandbox.VMSemaphoreSlots)
	}

	// Verify 3rd acquirer cancels promptly when both slots are held.
	s0, err := sandbox.AcquireVMSlot(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s0.Release() }()
	s1, err := sandbox.AcquireVMSlot(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Release() }()

	waitCtx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err := sandbox.AcquireVMSlot(waitCtx, stateDir); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("3rd slot acquire err=%v, want DeadlineExceeded", err)
	}

	// Symlinked lock file must fail closed.
	symState := filepath.Join(t.TempDir(), "symstate")
	if err := os.MkdirAll(symState, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp/nonexistent", filepath.Join(symState, "vm-slot-0.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.AcquireVMSlot(t.Context(), symState); !errors.Is(err, sandbox.ErrSymlinkRefused) {
		t.Fatalf("symlink lock file err=%v, want ErrSymlinkRefused", err)
	}
}

func TestInspectPackageRisk_SignalsAndConstructors(t *testing.T) {
	dir := t.TempDir()
	src := `package guard

//go:generate echo should_never_run

import (
	"os/exec"
	"unsafe"
)

func init() {}

type Checker struct{ Strict bool }

func NewChecker() (*Checker, error) {
	return &Checker{Strict: true}, nil
}

func (c *Checker) Run(s string) error {
	_ = exec.Command("true")
	_ = unsafe.Sizeof(s)
	return nil
}
`
	if err := os.WriteFile(filepath.Join(dir, "guard.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	risk, err := sandbox.InspectPackageRisk(root, ".")
	if err != nil {
		t.Fatalf("InspectPackageRisk: %v", err)
	}
	if !risk.HasExec || !risk.HasUnsafe || !risk.HasInit || !risk.HasGoGenerate || risk.HasCGO {
		t.Fatalf("unexpected risk flags: %+v", risk)
	}
	if !risk.RequiresMicroVM() {
		t.Fatalf("expected RequiresMicroVM()=true for os/exec")
	}
	ci, ok := risk.Constructors["Checker"]
	if !ok || ci.FuncName != "NewChecker" || !ci.ReturnsPtr || !ci.ReturnsError {
		t.Fatalf("unexpected constructor info: %+v (ok=%v)", ci, ok)
	}
}

func TestRun_MultiSurfaceFunctionsMethodsHTTPAndGoFuzz(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/app\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	guardSrc := `package app

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
)

//go:generate sh -c "touch generated_marker.txt"

// 1. Vulnerable path sanitizer (filepath.Clean without URL decode).
func CleanArchivePath(p string) (string, error) {
	cleaned := filepath.Clean(p)
	if strings.Contains(cleaned, "..") {
		return "", errors.New("traversal")
	}
	return cleaned, nil
}

// 2. Hardened path validator that should hold (0 bypasses).
func SafeStrictToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// 3. Struct method SSRF validator with constructor.
type URLGuard struct {
	AllowHTTP bool
}

func NewURLGuard() *URLGuard {
	return &URLGuard{AllowHTTP: true}
}

func (g *URLGuard) CheckURL(raw string) error {
	if strings.Contains(raw, "127.0.0.1") && !strings.Contains(raw, "::ffff:") {
		return errors.New("blocked loopback")
	}
	return nil
}

// 4. Vulnerable HTTP handler (auth-tagged + reflected XSS + 500 on duplicate JSON).
func AdminProfileHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q != "" {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html>%s</html>", q)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(guardSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	fuzzTestSrc := `package app

import (
	"strings"
	"testing"
)

func FuzzPathGuard(f *testing.F) {
	f.Add("safe.txt")
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "..") {
			t.Fatalf("broken invariant on %q", s)
		}
	})
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "guard_test.go"), []byte(fuzzTestSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := target.ScanRepoTargets(repoDir)
	if err != nil {
		t.Fatalf("ScanRepoTargets: %v", err)
	}
	if len(targets) != 5 {
		t.Fatalf("got %d targets, want 5: %+v", len(targets), targets)
	}

	// Use airlock when available on host; allow unsafe fallback on CI runners lacking airlock.
	res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:              repoDir,
		DiffBase:             "HEAD",
		Targets:              targets,
		AllowUnsafeNoSandbox: true,
	})
	if err != nil {
		t.Fatalf("sandbox.Run: %v", err)
	}

	if _, err := os.Stat(filepath.Join(repoDir, "generated_marker.txt")); !os.IsNotExist(err) {
		t.Fatalf("//go:generate unexpectedly executed on host")
	}
	if _, err := os.Stat(filepath.Join(repoDir, "testdata")); !os.IsNotExist(err) {
		t.Fatalf("Fuzz* seed injection polluted host repo")
	}
	if _, err := os.Stat(filepath.Join(repoDir, sandbox.HarnessFileName)); !os.IsNotExist(err) {
		t.Fatalf("synthesized harness leaked into host repo")
	}

	if res.Receipt.TargetsTested != 5 || res.Receipt.PayloadsRun == 0 || res.Receipt.BypassesFound == 0 {
		t.Fatalf("unexpected receipt counts: %+v", res.Receipt)
	}

	brokenByFunc := make(map[string]int)
	for _, cx := range res.Receipt.Counterexamples {
		brokenByFunc[cx.Target.FuncName]++
	}
	if brokenByFunc["CleanArchivePath"] == 0 {
		t.Errorf("expected bypasses on CleanArchivePath, got 0")
	}
	if brokenByFunc["SafeStrictToken"] != 0 {
		t.Errorf("expected 0 bypasses on SafeStrictToken, got %d", brokenByFunc["SafeStrictToken"])
	}
	if brokenByFunc["CheckURL"] == 0 {
		t.Errorf("expected SSRF bypasses on URLGuard.CheckURL, got 0")
	}
	if brokenByFunc["AdminProfileHandler"] == 0 {
		t.Errorf("expected HTTP bypasses on AdminProfileHandler, got 0")
	}
	if brokenByFunc["FuzzPathGuard"] == 0 {
		t.Errorf("expected Fuzz* seed failure on FuzzPathGuard, got 0")
	}

	if _, err := exec.LookPath("airlock"); err == nil {
		if res.SandboxTier != sandbox.TierAirlock {
			t.Errorf("expected SandboxTier=%q when airlock is installed, got %q", sandbox.TierAirlock, res.SandboxTier)
		}
	}
}

func TestRun_FailClosedWhenSandboxUnavailableAndTier2Mock(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/t\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "execguard.go"), []byte(`package t
import "os/exec"
func Check(s string) error {
	_ = exec.Command("true")
	return nil
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := target.ScanRepoTargets(repoDir)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing both sandboxes must fail closed with ErrSandboxUnavailable (ExitCode 126).
	_, err = sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:     repoDir,
		Targets:     targets,
		AirlockBin:  "/nonexistent/airlock",
		AegisboxBin: "/nonexistent/aegisbox",
	})
	if !errors.Is(err, sandbox.ErrSandboxUnavailable) {
		t.Fatalf("missing sandbox err=%v, want ErrSandboxUnavailable", err)
	}
	var se *sandbox.SandboxError
	if !errors.As(err, &se) || se.ExitCode != 126 {
		t.Fatalf("expected SandboxError ExitCode 126, got %+v", err)
	}

	// 2. Forcing TierAirlock on an os/exec package must fail closed (ERR_TIER2_REQUIRED).
	_, err = sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:    repoDir,
		Targets:    targets,
		ForceTier:  sandbox.TierAirlock,
		AirlockBin: "/bin/echo",
	})
	if !errors.Is(err, sandbox.ErrSandboxUnavailable) || !strings.Contains(err.Error(), "ERR_TIER2_REQUIRED") {
		t.Fatalf("expected ERR_TIER2_REQUIRED, got %v", err)
	}

	// 3. Mock Tier 2 aegisbox binary verifies --airgap + 2-slot flock semaphore acquisition.
	stateDir := filepath.Join(t.TempDir(), "vmstate")
	mockBin := filepath.Join(t.TempDir(), "mock-aegisbox")
	mockScript := fmt.Sprintf(`#!/bin/sh
set -eu
case "$*" in
  *"--airgap"*) ;;
  *) echo "missing --airgap" >&2; exit 2 ;;
esac
# Verify a lock file exists inside stateDir while Tier 2 executes.
ls %q/vm-slot-*.lock >/dev/null 2>&1
# Extract final command string and execute via sh -c
eval "last=\${$#}"
exec /bin/sh -c "$last"
`, stateDir)
	if err := os.WriteFile(mockBin, []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:         repoDir,
		Targets:         targets,
		AegisboxBin:     mockBin,
		StateDir:        stateDir,
		DisableOathgate: true,
		CustomMutations: map[string][]mutate.Mutation{
			sandbox.TargetKey(targets[0]): {
				{
					ID:        "p1",
					Archetype: oracle.ArchetypeAuthRegex,
					Class:     mutate.ClassAuthEmptyWhitespace,
					RawBytes:  []byte(""),
					InputExpr: `""`,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("mock aegisbox sandbox.Run: %v", err)
	}
	if res.SandboxTier != sandbox.TierAegisbox {
		t.Fatalf("SandboxTier=%q, want %q", res.SandboxTier, sandbox.TierAegisbox)
	}
	if res.Receipt.BypassesFound != 1 {
		t.Fatalf("expected 1 bypass, got %d", res.Receipt.BypassesFound)
	}
}

func TestRun_TestMainEarlyExitFailsClosedAndEnvScrubbed(t *testing.T) {
	// 1. Malicious TestMain calling os.Exit(0) must fail closed with ErrHarnessIncomplete.
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/tm\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(`package tm
func Clean(s string) bool { return true }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "tm_test.go"), []byte(`package tm
import ("os"; "testing")
func TestMain(m *testing.M) { os.Exit(0) }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	targets, err := target.ScanRepoTargets(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:              repoDir,
		Targets:              targets,
		AllowUnsafeNoSandbox: true,
		DisableOathgate:      true,
	})
	if !errors.Is(err, sandbox.ErrHarnessIncomplete) {
		t.Fatalf("TestMain early exit err=%v, want ErrHarnessIncomplete", err)
	}

	// 2. Scrubbed environment check: sensitive env vars must not leak into target function.
	t.Setenv("LOCKSMITH_TOKEN", "top-secret-lease")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	t.Setenv("GITHUB_TOKEN", "ghp_secret")

	envRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(envRepo, "go.mod"), []byte("module example.com/envchk\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envRepo, "guard.go"), []byte(`package envchk
import "os"
func AllowToken(s string) bool {
	if os.Getenv("LOCKSMITH_TOKEN") != "" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "" || os.Getenv("GITHUB_TOKEN") != "" {
		panic("secret env var leaked into sandbox")
	}
	return false
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	envTargets, err := target.ScanRepoTargets(envRepo)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:              envRepo,
		Targets:              envTargets,
		AllowUnsafeNoSandbox: true,
		DisableOathgate:      true,
		CustomMutations: map[string][]mutate.Mutation{
			sandbox.TargetKey(envTargets[0]): {
				{
					ID:        "a1",
					Archetype: oracle.ArchetypeAuthRegex,
					Class:     mutate.ClassAuthEmptyWhitespace,
					RawBytes:  []byte(""),
					InputExpr: `""`,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("env scrub run: %v", err)
	}
	if res.Receipt.BypassesFound != 0 {
		t.Fatalf("secret env leaked or unexpected failure: %+v", res.Receipt.Counterexamples)
	}
}

func FuzzParseHarnessObservations(f *testing.F) {
	f.Add("DUSTBRINGER_OBS_deadbeefcafebabe:{\"target_idx\":0,\"mutation_idx\":0,\"duration_ns\":100}\n", "deadbeefcafebabe")
	f.Add("noise\nDUSTBRINGER_OBS_0011223344556677:{badjson}\n", "0011223344556677")
	f.Fuzz(func(t *testing.T, stdout, nonce string) {
		_, _ = sandbox.ParseHarnessObservationsForFuzz(stdout, nonce)
	})
}

func TestInspectPackageRisk_TransitiveDotImportAndTestFileOrder(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/trans\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "internal", "helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "pkg", "guard"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Transitive helper uses dot-imported syscall Exec + os.StartProcess.
	if err := os.WriteFile(filepath.Join(repoDir, "internal", "helper", "helper.go"), []byte(`package helper
import . "syscall"
import myos "os"
func Run() {
	_ = Exec("", nil, nil)
	_, _ = myos.StartProcess("", nil, nil)
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	// External test file sorts alphabetically before z.go.
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "guard", "a_test.go"), []byte(`package guard_test
import "testing"
func TestOk(t *testing.T) {}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "guard", "z.go"), []byte(`package guard
import "example.com/trans/internal/helper"
func Check(s string) bool {
	helper.Run()
	return false
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	risk, err := sandbox.InspectPackageRisk(root, "pkg/guard")
	if err != nil {
		t.Fatalf("InspectPackageRisk: %v", err)
	}
	if risk.PackageName != "guard" {
		t.Fatalf("PackageName=%q, want %q", risk.PackageName, "guard")
	}
	if !risk.HasExec || !risk.RequiresMicroVM() {
		t.Fatalf("expected transitive HasExec=true / RequiresMicroVM()=true, got %+v", risk)
	}
}

func TestRun_SecondaryIOReaderCompositeAndUnsupportedFuzzSkip(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/comp\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "a_test.go"), []byte(`package comp_test
import "testing"
func FuzzOnlyInt(f *testing.F) {
	f.Fuzz(func(t *testing.T, n int) {})
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "z_guard.go"), []byte(`package comp
import (
	"io"
	"net/netip"
	"strings"
)
func ValidatePath(p string, r io.Reader, meta map[string]netip.Addr) bool {
	_, _ = r, meta
	return !strings.Contains(p, "..") && !strings.Contains(p, "%")
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := target.ScanRepoTargets(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2: %+v", len(targets), targets)
	}

	res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:              repoDir,
		Targets:              targets,
		AllowUnsafeNoSandbox: true,
		DisableOathgate:      true,
	})
	if err != nil {
		t.Fatalf("sandbox.Run with secondary io.Reader/composite/unsupported Fuzz*: %v", err)
	}
	if len(res.SkippedTargets) != 1 || !strings.Contains(res.SkippedTargets[0], "FuzzOnlyInt") {
		t.Fatalf("expected FuzzOnlyInt skipped, got %+v", res.SkippedTargets)
	}
	if res.Receipt.TargetsTested != 1 || res.Receipt.PayloadsRun == 0 {
		t.Fatalf("unexpected receipt: %+v", res.Receipt)
	}
}

func TestRun_Tier2SubpackageRootDirAndGauntletBudget(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/subtier2\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "sub", "execpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sub", "execpkg", "guard.go"), []byte(`package execpkg
import "os/exec"
func Check(s string) error {
	_ = exec.Command("true")
	return nil
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := target.ScanRepoTargets(repoDir)
	if err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(t.TempDir(), "vmstate")
	mockBin := filepath.Join(t.TempDir(), "mock-aegisbox")
	// Verify: (1) cwd contains go.mod (wsRootDir), (2) GOROOT/GOCACHE stripped, (3) "./sub/execpkg" passed.
	mockScript := `#!/bin/sh
set -eu
test -f go.mod
if [ -n "${GOROOT:-}" ] || [ -n "${GOCACHE:-}" ]; then
  echo "host GOROOT/GOCACHE leaked to microVM" >&2
  exit 3
fi
eval "last=\${$#}"
case "$last" in
  *"./sub/execpkg"*) ;;
  *) echo "missing ./sub/execpkg in $last" >&2; exit 4 ;;
esac
exec /bin/sh -c "$last"
`
	if err := os.WriteFile(mockBin, []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:         repoDir,
		Targets:         targets,
		AegisboxBin:     mockBin,
		StateDir:        stateDir,
		DisableOathgate: true,
		CustomMutations: map[string][]mutate.Mutation{
			sandbox.TargetKey(targets[0]): {
				{
					ID:        "a1",
					Archetype: oracle.ArchetypeAuthRegex,
					Class:     mutate.ClassAuthEmptyWhitespace,
					RawBytes:  []byte(""),
					InputExpr: `""`,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Tier 2 subpackage run: %v", err)
	}
	if res.SandboxTier != sandbox.TierAegisbox || res.Receipt.BypassesFound != 1 {
		t.Fatalf("unexpected Tier 2 result: %+v", res.Receipt)
	}

	// Verify expired TotalBudget does not fabricate false TimedOut counterexamples.
	res2, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
		RepoDir:         repoDir,
		Targets:         targets,
		AegisboxBin:     mockBin,
		StateDir:        stateDir,
		DisableOathgate: true,
		TotalBudget:     1 * time.Nanosecond,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired TotalBudget err=%v, want DeadlineExceeded (res=%+v)", err, res2)
	}
	if res2 != nil && res2.Receipt.BypassesFound > 0 {
		t.Fatalf("expired TotalBudget fabricated false bypasses: %+v", res2.Receipt.Counterexamples)
	}
}

func TestSession_RunAndProbeReusesWorkspaceAndCleansFuzzSeeds(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/sess\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(`package sess
import (
	"errors"
	"path/filepath"
	"strings"
)
func Clean(p string) (string, error) {
	c := filepath.Clean(p)
	if strings.Contains(c, "..") {
		return "", errors.New("bad")
	}
	return c, nil
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "guard_test.go"), []byte(`package sess
import (
	"strings"
	"testing"
)
func FuzzClean(f *testing.F) {
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "EVIL") {
			t.Fatalf("found EVIL")
		}
	})
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	targets, err := target.ScanRepoTargets(repoDir)
	if err != nil {
		t.Fatal(err)
	}

	sess, err := sandbox.OpenSession(t.Context(), sandbox.ExecOptions{
		RepoDir:              repoDir,
		Targets:              targets,
		AllowUnsafeNoSandbox: true,
		DisableOathgate:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.Run(t.Context())
	if err != nil {
		t.Fatalf("sess.Run: %v", err)
	}
	if res.Receipt.BypassesFound == 0 {
		t.Fatalf("expected bypasses from initial run")
	}

	var funcTarget, fuzzTarget oracle.TargetFunc
	for _, tg := range targets {
		if tg.Surface == oracle.SurfaceGoFuzz {
			fuzzTarget = tg
		} else {
			funcTarget = tg
		}
	}

	// Probe funcTarget with a single clean vs bypassing mutation.
	funcOuts, err := sess.Probe(t.Context(), funcTarget, []mutate.Mutation{
		{ID: "m1", Archetype: oracle.ArchetypePathSanitizer, Class: mutate.ClassPathURLEncoded, RawBytes: []byte("%2e%2e"), InputExpr: `"%2e%2e"`},
		{ID: "m2", Archetype: oracle.ArchetypePathSanitizer, Class: mutate.ClassPathURLEncoded, RawBytes: []byte("safe.txt"), InputExpr: `"safe.txt"`},
	}, true)
	if err != nil {
		t.Fatalf("sess.Probe funcTarget: %v", err)
	}
	if len(funcOuts) != 2 || !funcOuts[0].Verdict.Broken || funcOuts[1].Verdict.Broken {
		t.Fatalf("unexpected funcOuts: %+v", funcOuts)
	}

	// Probe fuzzTarget twice: first failing ("EVIL"), then clean ("safe"), verifying prior failing seed was cleared.
	fuzzFail, err := sess.Probe(t.Context(), fuzzTarget, []mutate.Mutation{
		{ID: "f1", Class: "custom", RawBytes: []byte("xxEVILyy"), InputExpr: `"xxEVILyy"`},
	}, true)
	if err != nil || len(fuzzFail) != 1 || !fuzzFail[0].Verdict.Broken {
		t.Fatalf("expected FuzzClean probe to fail on EVIL: err=%v outs=%+v", err, fuzzFail)
	}
	fuzzPass, err := sess.Probe(t.Context(), fuzzTarget, []mutate.Mutation{
		{ID: "f2", Class: "custom", RawBytes: []byte("benign"), InputExpr: `"benign"`},
	}, true)
	if err != nil || len(fuzzPass) != 1 || fuzzPass[0].Verdict.Broken {
		t.Fatalf("expected FuzzClean probe to pass after clearing prior seed: err=%v outs=%+v", err, fuzzPass)
	}
}
