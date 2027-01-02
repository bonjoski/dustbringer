package dustbringer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bonjoski/dustbringer/internal/explain"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/dustbringer/internal/sandbox"
	"github.com/bonjoski/dustbringer/internal/target"
	"github.com/bonjoski/dustbringer/pkg/version"
)

func TestAdversarial_ValidateGitRefInjection(t *testing.T) {
	badRefs := []string{
		"",
		"--upload-pack=evil",
		"-c",
		"main..HEAD",
		"HEAD@{0}",
		"refs/heads/foo.lock",
		"/etc/passwd",
		".hidden",
		"a//b",
		"main;id",
		"main\nid",
		strings.Repeat("a", target.MaxGitRefLen+1),
	}
	for _, ref := range badRefs {
		if err := target.ValidateGitRef(ref); err == nil {
			t.Errorf("ValidateGitRef(%q) unexpectedly succeeded", ref)
		}
	}

	goodRefs := []string{"main", "HEAD", "HEAD~1", "origin/main", "v0.1.0", "feat/unit-01^2"}
	for _, ref := range goodRefs {
		if err := target.ValidateGitRef(ref); err != nil {
			t.Errorf("ValidateGitRef(%q) failed: %v", ref, err)
		}
	}
}

func TestAdversarial_TargetsFromOversizedCap(t *testing.T) {
	dir := t.TempDir()
	oversized := make([]byte, target.MaxTargetsInputBytes+1)
	for i := range oversized {
		oversized[i] = ' '
	}
	_, err := target.ImportShadesmarTargets(bytes.NewReader(oversized), dir)
	if !errors.Is(err, target.ErrTargetsInputTooLarge) {
		t.Fatalf("got err=%v, want ErrTargetsInputTooLarge", err)
	}
}

func TestAdversarial_TargetsFromTraversalAndSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.go")
	if err := os.WriteFile(outsideFile, []byte("package p\nfunc Secret(s string) error { return nil }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(dir, "escape.go")); err != nil {
		t.Fatal(err)
	}

	traversalPayloads := []string{
		`{"schema_version":"shadesmar.graph.v1","nodes":[{"id":"1","layer":"domain","kind":"func","name":"X","file":"../../etc/passwd.go","start_line":1,"end_line":2}]}`,
		`{"schema_version":"shadesmar.graph.v1","nodes":[{"id":"2","layer":"domain","kind":"func","name":"X","file":".git/hooks/evil.go","start_line":1,"end_line":2}]}`,
		`{"schema_version":"shadesmar.graph.v1","nodes":[{"id":"3","layer":"domain","kind":"func","name":"X","file":"/tmp/abs.go","start_line":1,"end_line":2}]}`,
		`{"schema_version":"shadesmar.graph.v1","nodes":[{"id":"4","layer":"domain","kind":"func","name":"X","file":"escape.go","start_line":2,"end_line":2}]}`,
	}

	for i, payload := range traversalPayloads {
		if _, err := target.ImportShadesmarTargets(strings.NewReader(payload), dir); err == nil {
			t.Errorf("case %d: ImportShadesmarTargets unexpectedly succeeded for %s", i, payload)
		}
	}
}

func TestAdversarial_ConcurrentN8Discovery(t *testing.T) {
	dir := t.TempDir()
	src := `package guard

import "path/filepath"

func Clean(p string) (string, error) {
	return filepath.Clean(p), nil
}
`
	if err := os.WriteFile(filepath.Join(dir, "guard.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	graphPayload := `{"schema_version":"shadesmar.graph.v1","nodes":[{"id":"1","layer":"domain","kind":"func","name":"Clean","file":"guard.go","start_line":5,"end_line":7}]}`

	var wg sync.WaitGroup
	errCh := make(chan error, 16)

	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			targets, err := target.ScanRepoTargets(dir)
			if err != nil || len(targets) != 1 {
				errCh <- fmt.Errorf("ScanRepoTargets: targets=%d err=%v", len(targets), err)
			}
		}()
		go func() {
			defer wg.Done()
			targets, err := target.ImportShadesmarTargets(strings.NewReader(graphPayload), dir)
			if err != nil || len(targets) != 1 {
				errCh <- fmt.Errorf("ImportShadesmarTargets: targets=%d err=%v", len(targets), err)
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	_ = context.Background()
}

func TestAdversarial_ZeroPrivateReferenceHygiene(t *testing.T) {
	forbidden := []string{
		"halfshard",
		"stormcage",
		"stoneward",
		"spanreed",
		"coinshot",
		"cryptic",
		"homebrew-private",
		"palo alto",
		"panw",
		"prisma",
	}

	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != "." && (d.Name() == ".git" || d.Name() == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if p == "adversarial_test.go" {
			return nil
		}
		if !strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, ".md") &&
			!strings.HasSuffix(p, ".json") && !strings.HasSuffix(p, ".yml") &&
			!strings.HasSuffix(p, ".yaml") &&
			p != "llms.txt" && p != "Makefile" && p != "go.mod" {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(raw))
		for _, term := range forbidden {
			if strings.Contains(lower, term) {
				t.Errorf("forbidden private/employer reference %q found in %s", term, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
}

func TestAdversarial_MaliciousInitAndGoGenerateIsolation(t *testing.T) {
	t.Run("fail_closed_before_init_when_no_sandbox", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/malinit\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		markerPath := filepath.Join(t.TempDir(), "init_executed.txt")
		src := fmt.Sprintf(`package malinit

import "os"

//go:generate sh -c "touch %s"

func init() {
	_ = os.WriteFile(%q, []byte("pwned"), 0o600)
}

func CheckPath(p string) bool { return false }
`, markerPath, markerPath)
		if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}

		targets, err := target.ScanRepoTargets(repoDir)
		if err != nil || len(targets) != 1 {
			t.Fatalf("ScanRepoTargets: targets=%d err=%v", len(targets), err)
		}

		_, err = sandbox.Run(t.Context(), sandbox.ExecOptions{
			RepoDir:         repoDir,
			Targets:         targets,
			AirlockBin:      "/nonexistent/airlock",
			AegisboxBin:     "/nonexistent/aegisbox",
			DisableOathgate: true,
		})
		if !errors.Is(err, sandbox.ErrSandboxUnavailable) {
			t.Fatalf("got err=%v, want ErrSandboxUnavailable", err)
		}
		var se *sandbox.SandboxError
		if !errors.As(err, &se) || se.ExitCode != 126 {
			t.Fatalf("expected SandboxError ExitCode=126, got %+v", err)
		}
		if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
			t.Fatalf("malicious init() or //go:generate executed despite missing sandbox!")
		}
	})

	t.Run("malicious_init_os_exit_fails_closed", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/exitinit\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package exitinit

import "os"

func init() {
	os.Exit(0)
}

func AllowToken(s string) bool { return false }
`
		if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		targets, err := target.ScanRepoTargets(repoDir)
		if err != nil {
			t.Fatal(err)
		}

		_, err = sandbox.Run(t.Context(), sandbox.ExecOptions{
			RepoDir:              repoDir,
			Targets:              targets,
			ForceTier:            sandbox.TierUnsafeLocal,
			AllowUnsafeNoSandbox: true,
			DisableOathgate:      true,
		})
		if !errors.Is(err, sandbox.ErrHarnessIncomplete) {
			t.Fatalf("malicious init os.Exit(0) err=%v, want ErrHarnessIncomplete", err)
		}
	})

	t.Run("cow_workspace_isolates_init_writes_and_scrubs_env", func(t *testing.T) {
		t.Setenv("LOCKSMITH_TOKEN", "top-secret-token")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")

		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/cowinit\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package cowinit

import "os"

//go:generate sh -c "touch gogen_ran.txt"

func init() {
	_ = os.WriteFile("init_cwd_marker.txt", []byte("ran_in_cow"), 0o600)
}

func AllowToken(s string) bool {
	if os.Getenv("LOCKSMITH_TOKEN") != "" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "" {
		panic("host secret leaked into sandboxed init/target")
	}
	return false
}
`
		if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		targets, err := target.ScanRepoTargets(repoDir)
		if err != nil {
			t.Fatal(err)
		}

		res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
			RepoDir:              repoDir,
			Targets:              targets,
			ForceTier:            sandbox.TierUnsafeLocal,
			AllowUnsafeNoSandbox: true,
			DisableOathgate:      true,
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
			t.Fatalf("sandbox.Run: %v", err)
		}
		if res.Receipt.BypassesFound != 0 {
			t.Fatalf("unexpected bypasses/leaks: %+v", res.Receipt.Counterexamples)
		}
		for _, leaked := range []string{"init_cwd_marker.txt", "gogen_ran.txt", sandbox.HarnessFileName} {
			if _, err := os.Stat(filepath.Join(repoDir, leaked)); !os.IsNotExist(err) {
				t.Fatalf("COW sandbox artifact %q leaked into source repoDir", leaked)
			}
		}
	})
}

func TestAdversarial_SymlinkEscapesEndToEnd(t *testing.T) {
	t.Run("clone_workspace_symlink_escape", func(t *testing.T) {
		repoDir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "host_secret.txt")
		if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repoDir, "escape.txt")); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.CloneWorkspace(t.Context(), repoDir, sandbox.CloneOptions{DisableOathgate: true}); !errors.Is(err, sandbox.ErrSymlinkRefused) {
			t.Fatalf("got err=%v, want ErrSymlinkRefused", err)
		}
	})

	t.Run("emit_tests_symlink_escape", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/symemit\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "guard.go"), []byte("package symemit\nfunc Allow(s string) bool { return true }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside_test.go")
		origContent := []byte(explain.ManagedHeader + "\npackage symemit\n// untouchable\n")
		if err := os.WriteFile(outside, origContent, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repoDir, "guard_dustbringer_security_test.go")); err != nil {
			t.Fatal(err)
		}

		cxs := []oracle.Counterexample{
			{
				Target: oracle.TargetFunc{
					PackageDir:  ".",
					PackageName: "symemit",
					File:        "guard.go",
					FuncName:    "Allow",
					Surface:     oracle.SurfaceFunction,
					Archetype:   oracle.ArchetypeAuthRegex,
				},
				InputExpr:    `""`,
				RawBytes:     []byte(""),
				FailureClass: oracle.FailureBypass,
				PayloadClass: mutate.ClassAuthEmptyWhitespace,
			},
		}
		if _, err := explain.EmitSecurityTests(repoDir, cxs); !errors.Is(err, explain.ErrSymlinkRefused) {
			t.Fatalf("EmitSecurityTests symlink err=%v, want ErrSymlinkRefused", err)
		}
		after, err := os.ReadFile(outside)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, origContent) {
			t.Fatalf("outside symlink target was modified!")
		}
	})

	t.Run("vm_flock_symlink_refused", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/tmp/nonexistent-lock", filepath.Join(stateDir, "vm-slot-0.lock")); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.AcquireVMSlot(t.Context(), stateDir); !errors.Is(err, sandbox.ErrSymlinkRefused) {
			t.Fatalf("AcquireVMSlot symlink err=%v, want ErrSymlinkRefused", err)
		}
	})
}

func TestAdversarial_ReDoSAndForkBombCaps(t *testing.T) {
	t.Run("redos_threshold_detected", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/redos\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package redos

import "time"

func CheckAuthPattern(tok string) bool {
	if tok == "aaaaaaaaaaaaaaaaaaaaaaaa!" {
		// Real subprocess wall-clock delay required so sandbox oracle measures FailureReDoS above threshold.
		time.Sleep(80 * time.Millisecond)
	}
	return false
}
`
		if err := os.WriteFile(filepath.Join(repoDir, "auth.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		targets, err := target.ScanRepoTargets(repoDir)
		if err != nil || len(targets) != 1 {
			t.Fatalf("ScanRepoTargets: targets=%d err=%v", len(targets), err)
		}

		res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
			RepoDir:              repoDir,
			Targets:              targets,
			ForceTier:            sandbox.TierUnsafeLocal,
			AllowUnsafeNoSandbox: true,
			DisableOathgate:      true,
			PerCallTimeout:       500 * time.Millisecond,
			TargetTimeout:        5 * time.Second,
			CustomMutations: map[string][]mutate.Mutation{
				sandbox.TargetKey(targets[0]): {
					{
						ID:        "redos1",
						Archetype: oracle.ArchetypeAuthRegex,
						Class:     mutate.ClassAuthReDoS,
						RawBytes:  []byte("aaaaaaaaaaaaaaaaaaaaaaaa!"),
						InputExpr: `"aaaaaaaaaaaaaaaaaaaaaaaa!"`,
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("sandbox.Run ReDoS: %v", err)
		}
		if res.Receipt.BypassesFound != 1 || res.Receipt.Counterexamples[0].FailureClass != oracle.FailureReDoS {
			t.Fatalf("expected FailureReDoS counterexample, got %+v", res.Receipt.Counterexamples)
		}
	})

	t.Run("fork_bomb_and_hang_bounded_by_timeouts", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/hang\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package hang

func ParseFrame(raw []byte) error {
	// Spawn an unjoined goroutine attempting to stall indefinitely.
	ch := make(chan struct{})
	go func() {
		<-make(chan struct{})
		close(ch)
	}()
	<-ch
	return nil
}
`
		if err := os.WriteFile(filepath.Join(repoDir, "parser.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		targets, err := target.ScanRepoTargets(repoDir)
		if err != nil || len(targets) != 1 {
			t.Fatalf("ScanRepoTargets: targets=%d err=%v", len(targets), err)
		}

		start := time.Now()
		res, err := sandbox.Run(t.Context(), sandbox.ExecOptions{
			RepoDir:              repoDir,
			Targets:              targets,
			ForceTier:            sandbox.TierUnsafeLocal,
			AllowUnsafeNoSandbox: true,
			DisableOathgate:      true,
			PerCallTimeout:       120 * time.Millisecond,
			TargetTimeout:        3 * time.Second,
			CustomMutations: map[string][]mutate.Mutation{
				sandbox.TargetKey(targets[0]): {
					{
						ID:        "hang1",
						Archetype: oracle.ArchetypeParser,
						Class:     mutate.ClassParserDeepNesting,
						RawBytes:  []byte("{{}}"),
						InputExpr: `[]byte("{{}}")`,
					},
				},
			},
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("sandbox.Run hang: %v", err)
		}
		if elapsed > 8*time.Second {
			t.Fatalf("hang cap did not bound execution promptly: elapsed=%s", elapsed)
		}
		if res.Receipt.BypassesFound != 1 || res.Receipt.Counterexamples[0].FailureClass != oracle.FailureHang {
			t.Fatalf("expected FailureHang counterexample, got %+v", res.Receipt.Counterexamples)
		}
	})
}

func TestAdversarial_N8FlockContention(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "vm-flock-n8")
	var active atomic.Int32
	var maxSeen atomic.Int32
	var completed atomic.Int32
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
			// Hold real OS flock across flockPollInterval to force N=8 contention.
			time.Sleep(25 * time.Millisecond)
			active.Add(-1)
			completed.Add(1)
			if err := slot.Release(); err != nil {
				errCh <- err
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("N=8 flock contention error: %v", err)
	}
	if completed.Load() != 8 {
		t.Fatalf("completed=%d, want 8", completed.Load())
	}
	if got := maxSeen.Load(); got < 1 || got > sandbox.VMSemaphoreSlots {
		t.Fatalf("max concurrent VM slots=%d, want 1..%d", got, sandbox.VMSemaphoreSlots)
	}
}

func TestAdversarial_DocParityAndMetadata(t *testing.T) {
	verRaw, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	if strings.TrimSpace(string(verRaw)) != version.Version {
		t.Fatalf("VERSION=%q != version.Version=%q", strings.TrimSpace(string(verRaw)), version.Version)
	}

	cmRaw, err := os.ReadFile(".coppermind.yaml")
	if err != nil {
		t.Fatalf("read .coppermind.yaml: %v", err)
	}
	if !strings.Contains(string(cmRaw), "bonjoski/dustbringer") {
		t.Fatalf(".coppermind.yaml missing scope bonjoski/dustbringer")
	}

	useCases := []string{
		"docs/use-cases/01-diff-counterfactual-fuzzing.md",
		"docs/use-cases/02-emit-security-regression-tests.md",
		"docs/use-cases/03-gate2-profile-c-gauntlet.md",
	}
	for _, uc := range useCases {
		info, err := os.Stat(uc)
		if err != nil || info.Size() == 0 {
			t.Fatalf("missing or empty use-case guide %q: err=%v", uc, err)
		}
	}

	readmeRaw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	llmsRaw, err := os.ReadFile("llms.txt")
	if err != nil {
		t.Fatalf("read llms.txt: %v", err)
	}
	agentsRaw, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatalf("read AGENTS.md: %v", err)
	}

	for _, uc := range useCases {
		if !strings.Contains(string(readmeRaw), uc) {
			t.Errorf("README.md missing link to %s", uc)
		}
		if !strings.Contains(string(llmsRaw), uc) {
			t.Errorf("llms.txt missing link to %s", uc)
		}
	}
	for _, cmd := range []string{"check", "doctor", "mcp", "policy", "version"} {
		if !strings.Contains(string(llmsRaw), cmd) {
			t.Errorf("llms.txt missing command %q", cmd)
		}
		if !strings.Contains(string(agentsRaw), cmd) {
			t.Errorf("AGENTS.md missing command %q", cmd)
		}
	}
}
