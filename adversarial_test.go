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
	"testing"

	"github.com/bonjoski/dustbringer/pkg/target"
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
			!strings.HasSuffix(p, ".yml") && !strings.HasSuffix(p, ".yaml") &&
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
