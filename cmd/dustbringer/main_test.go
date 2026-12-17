package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/pkg/oracle"
)

func TestCLI_VersionHelpAndUnknown(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != exitOK {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "dustbringer v") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "dustbringer <command>") {
		t.Fatalf("unexpected help output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"nonexistent"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("unknown command exit=%d, want %d", code, exitUsage)
	}
}

func TestCLI_DoctorLoopbackEnforcement(t *testing.T) {
	badHosts := []string{
		"http://evil.example:11434",
		"http://user:pass@127.0.0.1:11434",
		"http://127.0.0.1:99999",
		"http://127.0.0.1:11434/smuggled",
	}
	for _, host := range badHosts {
		t.Setenv("OLLAMA_HOST", host)
		var out, errBuf bytes.Buffer
		if code := run([]string{"doctor", "--json"}, &out, &errBuf); code != exitFailClose {
			t.Fatalf("doctor with OLLAMA_HOST=%q exit=%d, want %d (stderr=%s)", host, code, exitFailClose, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "ERR_NON_LOOPBACK_OLLAMA") {
			t.Fatalf("expected ERR_NON_LOOPBACK_OLLAMA for %q, got %q", host, errBuf.String())
		}
	}

	t.Setenv("OLLAMA_HOST", "http://127.0.0.1:11434")
	var out, errBuf bytes.Buffer
	if code := run([]string{"doctor", "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("doctor with loopback OLLAMA_HOST exit=%d, stderr=%s", code, errBuf.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor json: %v", err)
	}
	if !rep.OllamaOK {
		t.Fatalf("expected OllamaOK=true")
	}
}

func TestCLI_CheckUnimplementedFlagsFailClosed(t *testing.T) {
	dir := t.TempDir()
	_ = exec.Command("git", "-C", dir, "init", "-b", "main").Run()
	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--repo", dir, "--emit-tests"}, &out, &errBuf); code != exitFailClose {
		t.Fatalf("check --emit-tests exit=%d, want %d", code, exitFailClose)
	}
	if !strings.Contains(errBuf.String(), "ERR_NOT_IMPLEMENTED") {
		t.Fatalf("expected ERR_NOT_IMPLEMENTED, got %q", errBuf.String())
	}
}

func TestCLI_CheckSandboxUnavailableFailsClosed126(t *testing.T) {
	dir := t.TempDir()
	if out, err := exec.Command("git", "-C", dir, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	_ = exec.Command("git", "-C", dir, "config", "user.email", "test@example.com").Run()
	_ = exec.Command("git", "-C", dir, "config", "user.name", "Test").Run()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/failclosed\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("git", "-C", dir, "add", "go.mod").Run()
	if out, err := exec.Command("git", "-C", dir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "guard.go"), []byte("package main\nfunc Clean(p string) string { return p }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build a minimal PATH containing symlinks to go and git only (no airlock/aegisbox).
	binDir := t.TempDir()
	for _, tool := range []string{"go", "git"} {
		realPath, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, filepath.Join(binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir)

	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--repo", dir, "--diff", "HEAD"}, &out, &errBuf); code != exitSandboxUnavailable {
		t.Fatalf("check without sandbox exit=%d, want %d (stderr=%s)", code, exitSandboxUnavailable, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "ERR_SANDBOX_UNAVAILABLE") {
		t.Fatalf("expected ERR_SANDBOX_UNAVAILABLE, got %q", errBuf.String())
	}
}

func TestCLI_CheckDiffAndTargetsFromStdin(t *testing.T) {
	dir := t.TempDir()
	initCmd := exec.Command("git", "-C", dir, "init", "-b", "main")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	_ = exec.Command("git", "-C", dir, "config", "user.email", "test@example.com").Run()
	_ = exec.Command("git", "-C", dir, "config", "user.name", "Test").Run()

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("git", "-C", dir, "add", "go.mod").Run()
	if out, err := exec.Command("git", "-C", dir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}

	guardGo := `package main

import "path/filepath"

func CleanInput(p string) string {
	return filepath.Clean(p)
}
`
	if err := os.WriteFile(filepath.Join(dir, "guard.go"), []byte(guardGo), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--repo", dir, "--diff", "HEAD", "--unsafe-no-sandbox", "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("check --diff exit=%d stderr=%s", code, errBuf.String())
	}

	var receipt oracle.ProofReceipt
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
		t.Fatalf("decode receipt: %v\n%s", err, out.String())
	}
	if receipt.SchemaVersion != oracle.SchemaVersion || receipt.TargetsTested != 1 || receipt.PayloadsRun == 0 || receipt.BypassesFound == 0 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}

	// Test --targets-from - via stdin.
	shadesmarPayload := `{
  "schema_version": "shadesmar.graph.v1",
  "nodes": [
    {
      "id": "domain:func:CleanInput:guard.go:5",
      "layer": "domain",
      "kind": "func",
      "name": "CleanInput",
      "file": "guard.go",
      "start_line": 5,
      "end_line": 7
    }
  ]
}`
	out.Reset()
	errBuf.Reset()
	code := runWithIO(
		t.Context(),
		[]string{"check", "--repo", dir, "--targets-from", "-", "--unsafe-no-sandbox", "--json"},
		strings.NewReader(shadesmarPayload),
		&out,
		&errBuf,
	)
	if code != exitOK {
		t.Fatalf("check --targets-from - exit=%d stderr=%s", code, errBuf.String())
	}
	receipt = oracle.ProofReceipt{}
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
		t.Fatalf("decode stdin receipt: %v", err)
	}
	if receipt.TargetsTested != 1 || receipt.Targets[0].FuncName != "CleanInput" || receipt.BypassesFound == 0 {
		t.Fatalf("unexpected stdin receipt: %+v", receipt)
	}
}
