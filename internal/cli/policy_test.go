package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/internal/epvp"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "dustbringer" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "isolation_runtime" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":60,"max_memory_mb":512,"blocked_target_cidrs":["169.254.169.254/32"]}}`)
		code := runWithIO(context.Background(), []string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":99999}}`)
		code := runWithIO(context.Background(), []string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != exitPolicyInvalid {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedAndEnforcement(t *testing.T) {
	t.Run("malformed BONJOSKI_POLICY_DUSTBRINGER fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_DUSTBRINGER", `{"require_sandbox":true,"loopback_only":true,"evil":1}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"doctor", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose {
			t.Fatalf("expected exitFailClose (%d), got %d (stderr=%q)", exitFailClose, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "ERR_POLICY_INVALID") {
			t.Fatalf("expected ERR_POLICY_INVALID, got %q", stderr.String())
		}
	})

	t.Run("oversized BONJOSKI_POLICY_DUSTBRINGER fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_DUSTBRINGER", strings.Repeat("a", epvp.MaxEnvPolicyBytes+16))
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"version"}, nil, &stdout, &stderr)
		if code != exitFailClose {
			t.Fatalf("expected exitFailClose (%d), got %d (stderr=%q)", exitFailClose, code, stderr.String())
		}
	})

	t.Run("require_sandbox blocks --unsafe-no-sandbox and max_fuzz_seconds caps --gauntlet", func(t *testing.T) {
		dir := t.TempDir()
		if out, err := exec.Command("git", "-C", dir, "init", "-b", "main").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, out)
		}
		_ = exec.Command("git", "-C", dir, "config", "user.email", "test@example.com").Run()
		_ = exec.Command("git", "-C", dir, "config", "user.name", "Test").Run()
		_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/pol\n\ngo 1.27\n"), 0o644)
		_ = exec.Command("git", "-C", dir, "add", "go.mod").Run()
		if out, err := exec.Command("git", "-C", dir, "commit", "-m", "init").CombinedOutput(); err != nil {
			t.Fatalf("git commit: %v\n%s", err, out)
		}

		t.Setenv("BONJOSKI_POLICY_DUSTBRINGER", `{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":15}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"check", "--repo", dir, "--diff", "HEAD", "--unsafe-no-sandbox"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_SANDBOX_REQUIRED") {
			t.Fatalf("expected ERR_POLICY_SANDBOX_REQUIRED, got code=%d stderr=%q", code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runWithIO(context.Background(), []string{"check", "--repo", dir, "--diff", "HEAD", "--gauntlet", "60s"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_BUDGET_EXCEEDED") {
			t.Fatalf("expected ERR_POLICY_BUDGET_EXCEEDED, got code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("blocked_target_cidrs blocks loopback OLLAMA_HOST on doctor and check --llm", func(t *testing.T) {
		dir := t.TempDir()
		if out, err := exec.Command("git", "-C", dir, "init", "-b", "main").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, out)
		}
		_ = exec.Command("git", "-C", dir, "config", "user.email", "test@example.com").Run()
		_ = exec.Command("git", "-C", dir, "config", "user.name", "Test").Run()
		_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/llmpol\n\ngo 1.27\n"), 0o644)
		_ = exec.Command("git", "-C", dir, "add", "go.mod").Run()
		if out, err := exec.Command("git", "-C", dir, "commit", "-m", "init").CombinedOutput(); err != nil {
			t.Fatalf("git commit: %v\n%s", err, out)
		}

		t.Setenv("BONJOSKI_POLICY_DUSTBRINGER", `{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["127.0.0.0/8"]}`)

		t.Setenv("OLLAMA_HOST", "http://127.0.0.1:11434")
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"doctor", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_ENDPOINT_BLOCKED") {
			t.Fatalf("expected ERR_POLICY_ENDPOINT_BLOCKED on doctor, got code=%d stderr=%q", code, stderr.String())
		}

		// check --llm via OLLAMA_HOST (no --ollama-url) must also fail closed.
		stdout.Reset()
		stderr.Reset()
		code = runWithIO(context.Background(), []string{"check", "--repo", dir, "--diff", "HEAD", "--llm"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_ENDPOINT_BLOCKED") {
			t.Fatalf("expected ERR_POLICY_ENDPOINT_BLOCKED on check --llm via OLLAMA_HOST, got code=%d stderr=%q", code, stderr.String())
		}

		// check --llm via DefaultOllamaURL fallback (empty OLLAMA_HOST) must also fail closed.
		t.Setenv("OLLAMA_HOST", "")
		stdout.Reset()
		stderr.Reset()
		code = runWithIO(context.Background(), []string{"check", "--repo", dir, "--diff", "HEAD", "--llm"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_ENDPOINT_BLOCKED") {
			t.Fatalf("expected ERR_POLICY_ENDPOINT_BLOCKED on check --llm via DefaultOllamaURL, got code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("mcp refuses --unsafe-no-sandbox when require_sandbox=true", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_DUSTBRINGER", `{"require_sandbox":true,"loopback_only":true}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"mcp", "--unsafe-no-sandbox"}, strings.NewReader(""), &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_SANDBOX_REQUIRED") {
			t.Fatalf("expected ERR_POLICY_SANDBOX_REQUIRED on mcp, got code=%d stderr=%q", code, stderr.String())
		}
	})
}
