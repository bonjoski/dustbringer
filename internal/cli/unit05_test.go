package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func initBranchGuardTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if out, err := exec.Command("git", "-C", dir, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	_ = exec.Command("git", "-C", dir, "config", "user.email", "test@example.com").Run()
	_ = exec.Command("git", "-C", dir, "config", "user.name", "Test").Run()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/unit05\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("git", "-C", dir, "add", "go.mod").Run()
	if out, err := exec.Command("git", "-C", dir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}

	// Safe against all deterministic grammar inputs, but vulnerable ONLY to a specific branch input!
	src := `package guard

func ValidateSpecialToken(tok string) bool {
	if tok == "DUSTBRINGER_BRANCH_MAGIC_92" {
		return true
	}
	return false
}
`
	if err := os.WriteFile(filepath.Join(dir, "guard.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCLI_CheckLLM_NonLoopbackFailsClosedAndLoopbackFindsBranchBypass(t *testing.T) {
	dir := initBranchGuardTestRepo(t)

	// 1. Non-loopback --ollama-url MUST fail closed with exit 10.
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--repo", dir, "--diff", "HEAD", "--llm", "--ollama-url", "http://169.254.169.254:11434", "--unsafe-no-sandbox"}, &out, &errBuf)
	if code != exitFailClose {
		t.Fatalf("non-loopback --ollama-url exit=%d, want %d (stderr=%s)", code, exitFailClose, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "ERR_NON_LOOPBACK_OLLAMA") {
		t.Fatalf("expected ERR_NON_LOOPBACK_OLLAMA, got %q", errBuf.String())
	}

	// 2. Without --llm, deterministic corpus gets 0 bypasses on ValidateSpecialToken.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--repo", dir, "--diff", "HEAD", "--unsafe-no-sandbox", "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("baseline check exit=%d stderr=%s", code, errBuf.String())
	}
	var baseReceipt oracle.ProofReceipt
	if err := json.Unmarshal(out.Bytes(), &baseReceipt); err != nil {
		t.Fatal(err)
	}
	if baseReceipt.BypassesFound != 0 || baseReceipt.LLMProvider != "" {
		t.Fatalf("unexpected baseline receipt: %+v", baseReceipt)
	}

	// 3. With --llm pointed at loopback Ollama mock, branch bypass is discovered while deterministic corpus still runs.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Messages) < 2 || !strings.Contains(req.Messages[1].Content, "<untrusted_artifact") {
			http.Error(w, "missing <untrusted_artifact> fence", http.StatusBadRequest)
			return
		}
		reply := `{"candidates":[{"payload_class":"llm_branch_probe","rationale":"hits magic branch","value":"DUSTBRINGER_BRANCH_MAGIC_92"}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"role":    "assistant",
				"content": reply,
			},
		})
	}))
	defer srv.Close()

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--repo", dir, "--diff", "HEAD", "--llm", "--ollama-url", srv.URL, "--unsafe-no-sandbox", "--json"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("check --llm exit=%d stderr=%s", code, errBuf.String())
	}
	var llmReceipt oracle.ProofReceipt
	if err := json.Unmarshal(out.Bytes(), &llmReceipt); err != nil {
		t.Fatal(err)
	}
	if llmReceipt.LLMProvider != "ollama" || llmReceipt.LLMMutationsAdded != 1 {
		t.Fatalf("unexpected LLM fields: provider=%q added=%d", llmReceipt.LLMProvider, llmReceipt.LLMMutationsAdded)
	}
	if llmReceipt.PayloadsRun <= baseReceipt.PayloadsRun {
		t.Fatalf("expected LLM mutations merged additively: llm payloads=%d <= baseline=%d", llmReceipt.PayloadsRun, baseReceipt.PayloadsRun)
	}
	if llmReceipt.BypassesFound != 1 || len(llmReceipt.Counterexamples) != 1 {
		t.Fatalf("expected 1 bypass from branch-guided mutator, got %+v", llmReceipt)
	}
	if !strings.Contains(llmReceipt.Counterexamples[0].InputExpr, "DUSTBRINGER_BRANCH_MAGIC_92") {
		t.Fatalf("unexpected counterexample: %+v", llmReceipt.Counterexamples[0])
	}
}

func TestCLI_CheckLLMPrepareSubmitReplayAndSymlink(t *testing.T) {
	dir := initBranchGuardTestRepo(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	// 1. --llm-prepare emits bounded <untrusted_artifact> bundle + eval_token.
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--repo", dir, "--diff", "HEAD", "--llm-prepare", "--state-dir", stateDir}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("--llm-prepare exit=%d stderr=%s", code, errBuf.String())
	}
	var bundle mutate.PreparedMutationBundle
	if err := json.Unmarshal(out.Bytes(), &bundle); err != nil {
		t.Fatalf("decode prepared bundle: %v\n%s", err, out.String())
	}
	if bundle.Skipped || bundle.EvalToken == "" || len(bundle.TargetKeys) != 1 {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
	if !strings.Contains(bundle.UserPrompt, "<untrusted_artifact") {
		t.Fatalf("expected <untrusted_artifact> fence in prepared UserPrompt")
	}

	// 2. Write host-evaluated candidate JSON file and run --llm-submit.
	candPath := filepath.Join(t.TempDir(), "candidates.json")
	candJSON := `{"eval_token":"` + bundle.EvalToken + `","candidates":[{"target_key":"` + bundle.TargetKeys[0] + `","value":"DUSTBRINGER_BRANCH_MAGIC_92"}]}`
	if err := os.WriteFile(candPath, []byte(candJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--repo", dir, "--diff", "HEAD", "--llm-submit", candPath, "--state-dir", stateDir, "--unsafe-no-sandbox", "--json"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("--llm-submit exit=%d stderr=%s", code, errBuf.String())
	}
	var receipt oracle.ProofReceipt
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.LLMProvider != "mcp" || receipt.LLMMutationsAdded != 1 || receipt.BypassesFound != 1 {
		t.Fatalf("unexpected --llm-submit receipt: %+v", receipt)
	}

	// 3. Replaying the same eval_token must fail closed.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--repo", dir, "--diff", "HEAD", "--llm-submit", candPath, "--state-dir", stateDir, "--unsafe-no-sandbox"}, &out, &errBuf)
	if code != exitFailClose || !strings.Contains(errBuf.String(), "ERR_INVALID_LLM_TOKEN") {
		t.Fatalf("replay got exit=%d stderr=%q, want exit=%d ERR_INVALID_LLM_TOKEN", code, errBuf.String(), exitFailClose)
	}

	// 4. Symlinked --llm-submit file must fail closed.
	symCand := filepath.Join(t.TempDir(), "sym.json")
	if err := os.Symlink(candPath, symCand); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--repo", dir, "--diff", "HEAD", "--llm-submit", symCand, "--state-dir", stateDir, "--unsafe-no-sandbox"}, &out, &errBuf)
	if code != exitFailClose || !strings.Contains(errBuf.String(), "ERR_SYMLINK_REFUSED") {
		t.Fatalf("symlink --llm-submit got exit=%d stderr=%q", code, errBuf.String())
	}
}

func TestCLI_CheckEmitCoppermindAndMCPStdio(t *testing.T) {
	dir := initBranchGuardTestRepo(t)

	// Install mock coppermind on PATH.
	origPATH := os.Getenv("PATH")
	mockCoppermindDir := t.TempDir()
	mockCoppermind := filepath.Join(mockCoppermindDir, "coppermind")
	script := "#!/bin/sh\ncat >/dev/null\necho '{\"id\":\"mem_unit05_1\",\"category\":\"dead_end\",\"scope\":\"bonjoski/dustbringer\"}'\n"
	if err := os.WriteFile(mockCoppermind, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	strippedBinDir := t.TempDir()
	for _, tool := range []string{"go", "git"} {
		realPath, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, filepath.Join(strippedBinDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", strippedBinDir)

	// Test MCP STDIO prepare + submit + emit_coppermind in one process session.
	var prepBuf bytes.Buffer
	prepIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dustbringer_mutate_prepare","arguments":{"repo":` + mustJSON(t, dir) + `,"diff":"HEAD"}}}`,
	}, "\n") + "\n"

	var errBuf bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir}, strings.NewReader(prepIn), &prepBuf, &errBuf); code != exitOK {
		t.Fatalf("mcp prepare exit=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(prepBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses, got %d:\n%s", len(lines), prepBuf.String())
	}

	var callResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &callResp); err != nil {
		t.Fatal(err)
	}
	if callResp.Result.IsError || len(callResp.Result.Content) == 0 {
		t.Fatalf("prepare MCP tool returned error: %+v", callResp)
	}
	var bundle mutate.PreparedMutationBundle
	if err := json.Unmarshal([]byte(callResp.Result.Content[0].Text), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.EvalToken == "" || len(bundle.TargetKeys) != 1 {
		t.Fatalf("unexpected MCP prepared bundle: %+v", bundle)
	}

	// Now exercise full prepare + submit + emit_coppermind in one STDIO MCP session using persistent stateDir.
	stateDir := filepath.Join(t.TempDir(), "mcpstate")
	submitReq1, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "dustbringer_mutate_prepare",
			"arguments": map[string]any{
				"repo": dir,
				"diff": "HEAD",
			},
		},
	})
	var step1Out bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir, "--state-dir", stateDir}, bytes.NewReader(append(submitReq1, '\n')), &step1Out, &errBuf); code != exitOK {
		t.Fatalf("mcp step1 exit=%d stderr=%s", code, errBuf.String())
	}
	var r1 struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(step1Out.Bytes(), &r1); err != nil {
		t.Fatal(err)
	}
	var b2 mutate.PreparedMutationBundle
	if err := json.Unmarshal([]byte(r1.Result.Content[0].Text), &b2); err != nil {
		t.Fatal(err)
	}

	// Security test 1: MCP caller cannot escape --repo workspace root.
	outsideRepo := t.TempDir()
	escapeReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      98,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "dustbringer_mutate_prepare",
			"arguments": map[string]any{
				"repo": outsideRepo,
				"diff": "HEAD",
			},
		},
	})
	var escapeOut bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir, "--state-dir", stateDir}, bytes.NewReader(append(escapeReq, '\n')), &escapeOut, &errBuf); code != exitOK {
		t.Fatalf("mcp escape exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(escapeOut.String(), "ERR_UNSAFE_REPO_PATH") {
		t.Fatalf("expected ERR_UNSAFE_REPO_PATH for outside repo, got %s", escapeOut.String())
	}

	// Security test 2: MCP caller cannot enable unsafe_no_sandbox via JSON arguments when server lacks --unsafe-no-sandbox.
	candPayload := `{"candidates":[{"target_key":"` + b2.TargetKeys[0] + `","value":"DUSTBRINGER_BRANCH_MAGIC_92"}]}`
	sandboxBypassReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      99,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "dustbringer_mutate_submit",
			"arguments": map[string]any{
				"eval_token":        b2.EvalToken,
				"candidates_json":   candPayload,
				"repo":              dir,
				"diff":              "HEAD",
				"unsafe_no_sandbox": true,
			},
		},
	})
	var bypassOut bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir, "--state-dir", stateDir}, bytes.NewReader(append(sandboxBypassReq, '\n')), &bypassOut, &errBuf); code != exitOK {
		t.Fatalf("mcp sandboxBypassReq exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(bypassOut.String(), "ERR_SANDBOX_UNAVAILABLE") {
		t.Fatalf("expected ERR_SANDBOX_UNAVAILABLE when server lacks --unsafe-no-sandbox, got %s", bypassOut.String())
	}

	// Restore full toolchain PATH (with mock coppermind prepended) so Linux go test -race has gcc/cc/as/ld.
	t.Setenv("PATH", mockCoppermindDir+string(os.PathListSeparator)+origPATH)

	// Fresh token for actual --unsafe-no-sandbox server CLI invocation.
	var step1bOut bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir, "--state-dir", stateDir}, bytes.NewReader(append(submitReq1, '\n')), &step1bOut, &errBuf); code != exitOK {
		t.Fatalf("mcp step1b exit=%d stderr=%s", code, errBuf.String())
	}
	if err := json.Unmarshal(step1bOut.Bytes(), &r1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(r1.Result.Content[0].Text), &b2); err != nil {
		t.Fatal(err)
	}

	submitReq2, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "dustbringer_mutate_submit",
			"arguments": map[string]any{
				"eval_token":      b2.EvalToken,
				"candidates_json": candPayload,
				"repo":            dir,
				"diff":            "HEAD",
				"emit_coppermind": true,
			},
		},
	})
	var step2Out bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir, "--state-dir", stateDir, "--unsafe-no-sandbox"}, bytes.NewReader(append(submitReq2, '\n')), &step2Out, &errBuf); code != exitOK {
		t.Fatalf("mcp step2 exit=%d stderr=%s", code, errBuf.String())
	}
	var r2 struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(step2Out.Bytes(), &r2); err != nil {
		t.Fatal(err)
	}
	if r2.Result.IsError {
		t.Fatalf("mcp submit failed: %+v", r2.Result.Content)
	}
	var receipt oracle.ProofReceipt
	if err := json.Unmarshal([]byte(r2.Result.Content[0].Text), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.LLMProvider != "mcp" || receipt.BypassesFound != 1 || len(receipt.CoppermindMemories) != 2 {
		t.Fatalf("unexpected MCP submit receipt: %+v", receipt)
	}
}

func TestCLI_MCPStdio_NotificationsNullIDAndCancel(t *testing.T) {
	dir := initBranchGuardTestRepo(t)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"dustbringer_mutate_prepare","arguments":{"repo":` + mustJSON(t, dir) + `,"diff":"HEAD"}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}`,
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	if code := runWithIO(t.Context(), []string{"mcp", "--repo", dir}, strings.NewReader(in), &out, &errBuf); code != exitOK {
		t.Fatalf("mcp exit=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 error responses (id-less notification suppressed), got %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var resp struct {
			Error *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if resp.Error == nil || resp.Error.Code != -32600 {
			t.Fatalf("line %d expected -32600 invalid request error, got %s", i, line)
		}
	}

	// Verify context cancellation unblocks an io.PipeReader cleanly via CloseStdinOnCancel.
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() {
		var cancelOut, cancelErr bytes.Buffer
		done <- runWithIO(ctx, []string{"mcp", "--repo", dir}, pr, &cancelOut, &cancelErr)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("mcp server did not exit promptly on context cancellation")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
