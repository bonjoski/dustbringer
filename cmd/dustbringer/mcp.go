package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/pkg/epvp"
	"github.com/bonjoski/dustbringer/pkg/mutate"
	"github.com/bonjoski/dustbringer/pkg/version"
)

const maxMCPRequestLineBytes = 4 << 20 // 4 MiB

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type mcpToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func runMCP(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	if ctx == nil {
		ctx = context.Background()
	}

	fs := newFlagSet("mcp")
	defaultRepo := fs.String("repo", ".", "default repository root path")
	stateDir := fs.String("state-dir", "", "optional state directory for persistent eval_token replay ledger")
	unsafeNoSandbox := fs.Bool("unsafe-no-sandbox", false, "allow unsandboxed local test execution on trusted repos")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil || helpShown {
		return err
	}

	var maxMemoryMB int
	var gauntletBudget time.Duration
	if policyActive {
		effBudget, perr := activePolicy.CheckExecution(*unsafeNoSandbox, 0)
		if perr != nil {
			return mapTargetErr(perr)
		}
		gauntletBudget = effBudget
		maxMemoryMB = activePolicy.MaxMemoryMB
	}

	ev, err := mutate.NewHostMutationEvaluator(*stateDir)
	if err != nil {
		return mapTargetErr(err)
	}

	canonDefaultRepo, err := canonicalizeRepoRoot(*defaultRepo)
	if err != nil {
		return err
	}

	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMCPRequestLineBytes)
	enc := json.NewEncoder(stdout)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		if req.Method == "notifications/initialized" || len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := dispatchMCPRequest(ctx, req, ev, canonDefaultRepo, *stateDir, *unsafeNoSandbox, maxMemoryMB, gauntletBudget)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read MCP stdio: %w", err)
	}
	return nil
}

func dispatchMCPRequest(
	ctx context.Context,
	req jsonRPCRequest,
	ev *mutate.HostMutationEvaluator,
	defaultRepo, stateDir string,
	defaultUnsafe bool,
	maxMemoryMB int,
	gauntletBudget time.Duration,
) jsonRPCResponse {
	resp := jsonRPCResponse{JSONRPC: "2.0", ID: req.ID}

	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "dustbringer",
				"version": version.Version,
			},
		}
		return resp

	case "ping":
		resp.Result = map[string]any{}
		return resp

	case "tools/list":
		resp.Result = map[string]any{
			"tools": []map[string]any{
				{
					"name":        mutate.MutationPrepareTool,
					"description": "Extract <untrusted_artifact>-fenced AST branch context for modified Go targets and mint a single-use HMAC-SHA512 eval_token for zero-key counterfactual mutation synthesis.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"repo":              map[string]any{"type": "string"},
							"diff":              map[string]any{"type": "string"},
							"targets_from_json": map[string]any{"type": "string"},
						},
					},
				},
				{
					"name":        mutate.MutationSubmitTool,
					"description": "Verify single-use eval_token, merge host-evaluated branch mutations additively with deterministic attack grammar, execute sandboxed counterfactual fuzzing, and return a Proof-of-Defense receipt.",
					"inputSchema": map[string]any{
						"type":     "object",
						"required": []string{"eval_token", "candidates_json"},
						"properties": map[string]any{
							"eval_token":        map[string]any{"type": "string"},
							"candidates_json":   map[string]any{"type": "string"},
							"repo":              map[string]any{"type": "string"},
							"diff":              map[string]any{"type": "string"},
							"targets_from_json": map[string]any{"type": "string"},
							"emit_tests":        map[string]any{"type": "boolean"},
							"emit_coppermind":   map[string]any{"type": "boolean"},
							"coppermind_project": map[string]any{"type": "string"},
							"coppermind_scope":   map[string]any{"type": "string"},
						},
					},
				},
			},
		}
		return resp

	case "tools/call":
		var params mcpToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			resp.Error = &jsonRPCError{Code: -32602, Message: "invalid tools/call params"}
			return resp
		}
		switch params.Name {
		case mutate.MutationPrepareTool:
			var args struct {
				Repo            string `json:"repo"`
				Diff            string `json:"diff"`
				TargetsFromJSON string `json:"targets_from_json"`
			}
			if len(params.Arguments) > 0 {
				if err := json.Unmarshal(params.Arguments, &args); err != nil {
					resp.Error = &jsonRPCError{Code: -32602, Message: "invalid prepare arguments"}
					return resp
				}
			}
			repoPath, err := resolveConfinedMCPRepo(defaultRepo, args.Repo)
			if err != nil {
				resp.Result = mcpErrorResult(err)
				return resp
			}
			bundle, err := executePrepare(ctx, checkConfig{
				Repo:            repoPath,
				DiffRef:         args.Diff,
				TargetsFromJSON: args.TargetsFromJSON,
				StateDir:        stateDir,
				Evaluator:       ev,
			}, strings.NewReader(""))
			if err != nil {
				resp.Result = mcpErrorResult(err)
				return resp
			}
			resp.Result = mcpJSONResult(bundle)
			return resp

		case mutate.MutationSubmitTool:
			var args struct {
				EvalToken         string `json:"eval_token"`
				CandidatesJSON    string `json:"candidates_json"`
				Repo              string `json:"repo"`
				Diff              string `json:"diff"`
				TargetsFromJSON   string `json:"targets_from_json"`
				EmitTests         bool   `json:"emit_tests"`
				EmitCoppermind    bool   `json:"emit_coppermind"`
				CoppermindProject string `json:"coppermind_project"`
				CoppermindScope   string `json:"coppermind_scope"`
			}
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				resp.Error = &jsonRPCError{Code: -32602, Message: "invalid submit arguments"}
				return resp
			}
			repoPath, err := resolveConfinedMCPRepo(defaultRepo, args.Repo)
			if err != nil {
				resp.Result = mcpErrorResult(err)
				return resp
			}
			receipt, err := executeCheck(ctx, checkConfig{
				Repo:              repoPath,
				DiffRef:           args.Diff,
				TargetsFromJSON:   args.TargetsFromJSON,
				EmitTests:         args.EmitTests,
				GauntletBudget:    gauntletBudget,
				UnsafeNoSandbox:   defaultUnsafe,
				MaxMemoryMB:       maxMemoryMB,
				LLMSubmitJSON:     args.CandidatesJSON,
				LLMToken:          args.EvalToken,
				StateDir:          stateDir,
				EmitCoppermind:    args.EmitCoppermind,
				CoppermindProject: args.CoppermindProject,
				CoppermindScope:   args.CoppermindScope,
				Evaluator:         ev,
			}, strings.NewReader(""))
			if err != nil {
				resp.Result = mcpErrorResult(err)
				return resp
			}
			resp.Result = mcpJSONResult(receipt)
			return resp

		default:
			resp.Error = &jsonRPCError{Code: -32601, Message: fmt.Sprintf("unknown tool %q", params.Name)}
			return resp
		}

	default:
		resp.Error = &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)}
		return resp
	}
}

func canonicalizeRepoRoot(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "."
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_INVALID_REPO",
			Message:  fmt.Sprintf("resolve MCP --repo %q: %v", raw, err),
			ExitCode: exitFailClose,
		}
	}
	canon, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_INVALID_REPO",
			Message:  fmt.Sprintf("canonicalize MCP --repo %q: %v", raw, err),
			ExitCode: exitFailClose,
		}
	}
	return canon, nil
}

func resolveConfinedMCPRepo(canonRoot, requested string) (string, error) {
	trimmed := strings.TrimSpace(requested)
	if trimmed == "" {
		return canonRoot, nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_UNSAFE_REPO_PATH",
			Message:  fmt.Sprintf("resolve MCP repo argument %q: %v", requested, err),
			ExitCode: exitFailClose,
		}
	}
	canonReq, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_UNSAFE_REPO_PATH",
			Message:  fmt.Sprintf("canonicalize MCP repo argument %q: %v", requested, err),
			ExitCode: exitFailClose,
		}
	}
	rel, err := filepath.Rel(canonRoot, canonReq)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", &FixForwardError{
			Code:     "ERR_UNSAFE_REPO_PATH",
			Message:  fmt.Sprintf("refusing MCP repo %q outside configured --repo root %q", requested, canonRoot),
			ExitCode: exitFailClose,
		}
	}
	return canonReq, nil
}

func mcpJSONResult(v any) mcpToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcpErrorResult(err)
	}
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: string(b)}},
	}
}

func mcpErrorResult(err error) mcpToolResult {
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: err.Error()}},
		IsError: true,
	}
}
