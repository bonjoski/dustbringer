package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/epvp"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/pkg/version"
	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/mcpstdio"
)

const maxMCPRequestLineBytes = 4 << 20 // 4 MiB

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
	logFormat := fs.String("log-format", "json", "structured log format on stderr (json|text)")
	logLevel := fs.String("log-level", "info", "structured log level (debug|info|warn|error)")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil || helpShown {
		return err
	}

	logger, err := newMCPLogger(*logFormat, *logLevel)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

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

	logger.InfoContext(ctx, "starting dustbringer stdio mcp server", slog.String("repo", canonDefaultRepo))

	transport, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:              stdin,
		Stdout:             stdout,
		MaxLineBytes:       maxMCPRequestLineBytes,
		CloseStdinOnCancel: true,
	})
	if err != nil {
		return err
	}

	return transport.Serve(ctx, func(callCtx context.Context, req *mcpstdio.Request) (any, error) {
		// Suppress id-less notifications before dispatch so tools/call notifications cannot trigger side effects.
		if req.IsNotification() {
			logger.DebugContext(callCtx, "ignoring mcp notification", slog.String("method", req.Method))
			return nil, nil
		}
		// Reject JSON-RPC id:null and notifications carrying an id rather than emitting malformed envelopes.
		if strings.TrimSpace(string(req.ID)) == "null" {
			logger.WarnContext(callCtx, "rejected mcp request with null id", slog.String("method", req.Method))
			return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeInvalidRequest, Message: "request id must not be null"}
		}
		if req.Method == "notifications/initialized" {
			logger.WarnContext(callCtx, "rejected notification carrying id", slog.String("method", req.Method))
			return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeInvalidRequest, Message: "notification must not include an id"}
		}
		logger.DebugContext(callCtx, "dispatching mcp request", slog.String("method", req.Method))
		return dispatchMCPRequest(callCtx, req, ev, canonDefaultRepo, *stateDir, *unsafeNoSandbox, maxMemoryMB, gauntletBudget)
	})
}

func newMCPLogger(rawFormat, rawLevel string) (*slog.Logger, error) {
	format := strings.ToLower(strings.TrimSpace(rawFormat))
	if format != "json" && format != "text" {
		return nil, &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  fmt.Sprintf("invalid --log-format %q (allowed: json, text)", rawFormat),
			Hint:     "pass --log-format=json or --log-format=text",
			ExitCode: exitUsage,
		}
	}
	lvl, err := parseSlogLevel(rawLevel)
	if err != nil {
		return nil, err
	}
	if format == "json" {
		return logging.NewStdioMCPLogger(lvl), nil
	}
	return logging.NewLogger(logging.Config{
		Format: "text",
		Level:  lvl,
		Writer: os.Stderr,
	}), nil
}

func parseSlogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  fmt.Sprintf("invalid --log-level %q (allowed: debug, info, warn, error)", raw),
			Hint:     "pass --log-level=debug|info|warn|error",
			ExitCode: exitUsage,
		}
	}
}

func dispatchMCPRequest(
	ctx context.Context,
	req *mcpstdio.Request,
	ev *mutate.HostMutationEvaluator,
	defaultRepo, stateDir string,
	defaultUnsafe bool,
	maxMemoryMB int,
	gauntletBudget time.Duration,
) (any, error) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "dustbringer",
				"version": version.Version,
			},
		}, nil

	case "ping":
		return map[string]any{}, nil

	case "tools/list":
		return mcpToolsListResult(), nil

	case "tools/call":
		return handleMCPToolCall(ctx, req.Params, ev, defaultRepo, stateDir, defaultUnsafe, maxMemoryMB, gauntletBudget)

	default:
		return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeMethodNotFound, Message: fmt.Sprintf("method %q not found", req.Method)}
	}
}

func mcpToolsListResult() map[string]any {
	return map[string]any{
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
						"eval_token":         map[string]any{"type": "string"},
						"candidates_json":    map[string]any{"type": "string"},
						"repo":               map[string]any{"type": "string"},
						"diff":               map[string]any{"type": "string"},
						"targets_from_json":  map[string]any{"type": "string"},
						"emit_tests":         map[string]any{"type": "boolean"},
						"emit_coppermind":    map[string]any{"type": "boolean"},
						"coppermind_project": map[string]any{"type": "string"},
						"coppermind_scope":   map[string]any{"type": "string"},
					},
				},
			},
		},
	}
}

func handleMCPToolCall(
	ctx context.Context,
	rawParams json.RawMessage,
	ev *mutate.HostMutationEvaluator,
	defaultRepo, stateDir string,
	defaultUnsafe bool,
	maxMemoryMB int,
	gauntletBudget time.Duration,
) (any, error) {
	var params mcpToolCallParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeInvalidParams, Message: "invalid tools/call params"}
	}
	switch params.Name {
	case mutate.MutationPrepareTool:
		return handleMCPPrepare(ctx, params.Arguments, ev, defaultRepo, stateDir)
	case mutate.MutationSubmitTool:
		return handleMCPSubmit(ctx, params.Arguments, ev, defaultRepo, stateDir, defaultUnsafe, maxMemoryMB, gauntletBudget)
	default:
		return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeMethodNotFound, Message: fmt.Sprintf("unknown tool %q", params.Name)}
	}
}

func handleMCPPrepare(
	ctx context.Context,
	rawArgs json.RawMessage,
	ev *mutate.HostMutationEvaluator,
	defaultRepo, stateDir string,
) (any, error) {
	var args struct {
		Repo            string `json:"repo"`
		Diff            string `json:"diff"`
		TargetsFromJSON string `json:"targets_from_json"`
	}
	if len(rawArgs) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeInvalidParams, Message: "invalid prepare arguments"}
		}
	}
	repoPath, err := resolveConfinedMCPRepo(defaultRepo, args.Repo)
	if err != nil {
		return mcpErrorResult(err), nil
	}
	bundle, err := executePrepare(ctx, checkConfig{
		Repo:            repoPath,
		DiffRef:         args.Diff,
		TargetsFromJSON: args.TargetsFromJSON,
		StateDir:        stateDir,
		Evaluator:       ev,
	}, strings.NewReader(""))
	if err != nil {
		return mcpErrorResult(err), nil
	}
	return mcpJSONResult(bundle), nil
}

func handleMCPSubmit(
	ctx context.Context,
	rawArgs json.RawMessage,
	ev *mutate.HostMutationEvaluator,
	defaultRepo, stateDir string,
	defaultUnsafe bool,
	maxMemoryMB int,
	gauntletBudget time.Duration,
) (any, error) {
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
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, &mcpstdio.RPCError{Code: mcpstdio.CodeInvalidParams, Message: "invalid submit arguments"}
	}
	repoPath, err := resolveConfinedMCPRepo(defaultRepo, args.Repo)
	if err != nil {
		return mcpErrorResult(err), nil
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
		return mcpErrorResult(err), nil
	}
	return mcpJSONResult(receipt), nil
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
