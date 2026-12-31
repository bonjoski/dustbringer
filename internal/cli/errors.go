package cli

import (
	"errors"

	"github.com/bonjoski/dustbringer/internal/epvp"
	"github.com/bonjoski/dustbringer/internal/explain"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/sandbox"
	"github.com/bonjoski/dustbringer/internal/target"
)

type sentinelErrMapping struct {
	sentinels []error
	code      string
	hint      string
	exitCode  int
}

var targetErrMappings = []sentinelErrMapping{
	{[]error{epvp.ErrSandboxRequired}, "ERR_POLICY_SANDBOX_REQUIRED", "remove --unsafe-no-sandbox or update BONJOSKI_POLICY_DUSTBRINGER", exitFailClose},
	{[]error{epvp.ErrFuzzBudgetExceeded}, "ERR_POLICY_BUDGET_EXCEEDED", "lower --gauntlet duration within BONJOSKI_POLICY_DUSTBRINGER max_fuzz_seconds", exitFailClose},
	{[]error{epvp.ErrEndpointBlocked}, "ERR_POLICY_ENDPOINT_BLOCKED", "use an allowed loopback endpoint not covered by blocked_target_cidrs", exitFailClose},
	{[]error{mutate.ErrNonLoopbackURL}, "ERR_NON_LOOPBACK_OLLAMA", "pin --ollama-url / OLLAMA_HOST strictly to 127.0.0.1, ::1, or localhost", exitFailClose},
	{[]error{mutate.ErrRedirectBlocked}, "ERR_OLLAMA_REDIRECT_BLOCKED", "", exitFailClose},
	{[]error{mutate.ErrInvalidLLMCandidates}, "ERR_INVALID_LLM_CANDIDATES", "return valid JSON matching " + mutate.LLMMutationSchema, exitFailClose},
	{[]error{mutate.ErrMutationTokenInvalid, mutate.ErrMutationTokenExpired, mutate.ErrMutationTokenReplayed, mutate.ErrMutationTokenTargetMismatch}, "ERR_INVALID_LLM_TOKEN", "re-run 'dustbringer check --llm-prepare' to mint a fresh single-use eval_token", exitFailClose},
	{[]error{mutate.ErrBranchSourceRefused, mutate.ErrUnsafeStateDir}, "ERR_SYMLINK_REFUSED", "", exitFailClose},
	{[]error{explain.ErrCoppermindUnavailable}, "ERR_COPPERMIND_UNAVAILABLE", "install bonjoski/tap/coppermind or omit --emit-coppermind", exitSandboxUnavailable},
	{[]error{explain.ErrInvalidCoppermindArg}, "ERR_INVALID_COPPERMIND_ARG", "", exitUsage},
	{[]error{sandbox.ErrSandboxUnavailable}, "ERR_SANDBOX_UNAVAILABLE", "install bonjoski/tap/airlock or bonjoski/tap/aegisbox, or pass --unsafe-no-sandbox on trusted local repos", exitSandboxUnavailable},
	{[]error{sandbox.ErrSymlinkRefused, explain.ErrSymlinkRefused}, "ERR_SYMLINK_REFUSED", "remove unsafe symlinks from repository or state directory", exitSandboxUnavailable},
	{[]error{explain.ErrHumanTestConflict}, "ERR_HUMAN_TEST_CONFLICT", "remove or rename the existing test file, or avoid overwriting human-authored tests", exitFailClose},
	{[]error{explain.ErrInvalidEmitPath}, "ERR_INVALID_EMIT_PATH", "", exitFailClose},
	{[]error{sandbox.ErrHarnessIncomplete}, "ERR_HARNESS_INCOMPLETE", "target package failed compilation or exited before completing sandboxed harness", exitFailClose},
	{[]error{target.ErrInvalidGitRef}, "ERR_INVALID_GIT_REF", "pass a safe ASCII branch, tag, or commit ref (e.g. main, HEAD~1)", exitFailClose},
	{[]error{target.ErrInvalidRepoPath}, "ERR_UNSAFE_REPO_PATH", "all source paths must remain confined inside the repository root", exitFailClose},
	{[]error{target.ErrTargetsInputTooLarge}, "ERR_TARGETS_TOO_LARGE", "reduce shadesmar export size below 4 MiB (e.g. filter with --trust-tier)", exitFailClose},
	{[]error{target.ErrInvalidTargetsSchema}, "ERR_INVALID_TARGETS_SCHEMA", "pipe valid 'shadesmar export --json' (shadesmar.graph.v1) output", exitFailClose},
	{[]error{target.ErrSourceTooLarge}, "ERR_SOURCE_TOO_LARGE", "", exitFailClose},
}

func mapTargetErr(err error) error {
	var ff *FixForwardError
	if errors.As(err, &ff) {
		return ff
	}
	var se *sandbox.SandboxError
	if errors.As(err, &se) {
		code := se.ExitCode
		if code == 0 {
			code = exitFailClose
		}
		return &FixForwardError{
			Code:     se.Code,
			Message:  se.Message,
			Hint:     se.Hint,
			ExitCode: code,
		}
	}
	for _, m := range targetErrMappings {
		for _, s := range m.sentinels {
			if errors.Is(err, s) {
				return &FixForwardError{
					Code:     m.code,
					Message:  err.Error(),
					Hint:     m.hint,
					ExitCode: m.exitCode,
				}
			}
		}
	}
	return &FixForwardError{
		Code:     "ERR_TARGET_DISCOVERY",
		Message:  err.Error(),
		ExitCode: exitFailClose,
	}
}
