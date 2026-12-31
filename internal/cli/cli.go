package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/kit/ux"

	"github.com/bonjoski/dustbringer/internal/epvp"
	"github.com/bonjoski/dustbringer/pkg/version"
)

const (
	exitOK                 = 0
	exitUsage              = 2
	exitFailClose          = 10
	exitSandboxUnavailable = 126
)

// FixForwardError is a typed fail-closed CLI error carrying actionable remediation guidance.
type FixForwardError struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	ExitCode int    `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	code := ux.SanitizeSingleLine(e.Code)
	msg := ux.SanitizeSingleLine(e.Message)
	hint := ux.SanitizeSingleLine(e.Hint)
	if hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", code, msg, hint)
	}
	return fmt.Sprintf("[%s] %s", code, msg)
}

func run(args []string, stdout, stderr io.Writer) int {
	return Run(context.Background(), args, os.Stdin, stdout, stderr)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return Run(ctx, args, stdin, stdout, stderr)
}

// Run executes the dustbringer CLI with explicit I/O streams and returns a process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return exitOK
	}

	sub := args[0]
	rest := args[1:]

	var activePolicy epvp.Policy
	var policyActive bool
	if sub != "policy" && sub != "help" && sub != "--help" && sub != "-h" {
		var pErr error
		activePolicy, policyActive, pErr = epvp.LoadFromEnv()
		if pErr != nil {
			return handleErr(&FixForwardError{
				Code:     "ERR_POLICY_INVALID",
				Message:  pErr.Error(),
				Hint:     "validate policy with 'dustbringer policy validate --stdin' or unset BONJOSKI_POLICY_DUSTBRINGER",
				ExitCode: exitFailClose,
			}, stderr)
		}
	}

	switch sub {
	case "check":
		return handleErr(runCheck(ctx, rest, stdin, stdout, activePolicy, policyActive), stderr)
	case "doctor":
		return handleErr(runDoctor(ctx, rest, stdout, activePolicy, policyActive), stderr)
	case "mcp":
		return handleErr(runMCP(ctx, rest, stdin, stdout, activePolicy, policyActive), stderr)
	case "policy":
		return runPolicy(rest, stdin, stdout, stderr)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "dustbringer v%s\n", version.Version)
		return exitOK
	case "help", "--help", "-h":
		printUsage(stdout)
		return exitOK
	default:
		return handleErr(&FixForwardError{
			Code:     "ERR_UNKNOWN_COMMAND",
			Message:  fmt.Sprintf("unknown command %q", sub),
			Hint:     "run 'dustbringer help' for supported commands",
			ExitCode: exitUsage,
		}, stderr)
	}
}

func handleErr(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	var ff *FixForwardError
	if errors.As(err, &ff) {
		_, _ = fmt.Fprintln(stderr, ff.Error())
		if ff.ExitCode != 0 {
			return ff.ExitCode
		}
		return exitFailClose
	}
	_, _ = fmt.Fprintln(stderr, err.Error())
	return exitFailClose
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `dustbringer - Interactive Counterfactual Security Fuzzer & Regression Test Synthesizer

Usage:
  dustbringer <command> [flags]

Commands:
  check     Discover and fuzz modified defensive functions, methods, http.Handlers, and Fuzz* targets
  doctor    Verify Go toolchain, git, sandbox binaries (airlock/aegisbox/oathgate), and loopback OLLAMA_HOST
  mcp       Run zero-API-key STDIO MCP server (dustbringer_mutate_prepare / dustbringer_mutate_submit)
  policy    Inspect PPMS v1 manifest or validate EPVP 1.0 policy (--stdin)
  version   Print dustbringer version
  help      Show this help message
`)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func printSubcommandUsage(fs *flag.FlagSet, w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	_, _ = fmt.Fprintf(w, "Usage:\n  dustbringer %s [flags]\n\nFlags:\n", fs.Name())
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}

func parseFlags(fs *flag.FlagSet, args []string, stdout io.Writer) (helpShown bool, err error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandUsage(fs, stdout)
			return true, nil
		}
		return false, &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  err.Error(),
			Hint:     fmt.Sprintf("run 'dustbringer %s -h' or 'dustbringer help'", fs.Name()),
			ExitCode: exitUsage,
		}
	}
	if fs.NArg() > 0 {
		return false, &FixForwardError{
			Code:     "ERR_UNEXPECTED_ARGS",
			Message:  fmt.Sprintf("unexpected positional arguments: %v", fs.Args()),
			ExitCode: exitUsage,
		}
	}
	return false, nil
}
