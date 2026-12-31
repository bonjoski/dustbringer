package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/dustbringer/internal/epvp"
)

const exitPolicyInvalid = 1

func runPolicy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = `Usage: dustbringer policy <manifest|validate> [flags]

PPMS v1 / EPVP 1.0 policy introspection and delegated validation.

Subcommands:
  manifest [--json]      Print Dustbringer's canonical PPMS v1 policy manifest JSON
  validate --stdin       Validate an EPVP 1.0 policy envelope piped on stdin`

	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return exitUsage
	}

	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, usage)
		return exitOK
	case "manifest":
		return handleErr(runPolicyManifest(args[1:], stdout), stderr)
	case "validate":
		return runPolicyValidate(args[1:], stdin, stdout, stderr)
	default:
		return handleErr(&FixForwardError{
			Code:     "ERR_UNKNOWN_POLICY_COMMAND",
			Message:  fmt.Sprintf("unknown policy subcommand %q", args[0]),
			Hint:     "run 'dustbringer policy help'",
			ExitCode: exitUsage,
		}, stderr)
	}
}

func runPolicyManifest(args []string, stdout io.Writer) error {
	fs := newFlagSet("policy manifest")
	asJSON := fs.Bool("json", true, "emit PPMS v1 manifest as JSON")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}
	if !*asJSON {
		return &FixForwardError{
			Code:     "ERR_UNSUPPORTED_FORMAT",
			Message:  "dustbringer policy manifest only emits JSON",
			Hint:     "run 'dustbringer policy manifest --json'",
			ExitCode: exitUsage,
		}
	}
	raw := epvp.ManifestBytes()
	if _, err := stdout.Write(raw); err != nil {
		return err
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = fmt.Fprintln(stdout)
	}
	return nil
}

func runPolicyValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	fs := newFlagSet("policy validate")
	useStdin := fs.Bool("stdin", false, "read EPVP 1.0 JSON validation envelope from stdin (required)")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return handleErr(err, stderr)
	} else if helpShown {
		return exitOK
	}

	// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
	if !*useStdin {
		return handleErr(&FixForwardError{
			Code:     "ERR_POLICY_STDIN_REQUIRED",
			Message:  "dustbringer policy validate requires --stdin with no positional arguments",
			Hint:     "pipe an EPVP 1.0 JSON envelope to 'dustbringer policy validate --stdin'",
			ExitCode: exitUsage,
		}, stderr)
	}

	resp := epvp.ValidateReader(stdin)
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		return handleErr(err, stderr)
	}
	if !resp.Valid {
		return exitPolicyInvalid
	}
	return exitOK
}
