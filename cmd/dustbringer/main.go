package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/dustbringer/pkg/explain"
	"github.com/bonjoski/dustbringer/pkg/minimize"
	"github.com/bonjoski/dustbringer/pkg/mutate"
	"github.com/bonjoski/dustbringer/pkg/oracle"
	"github.com/bonjoski/dustbringer/pkg/sandbox"
	"github.com/bonjoski/dustbringer/pkg/target"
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
	if e.Hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runWithIO(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithIO(context.Background(), args, os.Stdin, stdout, stderr)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return exitOK
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "check":
		return handleErr(runCheck(ctx, rest, stdin, stdout), stderr)
	case "doctor":
		return handleErr(runDoctor(ctx, rest, stdout), stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "dustbringer v%s\n", version.Version)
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
		fmt.Fprintln(stderr, ff.Error())
		if ff.ExitCode != 0 {
			return ff.ExitCode
		}
		return exitFailClose
	}
	fmt.Fprintln(stderr, err.Error())
	return exitFailClose
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `dustbringer - Interactive Counterfactual Security Fuzzer & Regression Test Synthesizer

Usage:
  dustbringer <command> [flags]

Commands:
  check     Discover and fuzz modified defensive functions, methods, http.Handlers, and Fuzz* targets
  doctor    Verify Go toolchain, git, sandbox binaries (airlock/aegisbox/oathgate), and loopback OLLAMA_HOST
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
	fmt.Fprintf(w, "Usage:\n  dustbringer %s [flags]\n\nFlags:\n", fs.Name())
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

func runCheck(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}

	fs := newFlagSet("check")
	repo := fs.String("repo", ".", "path to local git repository")
	diffRef := fs.String("diff", "", "base git ref for modified Go targets (defaults to HEAD when --targets-from is unset)")
	targetsFrom := fs.String("targets-from", "", "path to shadesmar.graph.v1 JSON file, or '-' for stdin")
	emitTests := fs.Bool("emit-tests", false, "emit minimal *_dustbringer_security_test.go regression tests on bypass")
	gauntlet := fs.String("gauntlet", "", "optional gauntlet duration budget (e.g. 60s)")
	jsonOut := fs.Bool("json", false, "emit Proof-of-Defense JSON receipt")
	unsafeNoSandbox := fs.Bool("unsafe-no-sandbox", false, "allow unsandboxed local test execution on trusted repos")

	if helpShown, err := parseFlags(fs, args, stdout); err != nil || helpShown {
		return err
	}

	var gauntletBudget time.Duration
	if *gauntlet != "" {
		d, err := time.ParseDuration(*gauntlet)
		if err != nil || d <= 0 {
			return &FixForwardError{
				Code:     "ERR_INVALID_DURATION",
				Message:  fmt.Sprintf("invalid --gauntlet duration %q", *gauntlet),
				Hint:     "provide a positive Go duration such as 30s or 60s",
				ExitCode: exitUsage,
			}
		}
		gauntletBudget = d
	}

	absRepo, err := filepath.Abs(*repo)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_INVALID_REPO",
			Message:  fmt.Sprintf("resolve repo path %q: %v", *repo, err),
			ExitCode: exitFailClose,
		}
	}

	var discovered []oracle.TargetFunc

	if *targetsFrom != "" {
		imported, err := loadTargetsFrom(absRepo, *targetsFrom, stdin)
		if err != nil {
			return mapTargetErr(err)
		}
		discovered = append(discovered, imported...)
	}

	effectiveDiff := *diffRef
	if effectiveDiff == "" && *targetsFrom == "" {
		effectiveDiff = "HEAD"
	}
	if effectiveDiff != "" {
		diffTargets, err := target.ScanDiffTargets(ctx, absRepo, effectiveDiff)
		if err != nil {
			return mapTargetErr(err)
		}
		discovered = append(discovered, diffTargets...)
	}

	discovered = oracle.SortTargets(discovered)

	diffBaseLabel := effectiveDiff
	if diffBaseLabel == "" && *targetsFrom != "" {
		diffBaseLabel = "targets-from:" + *targetsFrom
	}

	checkStart := time.Now()
	sess, err := sandbox.OpenSession(ctx, sandbox.ExecOptions{
		RepoDir:              absRepo,
		DiffBase:             diffBaseLabel,
		Targets:              discovered,
		AllowUnsafeNoSandbox: *unsafeNoSandbox,
		TotalBudget:          gauntletBudget,
	})
	if err != nil {
		return mapTargetErr(err)
	}
	defer func() {
		_ = sess.Close()
	}()

	runRes, err := sess.Run(ctx)
	if err != nil {
		return mapTargetErr(err)
	}
	receipt := runRes.Receipt

	if len(receipt.Counterexamples) > 0 {
		minCtx := ctx
		var minCancel context.CancelFunc
		if gauntletBudget > 0 {
			minCtx, minCancel = context.WithDeadline(ctx, checkStart.Add(gauntletBudget))
		}
		probeOutcomes := make([]minimize.ProbeOutcome, len(runRes.Outcomes))
		for i, o := range runRes.Outcomes {
			probeOutcomes[i] = minimize.ProbeOutcome{
				Target:      o.Target,
				Mutation:    o.Mutation,
				Observation: o.Observation,
				Verdict:     o.Verdict,
			}
		}
		prober := minimize.ProberFunc(func(c context.Context, tg oracle.TargetFunc, muts []mutate.Mutation, disableRace bool) ([]minimize.ProbeOutcome, error) {
			outs, perr := sess.Probe(c, tg, muts, disableRace)
			if perr != nil {
				return nil, perr
			}
			res := make([]minimize.ProbeOutcome, len(outs))
			for i, o := range outs {
				res[i] = minimize.ProbeOutcome{
					Target:      o.Target,
					Mutation:    o.Mutation,
					Observation: o.Observation,
					Verdict:     o.Verdict,
				}
			}
			return res, nil
		})
		minimized, merr := minimize.MinimizeOutcomes(minCtx, probeOutcomes, prober, minimize.Options{})
		if minCancel != nil {
			minCancel()
		}
		if merr != nil {
			return mapTargetErr(merr)
		}
		enriched := explain.EnrichCounterexamples(minimized)
		receipt.Counterexamples = enriched
		receipt.BypassesFound = len(enriched)
	}

	if *emitTests && len(receipt.Counterexamples) > 0 {
		emitRes, eerr := explain.EmitSecurityTests(absRepo, receipt.Counterexamples)
		if eerr != nil {
			return mapTargetErr(eerr)
		}
		receipt.EmittedTests = emitRes.EmittedFiles
		receipt.SkippedEmits = emitRes.Skipped
	}

	receipt.DurationMS = time.Since(checkStart).Milliseconds()

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(receipt)
	}

	printCheckText(stdout, receipt)
	return nil
}

func loadTargetsFrom(repoDir, spec string, stdin io.Reader) ([]oracle.TargetFunc, error) {
	if spec == "-" {
		return target.ImportShadesmarTargets(stdin, repoDir)
	}
	absSpec, err := filepath.Abs(spec)
	if err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("resolve --targets-from %q: %v", spec, err),
			ExitCode: exitFailClose,
		}
	}
	parentRoot, err := os.OpenRoot(filepath.Dir(absSpec))
	if err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("open parent dir for --targets-from %q: %v", spec, err),
			ExitCode: exitFailClose,
		}
	}
	defer parentRoot.Close()

	base := filepath.Base(absSpec)
	linfo, err := parentRoot.Lstat(base)
	if err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("lstat --targets-from %q: %v", spec, err),
			ExitCode: exitFailClose,
		}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, &FixForwardError{
			Code:     "ERR_SYMLINK_REFUSED",
			Message:  fmt.Sprintf("refusing symlink --targets-from path %q", spec),
			Hint:     "pass a regular JSON file or pipe via '--targets-from -'",
			ExitCode: exitFailClose,
		}
	}
	if !linfo.Mode().IsRegular() {
		return nil, &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("--targets-from path %q is not a regular file", spec),
			ExitCode: exitFailClose,
		}
	}
	f, err := parentRoot.Open(base)
	if err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("open --targets-from %q: %v", spec, err),
			ExitCode: exitFailClose,
		}
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("--targets-from %q changed or is not a regular file", spec),
			ExitCode: exitFailClose,
		}
	}
	return target.ImportShadesmarTargets(f, repoDir)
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
	switch {
	case errors.Is(err, sandbox.ErrSandboxUnavailable):
		return &FixForwardError{
			Code:     "ERR_SANDBOX_UNAVAILABLE",
			Message:  err.Error(),
			Hint:     "install bonjoski/tap/airlock or bonjoski/tap/aegisbox, or pass --unsafe-no-sandbox on trusted local repos",
			ExitCode: exitSandboxUnavailable,
		}
	case errors.Is(err, sandbox.ErrSymlinkRefused), errors.Is(err, explain.ErrSymlinkRefused):
		return &FixForwardError{
			Code:     "ERR_SYMLINK_REFUSED",
			Message:  err.Error(),
			Hint:     "remove unsafe symlinks from repository or state directory",
			ExitCode: exitSandboxUnavailable,
		}
	case errors.Is(err, explain.ErrHumanTestConflict):
		return &FixForwardError{
			Code:     "ERR_HUMAN_TEST_CONFLICT",
			Message:  err.Error(),
			Hint:     "remove or rename the existing test file, or avoid overwriting human-authored tests",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, explain.ErrInvalidEmitPath):
		return &FixForwardError{
			Code:     "ERR_INVALID_EMIT_PATH",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	case errors.Is(err, sandbox.ErrHarnessIncomplete):
		return &FixForwardError{
			Code:     "ERR_HARNESS_INCOMPLETE",
			Message:  err.Error(),
			Hint:     "target package failed compilation or exited before completing sandboxed harness",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, target.ErrInvalidGitRef):
		return &FixForwardError{
			Code:     "ERR_INVALID_GIT_REF",
			Message:  err.Error(),
			Hint:     "pass a safe ASCII branch, tag, or commit ref (e.g. main, HEAD~1)",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, target.ErrInvalidRepoPath):
		return &FixForwardError{
			Code:     "ERR_UNSAFE_REPO_PATH",
			Message:  err.Error(),
			Hint:     "all source paths must remain confined inside the repository root",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, target.ErrTargetsInputTooLarge):
		return &FixForwardError{
			Code:     "ERR_TARGETS_TOO_LARGE",
			Message:  err.Error(),
			Hint:     "reduce shadesmar export size below 4 MiB (e.g. filter with --trust-tier)",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, target.ErrInvalidTargetsSchema):
		return &FixForwardError{
			Code:     "ERR_INVALID_TARGETS_SCHEMA",
			Message:  err.Error(),
			Hint:     "pipe valid 'shadesmar export --json' (shadesmar.graph.v1) output",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, target.ErrSourceTooLarge):
		return &FixForwardError{
			Code:     "ERR_SOURCE_TOO_LARGE",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	default:
		return &FixForwardError{
			Code:     "ERR_TARGET_DISCOVERY",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	}
}

func printCheckText(w io.Writer, r oracle.ProofReceipt) {
	fmt.Fprintf(w, "dustbringer check (%s): base=%s targets=%d payloads=%d bypasses=%d tier=%s duration=%dms\n",
		r.SchemaVersion, r.DiffBase, r.TargetsTested, r.PayloadsRun, r.BypassesFound, r.SandboxTier, r.DurationMS)
	for _, t := range r.Targets {
		qual := t.FuncName
		if t.ReceiverType != "" {
			qual = fmt.Sprintf("(%s).%s", t.ReceiverType, t.FuncName)
		}
		fmt.Fprintf(w, "  - [%s/%s] %s (%s:%d)\n", t.Surface, t.Archetype, qual, t.File, t.StartLine)
	}
	for _, cx := range r.Counterexamples {
		fmt.Fprintf(w, "  ! [%s] %s: %s (input=%s, ddmin_steps=%d)\n", cx.FailureClass, cx.Target.FuncName, cx.RuntimeWhy, cx.InputExpr, cx.MinimizedSteps)
	}
	for _, f := range r.EmittedTests {
		fmt.Fprintf(w, "  + emitted regression test: %s\n", f)
	}
	for _, s := range r.SkippedEmits {
		fmt.Fprintf(w, "  ~ skipped test emit: %s\n", s)
	}
}

type toolCheck struct {
	Name    string `json:"name"`
	Found   bool   `json:"found"`
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
}

type doctorReport struct {
	Version    string      `json:"version"`
	Status     string      `json:"status"`
	OllamaHost string      `json:"ollama_host,omitempty"`
	OllamaOK   bool        `json:"ollama_loopback_ok"`
	Tools      []toolCheck `json:"tools"`
}

func runDoctor(ctx context.Context, args []string, stdout io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}

	fs := newFlagSet("doctor")
	jsonOut := fs.Bool("json", false, "emit doctor diagnostics as JSON")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil || helpShown {
		return err
	}

	ollamaHost := strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
	if ollamaHost != "" {
		if err := validateLoopbackURL(ctx, ollamaHost); err != nil {
			return &FixForwardError{
				Code:     "ERR_NON_LOOPBACK_OLLAMA",
				Message:  err.Error(),
				Hint:     "unset OLLAMA_HOST or pin it strictly to 127.0.0.1 / ::1 / localhost",
				ExitCode: exitFailClose,
			}
		}
	}

	tools := []toolCheck{
		probeTool(ctx, "go", "version"),
		probeTool(ctx, "git", "--version"),
		probeTool(ctx, "airlock", "--version"),
		probeTool(ctx, "aegisbox", "--version"),
		probeTool(ctx, "oathgate", "--version"),
	}

	status := "ok"
	if !tools[0].Found || !tools[1].Found {
		status = "missing_toolchain"
	} else if !tools[2].Found && !tools[3].Found {
		status = "sandbox_unavailable"
	}

	report := doctorReport{
		Version:    version.Version,
		Status:     status,
		OllamaHost: ollamaHost,
		OllamaOK:   true,
		Tools:      tools,
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	fmt.Fprintf(stdout, "dustbringer doctor v%s (%s)\n", report.Version, report.Status)
	for _, tc := range report.Tools {
		state := "missing"
		if tc.Found {
			state = tc.Path
			if tc.Version != "" {
				state = fmt.Sprintf("%s (%s)", tc.Path, tc.Version)
			}
		}
		fmt.Fprintf(stdout, "  %-10s %s\n", tc.Name+":", state)
	}
	if ollamaHost != "" {
		fmt.Fprintf(stdout, "  ollama:    %s (loopback verified)\n", ollamaHost)
	}
	return nil
}

func probeTool(ctx context.Context, name, versionFlag string) toolCheck {
	p, err := exec.LookPath(name)
	if err != nil {
		return toolCheck{Name: name, Found: false}
	}
	tc := toolCheck{Name: name, Found: true, Path: p}

	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, p, versionFlag).Output()
	if err == nil {
		line := strings.TrimSpace(string(out))
		if idx := strings.IndexByte(line, '\n'); idx >= 0 {
			line = line[:idx]
		}
		tc.Version = line
	}
	return tc
}

func validateLoopbackURL(ctx context.Context, raw string) error {
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return fmt.Errorf("invalid OLLAMA_HOST %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("disallowed OLLAMA_HOST scheme %q (allowed: http, https)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("disallowed userinfo in OLLAMA_HOST %q", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("disallowed path, query, or fragment in OLLAMA_HOST %q", raw)
	}
	if p := u.Port(); p != "" {
		port, perr := strconv.Atoi(p)
		if perr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid OLLAMA_HOST port %q", p)
		}
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("empty OLLAMA_HOST host in %q", raw)
	}
	if strings.EqualFold(host, "localhost") {
		if ctx == nil {
			ctx = context.Background()
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		addrs, rerr := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
		if rerr != nil || len(addrs) == 0 {
			return fmt.Errorf("resolve localhost in OLLAMA_HOST %q: %v", raw, rerr)
		}
		for _, addr := range addrs {
			if !addr.IP.IsLoopback() {
				return fmt.Errorf("localhost in OLLAMA_HOST %q resolved to non-loopback %s", raw, addr.IP)
			}
		}
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback OLLAMA_HOST %q (%s)", raw, host)
	}
	return nil
}
