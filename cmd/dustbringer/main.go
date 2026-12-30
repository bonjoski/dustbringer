package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/kit/ux"

	"github.com/bonjoski/dustbringer/pkg/epvp"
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
	code := ux.SanitizeSingleLine(e.Code)
	msg := ux.SanitizeSingleLine(e.Message)
	hint := ux.SanitizeSingleLine(e.Hint)
	if hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", code, msg, hint)
	}
	return fmt.Sprintf("[%s] %s", code, msg)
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

type checkConfig struct {
	Repo              string
	DiffRef           string
	TargetsFrom       string
	TargetsFromJSON   string
	EmitTests         bool
	GauntletBudget    time.Duration
	UnsafeNoSandbox   bool
	MaxMemoryMB       int
	Policy            epvp.Policy
	PolicyActive      bool
	UseLLM            bool
	OllamaURL         string
	LLMModel          string
	LLMPrepare        bool
	LLMSubmit         string
	LLMSubmitJSON     string
	LLMToken          string
	StateDir          string
	EmitCoppermind    bool
	CoppermindProject string
	CoppermindScope   string
	Evaluator         *mutate.HostMutationEvaluator
}

func runCheck(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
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
	useLLM := fs.Bool("llm", false, "enable opt-in local loopback Ollama branch-guided mutator (127.0.0.1/::1 only)")
	ollamaURL := fs.String("ollama-url", "", "loopback Ollama URL (defaults to OLLAMA_HOST or http://127.0.0.1:11434)")
	llmModel := fs.String("llm-model", mutate.DefaultOllamaModel, "local Ollama model name when --llm is enabled")
	llmPrepare := fs.Bool("llm-prepare", false, "emit <4 KiB <untrusted_artifact>-fenced prompt packet and eval_token JSON for zero-key MCP/host evaluation")
	llmSubmit := fs.String("llm-submit", "", "path to host-evaluated candidate JSON file (or '-' for stdin) from --llm-prepare")
	llmToken := fs.String("llm-token", "", "single-use eval_token for --llm-submit (optional if embedded in candidate JSON)")
	stateDir := fs.String("state-dir", "", "state directory for VM locks and MCP eval_token replay ledger")
	emitCoppermind := fs.Bool("emit-coppermind", false, "emit sanitized dead_end/guardrail memories via coppermind remember")
	coppermindProject := fs.String("coppermind-project", "", "optional coppermind project vault override")
	coppermindScope := fs.String("coppermind-scope", "", "optional coppermind scope override")

	if helpShown, err := parseFlags(fs, args, stdout); err != nil || helpShown {
		return err
	}

	llmModeCount := 0
	if *useLLM {
		llmModeCount++
	}
	if *llmPrepare {
		llmModeCount++
	}
	if *llmSubmit != "" {
		llmModeCount++
	}
	if llmModeCount > 1 {
		return &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  "--llm, --llm-prepare, and --llm-submit are mutually exclusive",
			Hint:     "choose one mutation mode per invocation",
			ExitCode: exitUsage,
		}
	}
	if *targetsFrom == "-" && *llmSubmit == "-" {
		return &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  "--targets-from - and --llm-submit - cannot both read from stdin",
			Hint:     "pass at least one input as a regular file path",
			ExitCode: exitUsage,
		}
	}

	if strings.TrimSpace(*ollamaURL) != "" {
		if _, err := mutate.ValidateAndPinLoopbackURL(*ollamaURL); err != nil {
			return mapTargetErr(err)
		}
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

	var maxMemoryMB int
	if policyActive {
		effBudget, perr := activePolicy.CheckExecution(*unsafeNoSandbox, gauntletBudget)
		if perr != nil {
			return mapTargetErr(perr)
		}
		gauntletBudget = effBudget
		maxMemoryMB = activePolicy.MaxMemoryMB
		if *useLLM && strings.TrimSpace(*ollamaURL) != "" {
			if eerr := activePolicy.CheckEndpoint(*ollamaURL); eerr != nil {
				return mapTargetErr(eerr)
			}
		}
	}

	cfg := checkConfig{
		Repo:              *repo,
		DiffRef:           *diffRef,
		TargetsFrom:       *targetsFrom,
		EmitTests:         *emitTests,
		GauntletBudget:    gauntletBudget,
		UnsafeNoSandbox:   *unsafeNoSandbox,
		MaxMemoryMB:       maxMemoryMB,
		Policy:            activePolicy,
		PolicyActive:      policyActive,
		UseLLM:            *useLLM,
		OllamaURL:         *ollamaURL,
		LLMModel:          *llmModel,
		LLMPrepare:        *llmPrepare,
		LLMSubmit:         *llmSubmit,
		LLMToken:          *llmToken,
		StateDir:          *stateDir,
		EmitCoppermind:    *emitCoppermind,
		CoppermindProject: *coppermindProject,
		CoppermindScope:   *coppermindScope,
	}

	if *llmPrepare {
		bundle, err := executePrepare(ctx, cfg, stdin)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(bundle)
	}

	receipt, err := executeCheck(ctx, cfg, stdin)
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(receipt)
	}

	printCheckText(stdout, receipt)
	return nil
}

func resolveTargetsAndRepo(ctx context.Context, cfg checkConfig, stdin io.Reader) (absRepo, diffBaseLabel string, discovered []oracle.TargetFunc, err error) {
	absRepo, err = filepath.Abs(cfg.Repo)
	if err != nil {
		return "", "", nil, &FixForwardError{
			Code:     "ERR_INVALID_REPO",
			Message:  fmt.Sprintf("resolve repo path %q: %v", cfg.Repo, err),
			ExitCode: exitFailClose,
		}
	}

	if cfg.TargetsFromJSON != "" {
		imported, ierr := target.ImportShadesmarTargets(strings.NewReader(cfg.TargetsFromJSON), absRepo)
		if ierr != nil {
			return "", "", nil, mapTargetErr(ierr)
		}
		discovered = append(discovered, imported...)
	} else if cfg.TargetsFrom != "" {
		imported, ierr := loadTargetsFrom(absRepo, cfg.TargetsFrom, stdin)
		if ierr != nil {
			return "", "", nil, mapTargetErr(ierr)
		}
		discovered = append(discovered, imported...)
	}

	effectiveDiff := cfg.DiffRef
	if effectiveDiff == "" && cfg.TargetsFrom == "" && cfg.TargetsFromJSON == "" {
		effectiveDiff = "HEAD"
	}
	if effectiveDiff != "" {
		diffTargets, derr := target.ScanDiffTargets(ctx, absRepo, effectiveDiff)
		if derr != nil {
			return "", "", nil, mapTargetErr(derr)
		}
		discovered = append(discovered, diffTargets...)
	}

	discovered = oracle.SortTargets(discovered)

	diffBaseLabel = effectiveDiff
	if diffBaseLabel == "" && cfg.TargetsFrom != "" {
		diffBaseLabel = "targets-from:" + cfg.TargetsFrom
	} else if diffBaseLabel == "" && cfg.TargetsFromJSON != "" {
		diffBaseLabel = "targets-from:inline"
	}
	return absRepo, diffBaseLabel, discovered, nil
}

func resolveEvaluator(cfg checkConfig) (*mutate.HostMutationEvaluator, error) {
	if cfg.Evaluator != nil {
		return cfg.Evaluator, nil
	}
	stateDir := strings.TrimSpace(cfg.StateDir)
	if stateDir == "" {
		var err error
		stateDir, err = sandbox.DefaultStateDir()
		if err != nil {
			return nil, mapTargetErr(err)
		}
	}
	ev, err := mutate.NewHostMutationEvaluator(stateDir)
	if err != nil {
		return nil, mapTargetErr(err)
	}
	return ev, nil
}

func executePrepare(ctx context.Context, cfg checkConfig, stdin io.Reader) (*mutate.PreparedMutationBundle, error) {
	absRepo, diffBaseLabel, discovered, err := resolveTargetsAndRepo(ctx, cfg, stdin)
	if err != nil {
		return nil, err
	}
	ev, err := resolveEvaluator(cfg)
	if err != nil {
		return nil, err
	}
	bundle, err := ev.Prepare(mutate.PrepareMutationOptions{
		RepoDir:  absRepo,
		DiffBase: diffBaseLabel,
		Targets:  discovered,
	})
	if err != nil {
		return nil, mapTargetErr(err)
	}
	return bundle, nil
}

func executeCheck(ctx context.Context, cfg checkConfig, stdin io.Reader) (oracle.ProofReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var ollamaEndpoint string
	if cfg.UseLLM {
		ollamaEndpoint = strings.TrimSpace(cfg.OllamaURL)
		if ollamaEndpoint == "" {
			ollamaEndpoint = strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
		}
		if ollamaEndpoint == "" {
			ollamaEndpoint = mutate.DefaultOllamaURL
		}
		if _, err := mutate.ValidateAndPinLoopbackURL(ollamaEndpoint); err != nil {
			return oracle.ProofReceipt{}, mapTargetErr(err)
		}
		if cfg.PolicyActive {
			if err := cfg.Policy.CheckEndpoint(ollamaEndpoint); err != nil {
				return oracle.ProofReceipt{}, mapTargetErr(err)
			}
		}
	}

	absRepo, diffBaseLabel, discovered, err := resolveTargetsAndRepo(ctx, cfg, stdin)
	if err != nil {
		return oracle.ProofReceipt{}, err
	}

	var additionalMutations map[string][]mutate.Mutation
	var llmProvider string
	var llmAdded int

	if cfg.UseLLM && len(discovered) > 0 {
		contexts, cerr := mutate.ExtractBranchContexts(absRepo, discovered)
		if cerr != nil {
			return oracle.ProofReceipt{}, mapTargetErr(cerr)
		}
		genRes, gerr := mutate.GenerateBranchMutationsOllama(ctx, contexts, mutate.OllamaOptions{
			Endpoint: ollamaEndpoint,
			Model:    cfg.LLMModel,
		})
		if gerr != nil {
			return oracle.ProofReceipt{}, mapTargetErr(gerr)
		}
		additionalMutations = genRes.MutationsByTarget
		llmProvider = "ollama"
		llmAdded = genRes.AddedCount
	} else if cfg.LLMSubmit != "" || cfg.LLMSubmitJSON != "" {
		rawSubmit := cfg.LLMSubmitJSON
		if rawSubmit == "" {
			loaded, lerr := readConfinedInputBytes(cfg.LLMSubmit, "--llm-submit", stdin, 4<<20)
			if lerr != nil {
				return oracle.ProofReceipt{}, mapTargetErr(lerr)
			}
			rawSubmit = string(loaded)
		}
		ev, eerr := resolveEvaluator(cfg)
		if eerr != nil {
			return oracle.ProofReceipt{}, eerr
		}
		subRes, serr := ev.Submit(cfg.LLMToken, rawSubmit, discovered)
		if serr != nil {
			return oracle.ProofReceipt{}, mapTargetErr(serr)
		}
		additionalMutations = subRes.MutationsByTarget
		llmProvider = "mcp"
		llmAdded = subRes.AddedCount
	}

	checkStart := time.Now()
	sess, err := sandbox.OpenSession(ctx, sandbox.ExecOptions{
		RepoDir:              absRepo,
		DiffBase:             diffBaseLabel,
		Targets:              discovered,
		AdditionalMutations:  additionalMutations,
		AllowUnsafeNoSandbox: cfg.UnsafeNoSandbox,
		MaxMemoryMB:          cfg.MaxMemoryMB,
		TotalBudget:          cfg.GauntletBudget,
		StateDir:             cfg.StateDir,
	})
	if err != nil {
		return oracle.ProofReceipt{}, mapTargetErr(err)
	}
	defer func() {
		_ = sess.Close()
	}()

	runRes, err := sess.Run(ctx)
	if err != nil {
		return oracle.ProofReceipt{}, mapTargetErr(err)
	}
	receipt := runRes.Receipt
	receipt.LLMProvider = llmProvider
	receipt.LLMMutationsAdded = llmAdded

	if len(receipt.Counterexamples) > 0 {
		minCtx := ctx
		var minCancel context.CancelFunc
		if cfg.GauntletBudget > 0 {
			minCtx, minCancel = context.WithDeadline(ctx, checkStart.Add(cfg.GauntletBudget))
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
			return oracle.ProofReceipt{}, mapTargetErr(merr)
		}
		enriched := explain.EnrichCounterexamples(minimized)
		receipt.Counterexamples = enriched
		receipt.BypassesFound = len(enriched)
	}

	if cfg.EmitTests && len(receipt.Counterexamples) > 0 {
		emitRes, eerr := explain.EmitSecurityTests(absRepo, receipt.Counterexamples)
		if eerr != nil {
			return oracle.ProofReceipt{}, mapTargetErr(eerr)
		}
		receipt.EmittedTests = emitRes.EmittedFiles
		receipt.SkippedEmits = emitRes.Skipped
	}

	if cfg.EmitCoppermind {
		recs, cerr := explain.EmitToCoppermind(ctx, receipt, explain.CoppermindOptions{
			RepoDir: absRepo,
			Project: cfg.CoppermindProject,
			Scope:   cfg.CoppermindScope,
		})
		if cerr != nil {
			return oracle.ProofReceipt{}, mapTargetErr(cerr)
		}
		receipt.CoppermindMemories = recs
	}

	receipt.DurationMS = time.Since(checkStart).Milliseconds()
	return receipt, nil
}

func loadTargetsFrom(repoDir, spec string, stdin io.Reader) ([]oracle.TargetFunc, error) {
	if spec == "-" {
		return target.ImportShadesmarTargets(stdin, repoDir)
	}
	var res []oracle.TargetFunc
	err := withConfinedRegularFile(spec, "--targets-from", func(f *os.File) error {
		var ierr error
		res, ierr = target.ImportShadesmarTargets(f, repoDir)
		return ierr
	})
	return res, err
}

func readConfinedInputBytes(spec, flagName string, stdin io.Reader, maxBytes int64) ([]byte, error) {
	if spec == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxBytes+1))
		if err != nil {
			return nil, &FixForwardError{
				Code:     "ERR_INPUT_READ",
				Message:  fmt.Sprintf("read %s stdin: %v", flagName, err),
				ExitCode: exitFailClose,
			}
		}
		if int64(len(data)) > maxBytes {
			return nil, &FixForwardError{
				Code:     "ERR_INPUT_TOO_LARGE",
				Message:  fmt.Sprintf("%s input exceeds %d byte cap", flagName, maxBytes),
				ExitCode: exitFailClose,
			}
		}
		return data, nil
	}
	var out []byte
	err := withConfinedRegularFile(spec, flagName, func(f *os.File) error {
		data, rerr := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if rerr != nil {
			return &FixForwardError{
				Code:     "ERR_INPUT_READ",
				Message:  fmt.Sprintf("read %s %q: %v", flagName, spec, rerr),
				ExitCode: exitFailClose,
			}
		}
		if int64(len(data)) > maxBytes {
			return &FixForwardError{
				Code:     "ERR_INPUT_TOO_LARGE",
				Message:  fmt.Sprintf("%s file %q exceeds %d byte cap", flagName, spec, maxBytes),
				ExitCode: exitFailClose,
			}
		}
		out = data
		return nil
	})
	return out, err
}

func withConfinedRegularFile(spec, flagName string, fn func(*os.File) error) error {
	absSpec, err := filepath.Abs(spec)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("resolve %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	parentRoot, err := os.OpenRoot(filepath.Dir(absSpec))
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("open parent dir for %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	defer parentRoot.Close()

	base := filepath.Base(absSpec)
	linfo, err := parentRoot.Lstat(base)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("lstat %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return &FixForwardError{
			Code:     "ERR_SYMLINK_REFUSED",
			Message:  fmt.Sprintf("refusing symlink %s path %q", flagName, spec),
			Hint:     fmt.Sprintf("pass a regular JSON file or pipe via '%s -'", flagName),
			ExitCode: exitFailClose,
		}
	}
	if !linfo.Mode().IsRegular() {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("%s path %q is not a regular file", flagName, spec),
			ExitCode: exitFailClose,
		}
	}
	f, err := parentRoot.Open(base)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("open %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("%s %q changed or is not a regular file", flagName, spec),
			ExitCode: exitFailClose,
		}
	}
	return fn(f)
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
	case errors.Is(err, epvp.ErrSandboxRequired):
		return &FixForwardError{
			Code:     "ERR_POLICY_SANDBOX_REQUIRED",
			Message:  err.Error(),
			Hint:     "remove --unsafe-no-sandbox or update BONJOSKI_POLICY_DUSTBRINGER",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, epvp.ErrFuzzBudgetExceeded):
		return &FixForwardError{
			Code:     "ERR_POLICY_BUDGET_EXCEEDED",
			Message:  err.Error(),
			Hint:     "lower --gauntlet duration within BONJOSKI_POLICY_DUSTBRINGER max_fuzz_seconds",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, epvp.ErrEndpointBlocked):
		return &FixForwardError{
			Code:     "ERR_POLICY_ENDPOINT_BLOCKED",
			Message:  err.Error(),
			Hint:     "use an allowed loopback endpoint not covered by blocked_target_cidrs",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, mutate.ErrNonLoopbackURL):
		return &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  err.Error(),
			Hint:     "pin --ollama-url / OLLAMA_HOST strictly to 127.0.0.1, ::1, or localhost",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, mutate.ErrRedirectBlocked):
		return &FixForwardError{
			Code:     "ERR_OLLAMA_REDIRECT_BLOCKED",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	case errors.Is(err, mutate.ErrInvalidLLMCandidates):
		return &FixForwardError{
			Code:     "ERR_INVALID_LLM_CANDIDATES",
			Message:  err.Error(),
			Hint:     "return valid JSON matching " + mutate.LLMMutationSchema,
			ExitCode: exitFailClose,
		}
	case errors.Is(err, mutate.ErrMutationTokenInvalid), errors.Is(err, mutate.ErrMutationTokenExpired),
		errors.Is(err, mutate.ErrMutationTokenReplayed), errors.Is(err, mutate.ErrMutationTokenTargetMismatch):
		return &FixForwardError{
			Code:     "ERR_INVALID_LLM_TOKEN",
			Message:  err.Error(),
			Hint:     "re-run 'dustbringer check --llm-prepare' to mint a fresh single-use eval_token",
			ExitCode: exitFailClose,
		}
	case errors.Is(err, mutate.ErrBranchSourceRefused), errors.Is(err, mutate.ErrUnsafeStateDir):
		return &FixForwardError{
			Code:     "ERR_SYMLINK_REFUSED",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	case errors.Is(err, explain.ErrCoppermindUnavailable):
		return &FixForwardError{
			Code:     "ERR_COPPERMIND_UNAVAILABLE",
			Message:  err.Error(),
			Hint:     "install bonjoski/tap/coppermind or omit --emit-coppermind",
			ExitCode: exitSandboxUnavailable,
		}
	case errors.Is(err, explain.ErrInvalidCoppermindArg):
		return &FixForwardError{
			Code:     "ERR_INVALID_COPPERMIND_ARG",
			Message:  err.Error(),
			ExitCode: exitUsage,
		}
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
	if r.LLMProvider != "" {
		fmt.Fprintf(w, "  * llm-mutator: provider=%s added_mutations=%d\n", r.LLMProvider, r.LLMMutationsAdded)
	}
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
	for _, m := range r.CoppermindMemories {
		fmt.Fprintf(w, "  * coppermind %s (%s): %s\n", m.Category, m.MemoryID, m.Target)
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

func runDoctor(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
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
		if _, err := mutate.ValidateAndPinLoopbackURL(ollamaHost); err != nil {
			return &FixForwardError{
				Code:     "ERR_NON_LOOPBACK_OLLAMA",
				Message:  err.Error(),
				Hint:     "unset OLLAMA_HOST or pin it strictly to 127.0.0.1 / ::1 / localhost",
				ExitCode: exitFailClose,
			}
		}
		if policyActive {
			if err := activePolicy.CheckEndpoint(ollamaHost); err != nil {
				return mapTargetErr(err)
			}
		}
	}

	tools := []toolCheck{
		probeTool(ctx, "go", "version"),
		probeTool(ctx, "git", "--version"),
		probeTool(ctx, "airlock", "--version"),
		probeTool(ctx, "aegisbox", "--version"),
		probeTool(ctx, "oathgate", "--version"),
		probeTool(ctx, "coppermind", "--version"),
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
