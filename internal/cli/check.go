package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/epvp"
	"github.com/bonjoski/dustbringer/internal/explain"
	"github.com/bonjoski/dustbringer/internal/minimize"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/dustbringer/internal/sandbox"
	"github.com/bonjoski/dustbringer/internal/target"
)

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
	cfg, jsonOut, helpShown, err := parseCheckFlags(args, stdout, activePolicy, policyActive)
	if err != nil || helpShown {
		return err
	}

	if cfg.LLMPrepare {
		bundle, perr := executePrepare(ctx, cfg, stdin)
		if perr != nil {
			return perr
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(bundle)
	}

	receipt, err := executeCheck(ctx, cfg, stdin)
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(receipt)
	}

	printCheckText(stdout, receipt)
	return nil
}

func parseCheckFlags(args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) (checkConfig, bool, bool, error) {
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
		return checkConfig{}, false, helpShown, err
	}

	if err := validateCheckFlagCombinations(*useLLM, *llmPrepare, *llmSubmit, *targetsFrom, *ollamaURL); err != nil {
		return checkConfig{}, false, false, err
	}

	gauntletBudget, err := parseGauntletBudget(*gauntlet)
	if err != nil {
		return checkConfig{}, false, false, err
	}

	var maxMemoryMB int
	if policyActive {
		effBudget, perr := activePolicy.CheckExecution(*unsafeNoSandbox, gauntletBudget)
		if perr != nil {
			return checkConfig{}, false, false, mapTargetErr(perr)
		}
		gauntletBudget = effBudget
		maxMemoryMB = activePolicy.MaxMemoryMB
		if *useLLM && strings.TrimSpace(*ollamaURL) != "" {
			if eerr := activePolicy.CheckEndpoint(*ollamaURL); eerr != nil {
				return checkConfig{}, false, false, mapTargetErr(eerr)
			}
		}
	}

	return checkConfig{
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
	}, *jsonOut, false, nil
}

func validateCheckFlagCombinations(useLLM, llmPrepare bool, llmSubmit, targetsFrom, ollamaURL string) error {
	llmModeCount := 0
	if useLLM {
		llmModeCount++
	}
	if llmPrepare {
		llmModeCount++
	}
	if llmSubmit != "" {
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
	if targetsFrom == "-" && llmSubmit == "-" {
		return &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  "--targets-from - and --llm-submit - cannot both read from stdin",
			Hint:     "pass at least one input as a regular file path",
			ExitCode: exitUsage,
		}
	}
	if strings.TrimSpace(ollamaURL) != "" {
		if _, err := mutate.ValidateAndPinLoopbackURL(ollamaURL); err != nil {
			return mapTargetErr(err)
		}
	}
	return nil
}

func parseGauntletBudget(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, &FixForwardError{
			Code:     "ERR_INVALID_DURATION",
			Message:  fmt.Sprintf("invalid --gauntlet duration %q", raw),
			Hint:     "provide a positive Go duration such as 30s or 60s",
			ExitCode: exitUsage,
		}
	}
	return d, nil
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
	ollamaEndpoint, err := resolveValidatedOllamaEndpoint(cfg)
	if err != nil {
		return oracle.ProofReceipt{}, err
	}

	absRepo, diffBaseLabel, discovered, err := resolveTargetsAndRepo(ctx, cfg, stdin)
	if err != nil {
		return oracle.ProofReceipt{}, err
	}

	additionalMutations, llmProvider, llmAdded, err := resolveAdditionalMutations(ctx, cfg, absRepo, ollamaEndpoint, discovered, stdin)
	if err != nil {
		return oracle.ProofReceipt{}, err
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

	if err := finalizeCheckArtifacts(ctx, cfg, absRepo, checkStart, sess, runRes, &receipt); err != nil {
		return oracle.ProofReceipt{}, err
	}
	receipt.DurationMS = time.Since(checkStart).Milliseconds()
	return receipt, nil
}

func resolveValidatedOllamaEndpoint(cfg checkConfig) (string, error) {
	if !cfg.UseLLM {
		return "", nil
	}
	ollamaEndpoint := strings.TrimSpace(cfg.OllamaURL)
	if ollamaEndpoint == "" {
		ollamaEndpoint = strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
	}
	if ollamaEndpoint == "" {
		ollamaEndpoint = mutate.DefaultOllamaURL
	}
	if _, err := mutate.ValidateAndPinLoopbackURL(ollamaEndpoint); err != nil {
		return "", mapTargetErr(err)
	}
	if cfg.PolicyActive {
		if err := cfg.Policy.CheckEndpoint(ollamaEndpoint); err != nil {
			return "", mapTargetErr(err)
		}
	}
	return ollamaEndpoint, nil
}

func resolveAdditionalMutations(
	ctx context.Context,
	cfg checkConfig,
	absRepo, ollamaEndpoint string,
	discovered []oracle.TargetFunc,
	stdin io.Reader,
) (map[string][]mutate.Mutation, string, int, error) {
	if cfg.UseLLM && len(discovered) > 0 {
		contexts, cerr := mutate.ExtractBranchContexts(absRepo, discovered)
		if cerr != nil {
			return nil, "", 0, mapTargetErr(cerr)
		}
		genRes, gerr := mutate.GenerateBranchMutationsOllama(ctx, contexts, mutate.OllamaOptions{
			Endpoint: ollamaEndpoint,
			Model:    cfg.LLMModel,
		})
		if gerr != nil {
			return nil, "", 0, mapTargetErr(gerr)
		}
		return genRes.MutationsByTarget, "ollama", genRes.AddedCount, nil
	}
	if cfg.LLMSubmit != "" || cfg.LLMSubmitJSON != "" {
		rawSubmit := cfg.LLMSubmitJSON
		if rawSubmit == "" {
			loaded, lerr := readConfinedInputBytes(cfg.LLMSubmit, "--llm-submit", stdin, 4<<20)
			if lerr != nil {
				return nil, "", 0, mapTargetErr(lerr)
			}
			rawSubmit = string(loaded)
		}
		ev, eerr := resolveEvaluator(cfg)
		if eerr != nil {
			return nil, "", 0, eerr
		}
		subRes, serr := ev.Submit(cfg.LLMToken, rawSubmit, discovered)
		if serr != nil {
			return nil, "", 0, mapTargetErr(serr)
		}
		return subRes.MutationsByTarget, "mcp", subRes.AddedCount, nil
	}
	return nil, "", 0, nil
}

func finalizeCheckArtifacts(
	ctx context.Context,
	cfg checkConfig,
	absRepo string,
	checkStart time.Time,
	sess *sandbox.Session,
	runRes *sandbox.RunResult,
	receipt *oracle.ProofReceipt,
) error {
	if len(receipt.Counterexamples) > 0 {
		minCtx := ctx
		var minCancel context.CancelFunc
		if cfg.GauntletBudget > 0 {
			minCtx, minCancel = context.WithDeadline(ctx, checkStart.Add(cfg.GauntletBudget))
		}
		probeOutcomes := toProbeOutcomes(runRes.Outcomes)
		prober := minimize.ProberFunc(func(c context.Context, tg oracle.TargetFunc, muts []mutate.Mutation, disableRace bool) ([]minimize.ProbeOutcome, error) {
			outs, perr := sess.Probe(c, tg, muts, disableRace)
			if perr != nil {
				return nil, perr
			}
			return toProbeOutcomes(outs), nil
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

	if cfg.EmitTests && len(receipt.Counterexamples) > 0 {
		emitRes, eerr := explain.EmitSecurityTests(absRepo, receipt.Counterexamples)
		if eerr != nil {
			return mapTargetErr(eerr)
		}
		receipt.EmittedTests = emitRes.EmittedFiles
		receipt.SkippedEmits = emitRes.Skipped
	}

	if cfg.EmitCoppermind {
		recs, cerr := explain.EmitToCoppermind(ctx, *receipt, explain.CoppermindOptions{
			RepoDir: absRepo,
			Project: cfg.CoppermindProject,
			Scope:   cfg.CoppermindScope,
		})
		if cerr != nil {
			return mapTargetErr(cerr)
		}
		receipt.CoppermindMemories = recs
	}
	return nil
}

func toProbeOutcomes(outcomes []sandbox.MutationOutcome) []minimize.ProbeOutcome {
	res := make([]minimize.ProbeOutcome, len(outcomes))
	for i, o := range outcomes {
		res[i] = minimize.ProbeOutcome{
			Target:      o.Target,
			Mutation:    o.Mutation,
			Observation: o.Observation,
			Verdict:     o.Verdict,
		}
	}
	return res
}
