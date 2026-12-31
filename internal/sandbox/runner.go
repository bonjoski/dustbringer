package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

type rawHarnessObs struct {
	TargetIdx       int               `json:"target_idx"`
	MutationIdx     int               `json:"mutation_idx"`
	Panicked        bool              `json:"panicked,omitempty"`
	PanicValue      string            `json:"panic_value,omitempty"`
	TimedOut        bool              `json:"timed_out,omitempty"`
	DurationNS      int64             `json:"duration_ns"`
	AllocBytes      uint64            `json:"alloc_bytes"`
	HasErrorReturn  bool              `json:"has_error_return,omitempty"`
	ReturnedError   bool              `json:"returned_error,omitempty"`
	ErrorText       string            `json:"error_text,omitempty"`
	HasBoolReturn   bool              `json:"has_bool_return,omitempty"`
	ReturnedBool    bool              `json:"returned_bool,omitempty"`
	HasStringReturn bool              `json:"has_string_return,omitempty"`
	ReturnedString  string            `json:"returned_string,omitempty"`
	HTTPStatus      int               `json:"http_status,omitempty"`
	HTTPHeaders     map[string]string `json:"http_headers,omitempty"`
	HTTPBody        string            `json:"http_body,omitempty"`
}

type goTestJSONEvent struct {
	Time    string  `json:"Time"`
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Elapsed float64 `json:"Elapsed"`
	Output  string  `json:"Output"`
}

// Run clones RepoDir into an isolated COW workspace, synthesizes in-package harnesses
// and Fuzz* seed files, executes counterfactual mutations inside Tier 1 airlock or
// Tier 2 aegisbox (under a 2-slot flock semaphore), and evaluates observations.
func Run(ctx context.Context, opts ExecOptions) (*RunResult, error) {
	sess, err := OpenSession(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = sess.Close()
	}()
	return sess.Run(ctx)
}

func resolveTargetMutations(t oracle.TargetFunc, custom, additional map[string][]mutate.Mutation) []mutate.Mutation {
	var base []mutate.Mutation
	if custom != nil {
		if muts, ok := custom[TargetKey(t)]; ok {
			base = make([]mutate.Mutation, len(muts))
			for i, m := range muts {
				base[i] = m.Clone()
			}
		}
	}
	if base == nil {
		base = mutate.CorpusForTarget(t)
	}
	if additional != nil {
		if extra, ok := additional[TargetKey(t)]; ok && len(extra) > 0 {
			return mutate.MergeMutations(base, extra)
		}
	}
	return base
}

func selectPackageTier(risk PackageRisk, opts ExecOptions) (tier string, binPath string, err error) {
	airlockBin, _ := resolveBinary(opts.AirlockBin, "airlock")
	aegisboxBin, _ := resolveBinary(opts.AegisboxBin, "aegisbox")

	switch opts.ForceTier {
	case TierUnsafeLocal:
		if !opts.AllowUnsafeNoSandbox {
			return "", "", &SandboxError{
				Code:     "ERR_SANDBOX_UNAVAILABLE",
				Message:  "unsafe-local execution requested without --unsafe-no-sandbox",
				Hint:     "pass --unsafe-no-sandbox only on trusted local repositories",
				ExitCode: 126,
				Cause:    ErrSandboxUnavailable,
			}
		}
		return TierUnsafeLocal, "", nil
	case TierAirlock:
		if risk.RequiresMicroVM() && !opts.AllowUnsafeNoSandbox {
			return "", "", &SandboxError{
				Code:     "ERR_TIER2_REQUIRED",
				Message:  fmt.Sprintf("package %s contains CGO or os/exec and requires Tier 2 aegisbox microVM isolation", risk.PackageDir),
				Hint:     "use default auto tier or aegisbox microVM",
				ExitCode: 126,
				Cause:    ErrSandboxUnavailable,
			}
		}
		if airlockBin == "" {
			return "", "", missingSandboxErr("airlock binary not found on PATH")
		}
		return TierAirlock, airlockBin, nil
	case TierAegisbox:
		if aegisboxBin == "" {
			return "", "", missingSandboxErr("aegisbox binary not found on PATH")
		}
		return TierAegisbox, aegisboxBin, nil
	}

	if risk.RequiresMicroVM() {
		if aegisboxBin != "" {
			return TierAegisbox, aegisboxBin, nil
		}
		if opts.AllowUnsafeNoSandbox {
			return TierUnsafeLocal, "", nil
		}
		return "", "", &SandboxError{
			Code:     "ERR_SANDBOX_UNAVAILABLE",
			Message:  fmt.Sprintf("package %s contains CGO or os/exec requiring Tier 2 aegisbox microVM, but aegisbox is unavailable", risk.PackageDir),
			Hint:     "install bonjoski/tap/aegisbox or pass --unsafe-no-sandbox on a trusted local repo",
			ExitCode: 126,
			Cause:    ErrSandboxUnavailable,
		}
	}

	if airlockBin != "" {
		return TierAirlock, airlockBin, nil
	}
	if aegisboxBin != "" {
		return TierAegisbox, aegisboxBin, nil
	}
	if opts.AllowUnsafeNoSandbox {
		return TierUnsafeLocal, "", nil
	}
	return "", "", missingSandboxErr("neither airlock nor aegisbox is available on PATH")
}

func missingSandboxErr(msg string) error {
	return &SandboxError{
		Code:     "ERR_SANDBOX_UNAVAILABLE",
		Message:  msg + " (fail-closed: refusing unsandboxed host execution)",
		Hint:     "install bonjoski/tap/airlock or bonjoski/tap/aegisbox, or pass --unsafe-no-sandbox on trusted local repos",
		ExitCode: 126,
		Cause:    ErrSandboxUnavailable,
	}
}

func mergeHighestTier(cur, next string) string {
	rank := func(t string) int {
		switch t {
		case TierAegisbox:
			return 3
		case TierAirlock:
			return 2
		case TierUnsafeLocal:
			return 1
		default:
			return 0
		}
	}
	if rank(next) > rank(cur) {
		return next
	}
	return cur
}

func buildGoTestArgs(tier, pkgDir, testPattern string, jsonOut bool, opts ExecOptions) []string {
	pkgArg := "."
	if tier == TierAegisbox && pkgDir != "." && pkgDir != "" {
		pkgArg = "./" + pkgDir
	}
	args := []string{"test"}
	if jsonOut {
		args = append(args, "-json")
	} else {
		args = append(args, "-v")
	}
	args = append(args, "-buildvcs=false", "-count=1")
	if !opts.DisableRace {
		args = append(args, "-race")
	}
	return append(args, "-timeout", opts.TargetTimeout.String(), "-run", testPattern, pkgArg)
}

func runHarnessPackage(
	ctx context.Context,
	wsRoot *os.Root,
	wsRootDir, pkgDir, pkgWorkDir, pkgName string,
	inspected *inspectedPackage,
	plans []TargetPlan,
	tier, binPath, goBin string,
	opts ExecOptions,
) ([]MutationOutcome, []string, error) {
	nonce, err := randomHexNonce(8)
	if err != nil {
		return nil, nil, fmt.Errorf("generate harness nonce: %w", err)
	}
	artifact, skipped, err := synthesizePackageHarness(wsRoot, inspected, pkgDir, pkgName, plans, nonce, opts.PerCallTimeout)
	if err != nil || artifact == nil {
		return nil, skipped, err
	}

	args := buildGoTestArgs(tier, pkgDir, "^TestDustbringerHarness$", false, opts)
	cmdCtx, cancel := context.WithTimeout(ctx, opts.TargetTimeout+15*time.Second)
	defer cancel()

	stdoutStr, stderrStr, cmdErr := execInSandbox(cmdCtx, wsRootDir, pkgWorkDir, tier, binPath, inspected.risk, goBin, args, opts)
	obsMap, parseErr := parseHarnessObservations(stdoutStr, nonce)
	if parseErr != nil {
		return nil, skipped, parseErr
	}
	if cmdErr != nil && isSandboxFailure(tier, stdoutStr+"\n"+stderrStr) {
		return nil, skipped, sandboxFailClosedErr(tier, stderrStr, stdoutStr)
	}

	outerExpired := ctx.Err() != nil
	outcomes, observedCount := collectHarnessOutcomes(artifact, obsMap, outerExpired, cmdCtx.Err(), cmdErr, stdoutStr, stderrStr, opts)

	if outerExpired && observedCount == 0 {
		return outcomes, skipped, ctx.Err()
	}
	if observedCount == 0 && len(outcomes) == 0 {
		detail := firstNonEmptyLine(stderrStr, stdoutStr)
		if cmdErr != nil {
			return nil, skipped, fmt.Errorf("%w: %w (%s)", ErrHarnessIncomplete, cmdErr, detail)
		}
		return nil, skipped, fmt.Errorf("%w: 0 observations emitted (possible TestMain/init early exit)", ErrHarnessIncomplete)
	}
	return outcomes, skipped, nil
}

func collectHarnessOutcomes(
	artifact *HarnessArtifact,
	obsMap map[[2]int]rawHarnessObs,
	outerExpired bool,
	cmdCtxErr, cmdErr error,
	stdoutStr, stderrStr string,
	opts ExecOptions,
) ([]MutationOutcome, int) {
	outcomes := make([]MutationOutcome, 0, artifact.ExpectedObs)
	observedCount := 0
	for tIdx, plan := range artifact.TargetPlans {
		timedOutStop := false
		for mIdx, mut := range plan.Mutations {
			raw, ok := obsMap[[2]int{tIdx, mIdx}]
			if ok {
				observedCount++
				obs := buildObservationFromRaw(plan.Target, mut, raw)
				outcomes = append(outcomes, MutationOutcome{
					Target:      plan.Target,
					Mutation:    mut,
					Observation: obs,
					Verdict:     oracle.Evaluate(obs),
				})
				if raw.TimedOut {
					timedOutStop = true
					break
				}
				continue
			}
			if timedOutStop || outerExpired || cmdErr == nil {
				continue
			}
			if missingObs, ok := synthesizeMissingOutcome(plan.Target, mut, observedCount, cmdCtxErr, cmdErr, stdoutStr, stderrStr, opts); ok {
				outcomes = append(outcomes, missingObs)
				break
			}
		}
	}
	return outcomes, observedCount
}

func synthesizeMissingOutcome(
	target oracle.TargetFunc,
	mut mutate.Mutation,
	observedCount int,
	cmdCtxErr, cmdErr error,
	stdoutStr, stderrStr string,
	opts ExecOptions,
) (MutationOutcome, bool) {
	if errors.Is(cmdCtxErr, context.DeadlineExceeded) || strings.Contains(stdoutStr+stderrStr, "panic: test timed out") {
		obs := oracle.Observation{
			Target:       target,
			PayloadClass: mut.Class,
			InputExpr:    mut.InputExpr,
			RawBytes:     mut.RawBytes,
			TimedOut:     true,
			Duration:     opts.TargetTimeout,
		}
		return MutationOutcome{Target: target, Mutation: mut, Observation: obs, Verdict: oracle.Evaluate(obs)}, true
	}
	if observedCount > 0 {
		obs := oracle.Observation{
			Target:       target,
			PayloadClass: mut.Class,
			InputExpr:    mut.InputExpr,
			RawBytes:     mut.RawBytes,
			Panicked:     true,
			PanicValue:   firstNonEmptyLine(stderrStr, stdoutStr, cmdErr.Error()),
		}
		return MutationOutcome{Target: target, Mutation: mut, Observation: obs, Verdict: oracle.Evaluate(obs)}, true
	}
	return MutationOutcome{}, false
}

func sandboxFailClosedErr(tier, stderrStr, stdoutStr string) error {
	return &SandboxError{
		Code:     "ERR_SANDBOX_UNAVAILABLE",
		Message:  fmt.Sprintf("%s sandbox failed closed: %s", tier, firstNonEmptyLine(stderrStr, stdoutStr)),
		Hint:     "provision sandbox prerequisites or pass --unsafe-no-sandbox only on trusted local repos",
		ExitCode: 126,
		Cause:    ErrSandboxUnavailable,
	}
}

type fuzzSeedStatus struct {
	seen    bool
	failed  bool
	elapsed time.Duration
	outputs []string
}

func runGoFuzzTarget(
	ctx context.Context,
	wsRoot *os.Root,
	wsRootDir, pkgDir, pkgWorkDir string,
	inspected *inspectedPackage,
	plan TargetPlan,
	tier, binPath, goBin string,
	opts ExecOptions,
) ([]MutationOutcome, error) {
	seedPlan, err := injectFuzzSeeds(wsRoot, inspected, plan.Target, plan.Mutations)
	if err != nil {
		return nil, err
	}

	args := buildGoTestArgs(tier, pkgDir, "^"+plan.Target.FuncName+"$", true, opts)
	cmdCtx, cancel := context.WithTimeout(ctx, opts.TargetTimeout+15*time.Second)
	defer cancel()

	stdoutStr, stderrStr, cmdErr := execInSandbox(cmdCtx, wsRootDir, pkgWorkDir, tier, binPath, inspected.risk, goBin, args, opts)
	if cmdErr != nil && isSandboxFailure(tier, stdoutStr+"\n"+stderrStr) {
		return nil, sandboxFailClosedErr(tier, stderrStr, stdoutStr)
	}

	statuses := parseGoTestFuzzEvents(stdoutStr, plan.Target.FuncName, seedPlan.SeedNames)
	outcomes, seenSeeds := collectFuzzOutcomes(plan.Target, seedPlan, statuses)

	if seenSeeds == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		detail := firstNonEmptyLine(stderrStr, stdoutStr)
		if cmdErr != nil {
			return nil, fmt.Errorf("%w: fuzz target %s failed before running seeds: %w (%s)", ErrHarnessIncomplete, plan.Target.FuncName, cmdErr, detail)
		}
		return nil, fmt.Errorf("%w: fuzz target %s ran 0 injected seeds", ErrHarnessIncomplete, plan.Target.FuncName)
	}
	return outcomes, nil
}

func parseGoTestFuzzEvents(stdoutStr, funcName string, seedNames []string) map[string]*fuzzSeedStatus {
	statuses := make(map[string]*fuzzSeedStatus, len(seedNames))
	for _, sn := range seedNames {
		statuses[sn] = &fuzzSeedStatus{}
	}
	prefix := funcName + "/"
	scanner := bufio.NewScanner(strings.NewReader(stdoutStr))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev goTestJSONEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil || !strings.HasPrefix(ev.Test, prefix) {
			continue
		}
		st, ok := statuses[strings.TrimPrefix(ev.Test, prefix)]
		if !ok {
			continue
		}
		st.seen = true
		switch ev.Action {
		case "output":
			txt := strings.TrimSpace(ev.Output)
			if txt != "" && !strings.HasPrefix(txt, "=== RUN") && !strings.HasPrefix(txt, "--- ") {
				st.outputs = append(st.outputs, txt)
			}
		case "fail":
			st.failed = true
			if ev.Elapsed > 0 {
				st.elapsed = time.Duration(ev.Elapsed * float64(time.Second))
			}
		case "pass":
			if ev.Elapsed > 0 {
				st.elapsed = time.Duration(ev.Elapsed * float64(time.Second))
			}
		}
	}
	return statuses
}

func collectFuzzOutcomes(target oracle.TargetFunc, seedPlan *FuzzSeedPlan, statuses map[string]*fuzzSeedStatus) ([]MutationOutcome, int) {
	outcomes := make([]MutationOutcome, 0, len(seedPlan.Mutations))
	seenSeeds := 0
	for i, sn := range seedPlan.SeedNames {
		mut := seedPlan.Mutations[i]
		st := statuses[sn]
		if !st.seen {
			continue
		}
		seenSeeds++
		obs := oracle.Observation{
			Target:       target,
			PayloadClass: mut.Class,
			InputExpr:    mut.InputExpr,
			RawBytes:     mut.RawBytes,
			Duration:     st.elapsed,
			FuzzFailed:   st.failed,
			ErrorText:    strings.Join(st.outputs, "\n"),
		}
		outcomes = append(outcomes, MutationOutcome{
			Target:      target,
			Mutation:    mut,
			Observation: obs,
			Verdict:     oracle.Evaluate(obs),
		})
	}
	return outcomes, seenSeeds
}
