package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/dustbringer/pkg/mutate"
	"github.com/bonjoski/dustbringer/pkg/oracle"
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
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.TotalBudget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.TotalBudget)
		defer cancel()
	}

	if opts.PerCallTimeout <= 0 {
		opts.PerCallTimeout = DefaultPerCallTimeout
	}
	if opts.TargetTimeout <= 0 {
		opts.TargetTimeout = DefaultTargetTimeout
	}

	if len(opts.Targets) == 0 {
		return &RunResult{
			Receipt: oracle.ProofReceipt{
				SchemaVersion:  oracle.SchemaVersion,
				DiffBase:       opts.DiffBase,
				TargetsTested:  0,
				PayloadsRun:    0,
				PayloadClasses: []string{},
				BypassesFound:  0,
				DurationMS:     time.Since(start).Milliseconds(),
				SandboxTier:    "none",
				Targets:        []oracle.TargetFunc{},
			},
			RiskByPackage: map[string]PackageRisk{},
			CloneBackend:  "none",
			SandboxTier:   "none",
		}, nil
	}

	goBin, err := resolveBinary(opts.GoBin, "go")
	if err != nil {
		return nil, &SandboxError{
			Code:     "ERR_GO_UNAVAILABLE",
			Message:  "go toolchain binary not found on PATH",
			Hint:     "install Go 1.27+ or ensure 'go' is on PATH",
			ExitCode: 126,
			Cause:    ErrSandboxUnavailable,
		}
	}

	sortedTargets := oracle.SortTargets(opts.Targets)
	byPkg := make(map[string][]oracle.TargetFunc)
	var pkgOrder []string
	for _, t := range sortedTargets {
		pkgDir := t.PackageDir
		if pkgDir == "" {
			pkgDir = "."
		}
		if _, exists := byPkg[pkgDir]; !exists {
			pkgOrder = append(pkgOrder, pkgDir)
		}
		byPkg[pkgDir] = append(byPkg[pkgDir], t)
	}
	slices.Sort(pkgOrder)

	ws, err := CloneWorkspace(ctx, opts.RepoDir, CloneOptions{
		OathgateBin:     opts.OathgateBin,
		DisableOathgate: opts.DisableOathgate,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = ws.Close()
	}()

	wsRoot, err := os.OpenRoot(ws.RootDir)
	if err != nil {
		return nil, fmt.Errorf("open COW workspace root: %w", err)
	}
	defer wsRoot.Close()

	result := &RunResult{
		RiskByPackage: make(map[string]PackageRisk, len(pkgOrder)),
		CloneBackend:  ws.Backend,
	}

	classSet := make(map[string]struct{})
	var counterexamples []oracle.Counterexample
	highestTier := ""

	for _, pkgDir := range pkgOrder {
		if ctx.Err() != nil {
			break
		}
		inspected, err := inspectPackage(wsRoot, pkgDir)
		if err != nil {
			return nil, err
		}
		result.RiskByPackage[pkgDir] = inspected.risk

		tier, binPath, err := selectPackageTier(inspected.risk, opts)
		if err != nil {
			return nil, err
		}
		highestTier = mergeHighestTier(highestTier, tier)

		var harnessPlans []TargetPlan
		var fuzzPlans []TargetPlan

		for _, t := range byPkg[pkgDir] {
			muts := resolveTargetMutations(t, opts.CustomMutations)
			if len(muts) == 0 {
				continue
			}
			for _, m := range muts {
				if m.Class != "" {
					classSet[m.Class] = struct{}{}
				}
			}
			plan := TargetPlan{Target: t, Mutations: muts}
			if t.Surface == oracle.SurfaceGoFuzz {
				fuzzPlans = append(fuzzPlans, plan)
			} else {
				harnessPlans = append(harnessPlans, plan)
			}
		}

		pkgWorkDir := ws.RootDir
		if pkgDir != "." && pkgDir != "" {
			pkgWorkDir = filepath.Join(ws.RootDir, filepath.FromSlash(pkgDir))
		}

		if len(harnessPlans) > 0 {
			pkgName := inspected.risk.PackageName
			if pkgName == "" {
				pkgName = harnessPlans[0].Target.PackageName
			}
			outcomes, skipped, err := runHarnessPackage(ctx, wsRoot, ws.RootDir, pkgDir, pkgWorkDir, pkgName, inspected, harnessPlans, tier, binPath, goBin, opts)
			result.SkippedTargets = append(result.SkippedTargets, skipped...)
			if err != nil {
				if ctx.Err() != nil && errors.Is(err, context.DeadlineExceeded) {
					break
				}
				return nil, err
			}
			for _, out := range outcomes {
				result.Outcomes = append(result.Outcomes, out)
				if out.Verdict.Broken {
					counterexamples = append(counterexamples, out.Verdict.ToCounterexample(out.Observation, 0))
				}
			}
		}

		for _, fp := range fuzzPlans {
			if ctx.Err() != nil {
				break
			}
			outcomes, err := runGoFuzzTarget(ctx, wsRoot, ws.RootDir, pkgDir, pkgWorkDir, inspected, fp, tier, binPath, goBin, opts)
			if err != nil {
				if errors.Is(err, ErrFuzzTargetInvalid) {
					result.SkippedTargets = append(result.SkippedTargets, fmt.Sprintf("%s: %v", fp.Target.FuncName, err))
					continue
				}
				if ctx.Err() != nil && errors.Is(err, context.DeadlineExceeded) {
					break
				}
				return nil, err
			}
			for _, out := range outcomes {
				result.Outcomes = append(result.Outcomes, out)
				if out.Verdict.Broken {
					counterexamples = append(counterexamples, out.Verdict.ToCounterexample(out.Observation, 0))
				}
			}
		}
	}

	if ctx.Err() != nil && len(result.Outcomes) == 0 && len(result.SkippedTargets) == 0 {
		return nil, ctx.Err()
	}

	if highestTier == "" {
		highestTier = "none"
	}
	payloadClasses := make([]string, 0, len(classSet))
	for c := range classSet {
		payloadClasses = append(payloadClasses, c)
	}
	slices.Sort(payloadClasses)

	targetsTested := len(sortedTargets) - len(result.SkippedTargets)
	if targetsTested < 0 {
		targetsTested = 0
	}

	result.SandboxTier = highestTier
	result.Receipt = oracle.ProofReceipt{
		SchemaVersion:   oracle.SchemaVersion,
		DiffBase:        opts.DiffBase,
		TargetsTested:   targetsTested,
		PayloadsRun:     len(result.Outcomes),
		PayloadClasses:  payloadClasses,
		BypassesFound:   len(counterexamples),
		DurationMS:      time.Since(start).Milliseconds(),
		SandboxTier:     highestTier,
		Targets:         sortedTargets,
		Counterexamples: counterexamples,
	}
	return result, nil
}

func resolveTargetMutations(t oracle.TargetFunc, custom map[string][]mutate.Mutation) []mutate.Mutation {
	if custom != nil {
		if muts, ok := custom[TargetKey(t)]; ok {
			out := make([]mutate.Mutation, len(muts))
			for i, m := range muts {
				out[i] = m.Clone()
			}
			return out
		}
	}
	return mutate.CorpusForTarget(t)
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
	if err != nil {
		return nil, skipped, err
	}
	if artifact == nil {
		return nil, skipped, nil
	}

	pkgArg := "."
	if tier == TierAegisbox && pkgDir != "." && pkgDir != "" {
		pkgArg = "./" + pkgDir
	}

	args := []string{"test", "-v", "-buildvcs=false", "-count=1"}
	if !opts.DisableRace {
		args = append(args, "-race")
	}
	args = append(args, "-timeout", opts.TargetTimeout.String(), "-run", "^TestDustbringerHarness$", pkgArg)

	runTimeout := opts.TargetTimeout + 15*time.Second
	cmdCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	stdoutStr, stderrStr, cmdErr := execInSandbox(cmdCtx, wsRootDir, pkgWorkDir, tier, binPath, inspected.risk, goBin, args, opts)

	obsMap, parseErr := parseHarnessObservations(stdoutStr, nonce)
	if parseErr != nil {
		return nil, skipped, parseErr
	}

	if cmdErr != nil && isSandboxFailure(tier, stdoutStr+"\n"+stderrStr) {
		return nil, skipped, &SandboxError{
			Code:     "ERR_SANDBOX_UNAVAILABLE",
			Message:  fmt.Sprintf("%s sandbox failed closed: %s", tier, firstNonEmptyLine(stderrStr, stdoutStr)),
			Hint:     "provision sandbox prerequisites or pass --unsafe-no-sandbox only on trusted local repos",
			ExitCode: 126,
			Cause:    ErrSandboxUnavailable,
		}
	}

	outerExpired := ctx.Err() != nil
	outcomes := make([]MutationOutcome, 0, artifact.ExpectedObs)
	observedCount := 0
	for tIdx, plan := range artifact.TargetPlans {
		timedOutStop := false
		for mIdx, mut := range plan.Mutations {
			key := [2]int{tIdx, mIdx}
			raw, ok := obsMap[key]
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
			if timedOutStop || outerExpired {
				break
			}

			// Missing observation without prior per-call timeout or outer budget expiry:
			// classify local TargetTimeout vs mid-flight crash/panic.
			if cmdErr != nil {
				if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) || strings.Contains(stdoutStr+stderrStr, "panic: test timed out") {
					obs := oracle.Observation{
						Target:       plan.Target,
						PayloadClass: mut.Class,
						InputExpr:    mut.InputExpr,
						RawBytes:     mut.RawBytes,
						TimedOut:     true,
						Duration:     opts.TargetTimeout,
					}
					outcomes = append(outcomes, MutationOutcome{
						Target:      plan.Target,
						Mutation:    mut,
						Observation: obs,
						Verdict:     oracle.Evaluate(obs),
					})
					break
				}
				if observedCount > 0 {
					obs := oracle.Observation{
						Target:       plan.Target,
						PayloadClass: mut.Class,
						InputExpr:    mut.InputExpr,
						RawBytes:     mut.RawBytes,
						Panicked:     true,
						PanicValue:   firstNonEmptyLine(stderrStr, stdoutStr, cmdErr.Error()),
					}
					outcomes = append(outcomes, MutationOutcome{
						Target:      plan.Target,
						Mutation:    mut,
						Observation: obs,
						Verdict:     oracle.Evaluate(obs),
					})
					break
				}
			}
		}
	}

	if outerExpired && observedCount == 0 {
		return outcomes, skipped, ctx.Err()
	}

	// Fail closed if TestMain or target code exited early before emitting any observation.
	if observedCount == 0 && len(outcomes) == 0 {
		detail := firstNonEmptyLine(stderrStr, stdoutStr)
		if cmdErr != nil {
			return nil, skipped, fmt.Errorf("%w: %v (%s)", ErrHarnessIncomplete, cmdErr, detail)
		}
		return nil, skipped, fmt.Errorf("%w: 0 observations emitted (possible TestMain/init early exit)", ErrHarnessIncomplete)
	}

	return outcomes, skipped, nil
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

	pkgArg := "."
	if tier == TierAegisbox && pkgDir != "." && pkgDir != "" {
		pkgArg = "./" + pkgDir
	}

	args := []string{"test", "-json", "-buildvcs=false", "-count=1"}
	if !opts.DisableRace {
		args = append(args, "-race")
	}
	args = append(args, "-timeout", opts.TargetTimeout.String(), "-run", "^"+plan.Target.FuncName+"$", pkgArg)
	runTimeout := opts.TargetTimeout + 15*time.Second
	cmdCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	stdoutStr, stderrStr, cmdErr := execInSandbox(cmdCtx, wsRootDir, pkgWorkDir, tier, binPath, inspected.risk, goBin, args, opts)
	if cmdErr != nil && isSandboxFailure(tier, stdoutStr+"\n"+stderrStr) {
		return nil, &SandboxError{
			Code:     "ERR_SANDBOX_UNAVAILABLE",
			Message:  fmt.Sprintf("%s sandbox failed closed: %s", tier, firstNonEmptyLine(stderrStr, stdoutStr)),
			Hint:     "provision sandbox prerequisites or pass --unsafe-no-sandbox only on trusted local repos",
			ExitCode: 126,
			Cause:    ErrSandboxUnavailable,
		}
	}

	type seedStatus struct {
		seen    bool
		failed  bool
		elapsed time.Duration
		outputs []string
	}
	statuses := make(map[string]*seedStatus, len(seedPlan.SeedNames))
	for _, sn := range seedPlan.SeedNames {
		statuses[sn] = &seedStatus{}
	}

	prefix := plan.Target.FuncName + "/"
	scanner := bufio.NewScanner(strings.NewReader(stdoutStr))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev goTestJSONEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if !strings.HasPrefix(ev.Test, prefix) {
			continue
		}
		sub := strings.TrimPrefix(ev.Test, prefix)
		st, ok := statuses[sub]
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
			Target:       plan.Target,
			PayloadClass: mut.Class,
			InputExpr:    mut.InputExpr,
			RawBytes:     mut.RawBytes,
			Duration:     st.elapsed,
			FuzzFailed:   st.failed,
			ErrorText:    strings.Join(st.outputs, "\n"),
		}
		outcomes = append(outcomes, MutationOutcome{
			Target:      plan.Target,
			Mutation:    mut,
			Observation: obs,
			Verdict:     oracle.Evaluate(obs),
		})
	}

	if seenSeeds == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		detail := firstNonEmptyLine(stderrStr, stdoutStr)
		if cmdErr != nil {
			return nil, fmt.Errorf("%w: fuzz target %s failed before running seeds: %v (%s)", ErrHarnessIncomplete, plan.Target.FuncName, cmdErr, detail)
		}
		return nil, fmt.Errorf("%w: fuzz target %s ran 0 injected seeds", ErrHarnessIncomplete, plan.Target.FuncName)
	}

	return outcomes, nil
}

func execInSandbox(
	ctx context.Context,
	wsRootDir, pkgWorkDir, tier, binPath string,
	risk PackageRisk,
	goBin string,
	goArgs []string,
	opts ExecOptions,
) (stdoutStr, stderrStr string, err error) {
	if tier == TierAegisbox {
		slot, lockErr := AcquireVMSlot(ctx, opts.StateDir)
		if lockErr != nil {
			return "", "", fmt.Errorf("acquire microVM flock slot: %w", lockErr)
		}
		defer func() {
			_ = slot.Release()
		}()
	}

	var cmd *exec.Cmd
	switch tier {
	case TierAirlock:
		envBin, err := exec.LookPath("env")
		if err != nil {
			envBin = "/usr/bin/env"
		}
		disableCGO := opts.DisableRace || runtime.GOOS == "darwin"
		cgoVal := "1"
		if disableCGO {
			cgoVal = "0"
		}
		inner := []string{
			envBin,
			"CGO_ENABLED=" + cgoVal,
			"GOPROXY=off",
			"GOSUMDB=off",
			"GONOSUMDB=*",
			"GOTELEMETRY=off",
			"GOFLAGS=-buildvcs=false",
			goBin,
		}
		inner = append(inner, goArgs...)
		alArgs := []string{
			"run",
			"--profile", "airgap",
			"--strict-home",
			"--non-interactive",
			"--no-vet",
			"--workspace", wsRootDir,
			"--",
		}
		alArgs = append(alArgs, inner...)
		cmd = exec.CommandContext(ctx, binPath, alArgs...)
		cmd.Env = scrubbedSandboxEnv(disableCGO, false)
		cmd.Dir = pkgWorkDir

	case TierAegisbox:
		disableCGO := !risk.HasCGO && opts.DisableRace
		cgoVal := "1"
		if disableCGO {
			cgoVal = "0"
		}
		inner := []string{
			"env",
			"CGO_ENABLED=" + cgoVal,
			"GOPROXY=off",
			"GOSUMDB=off",
			"GONOSUMDB=*",
			"GOTELEMETRY=off",
			"GOFLAGS=-buildvcs=false",
			"go",
		}
		inner = append(inner, goArgs...)
		cmd = exec.CommandContext(
			ctx,
			binPath,
			"exec",
			"--airgap",
			"--profile", "airgap",
			"--skip-vet",
			"--",
			shellQuoteArgs(inner),
		)
		cmd.Env = scrubbedSandboxEnv(disableCGO, true)
		cmd.Dir = wsRootDir

	case TierUnsafeLocal:
		disableCGO := !risk.HasCGO && (opts.DisableRace || runtime.GOOS == "darwin")
		cmd = exec.CommandContext(ctx, goBin, goArgs...)
		cmd.Env = scrubbedSandboxEnv(disableCGO, false)
		cmd.Dir = pkgWorkDir

	default:
		return "", "", fmt.Errorf("unknown sandbox tier %q", tier)
	}

	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	return outBuf.String(), errBuf.String(), runErr
}

func scrubbedSandboxEnv(disableCGO, forMicroVM bool) []string {
	allow := map[string]bool{
		"PATH": true,
		"HOME": true,
		"USER": true,
		"LANG": true,
		"TERM": true,
	}
	if !forMicroVM {
		allow["TMPDIR"] = true
		allow["GOCACHE"] = true
		allow["GOPATH"] = true
		allow["GOMODCACHE"] = true
		allow["GOROOT"] = true
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !allow[k] {
			continue
		}
		env = append(env, kv)
	}
	cgo := "1"
	if disableCGO {
		cgo = "0"
	}
	return append(env,
		"CGO_ENABLED="+cgo,
		"GOPROXY=off",
		"GOSUMDB=off",
		"GONOSUMDB=*",
		"GOTELEMETRY=off",
		"GOFLAGS=-buildvcs=false",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	)
}

// ParseHarnessObservationsForFuzz exposes observation line parsing for fuzz testing.
func ParseHarnessObservationsForFuzz(stdout, nonce string) (int, error) {
	m, err := parseHarnessObservations(stdout, nonce)
	return len(m), err
}

func parseHarnessObservations(stdout, nonce string) (map[[2]int]rawHarnessObs, error) {
	prefix := "DUSTBRINGER_OBS_" + nonce + ":"
	out := make(map[[2]int]rawHarnessObs)
	scanner := bufio.NewScanner(strings.NewReader(stdout))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		idx := strings.Index(line, prefix)
		if idx < 0 {
			continue
		}
		payload := strings.TrimSpace(line[idx+len(prefix):])
		var obs rawHarnessObs
		if err := json.Unmarshal([]byte(payload), &obs); err != nil {
			return nil, fmt.Errorf("decode harness observation JSON: %w", err)
		}
		out[[2]int{obs.TargetIdx, obs.MutationIdx}] = obs
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan harness stdout: %w", err)
	}
	return out, nil
}

func buildObservationFromRaw(target oracle.TargetFunc, mut mutate.Mutation, raw rawHarnessObs) oracle.Observation {
	rawBytes := make([]byte, len(mut.RawBytes))
	copy(rawBytes, mut.RawBytes)
	return oracle.Observation{
		Target:          target,
		PayloadClass:    mut.Class,
		InputExpr:       mut.InputExpr,
		RawBytes:        rawBytes,
		Panicked:        raw.Panicked,
		PanicValue:      raw.PanicValue,
		TimedOut:        raw.TimedOut,
		Duration:        time.Duration(raw.DurationNS),
		AllocBytes:      raw.AllocBytes,
		HasErrorReturn:  raw.HasErrorReturn,
		ReturnedError:   raw.ReturnedError,
		ErrorText:       raw.ErrorText,
		HasBoolReturn:   raw.HasBoolReturn,
		ReturnedBool:    raw.ReturnedBool,
		HasStringReturn: raw.HasStringReturn,
		ReturnedString:  raw.ReturnedString,
		HTTPStatus:      raw.HTTPStatus,
		HTTPHeaders:     raw.HTTPHeaders,
		HTTPBody:        raw.HTTPBody,
	}
}

func isSandboxFailure(tier, output string) bool {
	if tier != TierAegisbox && tier != TierAirlock {
		return false
	}
	lower := strings.ToLower(output)
	return strings.Contains(lower, "microvm isolation unavailable") ||
		strings.Contains(lower, "hypervisor not supported") ||
		strings.Contains(lower, "aeg-01") ||
		strings.Contains(lower, "airlock_cli_") ||
		strings.Contains(lower, "sandbox unavailable")
}

func resolveBinary(override, name string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return exec.LookPath(override)
	}
	return exec.LookPath(name)
}

func randomHexNonce(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func shellQuoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

func firstNonEmptyLine(sources ...string) string {
	for _, s := range sources {
		for _, line := range strings.Split(s, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}
