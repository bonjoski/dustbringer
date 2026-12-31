package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

// Session holds an open ephemeral COW workspace so counterfactual execution and
// delta-debugging minimization probes share one isolated clone and sandbox configuration.
type Session struct {
	opts           ExecOptions
	goBin          string
	ws             *Workspace
	wsRoot         *os.Root
	inspectedByPkg map[string]*inspectedPackage
	tierByPkg      map[string]string
	binByPkg       map[string]string
	riskByPkg      map[string]PackageRisk
}

// OpenSession provisions an ephemeral COW workspace (when targets are non-empty)
// and resolves the Go toolchain binary. Callers must invoke Close when finished.
func OpenSession(ctx context.Context, opts ExecOptions) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.PerCallTimeout <= 0 {
		opts.PerCallTimeout = DefaultPerCallTimeout
	}
	if opts.TargetTimeout <= 0 {
		opts.TargetTimeout = DefaultTargetTimeout
	}

	sess := &Session{
		opts:           opts,
		inspectedByPkg: make(map[string]*inspectedPackage),
		tierByPkg:      make(map[string]string),
		binByPkg:       make(map[string]string),
		riskByPkg:      make(map[string]PackageRisk),
	}

	if len(opts.Targets) == 0 {
		return sess, nil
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
	sess.goBin = goBin

	ws, err := CloneWorkspace(ctx, opts.RepoDir, CloneOptions{
		OathgateBin:     opts.OathgateBin,
		DisableOathgate: opts.DisableOathgate,
	})
	if err != nil {
		return nil, err
	}
	wsRoot, err := os.OpenRoot(ws.RootDir)
	if err != nil {
		_ = ws.Close()
		return nil, fmt.Errorf("open COW workspace root: %w", err)
	}
	sess.ws = ws
	sess.wsRoot = wsRoot
	return sess, nil
}

// Close releases the os.OpenRoot handle and removes the ephemeral COW workspace.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	var errRoot, errWS error
	if s.wsRoot != nil {
		errRoot = s.wsRoot.Close()
		s.wsRoot = nil
	}
	if s.ws != nil {
		errWS = s.ws.Close()
		s.ws = nil
	}
	return errors.Join(errRoot, errWS)
}

// Run executes the configured counterfactual mutation corpora across all targets.
func (s *Session) Run(ctx context.Context) (*RunResult, error) {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if s.opts.TotalBudget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.opts.TotalBudget)
		defer cancel()
	}

	if len(s.opts.Targets) == 0 || s.ws == nil {
		return emptyRunResult(s.opts.DiffBase, start), nil
	}

	sortedTargets := oracle.SortTargets(s.opts.Targets)
	pkgOrder, byPkg := groupTargetsByPackage(sortedTargets)

	result := &RunResult{
		RiskByPackage: make(map[string]PackageRisk, len(pkgOrder)),
		CloneBackend:  s.ws.Backend,
	}
	classSet := make(map[string]struct{})
	var counterexamples []oracle.Counterexample
	highestTier := ""

	for _, pkgDir := range pkgOrder {
		if ctx.Err() != nil {
			break
		}
		tier, err := s.runPackageTargets(ctx, pkgDir, byPkg[pkgDir], result, classSet, &counterexamples)
		if err != nil {
			return nil, err
		}
		highestTier = mergeHighestTier(highestTier, tier)
	}

	if ctx.Err() != nil && len(result.Outcomes) == 0 && len(result.SkippedTargets) == 0 {
		return nil, ctx.Err()
	}
	return finalizeRunResult(result, sortedTargets, classSet, counterexamples, highestTier, s.opts.DiffBase, start), nil
}

func emptyRunResult(diffBase string, start time.Time) *RunResult {
	return &RunResult{
		Receipt: oracle.ProofReceipt{
			SchemaVersion:  oracle.SchemaVersion,
			DiffBase:       diffBase,
			PayloadClasses: []string{},
			DurationMS:     time.Since(start).Milliseconds(),
			SandboxTier:    "none",
			Targets:        []oracle.TargetFunc{},
		},
		RiskByPackage: map[string]PackageRisk{},
		CloneBackend:  "none",
		SandboxTier:   "none",
	}
}

func groupTargetsByPackage(sortedTargets []oracle.TargetFunc) ([]string, map[string][]oracle.TargetFunc) {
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
	return pkgOrder, byPkg
}

func (s *Session) runPackageTargets(
	ctx context.Context,
	pkgDir string,
	targets []oracle.TargetFunc,
	result *RunResult,
	classSet map[string]struct{},
	counterexamples *[]oracle.Counterexample,
) (string, error) {
	inspected, tier, binPath, err := s.ensurePackagePrepared(pkgDir)
	if err != nil {
		return "", err
	}
	result.RiskByPackage[pkgDir] = inspected.risk

	var harnessPlans, fuzzPlans []TargetPlan
	for _, t := range targets {
		muts := resolveTargetMutations(t, s.opts.CustomMutations, s.opts.AdditionalMutations)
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

	pkgWorkDir := s.pkgWorkDir(pkgDir)
	if len(harnessPlans) > 0 {
		pkgName := inspected.risk.PackageName
		if pkgName == "" {
			pkgName = harnessPlans[0].Target.PackageName
		}
		outcomes, skipped, err := runHarnessPackage(ctx, s.wsRoot, s.ws.RootDir, pkgDir, pkgWorkDir, pkgName, inspected, harnessPlans, tier, binPath, s.goBin, s.opts)
		result.SkippedTargets = append(result.SkippedTargets, skipped...)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, context.DeadlineExceeded) {
				return tier, nil
			}
			return "", err
		}
		appendOutcomes(result, counterexamples, outcomes)
	}

	for _, fp := range fuzzPlans {
		if ctx.Err() != nil {
			break
		}
		outcomes, err := runGoFuzzTarget(ctx, s.wsRoot, s.ws.RootDir, pkgDir, pkgWorkDir, inspected, fp, tier, binPath, s.goBin, s.opts)
		if err != nil {
			if errors.Is(err, ErrFuzzTargetInvalid) {
				result.SkippedTargets = append(result.SkippedTargets, fmt.Sprintf("%s: %v", fp.Target.FuncName, err))
				continue
			}
			if ctx.Err() != nil && errors.Is(err, context.DeadlineExceeded) {
				break
			}
			return "", err
		}
		appendOutcomes(result, counterexamples, outcomes)
	}
	return tier, nil
}

func appendOutcomes(result *RunResult, counterexamples *[]oracle.Counterexample, outcomes []MutationOutcome) {
	for _, out := range outcomes {
		result.Outcomes = append(result.Outcomes, out)
		if out.Verdict.Broken {
			*counterexamples = append(*counterexamples, out.Verdict.ToCounterexample(out.Observation, 0))
		}
	}
}

func finalizeRunResult(
	result *RunResult,
	sortedTargets []oracle.TargetFunc,
	classSet map[string]struct{},
	counterexamples []oracle.Counterexample,
	highestTier, diffBase string,
	start time.Time,
) *RunResult {
	if highestTier == "" {
		highestTier = "none"
	}
	payloadClasses := make([]string, 0, len(classSet))
	for c := range classSet {
		payloadClasses = append(payloadClasses, c)
	}
	slices.Sort(payloadClasses)

	targetsTested := max(0, len(sortedTargets)-len(result.SkippedTargets))
	result.SandboxTier = highestTier
	result.Receipt = oracle.ProofReceipt{
		SchemaVersion:   oracle.SchemaVersion,
		DiffBase:        diffBase,
		TargetsTested:   targetsTested,
		PayloadsRun:     len(result.Outcomes),
		PayloadClasses:  payloadClasses,
		BypassesFound:   len(counterexamples),
		DurationMS:      time.Since(start).Milliseconds(),
		SandboxTier:     highestTier,
		Targets:         sortedTargets,
		Counterexamples: counterexamples,
	}
	return result
}

// Probe executes a candidate batch of mutations against a single target inside the
// open COW sandbox session (never on the host), enabling fast delta-debugging minimization.
func (s *Session) Probe(ctx context.Context, target oracle.TargetFunc, mutations []mutate.Mutation, disableRace bool) ([]MutationOutcome, error) {
	if s == nil || s.ws == nil || s.wsRoot == nil {
		return nil, fmt.Errorf("%w: sandbox session is not open", ErrSandboxUnavailable)
	}
	if len(mutations) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	pkgDir := target.PackageDir
	if pkgDir == "" {
		pkgDir = "."
	}
	inspected, tier, binPath, err := s.ensurePackagePrepared(pkgDir)
	if err != nil {
		return nil, err
	}

	probeOpts := s.opts
	probeOpts.DisableRace = disableRace

	pkgWorkDir := s.pkgWorkDir(pkgDir)
	plan := TargetPlan{Target: target, Mutations: mutations}

	if target.Surface == oracle.SurfaceGoFuzz {
		if err := clearDustbringerFuzzSeeds(s.wsRoot, pkgDir, target.FuncName); err != nil {
			return nil, err
		}
		return runGoFuzzTarget(ctx, s.wsRoot, s.ws.RootDir, pkgDir, pkgWorkDir, inspected, plan, tier, binPath, s.goBin, probeOpts)
	}

	pkgName := inspected.risk.PackageName
	if pkgName == "" {
		pkgName = target.PackageName
	}
	outcomes, _, err := runHarnessPackage(ctx, s.wsRoot, s.ws.RootDir, pkgDir, pkgWorkDir, pkgName, inspected, []TargetPlan{plan}, tier, binPath, s.goBin, probeOpts)
	return outcomes, err
}

func (s *Session) ensurePackagePrepared(pkgDir string) (*inspectedPackage, string, string, error) {
	if pkgDir == "" {
		pkgDir = "."
	}
	if inspected, ok := s.inspectedByPkg[pkgDir]; ok {
		return inspected, s.tierByPkg[pkgDir], s.binByPkg[pkgDir], nil
	}
	inspected, err := inspectPackage(s.wsRoot, pkgDir)
	if err != nil {
		return nil, "", "", err
	}
	tier, binPath, err := selectPackageTier(inspected.risk, s.opts)
	if err != nil {
		return nil, "", "", err
	}
	s.inspectedByPkg[pkgDir] = inspected
	s.riskByPkg[pkgDir] = inspected.risk
	s.tierByPkg[pkgDir] = tier
	s.binByPkg[pkgDir] = binPath
	return inspected, tier, binPath, nil
}

func (s *Session) pkgWorkDir(pkgDir string) string {
	if pkgDir == "." || pkgDir == "" {
		return s.ws.RootDir
	}
	return filepath.Join(s.ws.RootDir, filepath.FromSlash(pkgDir))
}

func clearDustbringerFuzzSeeds(wsRoot *os.Root, pkgDir, funcName string) error {
	seedDirRel := path.Join("testdata", "fuzz", funcName)
	if pkgDir != "." && pkgDir != "" {
		seedDirRel = path.Join(pkgDir, seedDirRel)
	}
	entries, err := fs.ReadDir(wsRoot.FS(), seedDirRel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read fuzz seed dir %q: %w", seedDirRel, err)
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasPrefix(ent.Name(), "dustbringer_") {
			continue
		}
		if rerr := wsRoot.Remove(path.Join(seedDirRel, ent.Name())); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return fmt.Errorf("remove prior fuzz seed %q: %w", ent.Name(), rerr)
		}
	}
	return nil
}
