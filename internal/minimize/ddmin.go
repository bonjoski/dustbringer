package minimize

import (
	"context"
	"fmt"
	"slices"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

const (
	defaultMaxSteps       = 64
	defaultMaxProbes      = 256
	defaultFineGrainLimit = 256
	defaultCoarseMaxN     = 32
	defaultMaxSeenCache   = 2048
)

// CheckFunc evaluates a single candidate byte slice, returning true if the failure reproduces.
type CheckFunc func(ctx context.Context, candidate []byte) (bool, error)

// BatchCheckFunc evaluates a slice of candidate byte slices in one batch, returning a matching
// slice of booleans indicating whether each candidate reproduced the failure.
type BatchCheckFunc func(ctx context.Context, candidates [][]byte) ([]bool, error)

// HTTPCheckFunc evaluates a single candidate HTTPRequestSpec, returning true if the failure reproduces.
type HTTPCheckFunc func(ctx context.Context, spec mutate.HTTPRequestSpec) (bool, error)

// HTTPBatchCheckFunc evaluates a slice of candidate HTTPRequestSpecs in one batch.
type HTTPBatchCheckFunc func(ctx context.Context, specs []mutate.HTTPRequestSpec) ([]bool, error)

// Options tunes delta-debugging (ddmin) bounds and adversarial invariant preservation.
type Options struct {
	MaxSteps       int
	MaxProbes      int
	FineGrainLimit int
	CoarseMaxN     int
	MinPrefix      int
	PreFilter      func(candidate []byte) bool
}

func (o Options) withDefaults() Options {
	if o.MaxSteps <= 0 {
		o.MaxSteps = defaultMaxSteps
	}
	if o.MaxProbes <= 0 {
		o.MaxProbes = defaultMaxProbes
	}
	if o.FineGrainLimit <= 0 {
		o.FineGrainLimit = defaultFineGrainLimit
	}
	if o.CoarseMaxN <= 0 {
		o.CoarseMaxN = defaultCoarseMaxN
	}
	if o.MinPrefix < 0 {
		o.MinPrefix = 0
	}
	return o
}

// BytesResult captures the delta-debugged byte slice and search statistics.
type BytesResult struct {
	Minimized []byte
	Steps     int
	Probes    int
}

// HTTPResult captures the delta-debugged HTTPRequestSpec and search statistics.
type HTTPResult struct {
	Spec   mutate.HTTPRequestSpec
	Steps  int
	Probes int
}

// ProbeOutcome pairs an executed mutation with its Observation and Verdict for minimization.
type ProbeOutcome struct {
	Target      oracle.TargetFunc
	Mutation    mutate.Mutation
	Observation oracle.Observation
	Verdict     oracle.Verdict
}

// Prober executes a batch of candidate mutations against a single target inside the sandbox.
type Prober interface {
	Probe(ctx context.Context, target oracle.TargetFunc, mutations []mutate.Mutation, disableRace bool) ([]ProbeOutcome, error)
}

// ProberFunc adapts a function to the Prober interface.
type ProberFunc func(ctx context.Context, target oracle.TargetFunc, mutations []mutate.Mutation, disableRace bool) ([]ProbeOutcome, error)

// Probe invokes f.
func (f ProberFunc) Probe(ctx context.Context, target oracle.TargetFunc, mutations []mutate.Mutation, disableRace bool) ([]ProbeOutcome, error) {
	return f(ctx, target, mutations, disableRace)
}

type bytesSearchState struct {
	cur        []byte
	seen       map[string]struct{}
	probes     int
	steps      int
	opts       Options
	check      CheckFunc
	batchCheck BatchCheckFunc
}

func (st *bytesSearchState) allowCandidate(cand []byte) bool {
	if len(cand) >= len(st.cur) || len(cand) < st.opts.MinPrefix {
		return false
	}
	if st.opts.PreFilter != nil && !st.opts.PreFilter(cand) {
		return false
	}
	k := string(cand)
	if _, dup := st.seen[k]; dup {
		return false
	}
	if len(st.seen) < defaultMaxSeenCache {
		st.seen[k] = struct{}{}
	}
	return true
}

func (st *bytesSearchState) evalCandidates(ctx context.Context, cands [][]byte) ([]byte, bool, error) {
	if len(cands) == 0 {
		return nil, false, nil
	}
	remaining := st.opts.MaxProbes - st.probes
	if remaining <= 0 {
		return nil, false, nil
	}
	if len(cands) > remaining {
		cands = cands[:remaining]
	}
	if st.batchCheck != nil {
		st.probes += len(cands)
		okList, err := st.batchCheck(ctx, cands)
		if err != nil {
			return nil, false, err
		}
		for i, cand := range cands {
			if i < len(okList) && okList[i] {
				return slices.Clone(cand), true, nil
			}
		}
		return nil, false, nil
	}
	for _, cand := range cands {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		st.probes++
		ok, err := st.check(ctx, cand)
		if err != nil {
			return nil, false, err
		}
		if ok {
			return slices.Clone(cand), true, nil
		}
	}
	return nil, false, nil
}

// MinimizeBytes shrinks initial via Zeller-Hildebrandt delta debugging (ddmin),
// preserving any MinPrefix and PreFilter invariant. Either check or batchCheck must be non-nil.
func MinimizeBytes(ctx context.Context, initial []byte, opts Options, check CheckFunc, batchCheck BatchCheckFunc) (BytesResult, error) {
	if check == nil && batchCheck == nil {
		return BytesResult{}, fmt.Errorf("minimize: check or batchCheck must be provided")
	}
	opts = opts.withDefaults()

	cur := slices.Clone(initial)
	if len(cur) <= opts.MinPrefix {
		return BytesResult{Minimized: cur}, nil
	}

	st := &bytesSearchState{
		cur:        cur,
		seen:       map[string]struct{}{string(cur): {}},
		opts:       opts,
		check:      check,
		batchCheck: batchCheck,
	}

	// Fast-path: check the minimal prefix (often empty []byte{}) first.
	prefixOnly := slices.Clone(st.cur[:opts.MinPrefix])
	if st.allowCandidate(prefixOnly) {
		winner, ok, err := st.evalCandidates(ctx, [][]byte{prefixOnly})
		if err != nil {
			return BytesResult{Minimized: st.cur, Steps: st.steps, Probes: st.probes}, err
		}
		if ok {
			return BytesResult{Minimized: winner, Steps: st.steps + 1, Probes: st.probes}, nil
		}
	}

	n := 2
	for st.steps < opts.MaxSteps && st.probes < opts.MaxProbes && ctx.Err() == nil {
		tailLen := len(st.cur) - opts.MinPrefix
		if tailLen <= 1 {
			break
		}
		maxN := clampMaxN(tailLen, opts)
		if n > maxN {
			n = maxN
		}

		advanced, nextN, err := st.runStep(ctx, n)
		if err != nil {
			return BytesResult{Minimized: st.cur, Steps: st.steps, Probes: st.probes}, err
		}
		if advanced {
			n = nextN
			continue
		}
		if n >= maxN {
			break
		}
		n = min(n*2, maxN)
	}

	return BytesResult{Minimized: st.cur, Steps: st.steps, Probes: st.probes}, nil
}

func (st *bytesSearchState) runStep(ctx context.Context, n int) (advanced bool, nextN int, err error) {
	chunks, complements := partitionWithPrefix(st.cur, st.opts.MinPrefix, n)
	chunkCands := filterAllowedBytes(chunks, st.allowCandidate)
	var compCands [][]byte
	if n > 2 {
		compCands = filterAllowedBytes(complements, st.allowCandidate)
	}

	if st.batchCheck != nil {
		combined := make([][]byte, 0, len(chunkCands)+len(compCands))
		combined = append(combined, chunkCands...)
		combined = append(combined, compCands...)
		winner, ok, err := st.evalCandidates(ctx, combined)
		if err != nil || !ok {
			return false, n, err
		}
		wasChunk := len(winner) < len(st.cur)-(len(st.cur)-st.opts.MinPrefix)/n || n == 2
		st.cur = winner
		st.steps++
		if wasChunk {
			return true, 2, nil
		}
		return true, max(2, n-1), nil
	}

	if winner, ok, err := st.evalCandidates(ctx, chunkCands); err != nil || ok {
		if ok {
			st.cur = winner
			st.steps++
			return true, 2, nil
		}
		return false, n, err
	}
	if winner, ok, err := st.evalCandidates(ctx, compCands); err != nil || ok {
		if ok {
			st.cur = winner
			st.steps++
			return true, max(2, n-1), nil
		}
		return false, n, err
	}
	return false, n, nil
}

func filterAllowedBytes(cands [][]byte, allow func([]byte) bool) [][]byte {
	var out [][]byte
	for _, c := range cands {
		if allow(c) {
			out = append(out, c)
		}
	}
	return out
}

func clampMaxN(tailLen int, opts Options) int {
	maxN := tailLen
	if tailLen > opts.FineGrainLimit && maxN > opts.CoarseMaxN {
		maxN = opts.CoarseMaxN
	}
	return maxN
}

func partitionWithPrefix(cur []byte, minPrefix, n int) (chunks, complements [][]byte) {
	prefix := cur[:minPrefix]
	tail := cur[minPrefix:]
	base := len(tail) / n
	rem := len(tail) % n

	chunks = make([][]byte, 0, n)
	complements = make([][]byte, 0, n)
	offset := 0
	for i := 0; i < n; i++ {
		sz := base
		if i < rem {
			sz++
		}
		start := offset
		end := offset + sz
		offset = end

		ch := make([]byte, minPrefix+sz)
		copy(ch, prefix)
		copy(ch[minPrefix:], tail[start:end])
		chunks = append(chunks, ch)

		cp := make([]byte, minPrefix+len(tail)-sz)
		copy(cp, prefix)
		copy(cp[minPrefix:], tail[:start])
		copy(cp[minPrefix+start:], tail[end:])
		complements = append(complements, cp)
	}
	return chunks, complements
}
