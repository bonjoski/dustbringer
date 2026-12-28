package minimize

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bonjoski/dustbringer/pkg/mutate"
	"github.com/bonjoski/dustbringer/pkg/oracle"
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

// MinimizeBytes shrinks initial via Zeller-Hildebrandt delta debugging (ddmin),
// preserving any MinPrefix and PreFilter invariant. Either check or batchCheck must be non-nil.
func MinimizeBytes(ctx context.Context, initial []byte, opts Options, check CheckFunc, batchCheck BatchCheckFunc) (BytesResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if check == nil && batchCheck == nil {
		return BytesResult{}, fmt.Errorf("minimize: check or batchCheck must be provided")
	}
	opts = opts.withDefaults()

	cur := slices.Clone(initial)
	if len(cur) <= opts.MinPrefix {
		return BytesResult{Minimized: cur}, nil
	}

	seen := make(map[string]struct{}, 64)
	seen[string(cur)] = struct{}{}
	probes := 0
	steps := 0

	allowCandidate := func(cand []byte) bool {
		if len(cand) >= len(cur) || len(cand) < opts.MinPrefix {
			return false
		}
		if opts.PreFilter != nil && !opts.PreFilter(cand) {
			return false
		}
		k := string(cand)
		if _, dup := seen[k]; dup {
			return false
		}
		if len(seen) < defaultMaxSeenCache {
			seen[k] = struct{}{}
		}
		return true
	}

	evalCandidates := func(cands [][]byte) (winner []byte, found bool, err error) {
		if len(cands) == 0 {
			return nil, false, nil
		}
		remaining := opts.MaxProbes - probes
		if remaining <= 0 {
			return nil, false, nil
		}
		if len(cands) > remaining {
			cands = cands[:remaining]
		}
		if batchCheck != nil {
			probes += len(cands)
			okList, berr := batchCheck(ctx, cands)
			if berr != nil {
				return nil, false, berr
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
			probes++
			ok, cerr := check(ctx, cand)
			if cerr != nil {
				return nil, false, cerr
			}
			if ok {
				return slices.Clone(cand), true, nil
			}
		}
		return nil, false, nil
	}

	// Fast-path: check the minimal prefix (often empty []byte{}) first.
	prefixOnly := slices.Clone(cur[:opts.MinPrefix])
	if allowCandidate(prefixOnly) {
		winner, ok, err := evalCandidates([][]byte{prefixOnly})
		if err != nil {
			return BytesResult{Minimized: cur, Steps: steps, Probes: probes}, err
		}
		if ok {
			return BytesResult{Minimized: winner, Steps: steps + 1, Probes: probes}, nil
		}
	}

	n := 2
	for steps < opts.MaxSteps && probes < opts.MaxProbes && ctx.Err() == nil {
		tailLen := len(cur) - opts.MinPrefix
		if tailLen <= 1 {
			break
		}
		maxN := tailLen
		if tailLen > opts.FineGrainLimit && maxN > opts.CoarseMaxN {
			maxN = opts.CoarseMaxN
		}
		if n > maxN {
			n = maxN
		}

		chunks, complements := partitionWithPrefix(cur, opts.MinPrefix, n)

		var chunkCands [][]byte
		for _, ch := range chunks {
			if allowCandidate(ch) {
				chunkCands = append(chunkCands, ch)
			}
		}
		var compCands [][]byte
		if n > 2 {
			for _, cp := range complements {
				if allowCandidate(cp) {
					compCands = append(compCands, cp)
				}
			}
		}

		// When batchCheck is provided, evaluate chunks and complements together in one
		// sandbox round (chunks ordered first, then complements) to halve process launches.
		if batchCheck != nil {
			combined := make([][]byte, 0, len(chunkCands)+len(compCands))
			combined = append(combined, chunkCands...)
			combined = append(combined, compCands...)
			if winner, ok, err := evalCandidates(combined); err != nil {
				return BytesResult{Minimized: cur, Steps: steps, Probes: probes}, err
			} else if ok {
				wasChunk := len(winner) < len(cur)-(len(cur)-opts.MinPrefix)/n || n == 2
				cur = winner
				steps++
				if wasChunk {
					n = 2
				} else if n > 2 {
					n--
				}
				continue
			}
		} else {
			if winner, ok, err := evalCandidates(chunkCands); err != nil {
				return BytesResult{Minimized: cur, Steps: steps, Probes: probes}, err
			} else if ok {
				cur = winner
				steps++
				n = 2
				continue
			}
			if winner, ok, err := evalCandidates(compCands); err != nil {
				return BytesResult{Minimized: cur, Steps: steps, Probes: probes}, err
			} else if ok {
				cur = winner
				steps++
				if n > 2 {
					n--
				}
				continue
			}
		}

		if n >= maxN {
			break
		}
		nextN := n * 2
		if nextN > maxN {
			nextN = maxN
		}
		n = nextN
	}

	return BytesResult{
		Minimized: cur,
		Steps:     steps,
		Probes:    probes,
	}, nil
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

// MinimizeHTTP shrinks an HTTPRequestSpec across Headers, Body, and Target URI.
func MinimizeHTTP(
	ctx context.Context,
	initial mutate.HTTPRequestSpec,
	opts Options,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
) (HTTPResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if check == nil && batchCheck == nil {
		return HTTPResult{}, fmt.Errorf("minimize: HTTP check or batchCheck must be provided")
	}
	opts = opts.withDefaults()

	cur := cloneHTTPSpec(initial)
	totalSteps := 0
	totalProbes := 0

	evalSpecs := func(specs []mutate.HTTPRequestSpec) (int, error) {
		if len(specs) == 0 {
			return -1, nil
		}
		if batchCheck != nil {
			totalProbes += len(specs)
			okList, err := batchCheck(ctx, specs)
			if err != nil {
				return -1, err
			}
			for i, ok := range okList {
				if ok {
					return i, nil
				}
			}
			return -1, nil
		}
		for i, sp := range specs {
			if ctx.Err() != nil {
				return -1, ctx.Err()
			}
			totalProbes++
			ok, err := check(ctx, sp)
			if err != nil {
				return -1, err
			}
			if ok {
				return i, nil
			}
		}
		return -1, nil
	}

	// Phase 1: Drop redundant HTTP headers (fast all-removed check first, then greedy drop).
	if len(cur.Headers) > 0 && totalProbes < opts.MaxProbes && ctx.Err() == nil {
		noHeaders := cloneHTTPSpec(cur)
		noHeaders.Headers = nil
		if idx, err := evalSpecs([]mutate.HTTPRequestSpec{noHeaders}); err != nil {
			return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
		} else if idx == 0 {
			cur = noHeaders
			totalSteps++
		} else if len(cur.Headers) > 1 {
			keys := sortedKeys(cur.Headers)
			for _, k := range keys {
				if totalSteps >= opts.MaxSteps || totalProbes >= opts.MaxProbes || ctx.Err() != nil {
					break
				}
				without := cloneHTTPSpec(cur)
				delete(without.Headers, k)
				if len(without.Headers) == 0 {
					without.Headers = nil
				}
				if idx, err := evalSpecs([]mutate.HTTPRequestSpec{without}); err != nil {
					return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
				} else if idx == 0 {
					cur = without
					totalSteps++
				}
			}
		}
	}

	// Phase 2: Minimize HTTP request body if present.
	if len(cur.Body) > 0 && totalSteps < opts.MaxSteps && totalProbes < opts.MaxProbes && ctx.Err() == nil {
		bodyOpts := opts
		bodyOpts.MaxSteps = opts.MaxSteps - totalSteps
		bodyOpts.MaxProbes = opts.MaxProbes - totalProbes
		bodyOpts.MinPrefix = 0
		bodyOpts.PreFilter = nil

		var bodyCheck CheckFunc
		var bodyBatch BatchCheckFunc
		if check != nil {
			bodyCheck = func(c context.Context, cand []byte) (bool, error) {
				sp := cloneHTTPSpec(cur)
				sp.Body = slices.Clone(cand)
				return check(c, sp)
			}
		}
		if batchCheck != nil {
			bodyBatch = func(c context.Context, cands [][]byte) ([]bool, error) {
				specs := make([]mutate.HTTPRequestSpec, len(cands))
				for i, cand := range cands {
					sp := cloneHTTPSpec(cur)
					sp.Body = slices.Clone(cand)
					specs[i] = sp
				}
				return batchCheck(c, specs)
			}
		}

		res, err := MinimizeBytes(ctx, cur.Body, bodyOpts, bodyCheck, bodyBatch)
		totalSteps += res.Steps
		totalProbes += res.Probes
		cur.Body = res.Minimized
		if err != nil {
			return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
		}
	}

	// Phase 3: Minimize HTTP Target URI while preserving leading '/'.
	if len(cur.Target) > 1 && totalSteps < opts.MaxSteps && totalProbes < opts.MaxProbes && ctx.Err() == nil {
		targetOpts := opts
		targetOpts.MaxSteps = opts.MaxSteps - totalSteps
		targetOpts.MaxProbes = opts.MaxProbes - totalProbes
		if strings.HasPrefix(cur.Target, "/") {
			targetOpts.MinPrefix = 1
		} else {
			targetOpts.MinPrefix = 0
		}

		var targetCheck CheckFunc
		var targetBatch BatchCheckFunc
		if check != nil {
			targetCheck = func(c context.Context, cand []byte) (bool, error) {
				sp := cloneHTTPSpec(cur)
				sp.Target = string(cand)
				return check(c, sp)
			}
		}
		if batchCheck != nil {
			targetBatch = func(c context.Context, cands [][]byte) ([]bool, error) {
				specs := make([]mutate.HTTPRequestSpec, len(cands))
				for i, cand := range cands {
					sp := cloneHTTPSpec(cur)
					sp.Target = string(cand)
					specs[i] = sp
				}
				return batchCheck(c, specs)
			}
		}

		res, err := MinimizeBytes(ctx, []byte(cur.Target), targetOpts, targetCheck, targetBatch)
		totalSteps += res.Steps
		totalProbes += res.Probes
		cur.Target = string(res.Minimized)
		if err != nil {
			return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
		}
	}

	return HTTPResult{
		Spec:   cur,
		Steps:  totalSteps,
		Probes: totalProbes,
	}, nil
}

// MinimizeOutcomes groups breaking outcomes by (Target, FailureClass, RuleID, PayloadClass),
// delta-debug minimizes the shortest representative in each group in lockstep per target
// via the sandbox Prober, and deduplicates identical minimized counterexamples.
func MinimizeOutcomes(ctx context.Context, outcomes []ProbeOutcome, prober Prober, opts Options) ([]oracle.Counterexample, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if prober == nil {
		return nil, fmt.Errorf("minimize: prober must not be nil")
	}
	opts = opts.withDefaults()

	type groupKey struct {
		targetKey    string
		failureClass string
		ruleID       string
		payloadClass string
	}

	order := make([]groupKey, 0)
	bestByGroup := make(map[groupKey]ProbeOutcome)

	for _, out := range outcomes {
		if !out.Verdict.Broken {
			continue
		}
		k := groupKey{
			targetKey:    targetKey(out.Target),
			failureClass: out.Verdict.FailureClass,
			ruleID:       out.Verdict.RuleID,
			payloadClass: out.Mutation.Class,
		}
		cur, exists := bestByGroup[k]
		if !exists {
			order = append(order, k)
			bestByGroup[k] = out
			continue
		}
		if len(out.Mutation.RawBytes) < len(cur.Mutation.RawBytes) {
			bestByGroup[k] = out
		}
	}

	if len(order) == 0 {
		return nil, nil
	}

	// Bucket representatives by (targetKey, disableRace); isolate timeout-prone
	// FailureReDoS / FailureHang items into single-item buckets so one timeout
	// cannot starve sibling counterexamples.
	type bucketKey struct {
		targetKey   string
		disableRace bool
		soloIdx     int
	}
	var bucketOrder []bucketKey
	buckets := make(map[bucketKey][]ProbeOutcome)
	for idx, gk := range order {
		rep := bestByGroup[gk]
		disableRace := rep.Verdict.FailureClass != oracle.FailureReDoS && rep.Verdict.FailureClass != oracle.FailureHang
		solo := 0
		if !disableRace {
			solo = idx + 1
		}
		bk := bucketKey{targetKey: gk.targetKey, disableRace: disableRace, soloIdx: solo}
		if _, exists := buckets[bk]; !exists {
			bucketOrder = append(bucketOrder, bk)
		}
		buckets[bk] = append(buckets[bk], rep)
	}

	result := make([]oracle.Counterexample, 0, len(order))
	dedupSeen := make(map[string]struct{}, len(order))

	for _, bk := range bucketOrder {
		reps := buckets[bk]
		if ctx.Err() != nil {
			for _, rep := range reps {
				cx := rep.Verdict.ToCounterexample(rep.Observation, 0)
				addUniqueCounterexample(&result, dedupSeen, cx)
			}
			continue
		}

		cxs, err := minimizeTargetBucketLockstep(ctx, reps, bk.disableRace, prober, opts)
		if err != nil {
			if ctx.Err() != nil {
				for _, rep := range reps {
					cx := rep.Verdict.ToCounterexample(rep.Observation, 0)
					addUniqueCounterexample(&result, dedupSeen, cx)
				}
				continue
			}
			return nil, err
		}
		for _, cx := range cxs {
			addUniqueCounterexample(&result, dedupSeen, cx)
		}
	}

	return result, nil
}

type lockstepItem struct {
	rep        ProbeOutcome
	isHTTP     bool
	spec       mutate.HTTPRequestSpec
	httpPhase  int // 0=headers, 1=body, 2=target
	cur        []byte
	minPrefix  int
	n          int
	steps      int
	probes     int
	triedFast  bool
	done       bool
	seen       map[string]struct{}
	bestVerdict oracle.Verdict
	bestObs     oracle.Observation
}

func newLockstepItem(rep ProbeOutcome) *lockstepItem {
	it := &lockstepItem{
		rep:         rep,
		bestVerdict: rep.Verdict,
		bestObs:     rep.Observation,
		seen:        make(map[string]struct{}, 32),
		n:           2,
	}
	if rep.Target.Surface == oracle.SurfaceHTTPHandler || rep.Mutation.HTTP != nil {
		it.isHTTP = true
		sp := mutate.HTTPRequestSpec{Method: "GET", Target: string(rep.Mutation.RawBytes)}
		if rep.Mutation.HTTP != nil {
			sp = cloneHTTPSpec(*rep.Mutation.HTTP)
		}
		it.spec = sp
		it.initNextHTTPPhase()
		return it
	}
	it.cur = slices.Clone(rep.Mutation.RawBytes)
	it.seen[string(it.cur)] = struct{}{}
	if len(it.cur) == 0 {
		it.done = true
	}
	return it
}

func (it *lockstepItem) initNextHTTPPhase() {
	for {
		switch it.httpPhase {
		case 0:
			if len(it.spec.Headers) > 0 {
				return
			}
			it.httpPhase = 1
		case 1:
			if len(it.spec.Body) > 0 {
				it.cur = slices.Clone(it.spec.Body)
				it.minPrefix = 0
				it.n = 2
				it.triedFast = false
				it.seen = map[string]struct{}{string(it.cur): {}}
				return
			}
			it.httpPhase = 2
		case 2:
			if len(it.spec.Target) > 1 {
				it.cur = []byte(it.spec.Target)
				if strings.HasPrefix(it.spec.Target, "/") {
					it.minPrefix = 1
				} else {
					it.minPrefix = 0
				}
				it.n = 2
				it.triedFast = false
				it.seen = map[string]struct{}{string(it.cur): {}}
				if len(it.cur) > it.minPrefix {
					return
				}
			}
			it.httpPhase = 3
		default:
			it.done = true
			return
		}
	}
}

func (it *lockstepItem) preFilter(cand []byte) bool {
	if !it.isHTTP {
		return oracle.IsAdversarialCandidate(it.rep.Target, it.rep.Verdict.FailureClass, it.rep.Mutation.Class, it.rep.Verdict.RuleID, cand)
	}
	if it.httpPhase == 2 {
		return oracle.IsAdversarialCandidate(it.rep.Target, it.rep.Verdict.FailureClass, it.rep.Mutation.Class, it.rep.Verdict.RuleID, cand)
	}
	return true
}

func (it *lockstepItem) nextCandidates(opts Options) (muts []mutate.Mutation, wasChunkFlags []bool, specs []mutate.HTTPRequestSpec, rawCands [][]byte) {
	if it.done || it.steps >= opts.MaxSteps || it.probes >= opts.MaxProbes {
		it.done = true
		return nil, nil, nil, nil
	}

	if it.isHTTP && it.httpPhase == 0 {
		var candSpecs []mutate.HTTPRequestSpec
		if !it.triedFast {
			it.triedFast = true
			noHdr := cloneHTTPSpec(it.spec)
			noHdr.Headers = nil
			if oracle.IsAdversarialHTTPHeaders(it.rep.Mutation.Class, it.rep.Verdict.RuleID, noHdr.Headers) {
				candSpecs = append(candSpecs, noHdr)
			}
			if len(it.spec.Headers) > 1 {
				for _, k := range sortedKeys(it.spec.Headers) {
					without := cloneHTTPSpec(it.spec)
					delete(without.Headers, k)
					if len(without.Headers) == 0 {
						without.Headers = nil
					}
					if oracle.IsAdversarialHTTPHeaders(it.rep.Mutation.Class, it.rep.Verdict.RuleID, without.Headers) {
						candSpecs = append(candSpecs, without)
					}
				}
			}
		}
		for i, sp := range candSpecs {
			if it.probes >= opts.MaxProbes {
				break
			}
			it.probes++
			raw := []byte(sp.Target)
			if len(sp.Body) > 0 {
				raw = slices.Clone(sp.Body)
			}
			muts = append(muts, mutate.Mutation{
				ID:        fmt.Sprintf("ddmin-hdr-%d", i),
				Archetype: it.rep.Target.Archetype,
				Class:     it.rep.Mutation.Class,
				RawBytes:  raw,
				InputExpr: mutate.FormatHTTPExpr(sp),
				HTTP:      &candSpecs[i],
			})
			wasChunkFlags = append(wasChunkFlags, true)
			specs = append(specs, sp)
			rawCands = append(rawCands, raw)
		}
		return muts, wasChunkFlags, specs, rawCands
	}

	for !it.done {
		tailLen := len(it.cur) - it.minPrefix
		if tailLen <= 0 || (tailLen == 1 && it.triedFast) {
			if it.isHTTP {
				it.httpPhase++
				it.initNextHTTPPhase()
				return it.nextCandidates(opts)
			}
			it.done = true
			return nil, nil, nil, nil
		}

		var cands [][]byte
		var cFlags []bool
		allow := func(cand []byte) bool {
			if len(cand) >= len(it.cur) || len(cand) < it.minPrefix {
				return false
			}
			if !it.preFilter(cand) {
				return false
			}
			k := string(cand)
			if _, dup := it.seen[k]; dup {
				return false
			}
			if len(it.seen) < defaultMaxSeenCache {
				it.seen[k] = struct{}{}
			}
			return true
		}

		if !it.triedFast {
			it.triedFast = true
			prefixOnly := slices.Clone(it.cur[:it.minPrefix])
			if allow(prefixOnly) {
				cands = append(cands, prefixOnly)
				cFlags = append(cFlags, true)
			}
		}

		maxN := tailLen
		if tailLen > opts.FineGrainLimit && maxN > opts.CoarseMaxN {
			maxN = opts.CoarseMaxN
		}
		if it.n > maxN {
			it.n = maxN
		}
		if tailLen > 1 {
			chunks, complements := partitionWithPrefix(it.cur, it.minPrefix, it.n)
			for _, ch := range chunks {
				if allow(ch) {
					cands = append(cands, ch)
					cFlags = append(cFlags, true)
				}
			}
			if it.n > 2 {
				for _, cp := range complements {
					if allow(cp) {
						cands = append(cands, cp)
						cFlags = append(cFlags, false)
					}
				}
			}
		}

		if len(cands) == 0 {
			if it.n >= maxN || tailLen <= 1 {
				if it.isHTTP {
					it.httpPhase++
					it.initNextHTTPPhase()
					return it.nextCandidates(opts)
				}
				it.done = true
				return nil, nil, nil, nil
			}
			nextN := it.n * 2
			if nextN > maxN {
				nextN = maxN
			}
			it.n = nextN
			continue
		}

		for i, cand := range cands {
			if it.probes >= opts.MaxProbes {
				break
			}
			it.probes++
			if it.isHTTP {
				sp := cloneHTTPSpec(it.spec)
				if it.httpPhase == 1 {
					sp.Body = slices.Clone(cand)
				} else {
					sp.Target = string(cand)
				}
				raw := []byte(sp.Target)
				if len(sp.Body) > 0 {
					raw = slices.Clone(sp.Body)
				}
				muts = append(muts, mutate.Mutation{
					ID:        fmt.Sprintf("ddmin-%d", i),
					Archetype: it.rep.Target.Archetype,
					Class:     it.rep.Mutation.Class,
					RawBytes:  raw,
					InputExpr: mutate.FormatHTTPExpr(sp),
					HTTP:      &sp,
				})
				specs = append(specs, sp)
			} else {
				raw := slices.Clone(cand)
				muts = append(muts, mutate.Mutation{
					ID:        fmt.Sprintf("ddmin-%d", i),
					Archetype: it.rep.Target.Archetype,
					Class:     it.rep.Mutation.Class,
					RawBytes:  raw,
					InputExpr: mutate.FormatBytesLiteral(raw),
				})
			}
			wasChunkFlags = append(wasChunkFlags, cFlags[i])
			rawCands = append(rawCands, cand)
		}
		return muts, wasChunkFlags, specs, rawCands
	}
	return nil, nil, nil, nil
}

func (it *lockstepItem) applyResult(won bool, winChunk bool, winSpec mutate.HTTPRequestSpec, winRaw []byte, winOut ProbeOutcome, opts Options) {
	if won {
		it.steps++
		it.bestVerdict = winOut.Verdict
		it.bestObs = winOut.Observation
		if it.isHTTP {
			if it.httpPhase == 0 {
				it.spec = cloneHTTPSpec(winSpec)
				it.httpPhase = 1
				it.initNextHTTPPhase()
				return
			}
			if it.httpPhase == 1 {
				it.spec.Body = slices.Clone(winRaw)
			} else {
				it.spec.Target = string(winRaw)
			}
			it.cur = slices.Clone(winRaw)
			if len(it.cur) <= it.minPrefix {
				it.httpPhase++
				it.initNextHTTPPhase()
				return
			}
			if winChunk {
				it.n = 2
			} else if it.n > 2 {
				it.n--
			}
			return
		}
		it.cur = slices.Clone(winRaw)
		if len(it.cur) <= it.minPrefix {
			it.done = true
			return
		}
		if winChunk {
			it.n = 2
		} else if it.n > 2 {
			it.n--
		}
		return
	}

	if it.isHTTP && it.httpPhase == 0 {
		it.httpPhase = 1
		it.initNextHTTPPhase()
		return
	}
	tailLen := len(it.cur) - it.minPrefix
	maxN := tailLen
	if tailLen > opts.FineGrainLimit && maxN > opts.CoarseMaxN {
		maxN = opts.CoarseMaxN
	}
	if it.n >= maxN || tailLen <= 1 {
		if it.isHTTP {
			it.httpPhase++
			it.initNextHTTPPhase()
			return
		}
		it.done = true
		return
	}
	nextN := it.n * 2
	if nextN > maxN {
		nextN = maxN
	}
	it.n = nextN
}

func (it *lockstepItem) toCounterexample() oracle.Counterexample {
	obs := it.bestObs
	obs.PayloadClass = it.rep.Mutation.Class
	if it.isHTTP {
		raw := []byte(it.spec.Target)
		if len(it.spec.Body) > 0 {
			raw = slices.Clone(it.spec.Body)
		}
		obs.RawBytes = raw
		obs.InputExpr = mutate.FormatHTTPExpr(it.spec)
	} else {
		obs.RawBytes = slices.Clone(it.cur)
		obs.InputExpr = mutate.FormatBytesLiteral(it.cur)
	}
	return it.bestVerdict.ToCounterexample(obs, it.steps)
}

func minimizeTargetBucketLockstep(
	ctx context.Context,
	reps []ProbeOutcome,
	disableRace bool,
	prober Prober,
	opts Options,
) ([]oracle.Counterexample, error) {
	items := make([]*lockstepItem, len(reps))
	for i, r := range reps {
		items[i] = newLockstepItem(r)
	}
	target := reps[0].Target

	type dispatchMeta struct {
		itemIdx  int
		wasChunk bool
		spec     mutate.HTTPRequestSpec
		rawCand  []byte
	}

	for ctx.Err() == nil {
		var batch []mutate.Mutation
		var metas []dispatchMeta
		itemSlices := make([][2]int, len(items))

		for i, it := range items {
			if it.done {
				continue
			}
			muts, flags, specs, raws := it.nextCandidates(opts)
			start := len(batch)
			for j, m := range muts {
				m.ID = fmt.Sprintf("ddmin-%d-%d", i, j)
				batch = append(batch, m)
				var sp mutate.HTTPRequestSpec
				if j < len(specs) {
					sp = specs[j]
				}
				metas = append(metas, dispatchMeta{
					itemIdx:  i,
					wasChunk: flags[j],
					spec:     sp,
					rawCand:  raws[j],
				})
			}
			itemSlices[i] = [2]int{start, len(batch)}
		}

		if len(batch) == 0 {
			break
		}

		outs, err := prober.Probe(ctx, target, batch, disableRace)
		if err != nil {
			return nil, err
		}

		for i, it := range items {
			if it.done {
				continue
			}
			span := itemSlices[i]
			if span[0] == span[1] {
				continue
			}
			origClass := it.rep.Verdict.FailureClass
			won := false
			var winMeta dispatchMeta
			var winOut ProbeOutcome
			for idx := span[0]; idx < span[1] && idx < len(outs); idx++ {
				o := outs[idx]
				if o.Verdict.Broken && o.Verdict.FailureClass == origClass {
					won = true
					winMeta = metas[idx]
					winOut = o
					break
				}
			}
			if !won && span[1] > len(outs) {
				if span[0] < len(outs) {
					it.done = true
				}
				continue
			}
			it.applyResult(won, winMeta.wasChunk, winMeta.spec, winMeta.rawCand, winOut, opts)
		}
	}

	out := make([]oracle.Counterexample, len(items))
	for i, it := range items {
		out[i] = it.toCounterexample()
	}
	return out, nil
}

func addUniqueCounterexample(dst *[]oracle.Counterexample, seen map[string]struct{}, cx oracle.Counterexample) bool {
	key := fmt.Sprintf("%s|%s|%s|%s", targetKey(cx.Target), cx.FailureClass, cx.RuleID, cx.InputExpr)
	if _, ok := seen[key]; ok {
		return false
	}
	seen[key] = struct{}{}
	*dst = append(*dst, cx)
	return true
}

func targetKey(t oracle.TargetFunc) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s", t.PackageDir, t.File, t.FuncName, t.ReceiverType, t.Surface)
}

func cloneHTTPSpec(s mutate.HTTPRequestSpec) mutate.HTTPRequestSpec {
	cp := s
	if s.Body != nil {
		cp.Body = slices.Clone(s.Body)
	}
	if s.Headers != nil {
		cp.Headers = maps.Clone(s.Headers)
	}
	return cp
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
