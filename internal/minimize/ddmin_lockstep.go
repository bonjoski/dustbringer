package minimize

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

type outcomeGroupKey struct {
	targetKey    string
	failureClass string
	ruleID       string
	payloadClass string
}

type outcomeBucketKey struct {
	targetKey   string
	disableRace bool
	soloIdx     int
}

// MinimizeOutcomes groups breaking outcomes by (Target, FailureClass, RuleID, PayloadClass),
// delta-debug minimizes the shortest representative in each group in lockstep per target
// via the sandbox Prober, and deduplicates identical minimized counterexamples.
func MinimizeOutcomes(ctx context.Context, outcomes []ProbeOutcome, prober Prober, opts Options) ([]oracle.Counterexample, error) {
	if prober == nil {
		return nil, fmt.Errorf("minimize: prober must not be nil")
	}
	opts = opts.withDefaults()

	order, bestByGroup := groupBestOutcomes(outcomes)
	if len(order) == 0 {
		return nil, nil
	}

	bucketOrder, buckets := bucketOutcomeReps(order, bestByGroup)
	result := make([]oracle.Counterexample, 0, len(order))
	dedupSeen := make(map[string]struct{}, len(order))

	for _, bk := range bucketOrder {
		reps := buckets[bk]
		if ctx.Err() != nil {
			appendRawCounterexamples(&result, dedupSeen, reps)
			continue
		}

		cxs, err := minimizeTargetBucketLockstep(ctx, reps, bk.disableRace, prober, opts)
		if err != nil {
			if ctx.Err() != nil {
				appendRawCounterexamples(&result, dedupSeen, reps)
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

func groupBestOutcomes(outcomes []ProbeOutcome) ([]outcomeGroupKey, map[outcomeGroupKey]ProbeOutcome) {
	order := make([]outcomeGroupKey, 0)
	bestByGroup := make(map[outcomeGroupKey]ProbeOutcome)

	for _, out := range outcomes {
		if !out.Verdict.Broken {
			continue
		}
		k := outcomeGroupKey{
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
	return order, bestByGroup
}

// bucketOutcomeReps isolates timeout-prone FailureReDoS / FailureHang items into
// single-item buckets so one timeout cannot starve sibling counterexamples.
func bucketOutcomeReps(order []outcomeGroupKey, bestByGroup map[outcomeGroupKey]ProbeOutcome) ([]outcomeBucketKey, map[outcomeBucketKey][]ProbeOutcome) {
	var bucketOrder []outcomeBucketKey
	buckets := make(map[outcomeBucketKey][]ProbeOutcome)
	for idx, gk := range order {
		rep := bestByGroup[gk]
		disableRace := rep.Verdict.FailureClass != oracle.FailureReDoS && rep.Verdict.FailureClass != oracle.FailureHang
		solo := 0
		if !disableRace {
			solo = idx + 1
		}
		bk := outcomeBucketKey{targetKey: gk.targetKey, disableRace: disableRace, soloIdx: solo}
		if _, exists := buckets[bk]; !exists {
			bucketOrder = append(bucketOrder, bk)
		}
		buckets[bk] = append(buckets[bk], rep)
	}
	return bucketOrder, buckets
}

func appendRawCounterexamples(dst *[]oracle.Counterexample, seen map[string]struct{}, reps []ProbeOutcome) {
	for _, rep := range reps {
		addUniqueCounterexample(dst, seen, rep.Verdict.ToCounterexample(rep.Observation, 0))
	}
}

type lockstepItem struct {
	rep         ProbeOutcome
	isHTTP      bool
	spec        mutate.HTTPRequestSpec
	httpPhase   int // 0=headers, 1=body, 2=target
	cur         []byte
	minPrefix   int
	n           int
	steps       int
	probes      int
	triedFast   bool
	done        bool
	seen        map[string]struct{}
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
				it.minPrefix = 0
				if strings.HasPrefix(it.spec.Target, "/") {
					it.minPrefix = 1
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
	if !it.isHTTP || it.httpPhase == 2 {
		return oracle.IsAdversarialCandidate(it.rep.Target, it.rep.Verdict.FailureClass, it.rep.Mutation.Class, it.rep.Verdict.RuleID, cand)
	}
	return true
}

func (it *lockstepItem) allowByteCandidate(cand []byte) bool {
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

func (it *lockstepItem) nextCandidates(opts Options) (muts []mutate.Mutation, wasChunkFlags []bool, specs []mutate.HTTPRequestSpec, rawCands [][]byte) {
	if it.done || it.steps >= opts.MaxSteps || it.probes >= opts.MaxProbes {
		it.done = true
		return nil, nil, nil, nil
	}
	if it.isHTTP && it.httpPhase == 0 {
		return it.nextHTTPHeaderCandidates(opts)
	}

	for !it.done {
		tailLen := len(it.cur) - it.minPrefix
		if tailLen <= 0 || (tailLen == 1 && it.triedFast) {
			if it.advanceOrFinish() {
				return it.nextCandidates(opts)
			}
			return nil, nil, nil, nil
		}

		maxN := clampMaxN(tailLen, opts)
		if it.n > maxN {
			it.n = maxN
		}
		cands, cFlags := it.collectByteCandidates(tailLen)
		if len(cands) == 0 {
			if it.n >= maxN || tailLen <= 1 {
				if it.advanceOrFinish() {
					return it.nextCandidates(opts)
				}
				return nil, nil, nil, nil
			}
			it.n = min(it.n*2, maxN)
			continue
		}
		return it.buildByteMutations(cands, cFlags, opts)
	}
	return nil, nil, nil, nil
}

func (it *lockstepItem) advanceOrFinish() bool {
	if it.isHTTP {
		it.httpPhase++
		it.initNextHTTPPhase()
		return true
	}
	it.done = true
	return false
}

func (it *lockstepItem) nextHTTPHeaderCandidates(opts Options) (muts []mutate.Mutation, wasChunkFlags []bool, specs []mutate.HTTPRequestSpec, rawCands [][]byte) {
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

func (it *lockstepItem) collectByteCandidates(tailLen int) ([][]byte, []bool) {
	var cands [][]byte
	var cFlags []bool
	if !it.triedFast {
		it.triedFast = true
		prefixOnly := slices.Clone(it.cur[:it.minPrefix])
		if it.allowByteCandidate(prefixOnly) {
			cands = append(cands, prefixOnly)
			cFlags = append(cFlags, true)
		}
	}
	if tailLen > 1 {
		chunks, complements := partitionWithPrefix(it.cur, it.minPrefix, it.n)
		for _, ch := range chunks {
			if it.allowByteCandidate(ch) {
				cands = append(cands, ch)
				cFlags = append(cFlags, true)
			}
		}
		if it.n > 2 {
			for _, cp := range complements {
				if it.allowByteCandidate(cp) {
					cands = append(cands, cp)
					cFlags = append(cFlags, false)
				}
			}
		}
	}
	return cands, cFlags
}

func (it *lockstepItem) buildByteMutations(cands [][]byte, cFlags []bool, opts Options) (muts []mutate.Mutation, wasChunkFlags []bool, specs []mutate.HTTPRequestSpec, rawCands [][]byte) {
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
	maxN := clampMaxN(tailLen, opts)
	if it.n >= maxN || tailLen <= 1 {
		if it.isHTTP {
			it.httpPhase++
			it.initNextHTTPPhase()
			return
		}
		it.done = true
		return
	}
	it.n = min(it.n*2, maxN)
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
