package minimize

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bonjoski/dustbringer/internal/mutate"
)

// MinimizeHTTP shrinks an HTTPRequestSpec across Headers, Body, and Target URI.
func MinimizeHTTP(
	ctx context.Context,
	initial mutate.HTTPRequestSpec,
	opts Options,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
) (HTTPResult, error) {
	if check == nil && batchCheck == nil {
		return HTTPResult{}, fmt.Errorf("minimize: HTTP check or batchCheck must be provided")
	}
	opts = opts.withDefaults()

	cur := cloneHTTPSpec(initial)
	totalSteps := 0
	totalProbes := 0

	if err := minimizeHTTPHeaders(ctx, &cur, &totalSteps, &totalProbes, opts, check, batchCheck); err != nil {
		return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
	}
	if err := minimizeHTTPBody(ctx, &cur, &totalSteps, &totalProbes, opts, check, batchCheck); err != nil {
		return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
	}
	if err := minimizeHTTPTarget(ctx, &cur, &totalSteps, &totalProbes, opts, check, batchCheck); err != nil {
		return HTTPResult{Spec: cur, Steps: totalSteps, Probes: totalProbes}, err
	}

	return HTTPResult{
		Spec:   cur,
		Steps:  totalSteps,
		Probes: totalProbes,
	}, nil
}

func evalHTTPSpecs(
	ctx context.Context,
	specs []mutate.HTTPRequestSpec,
	totalProbes *int,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
) (int, error) {
	if len(specs) == 0 {
		return -1, nil
	}
	if batchCheck != nil {
		*totalProbes += len(specs)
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
		*totalProbes++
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

func minimizeHTTPHeaders(
	ctx context.Context,
	cur *mutate.HTTPRequestSpec,
	totalSteps, totalProbes *int,
	opts Options,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
) error {
	if len(cur.Headers) == 0 || *totalProbes >= opts.MaxProbes || ctx.Err() != nil {
		return nil
	}
	noHeaders := cloneHTTPSpec(*cur)
	noHeaders.Headers = nil
	if idx, err := evalHTTPSpecs(ctx, []mutate.HTTPRequestSpec{noHeaders}, totalProbes, check, batchCheck); err != nil {
		return err
	} else if idx == 0 {
		*cur = noHeaders
		*totalSteps++
		return nil
	}
	if len(cur.Headers) <= 1 {
		return nil
	}
	for _, k := range sortedKeys(cur.Headers) {
		if *totalSteps >= opts.MaxSteps || *totalProbes >= opts.MaxProbes || ctx.Err() != nil {
			break
		}
		without := cloneHTTPSpec(*cur)
		delete(without.Headers, k)
		if len(without.Headers) == 0 {
			without.Headers = nil
		}
		if idx, err := evalHTTPSpecs(ctx, []mutate.HTTPRequestSpec{without}, totalProbes, check, batchCheck); err != nil {
			return err
		} else if idx == 0 {
			*cur = without
			*totalSteps++
		}
	}
	return nil
}

func minimizeHTTPBody(
	ctx context.Context,
	cur *mutate.HTTPRequestSpec,
	totalSteps, totalProbes *int,
	opts Options,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
) error {
	if len(cur.Body) == 0 || *totalSteps >= opts.MaxSteps || *totalProbes >= opts.MaxProbes || ctx.Err() != nil {
		return nil
	}
	bodyOpts := opts
	bodyOpts.MaxSteps = opts.MaxSteps - *totalSteps
	bodyOpts.MaxProbes = opts.MaxProbes - *totalProbes
	bodyOpts.MinPrefix = 0
	bodyOpts.PreFilter = nil

	bodyCheck, bodyBatch := makeHTTPFieldCheckers(*cur, check, batchCheck, func(sp *mutate.HTTPRequestSpec, cand []byte) {
		sp.Body = slices.Clone(cand)
	})
	res, err := MinimizeBytes(ctx, cur.Body, bodyOpts, bodyCheck, bodyBatch)
	*totalSteps += res.Steps
	*totalProbes += res.Probes
	cur.Body = res.Minimized
	return err
}

func minimizeHTTPTarget(
	ctx context.Context,
	cur *mutate.HTTPRequestSpec,
	totalSteps, totalProbes *int,
	opts Options,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
) error {
	if len(cur.Target) <= 1 || *totalSteps >= opts.MaxSteps || *totalProbes >= opts.MaxProbes || ctx.Err() != nil {
		return nil
	}
	targetOpts := opts
	targetOpts.MaxSteps = opts.MaxSteps - *totalSteps
	targetOpts.MaxProbes = opts.MaxProbes - *totalProbes
	targetOpts.MinPrefix = 0
	if strings.HasPrefix(cur.Target, "/") {
		targetOpts.MinPrefix = 1
	}

	targetCheck, targetBatch := makeHTTPFieldCheckers(*cur, check, batchCheck, func(sp *mutate.HTTPRequestSpec, cand []byte) {
		sp.Target = string(cand)
	})
	res, err := MinimizeBytes(ctx, []byte(cur.Target), targetOpts, targetCheck, targetBatch)
	*totalSteps += res.Steps
	*totalProbes += res.Probes
	cur.Target = string(res.Minimized)
	return err
}

func makeHTTPFieldCheckers(
	base mutate.HTTPRequestSpec,
	check HTTPCheckFunc,
	batchCheck HTTPBatchCheckFunc,
	apply func(*mutate.HTTPRequestSpec, []byte),
) (CheckFunc, BatchCheckFunc) {
	var single CheckFunc
	if check != nil {
		single = func(c context.Context, cand []byte) (bool, error) {
			sp := cloneHTTPSpec(base)
			apply(&sp, cand)
			return check(c, sp)
		}
	}
	var batch BatchCheckFunc
	if batchCheck != nil {
		batch = func(c context.Context, cands [][]byte) ([]bool, error) {
			specs := make([]mutate.HTTPRequestSpec, len(cands))
			for i, cand := range cands {
				sp := cloneHTTPSpec(base)
				apply(&sp, cand)
				specs[i] = sp
			}
			return batchCheck(c, specs)
		}
	}
	return single, batch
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
