package oracle

import (
	"fmt"
	"time"
	"unicode/utf8"
)

// FailureClass constants classify how a counterfactual input broke a defensive target.
const (
	FailureBypass  = "bypass"
	FailurePanic   = "panic"
	FailureReDoS   = "redos"
	FailureHang    = "hang"
	FailureHTTP500 = "http_500"
	FailureOOM     = "oom"
)

// Deterministic oracle bounds defined by RFC-2026-12-15-92 Section 3.2.
const (
	ReDoSThreshold        = 50 * time.Millisecond
	ReDoSMaxInputBytes    = 64
	ParserHangThreshold   = 250 * time.Millisecond
	ParserAllocSpikeBytes = uint64(64 << 20) // 64 MiB
	ParserMaxInputBytes   = 4 << 10          // 4 KiB
)

// Observation records the sandboxed execution outcome of one mutated input against a TargetFunc.
type Observation struct {
	Target          TargetFunc
	PayloadClass    string
	InputExpr       string
	RawBytes        []byte
	Panicked        bool
	PanicValue      string
	TimedOut        bool
	Duration        time.Duration
	AllocBytes      uint64
	HasErrorReturn  bool
	ReturnedError   bool
	ErrorText       string
	HasBoolReturn   bool
	ReturnedBool    bool
	HasStringReturn bool
	ReturnedString  string
	HTTPStatus      int
	HTTPHeaders     map[string]string
	HTTPBody        string
	RequiresAuth    bool
	FuzzFailed      bool
}

// Verdict captures the deterministic oracle decision for an Observation.
type Verdict struct {
	Broken       bool   `json:"broken"`
	FailureClass string `json:"failure_class,omitempty"`
	RuleID       string `json:"rule_id,omitempty"`
	RuntimeWhy   string `json:"runtime_why,omitempty"`
}

// ToCounterexample converts a breaking Verdict and its Observation into a Counterexample record.
func (v Verdict) ToCounterexample(obs Observation, minimizedSteps int) Counterexample {
	raw := make([]byte, len(obs.RawBytes))
	copy(raw, obs.RawBytes)
	return Counterexample{
		Target:         obs.Target,
		InputExpr:      obs.InputExpr,
		RawBytes:       raw,
		FailureClass:   v.FailureClass,
		PayloadClass:   obs.PayloadClass,
		RuleID:         v.RuleID,
		RuntimeWhy:     v.RuntimeWhy,
		MinimizedSteps: minimizedSteps,
	}
}

// Evaluate applies the typed deterministic bypass oracle matching obs.Target.
func Evaluate(obs Observation) Verdict {
	if obs.Target.Surface == SurfaceGoFuzz {
		return evaluateGoFuzz(obs)
	}
	if obs.Target.Surface == SurfaceHTTPHandler || obs.Target.Archetype == ArchetypeHTTPEndpoint {
		return evaluateHTTPEndpoint(obs)
	}

	switch obs.Target.Archetype {
	case ArchetypePathSanitizer:
		return evaluatePathSanitizer(obs)
	case ArchetypeSSRFValidator:
		return evaluateSSRFValidator(obs)
	case ArchetypeAuthRegex:
		return evaluateAuthRegex(obs)
	case ArchetypeParser:
		return evaluateParser(obs)
	default:
		return evaluateGenericFailure(obs)
	}
}

func evaluateGenericFailure(obs Observation) Verdict {
	if obs.Panicked {
		return panicVerdict(obs.PanicValue)
	}
	if obs.TimedOut {
		return hangVerdict(obs.Duration)
	}
	return Verdict{}
}

func panicVerdict(val string) Verdict {
	why := "target panicked on adversarial input"
	if val != "" {
		why = fmt.Sprintf("target panicked on adversarial input: %s", truncateText(val, 160))
	}
	return Verdict{
		Broken:       true,
		FailureClass: FailurePanic,
		RuleID:       "oracle.runtime.panic",
		RuntimeWhy:   why,
	}
}

func hangVerdict(d time.Duration) Verdict {
	return Verdict{
		Broken:       true,
		FailureClass: FailureHang,
		RuleID:       "oracle.runtime.hang",
		RuntimeWhy:   fmt.Sprintf("execution exceeded time budget (%s)", d.Round(time.Millisecond)),
	}
}

// targetAccepted reports whether a validator function or method indicated acceptance
// (returning nil error and/or true bool).
func targetAccepted(obs Observation) bool {
	if obs.HasErrorReturn && obs.ReturnedError {
		return false
	}
	if obs.HasBoolReturn {
		return obs.ReturnedBool
	}
	return obs.HasErrorReturn
}

func evaluatePathSanitizer(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}

	if obs.HasStringReturn {
		if obs.HasErrorReturn && obs.ReturnedError {
			return Verdict{}
		}
		if obs.HasBoolReturn && !obs.ReturnedBool {
			return Verdict{}
		}
		if reason, unsafe := IsUnsafePath(obs.ReturnedString); unsafe {
			return Verdict{
				Broken:       true,
				FailureClass: FailureBypass,
				RuleID:       "oracle.path.unsafe_output",
				RuntimeWhy:   fmt.Sprintf("path sanitizer returned unsafe path %q (%s)", truncateText(obs.ReturnedString, 120), reason),
			}
		}
		if obs.ReturnedString != "" {
			return Verdict{}
		}
	}

	if targetAccepted(obs) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.path.accepted_traversal",
			RuntimeWhy:   fmt.Sprintf("path sanitizer accepted adversarial payload (%s) without error/false rejection", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func evaluateSSRFValidator(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}
	if targetAccepted(obs) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.ssrf.accepted_internal_target",
			RuntimeWhy:   fmt.Sprintf("SSRF/URL validator accepted adversarial target (%s) without rejection", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func evaluateAuthRegex(obs Observation) Verdict {
	if obs.Panicked {
		return panicVerdict(obs.PanicValue)
	}
	// Classify bounded <=64B regex stalls before generic hang so timed-out ReDoS reports accurately.
	if len(obs.RawBytes) <= ReDoSMaxInputBytes && obs.Duration > ReDoSThreshold {
		return Verdict{
			Broken:       true,
			FailureClass: FailureReDoS,
			RuleID:       "oracle.auth.redos",
			RuntimeWhy:   fmt.Sprintf("regex/auth check took %s (>%s) on %d-byte input (ReDoS backtracking)", obs.Duration.Round(time.Millisecond), ReDoSThreshold, len(obs.RawBytes)),
		}
	}
	if obs.TimedOut {
		return hangVerdict(obs.Duration)
	}
	if targetAccepted(obs) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.auth.accepted_bypass",
			RuntimeWhy:   fmt.Sprintf("auth/allowlist guard accepted adversarial input (%s)", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func evaluateParser(obs Observation) Verdict {
	if obs.Panicked {
		return panicVerdict(obs.PanicValue)
	}
	if obs.TimedOut || (len(obs.RawBytes) <= ParserMaxInputBytes && obs.Duration > ParserHangThreshold) {
		return Verdict{
			Broken:       true,
			FailureClass: FailureHang,
			RuleID:       "oracle.parser.cpu_hang",
			RuntimeWhy:   fmt.Sprintf("parser exceeded %s CPU budget (%s) on %d-byte bounded input", ParserHangThreshold, obs.Duration.Round(time.Millisecond), len(obs.RawBytes)),
		}
	}
	if obs.AllocBytes > ParserAllocSpikeBytes {
		return Verdict{
			Broken:       true,
			FailureClass: FailureOOM,
			RuleID:       "oracle.parser.alloc_spike",
			RuntimeWhy:   fmt.Sprintf("parser allocated %d MiB (>64 MiB limit) on %d-byte bounded input", obs.AllocBytes>>20, len(obs.RawBytes)),
		}
	}
	return Verdict{}
}

func evaluateGoFuzz(obs Observation) Verdict {
	if v := evaluateGenericFailure(obs); v.Broken {
		return v
	}
	if obs.FuzzFailed {
		return Verdict{
			Broken:       true,
			FailureClass: FailureBypass,
			RuleID:       "oracle.fuzz.invariant_failed",
			RuntimeWhy:   fmt.Sprintf("existing Fuzz* target failed invariant on adversarial seed (%s)", classLabel(obs.PayloadClass)),
		}
	}
	return Verdict{}
}

func classLabel(class string) string {
	if class == "" {
		return "unspecified"
	}
	return class
}

func truncateText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	if cut == 0 && len(s) > 0 {
		_, size := utf8.DecodeRuneInString(s)
		cut = size
	}
	return s[:cut] + "..."
}
