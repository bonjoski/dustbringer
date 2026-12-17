package oracle

import (
	"fmt"
	"slices"
)

// SchemaVersion is the canonical JSON schema identifier for Dustbringer receipts.
const SchemaVersion = "dustbringer-proof-v1"

// SurfaceKind identifies the execution surface of a discovered target.
type SurfaceKind string

const (
	SurfaceFunction    SurfaceKind = "function"
	SurfaceMethod      SurfaceKind = "method"
	SurfaceHTTPHandler SurfaceKind = "http_handler"
	SurfaceGoFuzz      SurfaceKind = "go_fuzz"
)

// Archetype classifies the defensive role of a discovered target.
type Archetype string

const (
	ArchetypePathSanitizer Archetype = "path_sanitizer"
	ArchetypeSSRFValidator Archetype = "ssrf_validator"
	ArchetypeAuthRegex     Archetype = "auth_regex"
	ArchetypeParser        Archetype = "parser"
	ArchetypeHTTPEndpoint  Archetype = "http_endpoint"
)

// TargetFunc describes a single targetable Go function, method, handler, or Fuzz* entrypoint.
type TargetFunc struct {
	PackageDir   string      `json:"package_dir"`
	PackageName  string      `json:"package_name"`
	File         string      `json:"file"`
	FuncName     string      `json:"func_name"`
	ReceiverType string      `json:"receiver_type,omitempty"`
	Surface      SurfaceKind `json:"surface"`
	Archetype    Archetype   `json:"archetype"`
	Exported     bool        `json:"exported"`
	Signature    string      `json:"signature"`
	StartLine    int         `json:"start_line,omitempty"`
	EndLine      int         `json:"end_line,omitempty"`
}

// CoppermindRecord summarizes a sanitized dead-end or guardrail memory emitted to coppermind.
type CoppermindRecord struct {
	Category string `json:"category"`
	Scope    string `json:"scope,omitempty"`
	MemoryID string `json:"memory_id,omitempty"`
	Target   string `json:"target"`
	RuleID   string `json:"rule_id,omitempty"`
	Summary  string `json:"summary"`
}

// ProofReceipt is the canonical Proof-of-Defense JSON receipt emitted by dustbringer check.
type ProofReceipt struct {
	SchemaVersion      string             `json:"schema_version"`
	DiffBase           string             `json:"diff_base"`
	TargetsTested      int                `json:"targets_tested"`
	PayloadsRun        int                `json:"payloads_run"`
	PayloadClasses     []string           `json:"payload_classes"`
	BypassesFound      int                `json:"bypasses_found"`
	DurationMS         int64              `json:"duration_ms"`
	SandboxTier        string             `json:"sandbox_tier"`
	LLMProvider        string             `json:"llm_provider,omitempty"`
	LLMMutationsAdded  int                `json:"llm_mutations_added,omitempty"`
	EmittedTests       []string           `json:"emitted_tests,omitempty"`
	SkippedEmits       []string           `json:"skipped_emits,omitempty"`
	CoppermindMemories []CoppermindRecord `json:"coppermind_memories,omitempty"`
	Targets            []TargetFunc       `json:"targets,omitempty"`
	Counterexamples    []Counterexample   `json:"counterexamples,omitempty"`
}

// TargetKey returns the canonical stable key matching SortTargets deduplication fields.
func TargetKey(t TargetFunc) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s", t.PackageDir, t.File, t.FuncName, t.ReceiverType, t.Surface)
}

// Counterexample captures a minimized bypass or crash discovered during counterfactual fuzzing.
type Counterexample struct {
	Target         TargetFunc `json:"target"`
	InputExpr      string     `json:"input_expr"`
	RawBytes       []byte     `json:"raw_bytes"`
	FailureClass   string     `json:"failure_class"`
	PayloadClass   string     `json:"payload_class,omitempty"`
	RuleID         string     `json:"rule_id,omitempty"`
	RuntimeWhy     string     `json:"runtime_why"`
	MinimizedSteps int        `json:"minimized_steps"`
}

// SortTargets deterministically sorts and deduplicates targets by
// (PackageDir, File, FuncName, ReceiverType, Surface).
func SortTargets(targets []TargetFunc) []TargetFunc {
	if len(targets) == 0 {
		return []TargetFunc{}
	}
	out := slices.Clone(targets)
	slices.SortFunc(out, compareTargets)
	deduped := make([]TargetFunc, 0, len(out))
	for _, t := range out {
		if len(deduped) > 0 && sameTargetKey(deduped[len(deduped)-1], t) {
			// Merge richer archetype / line range if the duplicate carries it.
			prev := &deduped[len(deduped)-1]
			if prev.StartLine == 0 && t.StartLine > 0 {
				prev.StartLine = t.StartLine
				prev.EndLine = t.EndLine
			}
			if archetypeRank(t.Archetype) > archetypeRank(prev.Archetype) {
				prev.Archetype = t.Archetype
			}
			continue
		}
		deduped = append(deduped, t)
	}
	return deduped
}

func archetypeRank(a Archetype) int {
	switch a {
	case ArchetypeHTTPEndpoint:
		return 5
	case ArchetypeSSRFValidator:
		return 4
	case ArchetypePathSanitizer:
		return 3
	case ArchetypeAuthRegex:
		return 2
	case ArchetypeParser:
		return 1
	default:
		return 0
	}
}

func compareTargets(a, b TargetFunc) int {
	if a.PackageDir != b.PackageDir {
		return cmpStr(a.PackageDir, b.PackageDir)
	}
	if a.File != b.File {
		return cmpStr(a.File, b.File)
	}
	if a.FuncName != b.FuncName {
		return cmpStr(a.FuncName, b.FuncName)
	}
	if a.ReceiverType != b.ReceiverType {
		return cmpStr(a.ReceiverType, b.ReceiverType)
	}
	return cmpStr(string(a.Surface), string(b.Surface))
}

func sameTargetKey(a, b TargetFunc) bool {
	return a.PackageDir == b.PackageDir &&
		a.File == b.File &&
		a.FuncName == b.FuncName &&
		a.ReceiverType == b.ReceiverType &&
		a.Surface == b.Surface
}

func cmpStr(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
