package sandbox

import (
	"errors"
	"fmt"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

const (
	// TierAirlock identifies Tier 1 OS kernel confinement via airlock --profile airgap.
	TierAirlock = "airlock"

	// TierAegisbox identifies Tier 2 microVM hardware isolation via aegisbox.
	TierAegisbox = "aegisbox"

	// TierUnsafeLocal identifies explicit --unsafe-no-sandbox local execution on trusted repos.
	TierUnsafeLocal = "unsafe-local"

	// DefaultPerCallTimeout bounds a single target invocation inside the harness.
	DefaultPerCallTimeout = 1500 * time.Millisecond

	// DefaultTargetTimeout bounds a single go test package execution inside the sandbox.
	DefaultTargetTimeout = 10 * time.Second

	// MaxCapturedHTTPBodyBytes caps HTTP response body capture per probe (64 KiB).
	MaxCapturedHTTPBodyBytes = 64 << 10

	// MaxCloneFileBytes caps a single regular file cloned in fallback COW mode (64 MiB).
	MaxCloneFileBytes = 64 << 20

	// MaxCloneFiles caps total files cloned in fallback COW mode.
	MaxCloneFiles = 50000

	// VMSemaphoreSlots bounds concurrent Tier 2 microVMs across all host processes.
	VMSemaphoreSlots = 2
)

var (
	// ErrSandboxUnavailable indicates no required sandbox binary/hypervisor is available.
	ErrSandboxUnavailable = errors.New("sandbox unavailable (fail-closed)")

	// ErrSymlinkRefused indicates a symlink escape or unsafe symlink in repo/state paths.
	ErrSymlinkRefused = errors.New("symlink refused (fail-closed)")

	// ErrInvalidSandboxPath indicates an unsafe or escaping path.
	ErrInvalidSandboxPath = errors.New("invalid sandbox path")

	// ErrHarnessIncomplete indicates sandboxed execution exited without emitting all expected observations.
	ErrHarnessIncomplete = errors.New("sandbox harness execution incomplete")

	// ErrFuzzTargetInvalid indicates an existing Fuzz* target could not be seeded safely.
	ErrFuzzTargetInvalid = errors.New("invalid Fuzz* target signature")
)

// SandboxError provides a typed fail-closed error with remediation guidance.
type SandboxError struct {
	Code     string
	Message  string
	Hint     string
	ExitCode int
	Cause    error
}

func (e *SandboxError) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *SandboxError) Unwrap() error {
	return e.Cause
}

// ConstructorInfo describes a zero-argument constructor New<Type>() found in a package.
type ConstructorInfo struct {
	FuncName     string
	ReturnsPtr   bool
	ReturnsError bool
}

// PackageRisk captures static security signals and receiver constructors for one Go package.
type PackageRisk struct {
	PackageDir    string
	PackageName   string
	HasCGO        bool
	HasExec       bool
	HasUnsafe     bool
	HasInit       bool
	HasTestMain   bool
	HasGoGenerate bool
	Constructors  map[string]ConstructorInfo
}

// RequiresMicroVM reports whether static risk signals require Tier 2 hardware microVM isolation.
func (r PackageRisk) RequiresMicroVM() bool {
	return r.HasCGO || r.HasExec
}

// TargetPlan pairs a discovered target with the counterfactual mutations to execute against it.
type TargetPlan struct {
	Target    oracle.TargetFunc
	Mutations []mutate.Mutation
}

// MutationOutcome pairs one executed mutation with its sandboxed Observation and Oracle Verdict.
type MutationOutcome struct {
	Target      oracle.TargetFunc
	Mutation    mutate.Mutation
	Observation oracle.Observation
	Verdict     oracle.Verdict
}

// ExecOptions configures sandboxed COW harness synthesis and execution.
type ExecOptions struct {
	RepoDir              string
	DiffBase             string
	Targets              []oracle.TargetFunc
	CustomMutations      map[string][]mutate.Mutation
	AdditionalMutations  map[string][]mutate.Mutation
	ForceTier            string
	AllowUnsafeNoSandbox bool
	PerCallTimeout       time.Duration
	TargetTimeout        time.Duration
	TotalBudget          time.Duration
	DisableRace          bool
	DisableOathgate      bool
	MaxMemoryMB          int
	StateDir             string
	OathgateBin          string
	AirlockBin           string
	AegisboxBin          string
	GoBin                string
}

// RunResult summarizes the complete sandboxed counterfactual run.
type RunResult struct {
	Receipt        oracle.ProofReceipt
	Outcomes       []MutationOutcome
	RiskByPackage  map[string]PackageRisk
	SkippedTargets []string
	CloneBackend   string
	SandboxTier    string
}

// TargetKey returns a stable map key matching oracle.SortTargets deduplication fields.
func TargetKey(t oracle.TargetFunc) string {
	return oracle.TargetKey(t)
}
