// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_DUSTBRINGER
// startup and runtime enforcement for Dustbringer.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Dustbringer tool identifier.
	ToolName = "dustbringer"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_DUSTBRINGER"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_DUSTBRINGER at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB (RFC-2026-12-19-101 §4.2).
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

var (
	// ErrPolicyInvalid is returned when BONJOSKI_POLICY_DUSTBRINGER fails fail-closed validation.
	ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_DUSTBRINGER policy")
	// ErrSandboxRequired is returned when require_sandbox=true blocks --unsafe-no-sandbox.
	ErrSandboxRequired = errors.New("epvp: --unsafe-no-sandbox blocked by BONJOSKI_POLICY_DUSTBRINGER require_sandbox=true")
	// ErrFuzzBudgetExceeded is returned when --gauntlet exceeds max_fuzz_seconds.
	ErrFuzzBudgetExceeded = errors.New("epvp: gauntlet duration exceeds BONJOSKI_POLICY_DUSTBRINGER max_fuzz_seconds")
	// ErrEndpointBlocked is returned when an endpoint violates loopback_only, allow_external_targets, or blocked_target_cidrs.
	ErrEndpointBlocked = errors.New("epvp: endpoint blocked by BONJOSKI_POLICY_DUSTBRINGER")
)

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Dustbringer.
type Policy struct {
	RequireSandbox       bool     `json:"require_sandbox"`
	LoopbackOnly         bool     `json:"loopback_only"`
	MaxFuzzSeconds       int      `json:"max_fuzz_seconds"`
	MaxMemoryMB          int      `json:"max_memory_mb"`
	AllowExternalTargets bool     `json:"allow_external_targets"`
	BlockedTargetCIDRs   []string `json:"blocked_target_cidrs"`
}

// DefaultPolicy returns Dustbringer's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		RequireSandbox:       true,
		LoopbackOnly:         true,
		MaxFuzzSeconds:       60,
		MaxMemoryMB:          1024,
		AllowExternalTargets: false,
		BlockedTargetCIDRs:   []string{"169.254.169.254/32", "10.0.0.0/8"},
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func getValidator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Dustbringer's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return getValidator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_DUSTBRINGER if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	pol := DefaultPolicy()
	active, err := getValidator().LoadEnvValueInto(raw, isSet, &pol)
	if err != nil {
		return Policy{}, active, wrapPolicyInvalid(err)
	}
	if active {
		if extraErrs := validateCIDRListFromPolicy(pol.BlockedTargetCIDRs); len(extraErrs) > 0 {
			return Policy{}, true, fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, extraErrs[0].Field, extraErrs[0].Code, extraErrs[0].Message)
		}
	}
	return pol, active, nil
}

func wrapPolicyInvalid(err error) error {
	var pe *kitepvp.PolicyError
	if errors.As(err, &pe) {
		return fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, pe.Field, pe.Code, pe.Message)
	}
	return fmt.Errorf("%w: %s", ErrPolicyInvalid, err.Error())
}

// CheckExecution validates sandbox and fuzz duration constraints against the active policy
// and returns the effective gauntlet budget.
func (p Policy) CheckExecution(unsafeNoSandbox bool, requestedBudget time.Duration) (time.Duration, error) {
	if p.RequireSandbox && unsafeNoSandbox {
		return 0, ErrSandboxRequired
	}
	maxBudget := time.Duration(p.MaxFuzzSeconds) * time.Second
	if requestedBudget > 0 {
		if requestedBudget > maxBudget {
			return 0, fmt.Errorf("%w: requested %s > %s", ErrFuzzBudgetExceeded, requestedBudget, maxBudget)
		}
		return requestedBudget, nil
	}
	return maxBudget, nil
}

// CheckEndpoint validates an Ollama/LLM endpoint URL against LoopbackOnly, AllowExternalTargets,
// and BlockedTargetCIDRs.
func (p Policy) CheckEndpoint(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	cand := trimmed
	if !strings.Contains(cand, "://") {
		cand = "http://" + cand
	}
	u, err := url.Parse(cand)
	if err != nil || strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("%w: invalid endpoint URL", ErrEndpointBlocked)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))

	var addrs []netip.Addr
	isLoopback := false
	if host == "localhost" {
		isLoopback = true
		addrs = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	} else if ip, perr := netip.ParseAddr(host); perr == nil {
		if ip.Zone() != "" {
			return fmt.Errorf("%w: zoned IP literal blocked", ErrEndpointBlocked)
		}
		unmapped := ip.Unmap()
		isLoopback = unmapped.IsLoopback()
		addrs = []netip.Addr{unmapped}
	}

	if (p.LoopbackOnly || !p.AllowExternalTargets) && !isLoopback {
		return fmt.Errorf("%w: non-loopback endpoint blocked", ErrEndpointBlocked)
	}

	for _, rawCIDR := range p.BlockedTargetCIDRs {
		pfx, perr := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if perr != nil {
			return fmt.Errorf("%w: invalid blocked_target_cidrs prefix", ErrEndpointBlocked)
		}
		for _, a := range addrs {
			if pfx.Contains(a) {
				return fmt.Errorf("%w: target IP blocked by blocked_target_cidrs", ErrEndpointBlocked)
			}
		}
	}
	return nil
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Dustbringer policy block.
// Delegates through ValidateBytes so domain CIDR checks inspect raw policy bytes consistently.
func ValidateReader(r io.Reader) Response {
	if r == nil {
		return Response{
			ProtocolVersion: ProtocolVersion,
			Tool:            ToolName,
			Errors:          []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}},
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return Response{
			ProtocolVersion: ProtocolVersion,
			Tool:            ToolName,
			Errors:          []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}},
		}
	}
	if len(raw) > MaxRequestBytes {
		return Response{
			ProtocolVersion: ProtocolVersion,
			Tool:            ToolName,
			Errors:          []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}},
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Response{
			ProtocolVersion: ProtocolVersion,
			Tool:            ToolName,
			Errors:          []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}},
		}
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := getValidator().ValidateBytes(raw)
	if !hasStructuralError(resp.Errors) {
		var req Request
		if err := json.Unmarshal(raw, &req); err == nil && len(req.Policy) > 0 && string(bytes.TrimSpace(req.Policy)) != "null" {
			extraErrs := validateCIDRListRaw(req.Policy, resp.Errors)
			if len(extraErrs) > 0 {
				resp.Errors = append(resp.Errors, extraErrs...)
				resp.Valid = false
			}
			if len(resp.Errors) > kitepvp.MaxValidationErrors {
				resp.Errors = resp.Errors[:kitepvp.MaxValidationErrors]
			}
			resp.Warnings = appendDomainWarnings(resp.Warnings, req.Policy, resp.Errors)
		}
	}
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := getValidator().ValidatePolicyBlock(rawPolicy)
	if !hasStructuralError(errs) {
		errs = append(errs, validateCIDRListRaw(rawPolicy, errs)...)
		if len(errs) > kitepvp.MaxValidationErrors {
			errs = errs[:kitepvp.MaxValidationErrors]
		}
		warnings = appendDomainWarnings(warnings, rawPolicy, errs)
	}
	return errs, warnings
}

func hasStructuralError(errs []ValidationError) bool {
	for _, e := range errs {
		switch e.Code {
		case "MALFORMED_JSON", "TRAILING_DATA", "PAYLOAD_TOO_LARGE", "EMPTY_INPUT", "READ_ERROR":
			return true
		}
	}
	return false
}

func validateCIDRListRaw(rawPolicy []byte, existingErrs []ValidationError) []ValidationError {
	for _, e := range existingErrs {
		if e.Field == "blocked_target_cidrs" || strings.HasPrefix(e.Field, "blocked_target_cidrs[") || e.Field == "policy" {
			return nil
		}
	}
	var obj struct {
		BlockedTargetCIDRs []string `json:"blocked_target_cidrs"`
	}
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return nil
	}
	return validateCIDRListFromPolicy(obj.BlockedTargetCIDRs)
}

func validateCIDRListFromPolicy(cidrs []string) []ValidationError {
	var errs []ValidationError
	for i, s := range cidrs {
		if _, err := netip.ParsePrefix(s); err != nil {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("blocked_target_cidrs[%d]", i),
				Code:    "INVALID_VALUE",
				Message: fmt.Sprintf("blocked_target_cidrs[%d] is not a valid CIDR prefix", i),
			})
		}
	}
	return errs
}

func appendDomainWarnings(warnings []string, rawPolicy []byte, errs []ValidationError) []string {
	var obj map[string]any
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return warnings
	}
	errFields := make(map[string]struct{}, len(errs))
	for _, e := range errs {
		errFields[e.Field] = struct{}{}
	}
	checkBool := func(field string, want bool, msg string) {
		if _, bad := errFields[field]; bad {
			return
		}
		if b, ok := obj[field].(bool); ok && b == want {
			warnings = append(warnings, msg)
		}
	}
	checkBool("require_sandbox", false, "require_sandbox=false weakens COW sandbox enforcement")
	checkBool("loopback_only", false, "loopback_only=false weakens local loopback pinning")
	checkBool("allow_external_targets", true, "allow_external_targets=true conflicts with loopback_only=true and permits external endpoints")
	return warnings
}
