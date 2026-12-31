package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/dustbringer/pkg/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded internal/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
		t.Fatalf("unexpected manifest/epvp version: %+v", doc)
	}
	if doc["tool"] != ToolName {
		t.Fatalf("expected tool %q, got %v", ToolName, doc["tool"])
	}
	if doc["category"] != "isolation_runtime" {
		t.Fatalf("expected category isolation_runtime, got %v", doc["category"])
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaselineAndHardened(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":60,"max_memory_mb":1024,"allow_external_targets":false,"blocked_target_cidrs":["169.254.169.254/32","10.0.0.0/8"]}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "   ",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "malformed json",
			payload:  `{"protocol_version":"1.0"`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true}}{"extra":1}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "unknown envelope field",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","evil":true,"policy":{"require_sandbox":true,"loopback_only":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"2.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"loopback_only":true}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "null policy",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":null}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "missing required field",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"disable_cow":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "boolean type confusion",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":"true","loopback_only":true}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_fuzz_seconds float rejection",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":10.5}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_fuzz_seconds below min",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":0}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_fuzz_seconds above max",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":99999}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_memory_mb below min",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_memory_mb":8}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "blocked_target_cidrs invalid prefix rejected",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["999.999.999.999/32"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "blocked_target_cidrs hostname rejected",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["evil.com;rm -rf /"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "duplicate policy key rejected",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":false,"require_sandbox":true,"loopback_only":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "case-mismatched envelope key rejected",
			payload:  `{"PROTOCOL_VERSION":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true}}`,
			wantCode: "MALFORMED_JSON",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestEPVP_ErrorMessagesNeverEchoRawPolicyValues(t *testing.T) {
	sentinelSecret := "SENSITIVE_CIDR_TAG_9911!"
	payload := `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["` + sentinelSecret + `"]}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatalf("expected invalid response")
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), sentinelSecret) {
		t.Fatalf("EPVP error message leaked raw policy value: %s", string(rawResp))
	}

	_, _, err := LoadFromEnvValue(`{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["`+sentinelSecret+`"]}`, true)
	if err == nil || strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("LoadFromEnvValue error leaked raw policy value or succeeded unexpectedly: %v", err)
	}
}

func TestLoadFromEnv_FailClosedAndUnsetDefaults(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active {
		t.Fatalf("unset env should succeed with active=false, got active=%t err=%v", active, err)
	}
	if !pol.RequireSandbox || !pol.LoopbackOnly || pol.MaxFuzzSeconds != 60 || pol.MaxMemoryMB != 1024 || pol.AllowExternalTargets {
		t.Fatalf("unexpected default policy: %+v", pol)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty set", raw: "   "},
		{name: "oversized >64KiB", raw: `{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["` + strings.Repeat("1", MaxEnvPolicyBytes) + `"]}`},
		{name: "malformed json", raw: `{"require_sandbox":`},
		{name: "unknown key", raw: `{"require_sandbox":true,"loopback_only":true,"evil":1}`},
		{name: "missing required", raw: `{"max_fuzz_seconds":30}`},
		{name: "trailing token", raw: `{"require_sandbox":true,"loopback_only":true}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, active, err := LoadFromEnvValue(tc.raw, true)
			if !active || !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid for %s, got active=%t err=%v", tc.name, active, err)
			}
		})
	}
}

func TestPolicy_CheckExecutionAndEndpoint(t *testing.T) {
	pol := DefaultPolicy()

	if _, err := pol.CheckExecution(true, 10*time.Second); !errors.Is(err, ErrSandboxRequired) {
		t.Fatalf("expected ErrSandboxRequired for unsafeNoSandbox=true, got %v", err)
	}
	if _, err := pol.CheckExecution(false, 120*time.Second); !errors.Is(err, ErrFuzzBudgetExceeded) {
		t.Fatalf("expected ErrFuzzBudgetExceeded for 120s > 60s, got %v", err)
	}
	eff, err := pol.CheckExecution(false, 0)
	if err != nil || eff != 60*time.Second {
		t.Fatalf("expected default budget 60s, got %v (err=%v)", eff, err)
	}

	if err := pol.CheckEndpoint("http://127.0.0.1:11434"); err != nil {
		t.Fatalf("loopback endpoint should succeed: %v", err)
	}
	if err := pol.CheckEndpoint("https://example.com:11434"); !errors.Is(err, ErrEndpointBlocked) {
		t.Fatalf("expected ErrEndpointBlocked for external host, got %v", err)
	}

	pol.BlockedTargetCIDRs = []string{"127.0.0.0/8"}
	if err := pol.CheckEndpoint("http://localhost:11434"); !errors.Is(err, ErrEndpointBlocked) {
		t.Fatalf("expected ErrEndpointBlocked when 127.0.0.0/8 is blocked and host=localhost, got %v", err)
	}

	zoned := DefaultPolicy()
	zoned.BlockedTargetCIDRs = []string{"::1/128"}
	if err := zoned.CheckEndpoint("http://[::1%25lo0]:11434"); !errors.Is(err, ErrEndpointBlocked) {
		t.Fatalf("expected ErrEndpointBlocked for zoned IPv6 literal, got %v", err)
	}
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+128)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":30}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzValidateBytes(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true}}`))
	f.Add([]byte(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"max_fuzz_seconds":30}}{}`))
	f.Add([]byte(`{"protocol_version":"2.0","tool":"evil","policy":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp := ValidateBytes(data)
		if resp.ProtocolVersion != ProtocolVersion || resp.Tool != ToolName {
			t.Fatalf("unexpected envelope header: %+v", resp)
		}
		if resp.Valid && len(resp.Errors) > 0 {
			t.Fatalf("valid response must not contain errors: %+v", resp)
		}
	})
}

func TestEPVP_KitHardenedInvariants(t *testing.T) {
	secretKey := "SECRET_POLICY_KEY_9983"
	resp := ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"` + secretKey + `":true}}`))
	if resp.Valid || len(resp.Errors) == 0 {
		t.Fatalf("expected invalid response for unknown key, got %+v", resp)
	}
	if resp.Errors[0].Field != "<unknown>" || strings.Contains(resp.Errors[0].Message, secretKey) {
		t.Fatalf("unknown key not redacted properly: %+v", resp.Errors[0])
	}

	resp = ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":["10.0.0.0/8\u200b"]}}`))
	if resp.Valid {
		t.Fatalf("expected Unicode Cf character to be rejected")
	}

	resp = ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"REQUIRE_SANDBOX":false,"loopback_only":true}}`))
	if resp.Valid {
		t.Fatalf("expected case-folded duplicate key to be rejected")
	}
}

func TestValidate_CIDRErrorCap(t *testing.T) {
	items := make([]string, 256)
	for i := range items {
		items[i] = `"999.999.999.999/32"`
	}
	payload := `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true,"loopback_only":true,"blocked_target_cidrs":[` + strings.Join(items, ",") + `]}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatal("expected invalid response")
	}
	if len(resp.Errors) > 64 {
		t.Fatalf("expected error count capped at 64, got %d", len(resp.Errors))
	}
}
