package explain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

const (
	// CategoryDeadEnd records a broken defensive pattern discovered by counterfactual fuzzing.
	CategoryDeadEnd = "dead_end"
	// CategoryGuardrail records an actionable defensive invariant or verified Proof-of-Defense baseline.
	CategoryGuardrail = "guardrail"

	maxCoppermindEntriesPerRun = 16
	maxCoppermindContentBytes  = 1024
	defaultCoppermindTimeout   = 10 * time.Second
)

var (
	// ErrCoppermindUnavailable indicates the coppermind binary was not found on PATH when --emit-coppermind was requested.
	ErrCoppermindUnavailable = errors.New("coppermind binary unavailable (fail-closed)")

	// ErrInvalidCoppermindArg indicates an unsafe project, scope, or session flag passed to coppermind remember.
	ErrInvalidCoppermindArg = errors.New("invalid coppermind flag argument")
)

// CoppermindOptions configures optional dead-end / guardrail emission via `coppermind remember`.
type CoppermindOptions struct {
	RepoDir       string
	CoppermindBin string
	Project       string
	Scope         string
	SessionID     string
	Timeout       time.Duration
}

// CoppermindEntry describes one sanitized, secret-free memory entry ready to pipe to `coppermind remember`.
type CoppermindEntry struct {
	Category string `json:"category"`
	Target   string `json:"target"`
	RuleID   string `json:"rule_id,omitempty"`
	Content  string `json:"content"`
}

type coppermindRememberResp struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Scope    string `json:"scope"`
}

// BuildCoppermindEntries deterministically constructs secret-free dead_end and guardrail
// entries from a ProofReceipt without leaking raw secrets or untrusted control sequences.
func BuildCoppermindEntries(receipt oracle.ProofReceipt) []CoppermindEntry {
	if len(receipt.Counterexamples) == 0 {
		if receipt.TargetsTested <= 0 {
			return nil
		}
		classes := strings.Join(receipt.PayloadClasses, ",")
		if len(classes) > 220 {
			classes = classes[:220] + "..."
		}
		summary := fmt.Sprintf(
			"[dustbringer guardrail] verified 0 bypasses across %d target(s) (%d payloads, tier=%s, diff=%s, classes=[%s])",
			receipt.TargetsTested,
			receipt.PayloadsRun,
			mutate.SanitizePromptText(receipt.SandboxTier, 32, true),
			mutate.SanitizePromptText(receipt.DiffBase, 64, true),
			mutate.SanitizePromptText(classes, 240, true),
		)
		return []CoppermindEntry{
			{
				Category: CategoryGuardrail,
				Target:   "proof-of-defense",
				RuleID:   "dustbringer.proof_of_defense",
				Content:  mutate.SanitizePromptText(summary, maxCoppermindContentBytes, true),
			},
		}
	}

	var entries []CoppermindEntry
	seen := make(map[string]struct{})
	var guardrailTips []string
	seenTips := make(map[string]struct{})

	for _, cx := range receipt.Counterexamples {
		if len(entries) >= maxCoppermindEntriesPerRun {
			break
		}
		dedupeKey := fmt.Sprintf("%s|%s|%s", oracle.TargetKey(cx.Target), cx.RuleID, cx.FailureClass)
		if _, exists := seen[dedupeKey]; exists {
			continue
		}
		seen[dedupeKey] = struct{}{}

		qual := formatTargetQual(cx.Target)
		why := mutate.SanitizePromptText(ExplainCounterexample(cx), 420, true)
		input := mutate.SanitizePromptText(cx.InputExpr, 160, true)

		content := fmt.Sprintf(
			"[dustbringer dead_end] %s (%s:%d) [%s/%s] failed %s (%s / %s) on input %s — guardrail: %s",
			mutate.SanitizePromptText(qual, 96, true),
			mutate.SanitizePromptText(cx.Target.File, 96, true),
			cx.Target.StartLine,
			mutate.SanitizePromptText(string(cx.Target.Surface), 24, true),
			mutate.SanitizePromptText(string(cx.Target.Archetype), 24, true),
			mutate.SanitizePromptText(cx.FailureClass, 24, true),
			mutate.SanitizePromptText(cx.RuleID, 48, true),
			mutate.SanitizePromptText(cx.PayloadClass, 48, true),
			input,
			why,
		)

		entries = append(entries, CoppermindEntry{
			Category: CategoryDeadEnd,
			Target:   qual,
			RuleID:   cx.RuleID,
			Content:  mutate.SanitizePromptText(content, maxCoppermindContentBytes, true),
		})

		tip := fmt.Sprintf("%s (%s): %s", qual, cx.RuleID, quirkForCounterexample(cx))
		cleanTip := mutate.SanitizePromptText(tip, 240, true)
		if cleanTip != "" {
			if _, ok := seenTips[cleanTip]; !ok && len(guardrailTips) < 4 {
				seenTips[cleanTip] = struct{}{}
				guardrailTips = append(guardrailTips, cleanTip)
			}
		}
	}

	if len(guardrailTips) > 0 {
		slices.Sort(guardrailTips)
		guardrailContent := fmt.Sprintf(
			"[dustbringer guardrail] remediate %d bypass(es) on diff=%s: %s",
			len(entries),
			mutate.SanitizePromptText(receipt.DiffBase, 64, true),
			strings.Join(guardrailTips, " | "),
		)
		entries = append(entries, CoppermindEntry{
			Category: CategoryGuardrail,
			Target:   "remediation-summary",
			RuleID:   "dustbringer.guardrail_summary",
			Content:  mutate.SanitizePromptText(guardrailContent, maxCoppermindContentBytes, true),
		})
	}

	return entries
}

// EmitToCoppermind builds sanitized dead_end/guardrail entries from receipt and pipes
// each entry over stdin to `coppermind remember --category <cat> --json -`.
func EmitToCoppermind(ctx context.Context, receipt oracle.ProofReceipt, opts CoppermindOptions) ([]oracle.CoppermindRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries := BuildCoppermindEntries(receipt)
	if len(entries) == 0 {
		return nil, nil
	}

	binPath, err := resolveCoppermindBinary(opts.CoppermindBin)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCoppermindUnavailable, err)
	}

	if err := validateCoppermindFlagValue("project", opts.Project); err != nil {
		return nil, err
	}
	if err := validateCoppermindFlagValue("scope", opts.Scope); err != nil {
		return nil, err
	}
	if err := validateCoppermindFlagValue("session", opts.SessionID); err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultCoppermindTimeout
	}

	records := make([]oracle.CoppermindRecord, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return records, err
		}
		rec, err := invokeCoppermindRemember(ctx, binPath, opts, entry, timeout)
		if err != nil {
			return records, err
		}
		records = append(records, rec)
	}
	return records, nil
}

func invokeCoppermindRemember(
	ctx context.Context,
	binPath string,
	opts CoppermindOptions,
	entry CoppermindEntry,
	timeout time.Duration,
) (oracle.CoppermindRecord, error) {
	args := []string{"remember", "--category", entry.Category, "--json"}
	if p := strings.TrimSpace(opts.Project); p != "" {
		args = append(args, "--project", p)
	}
	if s := strings.TrimSpace(opts.Scope); s != "" {
		args = append(args, "--scope", s)
	}
	if sess := strings.TrimSpace(opts.SessionID); sess != "" {
		args = append(args, "--session", sess)
	}
	args = append(args, "-")

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(callCtx, binPath, args...)
	if strings.TrimSpace(opts.RepoDir) != "" {
		cmd.Dir = opts.RepoDir
	}
	cmd.Stdin = strings.NewReader(entry.Content)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = strings.TrimSpace(stdout.String())
		}
		if errMsg != "" {
			return oracle.CoppermindRecord{}, fmt.Errorf("coppermind remember (%s) failed: %w (%s)", entry.Category, err, mutate.SanitizePromptText(errMsg, 200, true))
		}
		return oracle.CoppermindRecord{}, fmt.Errorf("coppermind remember (%s) failed: %w", entry.Category, err)
	}

	var parsed coppermindRememberResp
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed); err != nil {
		return oracle.CoppermindRecord{}, fmt.Errorf("decode coppermind remember (%s) JSON response: %w", entry.Category, err)
	}

	return oracle.CoppermindRecord{
		Category: entry.Category,
		Scope:    parsed.Scope,
		MemoryID: parsed.ID,
		Target:   entry.Target,
		RuleID:   entry.RuleID,
		Summary:  mutate.SanitizePromptText(entry.Content, 180, true),
	}, nil
}

func resolveCoppermindBinary(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return exec.LookPath(strings.TrimSpace(override))
	}
	return exec.LookPath("coppermind")
}

func validateCoppermindFlagValue(name, raw string) error {
	val := strings.TrimSpace(raw)
	if val == "" {
		return nil
	}
	if len(val) > 128 || strings.HasPrefix(val, "-") || strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("%w: unsafe --coppermind-%s value %q", ErrInvalidCoppermindArg, name, raw)
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '/' && c != '.' {
			return fmt.Errorf("%w: disallowed character %q in --coppermind-%s", ErrInvalidCoppermindArg, c, name)
		}
	}
	return nil
}

func formatTargetQual(t oracle.TargetFunc) string {
	if t.ReceiverType != "" {
		return fmt.Sprintf("(%s).%s", t.ReceiverType, t.FuncName)
	}
	return t.FuncName
}
