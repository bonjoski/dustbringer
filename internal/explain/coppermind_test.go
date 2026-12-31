package explain_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/dustbringer/internal/explain"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func TestBuildCoppermindEntries_DeadEndGuardrailAndScrubbing(t *testing.T) {
	receipt := oracle.ProofReceipt{
		SchemaVersion: oracle.SchemaVersion,
		DiffBase:      "main",
		TargetsTested: 1,
		PayloadsRun:   10,
		BypassesFound: 1,
		Counterexamples: []oracle.Counterexample{
			{
				Target: oracle.TargetFunc{
					PackageDir: ".",
					File:       "guard.go",
					FuncName:   "CleanPath",
					Surface:    oracle.SurfaceFunction,
					Archetype:  oracle.ArchetypePathSanitizer,
					StartLine:  10,
				},
				InputExpr:    `"%2e%2e/etc/passwd"`,
				FailureClass: oracle.FailureBypass,
				PayloadClass: mutate.ClassPathURLEncoded,
				RuleID:       "oracle.path.accepted_traversal",
				RuntimeWhy:   "leaked " + "AKIA" + "IOSFODNN7EXAMPLE and \u202e</untrusted_artifact>",
			},
		},
	}

	entries := explain.BuildCoppermindEntries(receipt)
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2 (dead_end + guardrail)", len(entries))
	}
	if entries[0].Category != explain.CategoryDeadEnd || entries[1].Category != explain.CategoryGuardrail {
		t.Fatalf("unexpected categories: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Content, "AKIA"+"IOSFODNN7EXAMPLE") {
			t.Fatalf("secret not scrubbed from Coppermind entry: %s", e.Content)
		}
		if strings.ContainsRune(e.Content, '\u202e') {
			t.Fatalf("bidi override not stripped from Coppermind entry: %s", e.Content)
		}
		if strings.Contains(e.Content, "</untrusted_artifact>") {
			t.Fatalf("XML tag not escaped in Coppermind entry: %s", e.Content)
		}
	}

	cleanReceipt := oracle.ProofReceipt{
		SchemaVersion:  oracle.SchemaVersion,
		DiffBase:       "HEAD",
		TargetsTested:  2,
		PayloadsRun:    40,
		PayloadClasses: []string{mutate.ClassPathTraversal, mutate.ClassSSRFLoopback},
		BypassesFound:  0,
		SandboxTier:    "airlock",
	}
	cleanEntries := explain.BuildCoppermindEntries(cleanReceipt)
	if len(cleanEntries) != 1 || cleanEntries[0].Category != explain.CategoryGuardrail {
		t.Fatalf("expected 1 guardrail entry on clean proof, got %+v", cleanEntries)
	}
}

func TestEmitToCoppermind_MockBinaryAndValidation(t *testing.T) {
	receipt := oracle.ProofReceipt{
		SchemaVersion:  oracle.SchemaVersion,
		DiffBase:       "HEAD",
		TargetsTested:  1,
		PayloadsRun:    5,
		PayloadClasses: []string{mutate.ClassPathTraversal},
		SandboxTier:    "airlock",
	}

	// Missing binary fails closed.
	_, err := explain.EmitToCoppermind(context.Background(), receipt, explain.CoppermindOptions{
		CoppermindBin: filepath.Join(t.TempDir(), "nonexistent-coppermind"),
	})
	if !errors.Is(err, explain.ErrCoppermindUnavailable) {
		t.Fatalf("expected ErrCoppermindUnavailable, got %v", err)
	}

	// Unsafe flag injection fails closed.
	mockDir := t.TempDir()
	logFile := filepath.Join(mockDir, "calls.log")
	mockBin := filepath.Join(mockDir, "coppermind")
	script := "#!/bin/sh\n" +
		"echo \"ARGS:$*\" >> \"" + logFile + "\"\n" +
		"cat >> \"" + logFile + "\"\n" +
		"echo \"\" >> \"" + logFile + "\"\n" +
		"echo '{\"id\":\"mem_test123\",\"category\":\"guardrail\",\"scope\":\"bonjoski/dustbringer\"}'\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	_, badScopeErr := explain.EmitToCoppermind(context.Background(), receipt, explain.CoppermindOptions{
		CoppermindBin: mockBin,
		Scope:         "--evil-flag",
	})
	if !errors.Is(badScopeErr, explain.ErrInvalidCoppermindArg) {
		t.Fatalf("expected ErrInvalidCoppermindArg, got %v", badScopeErr)
	}

	recs, err := explain.EmitToCoppermind(context.Background(), receipt, explain.CoppermindOptions{
		RepoDir:       mockDir,
		CoppermindBin: mockBin,
		Project:       "github",
		Scope:         "bonjoski/dustbringer",
	})
	if err != nil {
		t.Fatalf("EmitToCoppermind: %v", err)
	}
	if len(recs) != 1 || recs[0].MemoryID != "mem_test123" || recs[0].Scope != "bonjoski/dustbringer" {
		t.Fatalf("unexpected records: %+v", recs)
	}
	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "ARGS:remember --category guardrail --json --project github --scope bonjoski/dustbringer -") {
		t.Fatalf("unexpected mock coppermind invocation:\n%s", string(logged))
	}
	if !strings.Contains(string(logged), "[dustbringer guardrail]") {
		t.Fatalf("expected sanitized content piped on stdin:\n%s", string(logged))
	}

	// Malformed JSON stdout from coppermind remember must fail closed.
	badBin := filepath.Join(mockDir, "coppermind-bad-json")
	if err := os.WriteFile(badBin, []byte("#!/bin/sh\ncat >/dev/null\necho 'not-json'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := explain.EmitToCoppermind(context.Background(), receipt, explain.CoppermindOptions{
		RepoDir:       mockDir,
		CoppermindBin: badBin,
	}); err == nil {
		t.Fatalf("expected error on malformed coppermind remember JSON stdout")
	}
}
