package target

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

const (
	// MaxTargetsInputBytes bounds --targets-from JSON input to 4 MiB.
	MaxTargetsInputBytes = 4 << 20

	// ShadesmarSchemaVersion is the expected ArchGraph schema version.
	ShadesmarSchemaVersion = "shadesmar.graph.v1"
)

var (
	// ErrTargetsInputTooLarge indicates --targets-from exceeded MaxTargetsInputBytes.
	ErrTargetsInputTooLarge = errors.New("targets input exceeds 4 MiB limit")

	// ErrInvalidTargetsSchema indicates invalid or unsupported --targets-from JSON.
	ErrInvalidTargetsSchema = errors.New("invalid shadesmar targets schema")
)

type shadesmarGraph struct {
	SchemaVersion string          `json:"schema_version"`
	RepoName      string          `json:"repo_name,omitempty"`
	Nodes         []shadesmarNode `json:"nodes"`
}

type shadesmarNode struct {
	ID        string   `json:"id"`
	Layer     string   `json:"layer"`
	Kind      string   `json:"kind"`
	SinkClass string   `json:"sink_class,omitempty"`
	Name      string   `json:"name"`
	File      string   `json:"file"`
	StartLine int      `json:"start_line"`
	EndLine   int      `json:"end_line"`
	Controls  []string `json:"controls,omitempty"`
}

// ImportShadesmarTargets parses a bounded shadesmar.graph.v1 JSON stream and resolves
// targetable Go declarations inside repoDir under os.OpenRoot confinement.
func ImportShadesmarTargets(r io.Reader, repoDir string) ([]oracle.TargetFunc, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil input reader", ErrInvalidTargetsSchema)
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxTargetsInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read targets input: %w", err)
	}
	if len(raw) > MaxTargetsInputBytes {
		return nil, ErrTargetsInputTooLarge
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	var g shadesmarGraph
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTargetsSchema, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidTargetsSchema)
	}
	if g.SchemaVersion != ShadesmarSchemaVersion {
		return nil, fmt.Errorf("%w: schema_version=%q, want %q", ErrInvalidTargetsSchema, g.SchemaVersion, ShadesmarSchemaVersion)
	}

	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return nil, fmt.Errorf("open repo root: %w", err)
	}
	defer root.Close()

	cache := make(map[string]*parsedGoFile)
	var out []oracle.TargetFunc

	for _, node := range g.Nodes {
		if node.File == "" || node.StartLine <= 0 {
			continue
		}
		rel, ok := ValidateRepoRelPath(node.File)
		if !ok {
			return nil, fmt.Errorf("%w: unsafe node file path %q", ErrInvalidRepoPath, node.File)
		}
		if !strings.HasSuffix(rel, ".go") {
			continue
		}

		parsed, exists := cache[rel]
		if !exists {
			parsed, err = parseConfinedGoFile(root, rel)
			if err != nil {
				return nil, err
			}
			cache[rel] = parsed
		}

		fn, startLine, endLine := findEnclosingFunc(parsed, node.StartLine)
		if fn == nil {
			continue
		}

		isTestFile := strings.HasSuffix(rel, "_test.go")
		pkgDir := path.Dir(rel)
		if pkgDir == "" {
			pkgDir = "."
		}
		pkgName := parsed.file.Name.Name

		tf, matched := classifyFuncDecl(parsed.fset, rel, pkgDir, pkgName, isTestFile, fn, startLine, endLine)
		if !matched {
			continue
		}
		tf.Archetype = refineArchetypeFromShadesmar(tf.Archetype, node)
		out = append(out, tf)
	}

	return oracle.SortTargets(out), nil
}

func findEnclosingFunc(parsed *parsedGoFile, line int) (*ast.FuncDecl, int, int) {
	var best *ast.FuncDecl
	bestSpan := int(^uint(0) >> 1)
	bestStart, bestEnd := 0, 0

	for _, decl := range parsed.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		start := parsed.fset.Position(fn.Pos()).Line
		end := parsed.fset.Position(fn.End()).Line
		if line >= start && line <= end {
			span := end - start
			if span < bestSpan {
				best = fn
				bestSpan = span
				bestStart = start
				bestEnd = end
			}
		}
	}
	return best, bestStart, bestEnd
}

func refineArchetypeFromShadesmar(current oracle.Archetype, node shadesmarNode) oracle.Archetype {
	if current == oracle.ArchetypeHTTPEndpoint {
		return current
	}
	switch node.SinkClass {
	case "fs":
		return oracle.ArchetypePathSanitizer
	case "ssrf":
		return oracle.ArchetypeSSRFValidator
	}
	if node.Kind == "http_route" {
		return oracle.ArchetypeHTTPEndpoint
	}
	if slices.Contains(node.Controls, "open_root") {
		return oracle.ArchetypePathSanitizer
	}
	if slices.Contains(node.Controls, "auth_jwt") ||
		slices.Contains(node.Controls, "auth_rbac") ||
		slices.Contains(node.Controls, "input_validation") {
		return oracle.ArchetypeAuthRegex
	}
	return current
}
