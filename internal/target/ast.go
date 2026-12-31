package target

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

const (
	// MaxSourceFileBytes bounds the maximum size of a single inspected Go source file (2 MiB).
	MaxSourceFileBytes = 2 << 20
)

var (
	// ErrSourceTooLarge indicates a Go source file exceeded MaxSourceFileBytes.
	ErrSourceTooLarge = errors.New("go source file exceeds 2 MiB limit")
)

type parsedGoFile struct {
	fset *token.FileSet
	file *ast.File
}

// ScanDiffTargets discovers targetable defensive functions, methods, http.Handlers,
// and Fuzz* entrypoints modified relative to diffBase inside repoDir.
func ScanDiffTargets(ctx context.Context, repoDir, diffBase string) ([]oracle.TargetFunc, error) {
	changed, err := ChangedGoFiles(ctx, repoDir, diffBase)
	if err != nil {
		return nil, err
	}
	if len(changed) == 0 {
		return []oracle.TargetFunc{}, nil
	}

	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return nil, fmt.Errorf("open repo root: %w", err)
	}
	defer root.Close()

	var targets []oracle.TargetFunc
	for _, cf := range changed {
		found, err := ScanFileTargets(root, cf.RelPath, cf.Ranges)
		if err != nil {
			return nil, err
		}
		targets = append(targets, found...)
	}
	return oracle.SortTargets(targets), nil
}

// ScanRepoTargets walks repoDir (skipping .git, vendor, testdata, node_modules, dist)
// and returns all targetable Go surfaces found inside os.OpenRoot confinement.
func ScanRepoTargets(repoDir string) ([]oracle.TargetFunc, error) {
	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return nil, fmt.Errorf("open repo root: %w", err)
	}
	defer root.Close()

	var relFiles []string
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if p != "." && (base == ".git" || base == "vendor" || base == "testdata" || base == "node_modules" || base == "dist" || strings.HasPrefix(base, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if strings.HasSuffix(p, ".go") {
			relFiles = append(relFiles, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk repo root: %w", err)
	}

	var targets []oracle.TargetFunc
	for _, rel := range relFiles {
		found, err := ScanFileTargets(root, rel, nil)
		if err != nil {
			return nil, err
		}
		targets = append(targets, found...)
	}
	return oracle.SortTargets(targets), nil
}

// ScanFileTargets parses relPath inside root and returns targetable functions overlapping changedRanges.
// When changedRanges is nil, all declarations in the file are evaluated.
func ScanFileTargets(root *os.Root, relPath string, changedRanges []LineRange) ([]oracle.TargetFunc, error) {
	parsed, err := parseConfinedGoFile(root, relPath)
	if err != nil {
		return nil, err
	}

	isTestFile := strings.HasSuffix(relPath, "_test.go")
	pkgDir := path.Dir(relPath)
	if pkgDir == "" {
		pkgDir = "."
	}
	pkgName := parsed.file.Name.Name

	var out []oracle.TargetFunc
	for _, decl := range parsed.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		startLine := parsed.fset.Position(fn.Pos()).Line
		endLine := parsed.fset.Position(fn.End()).Line
		if changedRanges != nil && !rangesOverlap(changedRanges, startLine, endLine) {
			continue
		}

		t, matched := classifyFuncDecl(parsed.fset, relPath, pkgDir, pkgName, isTestFile, fn, startLine, endLine)
		if matched {
			out = append(out, t)
		}
	}
	return out, nil
}

func parseConfinedGoFile(root *os.Root, relPath string) (*parsedGoFile, error) {
	cleanRel, ok := ValidateRepoRelPath(relPath)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRepoPath, relPath)
	}
	linfo, err := root.Lstat(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("lstat %q inside repo root: %w", cleanRel, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is a symlink or non-regular file", ErrInvalidRepoPath, cleanRel)
	}

	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("open %q inside repo root: %w", cleanRel, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", cleanRel, err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: %q changed or is not a regular file", ErrInvalidRepoPath, cleanRel)
	}

	src, err := io.ReadAll(io.LimitReader(f, MaxSourceFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", cleanRel, err)
	}
	if len(src) > MaxSourceFileBytes {
		return nil, fmt.Errorf("%w: %s", ErrSourceTooLarge, cleanRel)
	}

	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, cleanRel, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", cleanRel, err)
	}
	return &parsedGoFile{fset: fset, file: af}, nil
}

func rangesOverlap(ranges []LineRange, start, end int) bool {
	for _, r := range ranges {
		if r.Overlaps(start, end) {
			return true
		}
	}
	return false
}

func classifyFuncDecl(
	fset *token.FileSet,
	relPath, pkgDir, pkgName string,
	isTestFile bool,
	fn *ast.FuncDecl,
	startLine, endLine int,
) (oracle.TargetFunc, bool) {
	name := fn.Name.Name
	if name == "" || name == "_" || name == "init" || name == "main" {
		return oracle.TargetFunc{}, false
	}

	if isGoFuzz(fn) {
		arch := inferArchetype(fn, "")
		if arch == "" {
			arch = oracle.ArchetypeParser
		}
		return oracle.TargetFunc{
			PackageDir:  pkgDir,
			PackageName: pkgName,
			File:        relPath,
			FuncName:    name,
			Surface:     oracle.SurfaceGoFuzz,
			Archetype:   arch,
			Exported:    ast.IsExported(name),
			Signature:   formatExpr(fset, fn.Type),
			StartLine:   startLine,
			EndLine:     endLine,
		}, true
	}

	if isTestFile {
		return oracle.TargetFunc{}, false
	}

	recvType := extractReceiverType(fset, fn.Recv)
	sig := formatExpr(fset, fn.Type)

	if isHTTPHandler(fn.Type) {
		return oracle.TargetFunc{
			PackageDir:   pkgDir,
			PackageName:  pkgName,
			File:         relPath,
			FuncName:     name,
			ReceiverType: recvType,
			Surface:      oracle.SurfaceHTTPHandler,
			Archetype:    oracle.ArchetypeHTTPEndpoint,
			Exported:     ast.IsExported(name),
			Signature:    sig,
			StartLine:    startLine,
			EndLine:      endLine,
		}, true
	}

	hasCandidate, hasRichInput := hasCandidateInput(fn.Type)
	if !hasCandidate {
		return oracle.TargetFunc{}, false
	}

	arch := inferArchetype(fn, recvType)
	if arch == "" {
		if hasRichInput || returnsErrorOrBool(fn.Type) {
			if hasNetworkInput(fn.Type) {
				arch = oracle.ArchetypeSSRFValidator
			} else if hasRichInput {
				arch = oracle.ArchetypeParser
			}
		}
	}
	if arch == "" {
		return oracle.TargetFunc{}, false
	}

	surface := oracle.SurfaceFunction
	if recvType != "" {
		surface = oracle.SurfaceMethod
	}

	return oracle.TargetFunc{
		PackageDir:   pkgDir,
		PackageName:  pkgName,
		File:         relPath,
		FuncName:     name,
		ReceiverType: recvType,
		Surface:      surface,
		Archetype:    arch,
		Exported:     ast.IsExported(name),
		Signature:    sig,
		StartLine:    startLine,
		EndLine:      endLine,
	}, true
}

func extractReceiverType(fset *token.FileSet, recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return formatExpr(fset, recv.List[0].Type)
}

func formatExpr(fset *token.FileSet, node any) string {
	if node == nil {
		return ""
	}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, node); err != nil {
		return ""
	}
	return buf.String()
}

func flattenParamTypes(params *ast.FieldList) []ast.Expr {
	if params == nil {
		return nil
	}
	var out []ast.Expr
	for _, f := range params.List {
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			out = append(out, f.Type)
		}
	}
	return out
}

func isSelector(expr ast.Expr, pkg, sel string) bool {
	s, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == pkg && s.Sel != nil && s.Sel.Name == sel
}

func isPtrToSelector(expr ast.Expr, pkg, sel string) bool {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	return isSelector(star.X, pkg, sel)
}

func isGoFuzz(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Name == nil {
		return false
	}
	if !strings.HasPrefix(fn.Name.Name, "Fuzz") || len(fn.Name.Name) <= 4 {
		return false
	}
	params := flattenParamTypes(fn.Type.Params)
	return len(params) == 1 && isPtrToSelector(params[0], "testing", "F")
}

func isHTTPHandler(ft *ast.FuncType) bool {
	if ft == nil {
		return false
	}
	params := flattenParamTypes(ft.Params)
	if len(params) != 2 {
		return false
	}
	return isSelector(params[0], "http", "ResponseWriter") && isPtrToSelector(params[1], "http", "Request")
}

func hasCandidateInput(ft *ast.FuncType) (hasCandidate bool, hasRichInput bool) {
	if ft == nil || ft.Params == nil {
		return false, false
	}
	for _, p := range flattenParamTypes(ft.Params) {
		switch t := p.(type) {
		case *ast.Ident:
			if t.Name == "string" {
				hasCandidate = true
			}
		case *ast.ArrayType:
			if t.Len == nil {
				if elt, ok := t.Elt.(*ast.Ident); ok && (elt.Name == "byte" || elt.Name == "rune") {
					hasCandidate = true
					hasRichInput = true
				}
			}
		case *ast.SelectorExpr:
			if isSelector(t, "io", "Reader") || isSelector(t, "url", "URL") ||
				isSelector(t, "netip", "Addr") || isSelector(t, "netip", "Prefix") || isSelector(t, "net", "IP") {
				hasCandidate = true
				hasRichInput = true
			}
		case *ast.StarExpr:
			if isPtrToSelector(t, "url", "URL") {
				hasCandidate = true
				hasRichInput = true
			}
		}
	}
	return hasCandidate, hasRichInput
}

func hasNetworkInput(ft *ast.FuncType) bool {
	if ft == nil {
		return false
	}
	for _, p := range flattenParamTypes(ft.Params) {
		if isPtrToSelector(p, "url", "URL") || isSelector(p, "url", "URL") ||
			isSelector(p, "netip", "Addr") || isSelector(p, "netip", "Prefix") || isSelector(p, "net", "IP") {
			return true
		}
	}
	return false
}

func returnsErrorOrBool(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil {
		return false
	}
	for _, r := range ft.Results.List {
		if id, ok := r.Type.(*ast.Ident); ok {
			if id.Name == "error" || id.Name == "bool" {
				return true
			}
		}
	}
	return false
}

func inferArchetype(fn *ast.FuncDecl, recvType string) oracle.Archetype {
	scores := map[oracle.Archetype]int{
		oracle.ArchetypePathSanitizer: 0,
		oracle.ArchetypeSSRFValidator: 0,
		oracle.ArchetypeAuthRegex:     0,
		oracle.ArchetypeParser:        0,
	}

	var textParts []string
	if fn.Name != nil {
		textParts = append(textParts, strings.ToLower(fn.Name.Name))
	}
	if recvType != "" {
		textParts = append(textParts, strings.ToLower(recvType))
	}
	if fn.Type != nil && fn.Type.Params != nil {
		for _, f := range fn.Type.Params.List {
			for _, n := range f.Names {
				textParts = append(textParts, strings.ToLower(n.Name))
			}
		}
	}
	sigText := strings.Join(textParts, " ")

	addKeywordScores := func(text string, weight int) {
		for _, kw := range []string{"path", "filepath", "clean", "join", "archive", "tar", "zip", "traversal", "sanitize", "relpath", "openroot", "symlink", "dir"} {
			if strings.Contains(text, kw) {
				scores[oracle.ArchetypePathSanitizer] += weight
			}
		}
		for _, kw := range []string{"url", "uri", "ssrf", "host", "ip", "addr", "redirect", "endpoint", "dial", "netip", "loopback", "origin"} {
			if strings.Contains(text, kw) {
				scores[oracle.ArchetypeSSRFValidator] += weight
			}
		}
		for _, kw := range []string{"auth", "token", "bearer", "jwt", "allowlist", "allow", "deny", "guard", "regex", "regexp", "match", "permission", "rbac", "role", "scope", "verify", "validate", "check", "csrf"} {
			if strings.Contains(text, kw) {
				scores[oracle.ArchetypeAuthRegex] += weight
			}
		}
		for _, kw := range []string{"parse", "decode", "unmarshal", "read", "lex", "scan", "load", "extract", "deserialize", "json", "xml", "yaml", "toml", "csv"} {
			if strings.Contains(text, kw) {
				scores[oracle.ArchetypeParser] += weight
			}
		}
	}

	addKeywordScores(sigText, 3)

	if fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok || sel.Sel == nil {
				return true
			}
			call := strings.ToLower(pkgIdent.Name + "." + sel.Sel.Name)
			switch pkgIdent.Name {
			case "filepath":
				scores[oracle.ArchetypePathSanitizer] += 4
			case "url", "net", "netip":
				scores[oracle.ArchetypeSSRFValidator] += 4
			case "regexp", "subtle":
				scores[oracle.ArchetypeAuthRegex] += 4
			case "json", "xml", "yaml", "csv", "strconv", "binary":
				scores[oracle.ArchetypeParser] += 4
			case "os":
				if sel.Sel.Name == "OpenRoot" || sel.Sel.Name == "OpenInRoot" {
					scores[oracle.ArchetypePathSanitizer] += 4
				}
			default:
				addKeywordScores(call, 1)
			}
			return true
		})
	}

	order := []oracle.Archetype{
		oracle.ArchetypePathSanitizer,
		oracle.ArchetypeSSRFValidator,
		oracle.ArchetypeAuthRegex,
		oracle.ArchetypeParser,
	}
	bestArch := oracle.Archetype("")
	bestScore := 0
	for _, a := range order {
		if scores[a] > bestScore {
			bestScore = scores[a]
			bestArch = a
		}
	}
	return bestArch
}
