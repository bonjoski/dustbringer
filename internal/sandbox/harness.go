package sandbox

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

const HarnessFileName = "zz_dustbringer_harness_test.go"

// HarnessArtifact describes a synthesized in-package Go test harness inside the COW workspace.
type HarnessArtifact struct {
	RelPath     string
	PackageDir  string
	PackageName string
	Nonce       string
	ExpectedObs int
	TargetPlans []TargetPlan
}

// FuzzSeedPlan describes synthesized go test fuzz v1 seed files for one Fuzz* target.
type FuzzSeedPlan struct {
	Target     oracle.TargetFunc
	SeedDirRel string
	Mutations  []mutate.Mutation
	SeedNames  []string
}

type paramBinding struct {
	kind     string // "string", "bytes", "runes", "ioreader", "urlptr", "urlval", "netipaddr", "netipprefix", "netip", "ctx", "zero"
	typeExpr string
	expr     ast.Expr
	name     string
	isVar    bool
}

type resultBinding struct {
	kind string // "error", "bool", "string", "ignore"
}

type resolvedTarget struct {
	idx          int
	plan         TargetPlan
	fn           *ast.FuncDecl
	fset         *token.FileSet
	srcFile      *ast.File
	params       []paramBinding
	payloadIdx   int
	results      []resultBinding
	recvBase     string
	recvIsPtr    bool
	extraImports map[string]string // alias -> import path
}

func formatASTExpr(fset *token.FileSet, node any) string {
	if node == nil {
		return ""
	}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, node); err != nil {
		return ""
	}
	return buf.String()
}

func synthesizePackageHarness(
	root *os.Root,
	inspected *inspectedPackage,
	pkgDir, pkgName string,
	plans []TargetPlan,
	nonce string,
	perCallTimeout time.Duration,
) (*HarnessArtifact, []string, error) {
	if !token.IsIdentifier(pkgName) {
		return nil, nil, fmt.Errorf("%w: invalid Go package name %q", ErrInvalidSandboxPath, pkgName)
	}
	if perCallTimeout <= 0 {
		perCallTimeout = DefaultPerCallTimeout
	}

	resolved, activePlans, neededImports, expectedObs, skipped := resolveHarnessTargets(inspected, pkgDir, plans)
	if len(activePlans) == 0 {
		return nil, skipped, nil
	}

	src, err := renderHarnessSource(pkgName, nonce, perCallTimeout, inspected.risk, resolved, neededImports)
	if err != nil {
		return nil, skipped, err
	}

	relPath := HarnessFileName
	if pkgDir != "." && pkgDir != "" {
		relPath = path.Join(pkgDir, HarnessFileName)
	}
	if err := writeHarnessFile(root, relPath, src); err != nil {
		return nil, skipped, err
	}

	return &HarnessArtifact{
		RelPath:     relPath,
		PackageDir:  pkgDir,
		PackageName: pkgName,
		Nonce:       nonce,
		ExpectedObs: expectedObs,
		TargetPlans: activePlans,
	}, skipped, nil
}

func resolveHarnessTargets(
	inspected *inspectedPackage,
	pkgDir string,
	plans []TargetPlan,
) ([]resolvedTarget, []TargetPlan, map[string]string, int, []string) {
	resolved := make([]resolvedTarget, 0, len(plans))
	neededImports := map[string]string{
		"json":    "encoding/json",
		"fmt":     "fmt",
		"os":      "os",
		"runtime": "runtime",
		"strings": "strings",
		"testing": "testing",
		"time":    "time",
	}

	var activePlans []TargetPlan
	var skipped []string
	expectedObs := 0

	for _, plan := range plans {
		t := plan.Target
		if !token.IsIdentifier(t.FuncName) {
			skipped = append(skipped, fmt.Sprintf("%s: invalid identifier", t.FuncName))
			continue
		}
		declKey := fmt.Sprintf("%s|%s|%s", t.File, t.FuncName, t.ReceiverType)
		fn, ok := inspected.declByKey[declKey]
		if !ok {
			skipped = append(skipped, fmt.Sprintf("%s: declaration not found in %s", t.FuncName, pkgDir))
			continue
		}
		rt, err := resolveTargetSignature(len(activePlans), plan, fn, inspected.fsetByDecl[fn], inspected.fileByDecl[fn])
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", t.FuncName, err))
			continue
		}
		if collisionAlias := findImportCollision(neededImports, rt.extraImports); collisionAlias != "" {
			skipped = append(skipped, fmt.Sprintf("%s: import alias collision for %q", t.FuncName, collisionAlias))
			continue
		}
		for alias, impPath := range rt.extraImports {
			neededImports[alias] = impPath
		}
		expectedObs += len(plan.Mutations)
		activePlans = append(activePlans, plan)
		resolved = append(resolved, rt)
	}
	return resolved, activePlans, neededImports, expectedObs, skipped
}

func findImportCollision(existing, extra map[string]string) string {
	for alias, impPath := range extra {
		if prev, exists := existing[alias]; exists && prev != impPath {
			return alias
		}
	}
	return ""
}

func writeHarnessFile(root *os.Root, relPath string, src []byte) error {
	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write harness %q: %w", relPath, err)
	}
	if _, werr := f.Write(src); werr != nil {
		_ = f.Close()
		return fmt.Errorf("write harness bytes %q: %w", relPath, werr)
	}
	if cerr := f.Close(); cerr != nil {
		return fmt.Errorf("close harness %q: %w", relPath, cerr)
	}
	return nil
}

func resolveTargetSignature(idx int, plan TargetPlan, fn *ast.FuncDecl, fset *token.FileSet, srcFile *ast.File) (resolvedTarget, error) {
	rt := resolvedTarget{
		idx:          idx,
		plan:         plan,
		fn:           fn,
		fset:         fset,
		srcFile:      srcFile,
		payloadIdx:   -1,
		extraImports: make(map[string]string),
	}

	if plan.Target.ReceiverType != "" {
		rawRecv := strings.TrimSpace(plan.Target.ReceiverType)
		if strings.HasPrefix(rawRecv, "*") {
			rt.recvIsPtr = true
			rt.recvBase = strings.TrimSpace(strings.TrimPrefix(rawRecv, "*"))
		} else {
			rt.recvBase = rawRecv
		}
		if !token.IsIdentifier(rt.recvBase) {
			return rt, fmt.Errorf("unsupported receiver type %q", plan.Target.ReceiverType)
		}
	}

	fileImports := collectFileImports(srcFile)

	if plan.Target.Surface == oracle.SurfaceHTTPHandler {
		rt.extraImports["http"] = "net/http"
		rt.extraImports["httptest"] = "net/http/httptest"
		return rt, nil
	}

	if fn.Type != nil && fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			typeStr := formatASTExpr(fset, field.Type)
			_, isEllipsis := field.Type.(*ast.Ellipsis)
			names := field.Names
			if len(names) == 0 {
				names = []*ast.Ident{{Name: ""}}
			}
			for _, id := range names {
				b := classifyParamType(typeStr, id.Name, isEllipsis)
				b.expr = field.Type
				rt.params = append(rt.params, b)
			}
		}
	}

	rt.payloadIdx = selectPayloadParamIndex(rt.params)
	if rt.payloadIdx < 0 {
		return rt, fmt.Errorf("no fuzz-injectable parameter in %s", plan.Target.Signature)
	}
	for i, b := range rt.params {
		if b.isVar {
			continue
		}
		addRequiredImportsForType(b, i == rt.payloadIdx, fileImports, rt.extraImports)
	}

	if fn.Type != nil && fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			typeStr := formatASTExpr(fset, field.Type)
			count := len(field.Names)
			if count == 0 {
				count = 1
			}
			kind := classifyResultType(typeStr)
			for i := 0; i < count; i++ {
				rt.results = append(rt.results, resultBinding{kind: kind})
			}
		}
	}

	return rt, nil
}

func collectFileImports(af *ast.File) map[string]string {
	out := make(map[string]string)
	if af == nil {
		return out
	}
	for _, imp := range af.Imports {
		if imp.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := path.Base(impPath)
		if imp.Name != nil && imp.Name.Name != "" {
			alias = imp.Name.Name
		}
		if alias != "_" && alias != "." {
			out[alias] = impPath
		}
	}
	return out
}

func classifyParamType(typeStr, name string, isVariadic bool) paramBinding {
	b := paramBinding{typeExpr: typeStr, name: strings.ToLower(name), isVar: isVariadic}
	if isVariadic {
		b.kind = "zero"
		return b
	}
	switch typeStr {
	case "string":
		b.kind = "string"
	case "[]byte":
		b.kind = "bytes"
	case "[]rune":
		b.kind = "runes"
	case "io.Reader":
		b.kind = "ioreader"
	case "*url.URL":
		b.kind = "urlptr"
	case "url.URL":
		b.kind = "urlval"
	case "netip.Addr":
		b.kind = "netipaddr"
	case "netip.Prefix":
		b.kind = "netipprefix"
	case "net.IP":
		b.kind = "netip"
	case "context.Context":
		b.kind = "ctx"
	default:
		b.kind = "zero"
	}
	return b
}

func addRequiredImportsForType(b paramBinding, isPayload bool, fileImports, dst map[string]string) {
	if isPayload {
		switch b.kind {
		case "ioreader":
			dst["bytes"] = "bytes"
		case "urlptr", "urlval":
			dst["url"] = "net/url"
		case "netipaddr", "netipprefix":
			dst["netip"] = "net/netip"
		case "netip":
			dst["net"] = "net"
		}
		return
	}

	switch b.kind {
	case "ctx":
		dst["context"] = "context"
	case "ioreader":
		dst["io"] = "io"
	default:
		if b.expr != nil {
			ast.Inspect(b.expr, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok {
					if impPath, exists := fileImports[id.Name]; exists {
						dst[id.Name] = impPath
					}
				}
				return true
			})
		}
	}
}

func selectPayloadParamIndex(params []paramBinding) int {
	var candidates []int
	for i, p := range params {
		switch p.kind {
		case "string", "bytes", "runes", "ioreader", "urlptr", "urlval", "netipaddr", "netipprefix", "netip":
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		return -1
	}
	if len(candidates) == 1 {
		return candidates[0]
	}

	// Prefer parameters whose name indicates untrusted input rather than trusted root/allowlist anchors.
	for _, idx := range candidates {
		if isTrustedAnchorParamName(params[idx].name) {
			continue
		}
		return idx
	}
	return candidates[len(candidates)-1]
}

func isTrustedAnchorParamName(name string) bool {
	switch name {
	case "base", "basedir", "root", "rootdir", "dir", "prefix", "allowed", "allowlist", "expected", "secret", "key", "pattern", "regex":
		return true
	}
	return strings.HasPrefix(name, "base") || strings.HasPrefix(name, "allow") || strings.HasPrefix(name, "expected")
}

func classifyResultType(typeStr string) string {
	switch typeStr {
	case "error":
		return "error"
	case "bool":
		return "bool"
	case "string":
		return "string"
	default:
		return "ignore"
	}
}
