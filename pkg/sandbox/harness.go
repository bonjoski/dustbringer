package sandbox

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/printer"
	"go/token"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/pkg/mutate"
	"github.com/bonjoski/dustbringer/pkg/oracle"
)

const HarnessFileName = "zz_dustbringer_harness_test.go"

// HarnessArtifact describes a synthesized in-package Go test harness inside the COW workspace.
type HarnessArtifact struct {
	RelPath      string
	PackageDir   string
	PackageName  string
	Nonce        string
	ExpectedObs  int
	TargetPlans  []TargetPlan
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
	idx         int
	plan        TargetPlan
	fn          *ast.FuncDecl
	fset        *token.FileSet
	srcFile     *ast.File
	params      []paramBinding
	payloadIdx  int
	results     []resultBinding
	recvBase    string
	recvIsPtr   bool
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
		fset := inspected.fsetByDecl[fn]
		srcFile := inspected.fileByDecl[fn]

		rt, err := resolveTargetSignature(len(activePlans), plan, fn, fset, srcFile)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", t.FuncName, err))
			continue
		}
		collision := false
		for alias, impPath := range rt.extraImports {
			if prev, exists := neededImports[alias]; exists && prev != impPath {
				skipped = append(skipped, fmt.Sprintf("%s: import alias collision for %q", t.FuncName, alias))
				collision = true
				break
			}
		}
		if collision {
			continue
		}
		for alias, impPath := range rt.extraImports {
			neededImports[alias] = impPath
		}
		expectedObs += len(plan.Mutations)
		activePlans = append(activePlans, plan)
		resolved = append(resolved, rt)
	}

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
	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, skipped, fmt.Errorf("write harness %q: %w", relPath, err)
	}
	if _, werr := f.Write(src); werr != nil {
		_ = f.Close()
		return nil, skipped, fmt.Errorf("write harness bytes %q: %w", relPath, werr)
	}
	if cerr := f.Close(); cerr != nil {
		return nil, skipped, fmt.Errorf("close harness %q: %w", relPath, cerr)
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
		n := params[idx].name
		if isTrustedAnchorParamName(n) {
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

func renderHarnessSource(
	pkgName string,
	nonce string,
	perCallTimeout time.Duration,
	risk PackageRisk,
	targets []resolvedTarget,
	importsMap map[string]string,
) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "// Code generated by dustbringer; DO NOT EDIT.\n")
	fmt.Fprintf(&buf, "package %s\n\n", pkgName)

	// Emit deterministic sorted imports.
	aliases := make([]string, 0, len(importsMap))
	for alias := range importsMap {
		aliases = append(aliases, alias)
	}
	slices.Sort(aliases)
	buf.WriteString("import (\n")
	for _, alias := range aliases {
		impPath := importsMap[alias]
		if path.Base(impPath) == alias {
			fmt.Fprintf(&buf, "\t%s\n", strconv.Quote(impPath))
		} else {
			fmt.Fprintf(&buf, "\t%s %s\n", alias, strconv.Quote(impPath))
		}
	}
	buf.WriteString(")\n\n")

	buf.WriteString(`type dustbringerObs struct {
	TargetIdx       int               ` + "`json:\"target_idx\"`" + `
	MutationIdx     int               ` + "`json:\"mutation_idx\"`" + `
	Panicked        bool              ` + "`json:\"panicked,omitempty\"`" + `
	PanicValue      string            ` + "`json:\"panic_value,omitempty\"`" + `
	TimedOut        bool              ` + "`json:\"timed_out,omitempty\"`" + `
	DurationNS      int64             ` + "`json:\"duration_ns\"`" + `
	AllocBytes      uint64            ` + "`json:\"alloc_bytes\"`" + `
	HasErrorReturn  bool              ` + "`json:\"has_error_return,omitempty\"`" + `
	ReturnedError   bool              ` + "`json:\"returned_error,omitempty\"`" + `
	ErrorText       string            ` + "`json:\"error_text,omitempty\"`" + `
	HasBoolReturn   bool              ` + "`json:\"has_bool_return,omitempty\"`" + `
	ReturnedBool    bool              ` + "`json:\"returned_bool,omitempty\"`" + `
	HasStringReturn bool              ` + "`json:\"has_string_return,omitempty\"`" + `
	ReturnedString  string            ` + "`json:\"returned_string,omitempty\"`" + `
	HTTPStatus      int               ` + "`json:\"http_status,omitempty\"`" + `
	HTTPHeaders     map[string]string ` + "`json:\"http_headers,omitempty\"`" + `
	HTTPBody        string            ` + "`json:\"http_body,omitempty\"`" + `
}

func dustbringerTruncate(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "..."
}

func dustbringerEmitObs(nonce string, obs dustbringerObs) {
	obs.PanicValue = dustbringerTruncate(obs.PanicValue, 4096)
	obs.ErrorText = dustbringerTruncate(obs.ErrorText, 4096)
	obs.ReturnedString = dustbringerTruncate(obs.ReturnedString, 4096)
	obs.HTTPBody = dustbringerTruncate(obs.HTTPBody, 65536)
	b, err := json.Marshal(obs)
	if err != nil {
		return
	}
	fmt.Fprintf(os.Stdout, "DUSTBRINGER_OBS_%s:%s\n", nonce, b)
}

func dustbringerRunWithTimeout(limit time.Duration, measureAlloc bool, fn func(*dustbringerObs)) dustbringerObs {
	done := make(chan dustbringerObs, 1)
	go func() {
		var obs dustbringerObs
		var mBefore, mAfter runtime.MemStats
		if measureAlloc {
			runtime.ReadMemStats(&mBefore)
		}
		callStart := time.Now()
		defer func() {
			obs.DurationNS = time.Since(callStart).Nanoseconds()
			if measureAlloc {
				runtime.ReadMemStats(&mAfter)
				if mAfter.TotalAlloc >= mBefore.TotalAlloc {
					obs.AllocBytes = mAfter.TotalAlloc - mBefore.TotalAlloc
				}
			}
			if r := recover(); r != nil {
				obs.Panicked = true
				obs.PanicValue = fmt.Sprint(r)
			}
			done <- obs
		}()
		fn(&obs)
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case obs := <-done:
		return obs
	case <-timer.C:
		return dustbringerObs{
			TimedOut:   true,
			DurationNS: limit.Nanoseconds(),
		}
	}
}
`)

	fmt.Fprintf(&buf, "\nfunc TestDustbringerHarness(t *testing.T) {\n")
	fmt.Fprintf(&buf, "\tconst nonce = %s\n", strconv.Quote(nonce))
	fmt.Fprintf(&buf, "\tconst callTimeout = time.Duration(%d)\n", perCallTimeout.Nanoseconds())
	buf.WriteString("\t_ = strings.Clone\n")
	buf.WriteString("\t_ = time.Now\n")
	buf.WriteString("\thadPriorTimeout := false\n\n")

	for _, rt := range targets {
		renderTargetBlock(&buf, rt, risk)
	}

	buf.WriteString("}\n")

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format synthesized harness: %w\n%s", err, buf.String())
	}
	return formatted, nil
}

func renderTargetBlock(buf *bytes.Buffer, rt resolvedTarget, risk PackageRisk) {
	fmt.Fprintf(buf, "\t// Target %d: %s (%s)\n", rt.idx, rt.plan.Target.FuncName, rt.plan.Target.Surface)
	buf.WriteString("\tfunc() {\n")

	if rt.recvBase != "" {
		renderReceiverInit(buf, rt.recvBase, rt.recvIsPtr, risk.Constructors)
	}

	if rt.plan.Target.Surface == oracle.SurfaceHTTPHandler {
		renderHTTPTargetMutations(buf, rt)
	} else {
		renderFuncTargetMutations(buf, rt)
	}

	buf.WriteString("\t}()\n\n")
}

func renderReceiverInit(buf *bytes.Buffer, baseType string, wantsPtr bool, ctors map[string]ConstructorInfo) {
	ci, hasCtor := ctors[baseType]
	if hasCtor {
		if ci.ReturnsError {
			fmt.Fprintf(buf, "\t\tctorRes, _ := %s()\n", ci.FuncName)
		} else {
			fmt.Fprintf(buf, "\t\tctorRes := %s()\n", ci.FuncName)
		}
		switch {
		case wantsPtr && ci.ReturnsPtr:
			fmt.Fprintf(buf, "\t\trecv := ctorRes\n")
			fmt.Fprintf(buf, "\t\tif recv == nil {\n\t\t\trecv = &%s{}\n\t\t}\n", baseType)
		case wantsPtr && !ci.ReturnsPtr:
			fmt.Fprintf(buf, "\t\trecv := &ctorRes\n")
		case !wantsPtr && ci.ReturnsPtr:
			fmt.Fprintf(buf, "\t\tvar recv %s\n\t\tif ctorRes != nil {\n\t\t\trecv = *ctorRes\n\t\t}\n", baseType)
		default:
			fmt.Fprintf(buf, "\t\trecv := ctorRes\n")
		}
		return
	}
	if wantsPtr {
		fmt.Fprintf(buf, "\t\trecv := &%s{}\n", baseType)
	} else {
		fmt.Fprintf(buf, "\t\tvar recv %s\n", baseType)
	}
}

func renderHTTPTargetMutations(buf *bytes.Buffer, rt resolvedTarget) {
	buf.WriteString("\t\ttype httpCase struct {\n\t\t\tmethod string\n\t\t\ttarget string\n\t\t\tbody string\n\t\t\theaders [][2]string\n\t\t}\n")
	buf.WriteString("\t\tcases := []httpCase{\n")
	for _, m := range rt.plan.Mutations {
		spec := mutate.HTTPRequestSpec{Method: "GET", Target: "/"}
		if m.HTTP != nil {
			spec = *m.HTTP
		} else if len(m.RawBytes) > 0 {
			spec.Target = string(m.RawBytes)
		}
		if spec.Method == "" {
			spec.Method = "GET"
		}
		if spec.Target == "" {
			spec.Target = "/"
		}
		fmt.Fprintf(buf, "\t\t\t{method: %s, target: %s, body: %s",
			strconv.Quote(spec.Method),
			strconv.Quote(spec.Target),
			strconv.Quote(string(spec.Body)),
		)
		if len(spec.Headers) > 0 {
			keys := make([]string, 0, len(spec.Headers))
			for k := range spec.Headers {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			buf.WriteString(", headers: [][2]string{")
			for _, k := range keys {
				fmt.Fprintf(buf, "{%s, %s}, ", strconv.Quote(k), strconv.Quote(spec.Headers[k]))
			}
			buf.WriteString("}")
		}
		buf.WriteString("},\n")
	}
	buf.WriteString("\t\t}\n")

	callTarget := rt.plan.Target.FuncName
	if rt.recvBase != "" {
		callTarget = "recv." + rt.plan.Target.FuncName
	}

	fmt.Fprintf(buf, `		for mIdx, tc := range cases {
			obs := dustbringerRunWithTimeout(callTimeout, !hadPriorTimeout, func(o *dustbringerObs) {
				var bodyReader *strings.Reader
				var req *http.Request
				if tc.body != "" {
					bodyReader = strings.NewReader(tc.body)
					req = httptest.NewRequest(tc.method, tc.target, bodyReader)
				} else {
					req = httptest.NewRequest(tc.method, tc.target, nil)
				}
				for _, kv := range tc.headers {
					if strings.EqualFold(kv[0], "Host") {
						req.Host = kv[1]
					}
					req.Header.Set(kv[0], kv[1])
				}
				rec := httptest.NewRecorder()
				%s(rec, req)
				res := rec.Result()
				o.HTTPStatus = res.StatusCode
				if len(res.Header) > 0 {
					o.HTTPHeaders = make(map[string]string, len(res.Header))
					for hk, hv := range res.Header {
						o.HTTPHeaders[hk] = strings.Join(hv, ", ")
					}
				}
				bodyStr := rec.Body.String()
				if len(bodyStr) > %d {
					bodyStr = bodyStr[:%d]
				}
				o.HTTPBody = bodyStr
			})
			obs.TargetIdx = %d
			obs.MutationIdx = mIdx
			dustbringerEmitObs(nonce, obs)
			if obs.TimedOut {
				hadPriorTimeout = true
				break
			}
		}
`, callTarget, MaxCapturedHTTPBodyBytes, MaxCapturedHTTPBodyBytes, rt.idx)
}

func renderFuncTargetMutations(buf *bytes.Buffer, rt resolvedTarget) {
	buf.WriteString("\t\tpayloads := []string{\n")
	for _, m := range rt.plan.Mutations {
		fmt.Fprintf(buf, "\t\t\t%s,\n", strconv.Quote(string(m.RawBytes)))
	}
	buf.WriteString("\t\t}\n")

	fmt.Fprintf(buf, "\t\tfor mIdx, payload := range payloads {\n")
	fmt.Fprintf(buf, "\t\t\tobs := dustbringerRunWithTimeout(callTimeout, !hadPriorTimeout, func(o *dustbringerObs) {\n")

	argExprs := make([]string, 0, len(rt.params))
	for i, p := range rt.params {
		if p.isVar {
			continue
		}
		if i == rt.payloadIdx {
			expr := payloadExprForParam(p.kind)
			argName := fmt.Sprintf("arg%d", i)
			fmt.Fprintf(buf, "\t\t\t\t%s := %s\n", argName, expr)
			argExprs = append(argExprs, argName)
			continue
		}
		argName := fmt.Sprintf("arg%d", i)
		switch p.kind {
		case "ctx":
			fmt.Fprintf(buf, "\t\t\t\t%s := context.Background()\n", argName)
		case "string":
			fmt.Fprintf(buf, "\t\t\t\t%s := %s\n", argName, strconv.Quote(trustedDefaultString(p.name)))
		default:
			fmt.Fprintf(buf, "\t\t\t\tvar %s %s\n", argName, p.typeExpr)
		}
		argExprs = append(argExprs, argName)
	}

	callTarget := rt.plan.Target.FuncName
	if rt.recvBase != "" {
		callTarget = "recv." + rt.plan.Target.FuncName
	}

	if len(rt.results) == 0 {
		fmt.Fprintf(buf, "\t\t\t\t%s(%s)\n", callTarget, strings.Join(argExprs, ", "))
	} else {
		var lhs []string
		hasErrIdx, hasBoolIdx, hasStrIdx := -1, -1, -1
		for i, res := range rt.results {
			switch res.kind {
			case "error":
				if hasErrIdx < 0 {
					hasErrIdx = i
					lhs = append(lhs, fmt.Sprintf("res%d", i))
				} else {
					lhs = append(lhs, "_")
				}
			case "bool":
				if hasBoolIdx < 0 {
					hasBoolIdx = i
					lhs = append(lhs, fmt.Sprintf("res%d", i))
				} else {
					lhs = append(lhs, "_")
				}
			case "string":
				if hasStrIdx < 0 {
					hasStrIdx = i
					lhs = append(lhs, fmt.Sprintf("res%d", i))
				} else {
					lhs = append(lhs, "_")
				}
			default:
				lhs = append(lhs, "_")
			}
		}
		fmt.Fprintf(buf, "\t\t\t\t%s := %s(%s)\n", strings.Join(lhs, ", "), callTarget, strings.Join(argExprs, ", "))
		if hasErrIdx >= 0 {
			fmt.Fprintf(buf, "\t\t\t\to.HasErrorReturn = true\n")
			fmt.Fprintf(buf, "\t\t\t\tif res%d != nil {\n\t\t\t\t\to.ReturnedError = true\n\t\t\t\t\to.ErrorText = res%d.Error()\n\t\t\t\t}\n", hasErrIdx, hasErrIdx)
		}
		if hasBoolIdx >= 0 {
			fmt.Fprintf(buf, "\t\t\t\to.HasBoolReturn = true\n")
			fmt.Fprintf(buf, "\t\t\t\to.ReturnedBool = res%d\n", hasBoolIdx)
		}
		if hasStrIdx >= 0 {
			fmt.Fprintf(buf, "\t\t\t\to.HasStringReturn = true\n")
			fmt.Fprintf(buf, "\t\t\t\to.ReturnedString = res%d\n", hasStrIdx)
		}
	}

	fmt.Fprintf(buf, "\t\t\t})\n")
	fmt.Fprintf(buf, "\t\t\tobs.TargetIdx = %d\n", rt.idx)
	fmt.Fprintf(buf, "\t\t\tobs.MutationIdx = mIdx\n")
	fmt.Fprintf(buf, "\t\t\tdustbringerEmitObs(nonce, obs)\n")
	fmt.Fprintf(buf, "\t\t\tif obs.TimedOut {\n\t\t\t\thadPriorTimeout = true\n\t\t\t\tbreak\n\t\t\t}\n")
	fmt.Fprintf(buf, "\t\t}\n")
}

func payloadExprForParam(kind string) string {
	switch kind {
	case "string":
		return "payload"
	case "bytes":
		return "[]byte(payload)"
	case "runes":
		return "[]rune(payload)"
	case "ioreader":
		return "bytes.NewReader([]byte(payload))"
	case "urlptr":
		return "func() *url.URL { u, err := url.Parse(payload); if err != nil { return &url.URL{Path: payload} }; return u }()"
	case "urlval":
		return "func() url.URL { u, err := url.Parse(payload); if err != nil { return url.URL{Path: payload} }; return *u }()"
	case "netipaddr":
		return "func() netip.Addr { a, _ := netip.ParseAddr(payload); return a }()"
	case "netipprefix":
		return "func() netip.Prefix { p, _ := netip.ParsePrefix(payload); return p }()"
	case "netip":
		return "net.ParseIP(payload)"
	default:
		return "payload"
	}
}

func trustedDefaultString(paramName string) string {
	switch {
	case paramName == "base" || paramName == "basedir" || paramName == "root" || paramName == "rootdir" || paramName == "dir" || strings.HasPrefix(paramName, "base"):
		return "/srv/app"
	case paramName == "allowed" || paramName == "allowlist" || strings.HasPrefix(paramName, "allow"):
		return "https://allowed.example"
	case paramName == "pattern" || paramName == "regex":
		return "^[a-zA-Z0-9_-]+$"
	case paramName == "secret" || paramName == "key" || paramName == "expected" || strings.HasPrefix(paramName, "expected"):
		return "expected-secret-token"
	default:
		return ""
	}
}

func injectFuzzSeeds(root *os.Root, inspected *inspectedPackage, target oracle.TargetFunc, mutations []mutate.Mutation) (*FuzzSeedPlan, error) {
	if !token.IsIdentifier(target.FuncName) {
		return nil, fmt.Errorf("%w: invalid fuzz function name %q", ErrFuzzTargetInvalid, target.FuncName)
	}
	declKey := fmt.Sprintf("%s|%s|", target.File, target.FuncName)
	fn, ok := inspected.declByKey[declKey]
	if !ok {
		return nil, fmt.Errorf("%w: declaration %s not found", ErrFuzzTargetInvalid, declKey)
	}
	fset := inspected.fsetByDecl[fn]

	fuzzParamTypes, err := extractFuzzCallbackTypes(fset, fn)
	if err != nil {
		return nil, err
	}

	payloadSlot := -1
	for i, ft := range fuzzParamTypes {
		if ft == "string" || ft == "[]byte" {
			payloadSlot = i
			break
		}
	}
	if payloadSlot < 0 {
		return nil, fmt.Errorf("%w: %s has no string or []byte f.Fuzz parameter", ErrFuzzTargetInvalid, target.FuncName)
	}

	seedDirRel := path.Join("testdata", "fuzz", target.FuncName)
	if target.PackageDir != "." && target.PackageDir != "" {
		seedDirRel = path.Join(target.PackageDir, seedDirRel)
	}
	if err := root.MkdirAll(seedDirRel, 0o750); err != nil {
		return nil, fmt.Errorf("create fuzz seed dir %q: %w", seedDirRel, err)
	}

	plan := &FuzzSeedPlan{
		Target:     target,
		SeedDirRel: seedDirRel,
		Mutations:  make([]mutate.Mutation, len(mutations)),
		SeedNames:  make([]string, len(mutations)),
	}

	for i, m := range mutations {
		plan.Mutations[i] = m.Clone()
		seedName := fmt.Sprintf("dustbringer_%04d", i)
		plan.SeedNames[i] = seedName

		content := formatGoTestFuzzV1(fuzzParamTypes, payloadSlot, m.RawBytes)
		relFile := path.Join(seedDirRel, seedName)
		f, err := root.OpenFile(relFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, fmt.Errorf("write fuzz seed %q: %w", relFile, err)
		}
		if _, werr := f.WriteString(content); werr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("write fuzz seed content %q: %w", relFile, werr)
		}
		if cerr := f.Close(); cerr != nil {
			return nil, fmt.Errorf("close fuzz seed %q: %w", relFile, cerr)
		}
	}

	return plan, nil
}

func extractFuzzCallbackTypes(fset *token.FileSet, fn *ast.FuncDecl) ([]string, error) {
	if fn.Type == nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return nil, fmt.Errorf("%w: unexpected Fuzz* signature", ErrFuzzTargetInvalid)
	}
	fParamName := "f"
	if len(fn.Type.Params.List[0].Names) > 0 && fn.Type.Params.List[0].Names[0] != nil {
		fParamName = fn.Type.Params.List[0].Names[0].Name
	}

	var found []string
	var findErr error
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if found != nil || findErr != nil {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "Fuzz" {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != fParamName {
			return true
		}
		flit, ok := call.Args[0].(*ast.FuncLit)
		if !ok || flit.Type == nil || flit.Type.Params == nil {
			findErr = fmt.Errorf("%w: f.Fuzz argument must be a func literal", ErrFuzzTargetInvalid)
			return false
		}
		var types []string
		for _, field := range flit.Type.Params.List {
			ts := formatASTExpr(fset, field.Type)
			n := len(field.Names)
			if n == 0 {
				n = 1
			}
			for i := 0; i < n; i++ {
				types = append(types, ts)
			}
		}
		if len(types) < 2 || types[0] != "*testing.T" {
			findErr = fmt.Errorf("%w: f.Fuzz callback must begin with *testing.T", ErrFuzzTargetInvalid)
			return false
		}
		found = types[1:]
		return false
	})

	if findErr != nil {
		return nil, findErr
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%w: no f.Fuzz(...) callback found in %s", ErrFuzzTargetInvalid, fn.Name.Name)
	}
	for _, ft := range found {
		if !isSupportedFuzzSeedType(ft) {
			return nil, fmt.Errorf("%w: unsupported fuzz corpus v1 parameter type %q", ErrFuzzTargetInvalid, ft)
		}
	}
	return found, nil
}

func isSupportedFuzzSeedType(t string) bool {
	switch t {
	case "string", "[]byte", "bool", "byte", "rune",
		"float32", "float64",
		"int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64":
		return true
	default:
		return false
	}
}

func formatGoTestFuzzV1(paramTypes []string, payloadSlot int, raw []byte) string {
	var b strings.Builder
	b.WriteString("go test fuzz v1\n")
	for i, pt := range paramTypes {
		if i == payloadSlot {
			switch pt {
			case "string":
				fmt.Fprintf(&b, "string(%s)\n", strconv.Quote(string(raw)))
			case "[]byte":
				fmt.Fprintf(&b, "[]byte(%s)\n", strconv.Quote(string(raw)))
			}
			continue
		}
		switch pt {
		case "string":
			b.WriteString("string(\"\")\n")
		case "[]byte":
			b.WriteString("[]byte(\"\")\n")
		case "bool":
			b.WriteString("bool(false)\n")
		case "byte":
			b.WriteString("byte(0)\n")
		case "rune":
			b.WriteString("rune(0)\n")
		default:
			fmt.Fprintf(&b, "%s(0)\n", pt)
		}
	}
	return b.String()
}
