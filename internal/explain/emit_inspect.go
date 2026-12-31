package explain

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/dustbringer/internal/target"
)

func inspectPackageForEmit(repoRoot *os.Root, pkgDir string) (*pkgInspection, error) {
	entries, err := fs.ReadDir(repoRoot.FS(), pkgDir)
	if err != nil {
		return nil, fmt.Errorf("read package dir %q: %w", pkgDir, err)
	}
	insp := &pkgInspection{
		constructors: make(map[string]constructorInfo),
		declByKey:    make(map[string]*ast.FuncDecl),
		fileByDecl:   make(map[*ast.FuncDecl]*ast.File),
		fsetByDecl:   make(map[*ast.FuncDecl]*token.FileSet),
	}

	var prodPkg, testPkg string
	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&fs.ModeSymlink != 0 {
			if ent.Type()&fs.ModeSymlink != 0 && strings.HasSuffix(ent.Name(), ".go") {
				return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, path.Join(pkgDir, ent.Name()))
			}
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, SecurityTestSuffix) {
			continue
		}
		rel := name
		if pkgDir != "." {
			rel = path.Join(pkgDir, name)
		}
		fset, af, ok, err := readAndParseGoFile(repoRoot, rel)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if af.Name != nil && af.Name.Name != "" {
			if strings.HasSuffix(name, "_test.go") {
				if testPkg == "" {
					testPkg = af.Name.Name
				}
			} else if prodPkg == "" {
				prodPkg = af.Name.Name
			}
		}
		recordFileDecls(insp, rel, fset, af)
	}

	if prodPkg != "" {
		insp.pkgName = prodPkg
	} else {
		insp.pkgName = testPkg
	}
	return insp, nil
}

func readAndParseGoFile(repoRoot *os.Root, rel string) (*token.FileSet, *ast.File, bool, error) {
	linfo, err := repoRoot.Lstat(rel)
	if err != nil {
		return nil, nil, false, fmt.Errorf("lstat %q: %w", rel, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, false, fmt.Errorf("%w: %s", ErrSymlinkRefused, rel)
	}
	if !linfo.Mode().IsRegular() || linfo.Size() > target.MaxSourceFileBytes {
		return nil, nil, false, nil
	}
	f, err := repoRoot.OpenFile(rel, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return nil, nil, false, fmt.Errorf("open %q: %w", rel, err)
	}
	raw, rerr := io.ReadAll(io.LimitReader(f, target.MaxSourceFileBytes+1))
	_ = f.Close()
	if rerr != nil || len(raw) > target.MaxSourceFileBytes {
		return nil, nil, false, nil
	}
	fset := token.NewFileSet()
	af, perr := parser.ParseFile(fset, rel, raw, 0)
	if perr != nil {
		return nil, nil, false, nil
	}
	return fset, af, true, nil
}

func recordFileDecls(insp *pkgInspection, rel string, fset *token.FileSet, af *ast.File) {
	for _, decl := range af.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		recvStr := ""
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			recvStr = formatExpr(fset, fn.Recv.List[0].Type)
		}
		key := fmt.Sprintf("%s|%s|%s", rel, fn.Name.Name, recvStr)
		insp.declByKey[key] = fn
		insp.fileByDecl[fn] = af
		insp.fsetByDecl[fn] = fset

		if fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "New") &&
			(fn.Type.Params == nil || len(fn.Type.Params.List) == 0) {
			if typeName, ci, ok := parseZeroArgCtor(fset, fn); ok {
				if _, exists := insp.constructors[typeName]; !exists {
					insp.constructors[typeName] = ci
				}
			}
		}
	}
}

func parseZeroArgCtor(fset *token.FileSet, fn *ast.FuncDecl) (string, constructorInfo, bool) {
	if fn.Type.Results == nil {
		return "", constructorInfo{}, false
	}
	var types []string
	for _, fld := range fn.Type.Results.List {
		ts := formatExpr(fset, fld.Type)
		n := len(fld.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			types = append(types, ts)
		}
	}
	if len(types) < 1 || len(types) > 2 {
		return "", constructorInfo{}, false
	}
	if len(types) == 2 && types[1] != "error" {
		return "", constructorInfo{}, false
	}
	ret := types[0]
	isPtr := strings.HasPrefix(ret, "*")
	base := strings.TrimSpace(strings.TrimPrefix(ret, "*"))
	if !token.IsIdentifier(base) {
		return "", constructorInfo{}, false
	}
	return base, constructorInfo{
		funcName:     fn.Name.Name,
		returnsPtr:   isPtr,
		returnsError: len(types) == 2,
	}, true
}

func resolveDeclForEmit(cx oracle.Counterexample, fn *ast.FuncDecl, fset *token.FileSet, srcFile *ast.File) (resolvedDecl, error) {
	rd := resolvedDecl{
		cx:           cx,
		fn:           fn,
		fset:         fset,
		srcFile:      srcFile,
		payloadIdx:   -1,
		extraImports: make(map[string]string),
	}

	if err := resolveDeclReceiver(cx.Target.ReceiverType, &rd); err != nil {
		return rd, err
	}
	addFailureClassImports(cx.FailureClass, rd.extraImports)

	if cx.Target.Surface == oracle.SurfaceHTTPHandler {
		if err := resolveHTTPDeclImports(cx, &rd); err != nil {
			return rd, err
		}
		return rd, nil
	}

	if len(cx.RawBytes) > 256 && isUniformBytes(cx.RawBytes) {
		rd.extraImports["strings"] = "strings"
	}

	if err := resolveDeclParams(&rd, collectImports(srcFile)); err != nil {
		return rd, err
	}
	resolveDeclResults(&rd)
	return rd, nil
}

func resolveDeclReceiver(rawRecvType string, rd *resolvedDecl) error {
	if rawRecvType == "" {
		return nil
	}
	rawRecv := strings.TrimSpace(rawRecvType)
	if strings.HasPrefix(rawRecv, "*") {
		rd.recvIsPtr = true
		rd.recvBase = strings.TrimSpace(strings.TrimPrefix(rawRecv, "*"))
	} else {
		rd.recvBase = rawRecv
	}
	if !token.IsIdentifier(rd.recvBase) {
		return fmt.Errorf("unsupported receiver type %q", rawRecvType)
	}
	return nil
}

func addFailureClassImports(failureClass string, dst map[string]string) {
	if failureClass == oracle.FailureReDoS || failureClass == oracle.FailureHang {
		dst["time"] = "time"
	}
	if failureClass == oracle.FailureOOM {
		dst["runtime"] = "runtime"
	}
}

func resolveHTTPDeclImports(cx oracle.Counterexample, rd *resolvedDecl) error {
	usesHTTP, usesStrings, err := validateHTTPInputExpr(cx.InputExpr)
	if err != nil {
		return err
	}
	if usesHTTP {
		rd.extraImports["http"] = "net/http"
	}
	rd.extraImports["httptest"] = "net/http/httptest"
	if usesStrings || cx.FailureClass != oracle.FailurePanic {
		rd.extraImports["strings"] = "strings"
	}
	return nil
}

func resolveDeclParams(rd *resolvedDecl, fileImports map[string]string) error {
	if rd.fn.Type != nil && rd.fn.Type.Params != nil {
		for _, fld := range rd.fn.Type.Params.List {
			typeStr := formatExpr(rd.fset, fld.Type)
			_, isVar := fld.Type.(*ast.Ellipsis)
			names := fld.Names
			if len(names) == 0 {
				names = []*ast.Ident{{Name: ""}}
			}
			for _, id := range names {
				p := classifyParam(typeStr, id.Name, isVar)
				p.expr = fld.Type
				rd.params = append(rd.params, p)
			}
		}
	}

	rd.payloadIdx = pickPayloadParam(rd.params)
	if rd.payloadIdx < 0 {
		return fmt.Errorf("no injectable parameter in %s", rd.cx.Target.Signature)
	}
	for i, p := range rd.params {
		if !p.isVar {
			addParamImports(p, i == rd.payloadIdx, fileImports, rd.extraImports)
		}
	}
	return nil
}

func resolveDeclResults(rd *resolvedDecl) {
	if rd.fn.Type != nil && rd.fn.Type.Results != nil {
		for _, fld := range rd.fn.Type.Results.List {
			typeStr := formatExpr(rd.fset, fld.Type)
			n := len(fld.Names)
			if n == 0 {
				n = 1
			}
			k := classifyResult(typeStr)
			for i := 0; i < n; i++ {
				rd.results = append(rd.results, resultInfo{kind: k})
			}
		}
	}

	if rd.cx.Target.Archetype == oracle.ArchetypePathSanitizer && rd.cx.FailureClass == oracle.FailureBypass {
		for _, r := range rd.results {
			if r.kind == "string" {
				rd.extraImports["strings"] = "strings"
				rd.extraImports["unicode"] = "unicode"
				break
			}
		}
	}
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

func collectImports(af *ast.File) map[string]string {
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

func classifyParam(typeStr, name string, isVar bool) paramInfo {
	p := paramInfo{typeExpr: typeStr, name: strings.ToLower(name), isVar: isVar}
	if isVar {
		p.kind = "zero"
		return p
	}
	switch typeStr {
	case "string":
		p.kind = "string"
	case "[]byte":
		p.kind = "bytes"
	case "[]rune":
		p.kind = "runes"
	case "io.Reader":
		p.kind = "ioreader"
	case "*url.URL":
		p.kind = "urlptr"
	case "url.URL":
		p.kind = "urlval"
	case "netip.Addr":
		p.kind = "netipaddr"
	case "netip.Prefix":
		p.kind = "netipprefix"
	case "net.IP":
		p.kind = "netip"
	case "context.Context":
		p.kind = "ctx"
	default:
		p.kind = "zero"
	}
	return p
}

func addParamImports(p paramInfo, isPayload bool, fileImports, dst map[string]string) {
	if isPayload {
		switch p.kind {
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
	switch p.kind {
	case "ctx":
		dst["context"] = "context"
	case "ioreader":
		dst["io"] = "io"
	default:
		if p.expr != nil {
			ast.Inspect(p.expr, func(n ast.Node) bool {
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

func pickPayloadParam(params []paramInfo) int {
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
	for _, idx := range candidates {
		n := params[idx].name
		switch n {
		case "base", "basedir", "root", "rootdir", "dir", "prefix", "allowed", "allowlist", "expected", "secret", "key", "pattern", "regex":
			continue
		}
		if strings.HasPrefix(n, "base") || strings.HasPrefix(n, "allow") || strings.HasPrefix(n, "expected") {
			continue
		}
		return idx
	}
	return candidates[len(candidates)-1]
}

func classifyResult(typeStr string) string {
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

func validateHTTPInputExpr(raw string) (usesHTTP bool, usesStrings bool, err error) {
	expr, perr := parser.ParseExpr(raw)
	if perr != nil {
		return false, false, fmt.Errorf("%w: invalid HTTP InputExpr: %w", ErrInvalidEmitPath, perr)
	}
	if ok, sUsed := isSafeNewRequestCall(expr); ok {
		return false, sUsed, nil
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false, false, fmt.Errorf("%w: disallowed HTTP InputExpr form", ErrInvalidEmitPath)
	}
	flit, ok := call.Fun.(*ast.FuncLit)
	if !ok || flit.Type == nil || flit.Body == nil || flit.Type.Params != nil && len(flit.Type.Params.List) != 0 {
		return false, false, fmt.Errorf("%w: disallowed HTTP InputExpr closure", ErrInvalidEmitPath)
	}
	usesHTTP = true
	stmts := flit.Body.List
	if len(stmts) < 2 {
		return false, false, fmt.Errorf("%w: malformed HTTP InputExpr closure", ErrInvalidEmitPath)
	}
	assign, ok := stmts[0].(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return false, false, fmt.Errorf("%w: HTTP InputExpr must initialize req", ErrInvalidEmitPath)
	}
	lhsID, ok := assign.Lhs[0].(*ast.Ident)
	okNewReq, sUsed := isSafeNewRequestCall(assign.Rhs[0])
	if !ok || lhsID.Name != "req" || !okNewReq {
		return false, false, fmt.Errorf("%w: invalid req initializer in HTTP InputExpr", ErrInvalidEmitPath)
	}
	usesStrings = sUsed
	for _, st := range stmts[1 : len(stmts)-1] {
		if err := validateHTTPClosureStmt(st); err != nil {
			return false, false, err
		}
	}
	ret, ok := stmts[len(stmts)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false, false, fmt.Errorf("%w: HTTP InputExpr must return req", ErrInvalidEmitPath)
	}
	retID, ok := ret.Results[0].(*ast.Ident)
	if !ok || retID.Name != "req" {
		return false, false, fmt.Errorf("%w: HTTP InputExpr must return req", ErrInvalidEmitPath)
	}
	return usesHTTP, usesStrings, nil
}

func validateHTTPClosureStmt(st ast.Stmt) error {
	switch s := st.(type) {
	case *ast.AssignStmt:
		if s.Tok != token.ASSIGN || len(s.Lhs) != 1 || len(s.Rhs) != 1 || !isIdentSelector(s.Lhs[0], "req", "Host") || !isStringLit(s.Rhs[0]) {
			return fmt.Errorf("%w: disallowed assignment in HTTP InputExpr", ErrInvalidEmitPath)
		}
	case *ast.ExprStmt:
		c, ok := s.X.(*ast.CallExpr)
		if !ok || len(c.Args) != 2 || !isStringLit(c.Args[0]) || !isStringLit(c.Args[1]) {
			return fmt.Errorf("%w: disallowed call in HTTP InputExpr", ErrInvalidEmitPath)
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "Set" || !isIdentSelector(sel.X, "req", "Header") {
			return fmt.Errorf("%w: disallowed method call in HTTP InputExpr", ErrInvalidEmitPath)
		}
	default:
		return fmt.Errorf("%w: disallowed statement in HTTP InputExpr", ErrInvalidEmitPath)
	}
	return nil
}

func isSafeNewRequestCall(e ast.Expr) (ok bool, usesStrings bool) {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 3 || !isIdentSelector(call.Fun, "httptest", "NewRequest") {
		return false, false
	}
	if !isStringLit(call.Args[0]) || !isStringLit(call.Args[1]) {
		return false, false
	}
	return isSafeBodyExpr(call.Args[2])
}

func isSafeBodyExpr(e ast.Expr) (ok bool, usesStrings bool) {
	if id, isID := e.(*ast.Ident); isID && id.Name == "nil" {
		return true, false
	}
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !isIdentSelector(call.Fun, "strings", "NewReader") {
		return false, false
	}
	return isSafeStringExpr(call.Args[0]), true
}

func isSafeStringExpr(e ast.Expr) bool {
	if isStringLit(e) {
		return true
	}
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 || !isIdentSelector(call.Fun, "strings", "Repeat") {
		return false
	}
	lit, ok := call.Args[1].(*ast.BasicLit)
	return isStringLit(call.Args[0]) && ok && lit.Kind == token.INT
}

func isIdentSelector(e ast.Expr, obj, selName string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != selName {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == obj
}

func isStringLit(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}
