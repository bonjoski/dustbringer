package sandbox

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/bonjoski/dustbringer/internal/target"
)

type parsedPackageFile struct {
	relPath string
	fset    *token.FileSet
	file    *ast.File
}

type inspectedPackage struct {
	risk         PackageRisk
	files        map[string]parsedPackageFile
	declByKey    map[string]*ast.FuncDecl
	fileByDecl   map[*ast.FuncDecl]*ast.File
	fsetByDecl   map[*ast.FuncDecl]*token.FileSet
	localImports []string
}

// InspectPackageRisk inspects all .go files inside pkgDir (and transitive in-repo
// package imports resolved via go.mod) under root confinement, collecting static
// security risk signals (CGO, os/exec, os.StartProcess, syscall exec, unsafe, init(),
// TestMain, //go:generate) and zero-arg constructor signatures.
func InspectPackageRisk(root *os.Root, pkgDir string) (PackageRisk, error) {
	inspected, err := inspectPackage(root, pkgDir)
	if err != nil {
		return PackageRisk{}, err
	}
	return inspected.risk, nil
}

func inspectPackage(root *os.Root, pkgDir string) (*inspectedPackage, error) {
	modPath := readModulePathConfined(root)
	visited := make(map[string]bool)
	out, err := inspectSinglePackage(root, pkgDir, modPath, visited)
	if err != nil {
		return nil, err
	}

	// Recursively inspect transitive in-repo package imports so Tier 2 risk
	// (CGO/exec/unsafe/init/go:generate) in imported internal helpers cannot bypass Tier 2.
	queue := append([]string(nil), out.localImports...)
	for len(queue) > 0 {
		subDir := queue[0]
		queue = queue[1:]
		if visited[subDir] {
			continue
		}
		sub, subErr := inspectSinglePackage(root, subDir, modPath, visited)
		if subErr != nil {
			// Fail closed to Tier 2 when an in-repo dependency cannot be inspected cleanly.
			out.risk.HasExec = true
			continue
		}
		mergeTransitiveRisk(&out.risk, sub.risk)
		queue = append(queue, sub.localImports...)
	}

	return out, nil
}

func inspectSinglePackage(root *os.Root, pkgDir, modPath string, visited map[string]bool) (*inspectedPackage, error) {
	cleanDir := path.Clean(strings.TrimSpace(pkgDir))
	if cleanDir == "" {
		cleanDir = "."
	}
	if cleanDir != "." {
		if _, ok := target.ValidateRepoRelPath(cleanDir); !ok {
			return nil, fmt.Errorf("%w: unsafe package dir %q", target.ErrInvalidRepoPath, pkgDir)
		}
	}
	visited[cleanDir] = true

	entries, err := fs.ReadDir(root.FS(), cleanDir)
	if err != nil {
		return nil, fmt.Errorf("read package dir %q: %w", cleanDir, err)
	}

	out := &inspectedPackage{
		risk: PackageRisk{
			PackageDir:   cleanDir,
			Constructors: make(map[string]ConstructorInfo),
		},
		files:      make(map[string]parsedPackageFile),
		declByKey:  make(map[string]*ast.FuncDecl),
		fileByDecl: make(map[*ast.FuncDecl]*ast.File),
		fsetByDecl: make(map[*ast.FuncDecl]*token.FileSet),
	}

	var prodPkgName, testPkgName string
	seenLocal := make(map[string]bool)

	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&fs.ModeSymlink != 0 {
			if ent.Type()&fs.ModeSymlink != 0 && strings.HasSuffix(ent.Name(), ".go") {
				return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, path.Join(cleanDir, ent.Name()))
			}
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		rel := name
		if cleanDir != "." {
			rel = path.Join(cleanDir, name)
		}

		fset, af, err := parseConfinedGoWithComments(root, rel)
		if err != nil {
			return nil, err
		}
		isTestFile := strings.HasSuffix(name, "_test.go")
		if af.Name != nil && af.Name.Name != "" {
			if !isTestFile {
				if prodPkgName == "" {
					prodPkgName = af.Name.Name
				}
			} else if testPkgName == "" {
				testPkgName = af.Name.Name
			}
		}

		out.files[rel] = parsedPackageFile{relPath: rel, fset: fset, file: af}
		scanFileRisk(out, rel, fset, af, isTestFile, modPath, seenLocal)
	}

	if prodPkgName != "" {
		out.risk.PackageName = prodPkgName
	} else if testPkgName != "" {
		out.risk.PackageName = strings.TrimSuffix(testPkgName, "_test")
	}

	return out, nil
}

func mergeTransitiveRisk(dst *PackageRisk, dep PackageRisk) {
	if dep.HasCGO {
		dst.HasCGO = true
	}
	if dep.HasExec {
		dst.HasExec = true
	}
	if dep.HasUnsafe {
		dst.HasUnsafe = true
	}
	if dep.HasInit {
		dst.HasInit = true
	}
	if dep.HasGoGenerate {
		dst.HasGoGenerate = true
	}
}

func readModulePathConfined(root *os.Root) string {
	linfo, err := root.Lstat("go.mod")
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return ""
	}
	f, err := root.Open("go.mod")
	if err != nil {
		return ""
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, target.MaxSourceFileBytes))
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "module ") {
			mod := strings.TrimSpace(strings.TrimPrefix(line, "module "))
			mod = strings.Trim(mod, `"`)
			return mod
		}
	}
	return ""
}

func parseConfinedGoWithComments(root *os.Root, relPath string) (*token.FileSet, *ast.File, error) {
	cleanRel, ok := target.ValidateRepoRelPath(relPath)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", target.ErrInvalidRepoPath, relPath)
	}
	linfo, err := root.Lstat(cleanRel)
	if err != nil {
		return nil, nil, fmt.Errorf("lstat %q: %w", cleanRel, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %q is symlink or non-regular file", ErrSymlinkRefused, cleanRel)
	}

	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, nil, fmt.Errorf("open %q: %w", cleanRel, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, nil, fmt.Errorf("%w: %q changed or non-regular", ErrSymlinkRefused, cleanRel)
	}

	src, err := io.ReadAll(io.LimitReader(f, target.MaxSourceFileBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read %q: %w", cleanRel, err)
	}
	if len(src) > target.MaxSourceFileBytes {
		return nil, nil, fmt.Errorf("%w: %s", target.ErrSourceTooLarge, cleanRel)
	}

	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, cleanRel, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %q: %w", cleanRel, err)
	}
	return fset, af, nil
}

func scanFileRisk(
	out *inspectedPackage,
	rel string,
	fset *token.FileSet,
	af *ast.File,
	isTestFile bool,
	modPath string,
	seenLocal map[string]bool,
) {
	for _, cg := range af.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:generate ") || c.Text == "//go:generate" {
				out.risk.HasGoGenerate = true
			}
		}
	}

	syscallAliases, osAliases, syscallDotImported, osDotImported := scanFileImportsRisk(out, af, modPath, seenLocal)
	if len(syscallAliases) > 0 || len(osAliases) > 0 || syscallDotImported || osDotImported {
		scanExecSelectorsRisk(out, af, syscallAliases, osAliases, syscallDotImported, osDotImported)
	}
	scanFileDeclsRisk(out, rel, fset, af, isTestFile)
}

func scanFileImportsRisk(
	out *inspectedPackage,
	af *ast.File,
	modPath string,
	seenLocal map[string]bool,
) (syscallAliases, osAliases map[string]bool, syscallDotImported, osDotImported bool) {
	syscallAliases = make(map[string]bool)
	osAliases = make(map[string]bool)
	for _, imp := range af.Imports {
		if imp.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		switch impPath {
		case "C":
			out.risk.HasCGO = true
		case "os/exec":
			out.risk.HasExec = true
		case "unsafe":
			out.risk.HasUnsafe = true
		case "syscall":
			if imp.Name != nil && imp.Name.Name == "." {
				syscallDotImported = true
			} else {
				syscallAliases[importAliasName(imp, "syscall")] = true
			}
		case "os":
			if imp.Name != nil && imp.Name.Name == "." {
				osDotImported = true
			} else {
				osAliases[importAliasName(imp, "os")] = true
			}
		default:
			recordLocalImportRisk(out, impPath, modPath, seenLocal)
		}
	}
	return syscallAliases, osAliases, syscallDotImported, osDotImported
}

func importAliasName(imp *ast.ImportSpec, defaultAlias string) string {
	if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" {
		return imp.Name.Name
	}
	return defaultAlias
}

func recordLocalImportRisk(out *inspectedPackage, impPath, modPath string, seenLocal map[string]bool) {
	if strings.HasPrefix(impPath, "./") || strings.HasPrefix(impPath, "../") {
		out.risk.HasExec = true
		return
	}
	if modPath != "" && (impPath == modPath || strings.HasPrefix(impPath, modPath+"/")) {
		sub := "."
		if impPath != modPath {
			sub = strings.TrimPrefix(impPath, modPath+"/")
		}
		if !seenLocal[sub] {
			seenLocal[sub] = true
			out.localImports = append(out.localImports, sub)
		}
	}
}

func scanExecSelectorsRisk(
	out *inspectedPackage,
	af *ast.File,
	syscallAliases, osAliases map[string]bool,
	syscallDotImported, osDotImported bool,
) {
	ast.Inspect(af, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			id, ok := node.X.(*ast.Ident)
			if !ok || node.Sel == nil {
				return true
			}
			if syscallAliases[id.Name] && isSyscallExecIdent(node.Sel.Name) {
				out.risk.HasExec = true
			}
			if osAliases[id.Name] && node.Sel.Name == "StartProcess" {
				out.risk.HasExec = true
			}
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok {
				if (syscallDotImported && isSyscallExecIdent(id.Name)) || (osDotImported && id.Name == "StartProcess") {
					out.risk.HasExec = true
				}
			}
		}
		return true
	})
}

func scanFileDeclsRisk(out *inspectedPackage, rel string, fset *token.FileSet, af *ast.File, isTestFile bool) {
	for _, decl := range af.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		name := fn.Name.Name
		if fn.Recv == nil && name == "init" {
			out.risk.HasInit = true
		}
		if isTestFile && fn.Recv == nil && name == "TestMain" {
			out.risk.HasTestMain = true
		}

		recvKey := ""
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			recvKey = formatASTExpr(fset, fn.Recv.List[0].Type)
		}
		key := fmt.Sprintf("%s|%s|%s", rel, name, recvKey)
		out.declByKey[key] = fn
		out.fileByDecl[fn] = af
		out.fsetByDecl[fn] = fset

		if !isTestFile && fn.Recv == nil && strings.HasPrefix(name, "New") && len(name) > 3 {
			if ci, typeName, ok := matchZeroArgConstructor(fn); ok {
				if _, exists := out.risk.Constructors[typeName]; !exists {
					out.risk.Constructors[typeName] = ci
				}
			}
		}
	}
}

func isSyscallExecIdent(name string) bool {
	switch name {
	case "Exec", "ForkExec", "StartProcess", "Syscall", "Syscall6", "RawSyscall", "RawSyscall6":
		return true
	default:
		return false
	}
}

func matchZeroArgConstructor(fn *ast.FuncDecl) (ConstructorInfo, string, bool) {
	if fn.Type == nil || (fn.Type.Params != nil && len(fn.Type.Params.List) > 0) {
		return ConstructorInfo{}, "", false
	}
	if fn.Type.Results == nil || len(fn.Type.Results.List) == 0 {
		return ConstructorInfo{}, "", false
	}

	var resTypes []ast.Expr
	for _, f := range fn.Type.Results.List {
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			resTypes = append(resTypes, f.Type)
		}
	}
	if len(resTypes) == 0 || len(resTypes) > 2 {
		return ConstructorInfo{}, "", false
	}
	returnsErr := false
	if len(resTypes) == 2 {
		id, ok := resTypes[1].(*ast.Ident)
		if !ok || id.Name != "error" {
			return ConstructorInfo{}, "", false
		}
		returnsErr = true
	}

	returnsPtr := false
	typeIdent := ""
	switch t := resTypes[0].(type) {
	case *ast.Ident:
		typeIdent = t.Name
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			typeIdent = id.Name
			returnsPtr = true
		}
	}
	if typeIdent == "" || fn.Name.Name != "New"+typeIdent {
		return ConstructorInfo{}, "", false
	}

	return ConstructorInfo{
		FuncName:     fn.Name.Name,
		ReturnsPtr:   returnsPtr,
		ReturnsError: returnsErr,
	}, typeIdent, true
}
