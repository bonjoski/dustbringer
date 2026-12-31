package sandbox

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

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
