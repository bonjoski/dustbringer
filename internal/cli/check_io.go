package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/dustbringer/internal/target"
)

func loadTargetsFrom(repoDir, spec string, stdin io.Reader) ([]oracle.TargetFunc, error) {
	if spec == "-" {
		return target.ImportShadesmarTargets(stdin, repoDir)
	}
	var res []oracle.TargetFunc
	err := withConfinedRegularFile(spec, "--targets-from", func(f *os.File) error {
		var ierr error
		res, ierr = target.ImportShadesmarTargets(f, repoDir)
		return ierr
	})
	return res, err
}

func readConfinedInputBytes(spec, flagName string, stdin io.Reader, maxBytes int64) ([]byte, error) {
	if spec == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxBytes+1))
		if err != nil {
			return nil, &FixForwardError{
				Code:     "ERR_INPUT_READ",
				Message:  fmt.Sprintf("read %s stdin: %v", flagName, err),
				ExitCode: exitFailClose,
			}
		}
		if int64(len(data)) > maxBytes {
			return nil, &FixForwardError{
				Code:     "ERR_INPUT_TOO_LARGE",
				Message:  fmt.Sprintf("%s input exceeds %d byte cap", flagName, maxBytes),
				ExitCode: exitFailClose,
			}
		}
		return data, nil
	}
	var out []byte
	err := withConfinedRegularFile(spec, flagName, func(f *os.File) error {
		data, rerr := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if rerr != nil {
			return &FixForwardError{
				Code:     "ERR_INPUT_READ",
				Message:  fmt.Sprintf("read %s %q: %v", flagName, spec, rerr),
				ExitCode: exitFailClose,
			}
		}
		if int64(len(data)) > maxBytes {
			return &FixForwardError{
				Code:     "ERR_INPUT_TOO_LARGE",
				Message:  fmt.Sprintf("%s file %q exceeds %d byte cap", flagName, spec, maxBytes),
				ExitCode: exitFailClose,
			}
		}
		out = data
		return nil
	})
	return out, err
}

func withConfinedRegularFile(spec, flagName string, fn func(*os.File) error) error {
	absSpec, err := filepath.Abs(spec)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("resolve %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	parentRoot, err := os.OpenRoot(filepath.Dir(absSpec))
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("open parent dir for %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	defer func() { _ = parentRoot.Close() }()

	base := filepath.Base(absSpec)
	linfo, err := parentRoot.Lstat(base)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("lstat %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return &FixForwardError{
			Code:     "ERR_SYMLINK_REFUSED",
			Message:  fmt.Sprintf("refusing symlink %s path %q", flagName, spec),
			Hint:     fmt.Sprintf("pass a regular JSON file or pipe via '%s -'", flagName),
			ExitCode: exitFailClose,
		}
	}
	if !linfo.Mode().IsRegular() {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("%s path %q is not a regular file", flagName, spec),
			ExitCode: exitFailClose,
		}
	}
	f, err := parentRoot.Open(base)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("open %s %q: %v", flagName, spec, err),
			ExitCode: exitFailClose,
		}
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return &FixForwardError{
			Code:     "ERR_TARGETS_INPUT",
			Message:  fmt.Sprintf("%s %q changed or is not a regular file", flagName, spec),
			ExitCode: exitFailClose,
		}
	}
	return fn(f)
}

func printCheckText(w io.Writer, r oracle.ProofReceipt) {
	_, _ = fmt.Fprintf(w, "dustbringer check (%s): base=%s targets=%d payloads=%d bypasses=%d tier=%s duration=%dms\n",
		r.SchemaVersion, r.DiffBase, r.TargetsTested, r.PayloadsRun, r.BypassesFound, r.SandboxTier, r.DurationMS)
	if r.LLMProvider != "" {
		_, _ = fmt.Fprintf(w, "  * llm-mutator: provider=%s added_mutations=%d\n", r.LLMProvider, r.LLMMutationsAdded)
	}
	for _, t := range r.Targets {
		qual := t.FuncName
		if t.ReceiverType != "" {
			qual = fmt.Sprintf("(%s).%s", t.ReceiverType, t.FuncName)
		}
		_, _ = fmt.Fprintf(w, "  - [%s/%s] %s (%s:%d)\n", t.Surface, t.Archetype, qual, t.File, t.StartLine)
	}
	for _, cx := range r.Counterexamples {
		_, _ = fmt.Fprintf(w, "  ! [%s] %s: %s (input=%s, ddmin_steps=%d)\n", cx.FailureClass, cx.Target.FuncName, cx.RuntimeWhy, cx.InputExpr, cx.MinimizedSteps)
	}
	for _, f := range r.EmittedTests {
		_, _ = fmt.Fprintf(w, "  + emitted regression test: %s\n", f)
	}
	for _, s := range r.SkippedEmits {
		_, _ = fmt.Fprintf(w, "  ~ skipped test emit: %s\n", s)
	}
	for _, m := range r.CoppermindMemories {
		_, _ = fmt.Fprintf(w, "  * coppermind %s (%s): %s\n", m.Category, m.MemoryID, m.Target)
	}
}
