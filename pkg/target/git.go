package target

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxGitRefLen bounds git ref length to prevent argument bloat.
	MaxGitRefLen = 256

	// emptyTreeSHA is Git's canonical empty tree object ID for unborn HEAD diffs.
	emptyTreeSHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

	defaultGitTimeout = 30 * time.Second
	maxDriverScanSize = 1 << 20
)

var (
	// ErrInvalidGitRef indicates a git ref failed the strict ASCII allowlist.
	ErrInvalidGitRef = errors.New("invalid git ref")

	// ErrInvalidRepoPath indicates a repository-relative path failed confinement validation.
	ErrInvalidRepoPath = errors.New("invalid repository-relative path")

	// ErrGitDiffFailed indicates hardened git diff execution failed.
	ErrGitDiffFailed = errors.New("git diff failed")
)

// LineRange represents a 1-based inclusive line range in a Go source file.
type LineRange struct {
	Start int
	End   int
}

// Overlaps reports whether r intersects [start, end].
func (r LineRange) Overlaps(start, end int) bool {
	return r.Start <= end && r.End >= start
}

// ChangedFile represents a modified or added Go source file and its changed line ranges.
type ChangedFile struct {
	RelPath string
	Ranges  []LineRange
}

// ValidateGitRef enforces a strict fail-closed ASCII allowlist on git ref names
// to block flag injection (e.g. --upload-pack=...), reflog syntax, and path traversal.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: git ref must not be empty", ErrInvalidGitRef)
	}
	if len(ref) > MaxGitRefLen {
		return fmt.Errorf("%w: git ref exceeds maximum length (%d)", ErrInvalidGitRef, MaxGitRefLen)
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ".") || strings.HasPrefix(ref, "/") ||
		strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") {
		return fmt.Errorf("%w: rejected unsafe git ref %q", ErrInvalidGitRef, ref)
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") ||
		strings.Contains(ref, "/.") || strings.Contains(ref, ".lock/") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("%w: rejected unsafe git ref %q", ErrInvalidGitRef, ref)
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '.' || c == '_' || c == '-' || c == '/' || c == '~' || c == '^'
		if !isAlphaNum && !isAllowedPunct {
			return fmt.Errorf("%w: git ref %q contains disallowed character %q", ErrInvalidGitRef, ref, c)
		}
	}
	return nil
}

// ValidateRepoRelPath enforces a strict repository-relative POSIX path without
// leading slashes, backslashes, NUL/newlines, traversal segments, or .git segments.
func ValidateRepoRelPath(raw string) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') ||
		strings.ContainsRune(raw, '\x00') || strings.ContainsAny(raw, "\r\n") {
		return "", false
	}
	parts := strings.Split(raw, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return "", false
		}
	}
	return raw, true
}

func safeGitEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+6)
	for _, kv := range raw {
		if strings.HasPrefix(kv, "GIT_") || strings.HasPrefix(kv, "LD_") || strings.HasPrefix(kv, "DYLD_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_EXTERNAL_DIFF=",
		"LC_ALL=C",
	)
}

func safeGitArgs(absRepo string, extraOverrides []string, args ...string) []string {
	base := []string{
		"--no-pager",
		"-c", "core.fsmonitor=false",
		"-c", "core.quotepath=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.ext.allow=never",
		"-c", "diff.external=",
		"-c", "core.pager=cat",
		"-c", "core.attributesfile=/dev/null",
		"-c", "diff.noprefix=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "diff.relative=false",
		"-c", "submodule.recurse=false",
	}
	base = append(base, extraOverrides...)
	base = append(base, "-C", absRepo)
	return append(base, args...)
}

type gitRepo struct {
	absRepo         string
	driverOverrides []string
}

func openHardenedGitRepo(ctx context.Context, absRepo string) (*gitRepo, error) {
	gr := &gitRepo{absRepo: absRepo}
	if err := gr.verifyContainment(ctx); err != nil {
		return nil, err
	}
	overrides, err := gr.collectDriverOverrides(ctx)
	if err != nil {
		return nil, err
	}
	gr.driverOverrides = overrides
	return gr, nil
}

func (gr *gitRepo) runGit(ctx context.Context, allowExit1 bool, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", safeGitArgs(gr.absRepo, gr.driverOverrides, args...)...)
	cmd.Env = safeGitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if allowExit1 && errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return stdout.Bytes(), nil
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return nil, fmt.Errorf("%w (%s): %v", ErrGitDiffFailed, msg, err)
	}
	return stdout.Bytes(), nil
}

func (gr *gitRepo) verifyContainment(ctx context.Context) error {
	wtOut, err := gr.runGit(ctx, true, "config", "--includes", "--null", "--get", "core.worktree")
	if err != nil {
		return err
	}
	if wt := strings.TrimRight(string(wtOut), "\x00\r\n"); wt != "" {
		return fmt.Errorf("%w: untrusted core.worktree %q blocked", ErrGitDiffFailed, wt)
	}

	topOut, err := gr.runGit(ctx, false, "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	top := strings.TrimSpace(string(topOut))
	if top == "" || top == string(filepath.Separator) {
		return fmt.Errorf("%w: unsafe git toplevel %q", ErrGitDiffFailed, top)
	}

	evalRepo, err := filepath.EvalSymlinks(gr.absRepo)
	if err != nil {
		evalRepo = filepath.Clean(gr.absRepo)
	}
	evalTop, err := filepath.EvalSymlinks(top)
	if err != nil {
		return fmt.Errorf("%w: resolve git toplevel %q: %v", ErrGitDiffFailed, top, err)
	}
	if evalRepo != evalTop && !strings.HasPrefix(evalRepo, evalTop+string(filepath.Separator)) {
		return fmt.Errorf("%w: git worktree %q escapes repository root %q", ErrGitDiffFailed, evalTop, evalRepo)
	}

	dotGit := filepath.Join(evalTop, ".git")
	info, err := os.Lstat(dotGit)
	if err != nil {
		return fmt.Errorf("%w: inspect .git at %q: %v", ErrGitDiffFailed, dotGit, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolvedGit, rerr := filepath.EvalSymlinks(dotGit)
		if rerr != nil || !isSubpathOrEqual(resolvedGit, evalTop) {
			return fmt.Errorf("%w: .git symlink escapes repository root", ErrGitDiffFailed)
		}
	}
	return nil
}

func isSubpathOrEqual(candidate, root string) bool {
	return candidate == root || strings.HasPrefix(candidate, root+string(filepath.Separator))
}

func (gr *gitRepo) collectDriverOverrides(ctx context.Context) ([]string, error) {
	raw, err := gr.runGit(ctx, true, "config", "--includes", "--null", "--name-only", "--get-regexp", `^(filter|diff)\.`)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxDriverScanSize {
		return nil, fmt.Errorf("%w: git config driver listing exceeds cap", ErrGitDiffFailed)
	}

	filterDrivers := make(map[string]bool)
	diffDrivers := make(map[string]bool)
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		key := string(entry)
		if strings.ContainsAny(key, "\r\n=") {
			return nil, fmt.Errorf("%w: unsafe git driver config key %q blocked", ErrGitDiffFailed, key)
		}
		switch {
		case strings.HasPrefix(key, "filter."):
			rest := strings.TrimPrefix(key, "filter.")
			dot := strings.LastIndexByte(rest, '.')
			if dot <= 0 {
				return nil, fmt.Errorf("%w: unsupported filter driver config key %q blocked", ErrGitDiffFailed, key)
			}
			filterDrivers[rest[:dot]] = true
		case strings.HasPrefix(key, "diff."):
			rest := strings.TrimPrefix(key, "diff.")
			dot := strings.LastIndexByte(rest, '.')
			if dot == 0 {
				return nil, fmt.Errorf("%w: unsupported diff driver config key %q blocked", ErrGitDiffFailed, key)
			}
			if dot > 0 {
				diffDrivers[rest[:dot]] = true
			}
		}
	}

	var overrides []string
	fNames := make([]string, 0, len(filterDrivers))
	for d := range filterDrivers {
		fNames = append(fNames, d)
	}
	slices.Sort(fNames)
	for _, drv := range fNames {
		overrides = append(overrides,
			"-c", "filter."+drv+".clean=",
			"-c", "filter."+drv+".smudge=",
			"-c", "filter."+drv+".process=",
			"-c", "filter."+drv+".required=false",
		)
	}

	dNames := make([]string, 0, len(diffDrivers))
	for d := range diffDrivers {
		dNames = append(dNames, d)
	}
	slices.Sort(dNames)
	for _, drv := range dNames {
		overrides = append(overrides,
			"-c", "diff."+drv+".command=",
			"-c", "diff."+drv+".textconv=",
		)
	}
	return overrides, nil
}

// ChangedGoFiles returns the sorted set of added or modified .go files and their
// changed line ranges relative to diffBase using hardened git execution.
func ChangedGoFiles(ctx context.Context, repoDir, diffBase string) ([]ChangedFile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateGitRef(diffBase); err != nil {
		return nil, err
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve repo path: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, defaultGitTimeout)
	defer cancel()

	gr, err := openHardenedGitRepo(runCtx, absRepo)
	if err != nil {
		return nil, err
	}

	effectiveBase := diffBase
	if diffBase == "HEAD" {
		if _, err := gr.runGit(runCtx, false, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
			// Unborn HEAD (pre-initial-commit repo): diff against Git's canonical empty tree.
			effectiveBase = emptyTreeSHA
		}
	}

	diffOut, err := gr.runGit(runCtx, false,
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--unified=0",
		effectiveBase,
		"--",
		"*.go",
	)
	if err != nil {
		return nil, err
	}

	changed, err := parseUnifiedDiff(diffOut)
	if err != nil {
		return nil, err
	}

	untracked, err := untrackedGoFiles(runCtx, gr)
	if err != nil {
		return nil, err
	}
	if len(untracked) == 0 {
		return changed, nil
	}

	seen := make(map[string]struct{}, len(changed))
	for _, cf := range changed {
		seen[cf.RelPath] = struct{}{}
	}
	for _, rel := range untracked {
		if _, exists := seen[rel]; exists {
			continue
		}
		changed = append(changed, ChangedFile{RelPath: rel, Ranges: nil})
	}
	slices.SortFunc(changed, func(a, b ChangedFile) int {
		if a.RelPath < b.RelPath {
			return -1
		}
		if a.RelPath > b.RelPath {
			return 1
		}
		return 0
	})
	return changed, nil
}

func untrackedGoFiles(ctx context.Context, gr *gitRepo) ([]string, error) {
	raw, err := gr.runGit(ctx, false, "ls-files", "--others", "--exclude-standard", "-z", "--", "*.go")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	parts := bytes.Split(raw, []byte{0})
	var out []string
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		rel, ok := ValidateRepoRelPath(string(p))
		if !ok {
			return nil, fmt.Errorf("%w: unsafe untracked path %q", ErrInvalidRepoPath, string(p))
		}
		if strings.HasSuffix(rel, ".go") {
			out = append(out, rel)
		}
	}
	return out, nil
}

func parseUnifiedDiff(raw []byte) ([]ChangedFile, error) {
	byPath := make(map[string][]LineRange)
	var currentPath string
	inFileHeader := false
	oldRemaining := 0
	newRemaining := 0

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)

	for scanner.Scan() {
		line := scanner.Text()

		// Consume hunk body lines deterministically so added lines starting with
		// `++ ` (rendered as `+++ ...`) or `diff --git ` cannot spoof file headers.
		if oldRemaining > 0 || newRemaining > 0 {
			switch {
			case strings.HasPrefix(line, "+"):
				if newRemaining > 0 {
					newRemaining--
				}
			case strings.HasPrefix(line, "-"):
				if oldRemaining > 0 {
					oldRemaining--
				}
			case strings.HasPrefix(line, " "):
				if oldRemaining > 0 {
					oldRemaining--
				}
				if newRemaining > 0 {
					newRemaining--
				}
			case strings.HasPrefix(line, `\`):
				// `\ No newline at end of file` does not consume hunk line counts.
			default:
				// Defensive reset if git emitted an unexpected boundary.
				oldRemaining = 0
				newRemaining = 0
			}
			continue
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			currentPath = ""
			inFileHeader = true
		case inFileHeader && strings.HasPrefix(line, "+++ "):
			target := strings.TrimPrefix(line, "+++ ")
			if target == "/dev/null" {
				currentPath = ""
				continue
			}
			target = strings.TrimPrefix(target, "b/")
			rel, ok := ValidateRepoRelPath(target)
			if !ok {
				return nil, fmt.Errorf("%w: unsafe path in git diff %q", ErrInvalidRepoPath, target)
			}
			if strings.HasSuffix(rel, ".go") {
				currentPath = rel
				if _, exists := byPath[currentPath]; !exists {
					byPath[currentPath] = nil
				}
			} else {
				currentPath = ""
			}
		case strings.HasPrefix(line, "@@ "):
			inFileHeader = false
			oldCnt, newCnt, lr, ok := parseHunkHeader(line)
			if ok {
				oldRemaining = oldCnt
				newRemaining = newCnt
				if currentPath != "" {
					byPath[currentPath] = append(byPath[currentPath], lr)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan git diff: %w", err)
	}

	out := make([]ChangedFile, 0, len(byPath))
	for rel, ranges := range byPath {
		if len(ranges) == 0 {
			continue
		}
		out = append(out, ChangedFile{
			RelPath: rel,
			Ranges:  mergeLineRanges(ranges),
		})
	}
	slices.SortFunc(out, func(a, b ChangedFile) int {
		if a.RelPath < b.RelPath {
			return -1
		}
		if a.RelPath > b.RelPath {
			return 1
		}
		return 0
	})
	return out, nil
}

// parseHunkHeader parses `@@ -a[,b] +c[,d] @@` into oldCount, newCount, and a
// 1-based inclusive LineRange (recording a 1-line anchor at max(1, c) for deletion-only hunks).
func parseHunkHeader(header string) (oldCount, newCount int, lr LineRange, ok bool) {
	rest, found := strings.CutPrefix(header, "@@ -")
	if !found {
		return 0, 0, LineRange{}, false
	}
	spaceIdx := strings.IndexByte(rest, ' ')
	if spaceIdx < 0 {
		return 0, 0, LineRange{}, false
	}
	oldSpan := rest[:spaceIdx]
	afterOld := rest[spaceIdx+1:]
	if !strings.HasPrefix(afterOld, "+") {
		return 0, 0, LineRange{}, false
	}
	afterPlus := afterOld[1:]
	endIdx := strings.IndexByte(afterPlus, ' ')
	if endIdx < 0 {
		return 0, 0, LineRange{}, false
	}
	newSpan := afterPlus[:endIdx]

	_, oldCount, ok = parseHunkSpan(oldSpan)
	if !ok {
		return 0, 0, LineRange{}, false
	}
	newStart, newCount, ok := parseHunkSpan(newSpan)
	if !ok {
		return 0, 0, LineRange{}, false
	}

	if newCount == 0 {
		anchor := newStart
		if anchor < 1 {
			anchor = 1
		}
		return oldCount, 0, LineRange{Start: anchor, End: anchor}, true
	}
	if newStart <= 0 {
		return 0, 0, LineRange{}, false
	}
	return oldCount, newCount, LineRange{Start: newStart, End: newStart + newCount - 1}, true
}

func parseHunkSpan(span string) (start, count int, ok bool) {
	startStr, countStr, hasComma := strings.Cut(span, ",")
	s, err := strconv.Atoi(startStr)
	if err != nil || s < 0 {
		return 0, 0, false
	}
	c := 1
	if hasComma {
		parsed, err := strconv.Atoi(countStr)
		if err != nil || parsed < 0 {
			return 0, 0, false
		}
		c = parsed
	}
	return s, c, true
}

func mergeLineRanges(ranges []LineRange) []LineRange {
	if len(ranges) <= 1 {
		return ranges
	}
	cp := slices.Clone(ranges)
	slices.SortFunc(cp, func(a, b LineRange) int {
		if a.Start != b.Start {
			return a.Start - b.Start
		}
		return a.End - b.End
	})
	merged := cp[:1]
	for _, r := range cp[1:] {
		last := &merged[len(merged)-1]
		if r.Start <= last.End+1 {
			if r.End > last.End {
				last.End = r.End
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}
