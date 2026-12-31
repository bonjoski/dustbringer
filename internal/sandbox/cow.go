package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const oathgateTimeout = 30 * time.Second

// CloneOptions configures ephemeral COW workspace creation.
type CloneOptions struct {
	OathgateBin     string
	DisableOathgate bool
}

// Workspace represents an ephemeral Copy-on-Write scratch clone of a target repository.
type Workspace struct {
	BaseDir string
	RootDir string
	Backend string
}

// Close removes the ephemeral COW workspace and all session artifacts.
func (w *Workspace) Close() error {
	if w == nil || w.BaseDir == "" {
		return nil
	}
	err := os.RemoveAll(w.BaseDir)
	w.BaseDir = ""
	w.RootDir = ""
	return err
}

// CloneWorkspace materializes an isolated 0700 COW workspace clone of repoDir.
// It prefers oathgate (APFS clonefile / Linux FICLONE with SHA-512 verification),
// failing closed on symlink escapes, and falls back to an os.OpenRoot-confined
// FICLONE / bounded regular-file clone when oathgate is absent.
func CloneWorkspace(ctx context.Context, repoDir string, opts CloneOptions) (*Workspace, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve repo dir %q: %w", repoDir, err)
	}
	info, err := os.Stat(absRepo)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: repo dir %q is not an accessible directory", ErrInvalidSandboxPath, absRepo)
	}

	sessionDir, err := os.MkdirTemp("", "dustbringer-cow-*")
	if err != nil {
		return nil, fmt.Errorf("create COW session dir: %w", err)
	}
	if err := os.Chmod(sessionDir, 0o700); err != nil {
		_ = os.RemoveAll(sessionDir)
		return nil, fmt.Errorf("chmod COW session dir: %w", err)
	}

	cloneDir := filepath.Join(sessionDir, "work")

	if !opts.DisableOathgate {
		ogBin := strings.TrimSpace(opts.OathgateBin)
		if ogBin == "" {
			ogBin, _ = exec.LookPath("oathgate")
		}
		if ogBin != "" {
			ws, ogErr := cloneWithOathgate(ctx, ogBin, absRepo, sessionDir, cloneDir)
			if ogErr == nil {
				return ws, nil
			}
			// Fail closed immediately if oathgate detected an escaping symlink or tamper error.
			if errors.Is(ogErr, ErrSymlinkRefused) {
				_ = os.RemoveAll(sessionDir)
				return nil, ogErr
			}
			// If oathgate is unavailable/broken for this directory, clean up partial branch
			// and fall back to os.OpenRoot-confined clone in a fresh directory if needed.
			if rmErr := os.RemoveAll(cloneDir); rmErr != nil {
				cloneDir = filepath.Join(sessionDir, "work-fallback")
			}
		}
	}

	backend, err := cloneConfinedTree(absRepo, cloneDir)
	if err != nil {
		_ = os.RemoveAll(sessionDir)
		return nil, err
	}
	return &Workspace{
		BaseDir: sessionDir,
		RootDir: cloneDir,
		Backend: backend,
	}, nil
}

func cloneWithOathgate(ctx context.Context, ogBin, absRepo, sessionDir, cloneDir string) (*Workspace, error) {
	ogHome := filepath.Join(sessionDir, "oathgate-home")
	if err := os.MkdirAll(ogHome, 0o700); err != nil {
		return nil, fmt.Errorf("create ephemeral oathgate home: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, oathgateTimeout)
	defer cancel()

	snapCmd := exec.CommandContext(
		runCtx,
		ogBin,
		"snap",
		"--home", ogHome,
		"--dir", absRepo,
		"--json",
	)
	snapCmd.Env = minimalToolEnv("OATHGATE_HOME=" + ogHome)
	var snapOut, snapErr bytes.Buffer
	snapCmd.Stdout = &snapOut
	snapCmd.Stderr = &snapErr

	if err := snapCmd.Run(); err != nil {
		combined := snapOut.String() + "\n" + snapErr.String()
		if strings.Contains(combined, "OATHGATE_ESCAPING_SYMLINK") {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, strings.TrimSpace(combined))
		}
		return nil, fmt.Errorf("oathgate snap failed: %w (%s)", err, strings.TrimSpace(combined))
	}

	var snapResp struct {
		Snapshot struct {
			ID string `json:"id"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal(snapOut.Bytes(), &snapResp); err != nil {
		return nil, fmt.Errorf("decode oathgate snap json: %w (%s)", err, strings.TrimSpace(snapOut.String()))
	}
	snapID := strings.TrimSpace(snapResp.Snapshot.ID)
	if snapID == "" || strings.ContainsAny(snapID, " \t\r\n/") {
		return nil, fmt.Errorf("invalid oathgate snapshot id %q", snapID)
	}

	branchCmd := exec.CommandContext(
		runCtx,
		ogBin,
		"branch",
		"--home", ogHome,
		snapID,
		cloneDir,
		"--json",
	)
	branchCmd.Env = minimalToolEnv("OATHGATE_HOME=" + ogHome)
	var branchOut bytes.Buffer
	branchCmd.Stdout = &branchOut
	branchCmd.Stderr = &branchOut
	if err := branchCmd.Run(); err != nil {
		return nil, fmt.Errorf("oathgate branch failed: %w (%s)", err, strings.TrimSpace(branchOut.String()))
	}

	// Remove .git and VCS/dependency artifacts inside the ephemeral clone so hooks never enter the sandbox.
	for _, artifact := range []string{".git", ".hg", ".svn", "node_modules"} {
		if err := os.RemoveAll(filepath.Join(cloneDir, artifact)); err != nil {
			return nil, fmt.Errorf("remove %s from oathgate clone: %w", artifact, err)
		}
	}
	//nolint:gosec // G302: cloneDir is a directory requiring 0o700 owner rwx
	if err := os.Chmod(cloneDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod oathgate clone dir: %w", err)
	}

	return &Workspace{
		BaseDir: sessionDir,
		RootDir: cloneDir,
		Backend: "oathgate",
	}, nil
}

func cloneConfinedTree(srcDir, dstDir string) (string, error) {
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return "", fmt.Errorf("create fallback clone dir: %w", err)
	}
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return "", fmt.Errorf("open source repo root: %w", err)
	}
	defer srcRoot.Close()

	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return "", fmt.Errorf("open destination clone root: %w", err)
	}
	defer dstRoot.Close()

	fileCount := 0
	usedFICLONE := false
	copyBuf := make([]byte, 32*1024)

	err = fs.WalkDir(srcRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %q inside repository", ErrSymlinkRefused, rel)
		}
		base := d.Name()
		if base == ".git" || base == ".hg" || base == ".svn" || base == "node_modules" || base == "dist" {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return dstRoot.MkdirAll(rel, 0o750)
		}
		fileCount++
		if fileCount > MaxCloneFiles {
			return fmt.Errorf("%w: repository exceeds %d cloned files cap", ErrInvalidSandboxPath, MaxCloneFiles)
		}
		cloned, cloneFileErr := cloneConfinedRegularFile(srcRoot, dstRoot, rel, copyBuf)
		if cloneFileErr != nil {
			return cloneFileErr
		}
		if cloned {
			usedFICLONE = true
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	if usedFICLONE {
		return "ficlone", nil
	}
	return "copy", nil
}

func cloneConfinedRegularFile(srcRoot, dstRoot *os.Root, rel string, copyBuf []byte) (bool, error) {
	linfo, err := srcRoot.Lstat(rel)
	if err != nil {
		return false, fmt.Errorf("lstat %q: %w", rel, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %q is symlink or non-regular file", ErrSymlinkRefused, rel)
	}
	if linfo.Size() > MaxCloneFileBytes {
		return false, fmt.Errorf("%w: %q exceeds %d MiB clone cap", ErrInvalidSandboxPath, rel, MaxCloneFileBytes>>20)
	}
	if parent := path.Dir(rel); parent != "." && parent != "" {
		if mkErr := dstRoot.MkdirAll(parent, 0o750); mkErr != nil {
			return false, mkErr
		}
	}

	sf, err := srcRoot.Open(rel)
	if err != nil {
		return false, fmt.Errorf("open source %q: %w", rel, err)
	}
	defer func() { _ = sf.Close() }()

	sinfo, err := sf.Stat()
	if err != nil || !sinfo.Mode().IsRegular() || !os.SameFile(linfo, sinfo) {
		return false, fmt.Errorf("%w: %q changed or non-regular during clone", ErrSymlinkRefused, rel)
	}

	perm := sinfo.Mode().Perm() & 0o755
	if perm == 0 {
		perm = 0o644
	}
	df, err := dstRoot.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return false, fmt.Errorf("create cloned file %q: %w", rel, err)
	}

	cloned, cloneErr := tryCloneRegularFile(df, sf)
	if cloneErr != nil {
		_ = df.Close()
		return false, fmt.Errorf("ficlone %q: %w", rel, cloneErr)
	}
	if cloned {
		return true, df.Close()
	}

	n, copyErr := io.CopyBuffer(df, io.LimitReader(sf, MaxCloneFileBytes+1), copyBuf)
	closeErr := df.Close()
	if copyErr != nil {
		return false, fmt.Errorf("copy %q: %w", rel, copyErr)
	}
	if n > MaxCloneFileBytes {
		return false, fmt.Errorf("%w: %q grew past clone cap", ErrInvalidSandboxPath, rel)
	}
	return false, closeErr
}

func minimalToolEnv(extra ...string) []string {
	keep := map[string]bool{
		"PATH":   true,
		"HOME":   true,
		"TMPDIR": true,
		"USER":   true,
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if ok && keep[k] {
			env = append(env, kv)
		}
	}
	env = append(env, "LC_ALL=C")
	env = append(env, extra...)
	return env
}
