package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const flockPollInterval = 20 * time.Millisecond

// VMSlot represents an acquired cross-process flock slot for Tier 2 microVM execution.
type VMSlot struct {
	Slot int
	file *os.File
	path string
}

// Release unlocks and closes the underlying flock file descriptor.
func (s *VMSlot) Release() error {
	if s == nil || s.file == nil {
		return nil
	}
	f := s.file
	s.file = nil
	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return fmt.Errorf("unlock vm slot %d: %w", s.Slot, unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close vm slot %d: %w", s.Slot, closeErr)
	}
	return nil
}

// DefaultStateDir resolves the persistent local state directory for cross-process VM locks,
// honoring $XDG_STATE_HOME/dustbringer or falling back to ~/.dustbringer.
func DefaultStateDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", fmt.Errorf("%w: XDG_STATE_HOME must be an absolute path (%q)", ErrInvalidSandboxPath, xdg)
		}
		return filepath.Join(filepath.Clean(xdg), "dustbringer"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolve user home dir for state dir: %w", err)
	}
	return filepath.Join(filepath.Clean(home), ".dustbringer"), nil
}

func ensureSecureStateDir(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		var err error
		stateDir, err = DefaultStateDir()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return "", fmt.Errorf("resolve state dir %q: %w", stateDir, err)
	}

	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", fmt.Errorf("create state dir %q: %w", abs, err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("lstat state dir %q: %w", abs, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("%w: state dir %q must be a real non-symlink directory", ErrSymlinkRefused, abs)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(abs, 0o700); err != nil {
			return "", fmt.Errorf("chmod state dir %q to 0700: %w", abs, err)
		}
	}
	return abs, nil
}

// AcquireVMSlot acquires one of VMSemaphoreSlots (2) cross-process flock slots inside stateDir,
// polling with non-blocking LOCK_EX|LOCK_NB so context cancellation wakes immediately.
func AcquireVMSlot(ctx context.Context, stateDir string) (*VMSlot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dir, err := ensureSecureStateDir(stateDir)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open state dir root %q: %w", dir, err)
	}
	defer root.Close()

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		for slot := 0; slot < VMSemaphoreSlots; slot++ {
			name := fmt.Sprintf("vm-slot-%d.lock", slot)
			f, err := openLockFileConfined(root, name)
			if err != nil {
				return nil, err
			}
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if err == nil {
				return &VMSlot{
					Slot: slot,
					file: f,
					path: filepath.Join(dir, name),
				}, nil
			}
			_ = f.Close()
			if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
				return nil, fmt.Errorf("flock %s: %w", name, err)
			}
		}

		timer := time.NewTimer(flockPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func openLockFileConfined(root *os.Root, name string) (*os.File, error) {
	var f *os.File
	var openErr error
	for attempt := 0; attempt < 8; attempt++ {
		if linfo, err := root.Lstat(name); err == nil {
			if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: lock file %q is a symlink or non-regular file", ErrSymlinkRefused, name)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("lstat lock file %q: %w", name, err)
		}

		f, openErr = root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
		if openErr == nil {
			break
		}
		if !errors.Is(openErr, os.ErrNotExist) {
			return nil, fmt.Errorf("open lock file %q: %w", name, openErr)
		}
		// macOS XNU openat(O_NOFOLLOW|O_CREAT) can spuriously return ENOENT when
		// concurrent threads/processes race to create the same file; re-check Lstat and retry.
	}
	if openErr != nil {
		return nil, fmt.Errorf("open lock file %q: %w", name, openErr)
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat lock file %q: %w", name, err)
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: lock file %q is not a regular file", ErrSymlinkRefused, name)
	}
	return f, nil
}
