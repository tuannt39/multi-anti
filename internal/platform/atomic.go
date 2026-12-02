package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrLockBusy is returned by WithTryFileLock when the requested file lock is already held.
var ErrLockBusy = errors.New("file lock busy")

// WriteFileAtomic writes data to path via a same-directory temp file, fsync, and atomic replace.
// When secret is true, the file is restricted to owner-only permissions (0600 on Unix, owner DACL on Windows).
func WriteFileAtomic(path string, data []byte, secret bool) error {
	return writeFileAtomic(context.Background(), path, data, secret, true)
}

// WriteFileAtomicNoSync writes data to path via a same-directory temp file and atomic replace without fsync/dirsync.
// On Windows, NoSync writes skip per-file SetNamedSecurityInfoW calls and rely on the parent directory's inherited
// owner-only DACL configured by EnsurePrivateDir.
// Use this for high-frequency, non-critical updates where latency bounds matter more than immediate power-loss durability.
func WriteFileAtomicNoSync(path string, data []byte, secret bool) error {
	return writeFileAtomic(context.Background(), path, data, secret, false)
}

// WriteFileAtomicNoSyncContext writes data to path via a same-directory temp file and atomic replace without fsync/dirsync, honoring ctx.
// On Windows, NoSync writes skip per-file SetNamedSecurityInfoW calls and rely on the parent directory's inherited
// owner-only DACL configured by EnsurePrivateDir.
func WriteFileAtomicNoSyncContext(ctx context.Context, path string, data []byte, secret bool) error {
	return writeFileAtomic(ctx, path, data, secret, false)
}

// ReadFileAtomic reads path cleanly across POSIX and Windows atomic file replacements.
func ReadFileAtomic(path string) ([]byte, error) {
	return ReadFileAtomicContext(context.Background(), path)
}

// ReadFileAtomicContext reads path cleanly across POSIX and Windows atomic file replacements, honoring ctx.
func ReadFileAtomicContext(ctx context.Context, path string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("read file atomic: empty path")
	}
	return readFileAtomic(ctx, path)
}

func writeFileAtomic(ctx context.Context, path string, data []byte, secret, syncDisk bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(path) == "" {
		return errors.New("write file atomic: empty path")
	}

	dir := filepath.Dir(path)
	dirMode := os.FileMode(0o755)
	if secret {
		dirMode = 0o700
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create parent dir %q: %w", dir, err)
	}

	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if syncDisk {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := applyFilePermissions(tmpPath, secret, syncDisk); err != nil {
		return fmt.Errorf("apply permissions on %q: %w", tmpPath, err)
	}
	if err := replaceFile(ctx, tmpPath, path, syncDisk); err != nil {
		return fmt.Errorf("replace %q: %w", path, err)
	}
	committed = true
	return nil
}

// WithFileLock acquires an advisory file lock on lockPath (shared or exclusive),
// polling until ctx is cancelled, then runs fn with the lock held.
func WithFileLock(ctx context.Context, lockPath string, shared bool, fn func() error) error {
	return withFileLock(ctx, lockPath, shared, false, fn)
}

// WithTryFileLock attempts once to acquire an advisory file lock on lockPath (shared or exclusive),
// returning ErrLockBusy immediately if contended, or running fn with the lock held.
func WithTryFileLock(ctx context.Context, lockPath string, shared bool, fn func() error) error {
	return withFileLock(ctx, lockPath, shared, true, fn)
}

func withFileLock(ctx context.Context, lockPath string, shared, tryOnly bool, fn func() error) error {
	if strings.TrimSpace(lockPath) == "" {
		return errors.New("with file lock: empty lock path")
	}
	if fn == nil {
		return errors.New("with file lock: nil callback")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := EnsurePrivateDir(filepath.Dir(lockPath)); err != nil {
		return fmt.Errorf("ensure lock dir %q: %w", filepath.Dir(lockPath), err)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file %q: %w", lockPath, err)
	}
	defer f.Close()

	if err := acquireFileLock(ctx, f, shared, tryOnly); err != nil {
		return fmt.Errorf("acquire lock %q: %w", lockPath, err)
	}
	defer func() {
		_ = releaseFileLock(f)
	}()

	return fn()
}
