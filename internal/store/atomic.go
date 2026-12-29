package store

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
)

// writeFileAtomic writes payload to path via the 7-step crash-safe sequence:
// CreateTemp (same dir) -> Chmod(0600) -> Write -> Sync -> Close -> Rename -> SyncDir.
// Falls back to controlled direct write only on EXDEV/EBUSY (e.g. Docker single-file bind mount).
func writeFileAtomic(path string, payload []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	tmp, err := os.CreateTemp(dir, "."+base+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", base, err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file for %s: %w", base, err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file for %s: %w", base, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file for %s: %w", base, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", base, err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		if isBindMountRenameError(err) {
			slog.Warn("atomic rename failed on mounted file; falling back to direct sync write", "path", path, "err", err)
			return writeFileDirectSynced(path, payload, perm)
		}
		return fmt.Errorf("rename temp file to %s: %w", base, err)
	}
	cleanupTmp = false

	if err := syncDir(dir); err != nil {
		slog.Warn("sync parent directory after atomic write", "dir", dir, "err", err)
	}
	return nil
}

func isBindMountRenameError(err error) bool {
	return errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EBUSY)
}

func writeFileDirectSynced(path string, payload []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
