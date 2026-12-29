//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const updateRollbackEnv = "WARP_PROXIES_UPDATE_ROLLBACK_FILE"

var (
	resolveExecutableFn = defaultResolvedExecutable
	execProcessFn       = syscall.Exec
)

func IsUpdateStartup() bool {
	executable, err := resolveExecutableFn()
	return err == nil && validRollbackMarker(executable)
}

func preflightApply() error {
	executable, err := resolveExecutableFn()
	if err != nil {
		return err
	}
	dir := filepath.Dir(executable)
	probe, err := os.CreateTemp(dir, ".warp-proxies-preflight-*")
	if err != nil {
		return fmt.Errorf("install directory %s is not writable: %w", dir, err)
	}
	probePath := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probePath)
	return nil
}

func cleanupSuccessfulBackup(logger *slog.Logger) {
	executable, err := resolveExecutableFn()
	if err != nil {
		return
	}
	if !validRollbackMarker(executable) {
		return
	}
	defer os.Unsetenv(updateRollbackEnv)
	for _, path := range []string{executable + ".bak", executable + ".failed"} {
		if err := os.Remove(path); err == nil {
			logger.Info("removed confirmed rollback file", "path", path)
		}
	}
}

func TryRollbackFailedStartup() (bool, error) {
	executable, err := resolveExecutableFn()
	if err != nil {
		return false, err
	}
	if !validRollbackMarker(executable) {
		return false, nil
	}
	backupPath := executable + ".bak"
	if _, err := os.Stat(backupPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect update backup: %w", err)
	}

	failedPath := executable + ".failed"
	if err := os.Remove(failedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("remove stale failed update: %w", err)
	}
	// Snapshot rather than move so the executable path never briefly ceases to exist.
	if err := snapshotFile(executable, failedPath); err != nil {
		return true, fmt.Errorf("preserve failed update: %w", err)
	}
	if err := os.Rename(backupPath, executable); err != nil {
		removeErr := os.Remove(failedPath)
		return true, errors.Join(fmt.Errorf("restore update backup: %w", err), wrapRollbackError(removeErr))
	}
	_ = syncDirectory(filepath.Dir(executable))
	_ = os.Unsetenv(updateRollbackEnv)
	if err := execProcessFn(executable, os.Args, os.Environ()); err != nil {
		removeErr := os.Remove(executable)
		restoreErr := os.Rename(failedPath, executable)
		return true, errors.Join(fmt.Errorf("exec rollback binary: %w", err), wrapRollbackError(removeErr), wrapRollbackError(restoreErr))
	}
	return true, nil
}

func (u *Updater) replaceProcess(newBinaryPath, tag, expectedHash string) error {
	executable, err := resolveExecutableFn()
	if err != nil {
		return err
	}
	directory := filepath.Dir(executable)
	stage, err := os.CreateTemp(directory, ".warp-proxies-update-*")
	if err != nil {
		return fmt.Errorf("create install staging file: %w", err)
	}
	stagePath := stage.Name()
	defer os.Remove(stagePath)
	if err := copyFileContents(newBinaryPath, stage); err != nil {
		_ = stage.Close()
		return fmt.Errorf("stage new binary: %w", err)
	}
	if err := stage.Chmod(0o755); err != nil {
		_ = stage.Close()
		return fmt.Errorf("chmod staged binary: %w", err)
	}
	if err := stage.Sync(); err != nil {
		_ = stage.Close()
		return fmt.Errorf("sync staged binary metadata: %w", err)
	}
	if err := stage.Close(); err != nil {
		return fmt.Errorf("close staged binary: %w", err)
	}
	// Anti-TOCTOU: re-verify exact bytes of the staged binary right before install.
	if err := verifyFileDigest(stagePath, expectedHash); err != nil {
		return fmt.Errorf("verify staged binary: %w", err)
	}

	backupPath := executable + ".bak"
	if err := os.Remove(backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale backup: %w", err)
	}
	// Hard link (with copy fallback) so the executable path is never empty during swap.
	if err := snapshotFile(executable, backupPath); err != nil {
		return fmt.Errorf("back up current binary: %w", err)
	}
	if u.hooks.BeforeExec != nil {
		if err := u.hooks.BeforeExec(tag); err != nil {
			_ = os.Remove(backupPath)
			return fmt.Errorf("prepare restart: %w", err)
		}
	}
	if err := os.Rename(stagePath, executable); err != nil {
		removeErr := os.Remove(backupPath)
		return errors.Join(fmt.Errorf("install staged binary: %w", err), wrapRollbackError(removeErr))
	}
	if err := syncDirectory(directory); err != nil {
		u.logger.Warn("sync install directory failed", "dir", directory, "err", err)
	}
	_ = os.Remove(newBinaryPath)
	u.markApplyComplete()
	u.logger.Info("restarting with new binary", "version", tag)

	if err := os.Setenv(updateRollbackEnv, backupPath); err != nil {
		rollbackErr := os.Rename(backupPath, executable)
		_ = syncDirectory(directory)
		return errors.Join(fmt.Errorf("set update rollback marker: %w", err), wrapRollbackError(rollbackErr))
	}
	if err := execProcessFn(executable, os.Args, os.Environ()); err != nil {
		_ = os.Unsetenv(updateRollbackEnv)
		rollbackErr := os.Rename(backupPath, executable)
		_ = syncDirectory(directory)
		return errors.Join(fmt.Errorf("exec new binary: %w", err), wrapRollbackError(rollbackErr))
	}
	return nil
}

func validRollbackMarker(executable string) bool {
	marker := strings.TrimSpace(os.Getenv(updateRollbackEnv))
	if marker == "" {
		return false
	}
	return filepath.Clean(marker) == filepath.Clean(executable+".bak")
}

func snapshotFile(source, destination string) error {
	if err := os.Link(source, destination); err == nil {
		return nil
	}
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	return out.Close()
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func defaultResolvedExecutable() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return "", fmt.Errorf("resolve executable symlinks: %w", err)
	}
	return executable, nil
}

func wrapRollbackError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("rollback failed: %w", err)
}
