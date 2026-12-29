//go:build windows

package updater

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func IsUpdateStartup() bool {
	return os.Getenv(updateReadyEnv) != ""
}

func preflightApply() error {
	executable, err := resolvedExecutable()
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
	marker := strings.TrimSpace(os.Getenv(updateReadyEnv))
	if marker == "" {
		return
	}
	defer os.Unsetenv(updateReadyEnv)

	executable, err := resolvedExecutable()
	if err != nil {
		logger.Warn("cannot resolve readiness marker", "err", err)
		return
	}
	expected := filepath.Clean(executable + updateReadySuffix)
	if !strings.EqualFold(filepath.Clean(marker), expected) {
		logger.Warn("ignored unexpected readiness marker", "marker", marker)
		return
	}
	f, err := os.OpenFile(expected, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		logger.Warn("cannot create readiness marker", "err", err)
		return
	}
	if _, err = f.WriteString("ready\n"); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(expected)
		logger.Warn("cannot persist readiness marker", "err", err)
	}
}

func TryRollbackFailedStartup() (bool, error) {
	// The PowerShell update helper owns rollback while the newly started executable is locked.
	return false, nil
}

func (u *Updater) replaceProcess(newBinaryPath, tag, expectedHash string) error {
	executable, err := resolvedExecutable()
	if err != nil {
		return err
	}
	// Anti-TOCTOU: re-verify the downloaded binary immediately before handing it to PowerShell.
	if err := verifyFileDigest(newBinaryPath, expectedHash); err != nil {
		return fmt.Errorf("verify downloaded binary: %w", err)
	}
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		return fmt.Errorf("find powershell.exe: %w", err)
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("resolve working directory: %w", err)
	}
	script, err := os.CreateTemp(filepath.Dir(newBinaryPath), ".warp-proxies-update-*.ps1")
	if err != nil {
		return fmt.Errorf("create update helper: %w", err)
	}
	scriptPath := script.Name()
	escapedArgs := make([]string, len(os.Args[1:]))
	for i, arg := range os.Args[1:] {
		escapedArgs[i] = syscall.EscapeArg(arg)
	}
	content := "\ufeff" + buildWindowsUpdateScript(executable, newBinaryPath, scriptPath, workingDirectory, escapedArgs, os.Getpid())
	if _, err := script.WriteString(content); err != nil {
		_ = script.Close()
		_ = os.Remove(scriptPath)
		return fmt.Errorf("write update helper: %w", err)
	}
	if err := script.Close(); err != nil {
		_ = os.Remove(scriptPath)
		return fmt.Errorf("close update helper: %w", err)
	}
	if u.hooks.BeforeExec != nil {
		if err := u.hooks.BeforeExec(tag); err != nil {
			_ = os.Remove(scriptPath)
			return fmt.Errorf("prepare restart: %w", err)
		}
	}

	process, err := os.StartProcess(powershell, []string{
		powershell,
		"-NoProfile",
		"-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-File", scriptPath,
	}, &os.ProcAttr{
		Dir:   workingDirectory,
		Env:   os.Environ(),
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	})
	if err != nil {
		_ = os.Remove(scriptPath)
		return fmt.Errorf("start update helper: %w", err)
	}
	_ = process.Release()
	u.markApplyComplete()
	u.logger.Info("handed update to Windows helper", "version", tag)
	os.Exit(0)
	return nil
}

func resolvedExecutable() (string, error) {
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
