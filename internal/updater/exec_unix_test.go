//go:build !windows

package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAntiTOCTOUAndUnixAtomicReplaceRollback(t *testing.T) {
	tmpDir := t.TempDir()
	fakeExe := filepath.Join(tmpDir, "warp-proxies")
	oldBytes := []byte("old-binary-v1")
	if err := os.WriteFile(fakeExe, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	origResolve := resolveExecutableFn
	origExec := execProcessFn
	resolveExecutableFn = func() (string, error) { return fakeExe, nil }
	t.Cleanup(func() {
		resolveExecutableFn = origResolve
		execProcessFn = origExec
		_ = os.Unsetenv(updateRollbackEnv)
	})

	newBytes := []byte("new-binary-v2-payload")
	sum := sha256.Sum256(newBytes)
	expectedDigest := hex.EncodeToString(sum[:])

	t.Run("TOCTOU tampering before apply is blocked", func(t *testing.T) {
		downloaded := filepath.Join(tmpDir, "downloaded-tampered")
		if err := os.WriteFile(downloaded, newBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		tampered := append([]byte(nil), newBytes...)
		tampered[0] ^= 0xff
		if err := os.WriteFile(downloaded, tampered, 0o600); err != nil {
			t.Fatal(err)
		}

		execCalled := false
		execProcessFn = func(string, []string, []string) error {
			execCalled = true
			return nil
		}
		beforeExecCalled := false
		u := testUpdater(Config{}, tmpDir, RestartHooks{
			BeforeExec: func(string) error {
				beforeExecCalled = true
				return nil
			},
		})
		err := u.applyUpdate(downloaded, "v2.0.0", expectedDigest)
		if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected anti-TOCTOU sha256 mismatch, got %v", err)
		}
		if beforeExecCalled || execCalled {
			t.Fatal("BeforeExec/Exec must not run when staged binary fails TOCTOU check")
		}
		got, _ := os.ReadFile(fakeExe)
		if string(got) != string(oldBytes) {
			t.Fatalf("original executable was modified: %q", string(got))
		}
	})

	t.Run("BeforeExec error aborts before touching executable", func(t *testing.T) {
		downloaded := filepath.Join(tmpDir, "downloaded-before-exec")
		if err := os.WriteFile(downloaded, newBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		u := testUpdater(Config{}, tmpDir, RestartHooks{
			BeforeExec: func(string) error { return errors.New("shutdown failed") },
		})
		if err := u.applyUpdate(downloaded, "v2.0.0", expectedDigest); err == nil {
			t.Fatal("expected BeforeExec error")
		}
		got, _ := os.ReadFile(fakeExe)
		if string(got) != string(oldBytes) {
			t.Fatalf("executable changed despite BeforeExec failure: %q", string(got))
		}
	})

	t.Run("atomic replace, startup rollback, and ConfirmHealthy cleanup", func(t *testing.T) {
		downloaded := filepath.Join(tmpDir, "downloaded-good")
		if err := os.WriteFile(downloaded, newBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		var execPath string
		var rollbackEnvDuringExec string
		execProcessFn = func(argv0 string, argv []string, envv []string) error {
			execPath = argv0
			rollbackEnvDuringExec = os.Getenv(updateRollbackEnv)
			return nil
		}

		u := testUpdater(Config{}, tmpDir, RestartHooks{})
		if err := u.applyUpdate(downloaded, "v2.0.0", expectedDigest); err != nil {
			t.Fatalf("applyUpdate failed: %v", err)
		}
		if execPath != fakeExe {
			t.Fatalf("execPath = %q, want %q", execPath, fakeExe)
		}
		if rollbackEnvDuringExec != fakeExe+".bak" {
			t.Fatalf("rollback env = %q, want %q", rollbackEnvDuringExec, fakeExe+".bak")
		}
		gotNew, _ := os.ReadFile(fakeExe)
		if string(gotNew) != string(newBytes) {
			t.Fatalf("new binary not installed: %q", string(gotNew))
		}

		var rollbackExecPath string
		execProcessFn = func(argv0 string, argv []string, envv []string) error {
			rollbackExecPath = argv0
			return nil
		}
		attempted, err := TryRollbackFailedStartup()
		if !attempted || err != nil {
			t.Fatalf("TryRollbackFailedStartup attempted=%v err=%v", attempted, err)
		}
		if rollbackExecPath != fakeExe {
			t.Fatalf("rollback exec path = %q, want %q", rollbackExecPath, fakeExe)
		}
		restored, _ := os.ReadFile(fakeExe)
		if string(restored) != string(oldBytes) {
			t.Fatalf("old binary not restored: %q", string(restored))
		}
		failedCopy, _ := os.ReadFile(fakeExe + ".failed")
		if string(failedCopy) != string(newBytes) {
			t.Fatalf("failed binary snapshot missing: %q", string(failedCopy))
		}

		if err := os.WriteFile(fakeExe+".bak", oldBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Setenv(updateRollbackEnv, fakeExe+".bak")
		u.ConfirmHealthy()
		if _, err := os.Stat(fakeExe + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(".bak should be deleted after ConfirmHealthy")
		}
		if _, err := os.Stat(fakeExe + ".failed"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(".failed should be deleted after ConfirmHealthy")
		}
		if os.Getenv(updateRollbackEnv) != "" {
			t.Fatal("rollback env should be unset after ConfirmHealthy")
		}
	})
}
