package updater

import (
	"strconv"
	"strings"
)

const (
	updateReadyEnv    = "WARP_PROXIES_UPDATE_READY_FILE"
	updateReadySuffix = ".update-ready"
)

func buildWindowsUpdateScript(executable, newBinary, scriptPath, workingDirectory string, escapedArgs []string, pid int) string {
	backup := executable + ".bak"
	ready := executable + updateReadySuffix
	start := "Start-Process -FilePath $oldPath -WorkingDirectory $workingDirectory"
	if len(escapedArgs) > 0 {
		start += " -ArgumentList " + psQuotedArray(escapedArgs)
	}
	return strings.Join([]string{
		"$ErrorActionPreference = 'Stop'",
		"$oldPath = " + psQuote(executable),
		"$newPath = " + psQuote(newBinary),
		"$backupPath = " + psQuote(backup),
		"$readyPath = " + psQuote(ready),
		"$scriptPath = " + psQuote(scriptPath),
		"$workingDirectory = " + psQuote(workingDirectory),
		"$processId = " + strconv.Itoa(pid),
		"Wait-Process -Id $processId -ErrorAction SilentlyContinue",
		"if (Test-Path -LiteralPath $backupPath) { Remove-Item -LiteralPath $backupPath -Force }",
		"if (Test-Path -LiteralPath $readyPath) { Remove-Item -LiteralPath $readyPath -Force }",
		"Move-Item -LiteralPath $oldPath -Destination $backupPath -Force",
		"$newProcess = $null",
		"try {",
		"  Move-Item -LiteralPath $newPath -Destination $oldPath -Force",
		"  $env:" + updateReadyEnv + " = $readyPath",
		"  $newProcess = " + start + " -PassThru",
		"  $deadline = (Get-Date).AddSeconds(60)",
		"  while (-not (Test-Path -LiteralPath $readyPath)) {",
		"    Start-Sleep -Milliseconds 250",
		"    $newProcess.Refresh()",
		"    if ($newProcess.HasExited) { throw 'updated process exited before confirming health' }",
		"    if ((Get-Date) -ge $deadline) { throw 'updated process did not confirm health within 60 seconds' }",
		"  }",
		"  Remove-Item -LiteralPath $readyPath -Force",
		"  Remove-Item -LiteralPath $backupPath -Force",
		"  Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue",
		"} catch {",
		"  if ($null -ne $newProcess) {",
		"    $newProcess.Refresh()",
		"    if (-not $newProcess.HasExited) {",
		"      Stop-Process -Id $newProcess.Id -Force -ErrorAction SilentlyContinue",
		"      Wait-Process -Id $newProcess.Id -ErrorAction SilentlyContinue",
		"    }",
		"  }",
		"  Remove-Item Env:" + updateReadyEnv + " -ErrorAction SilentlyContinue",
		"  if (Test-Path -LiteralPath $readyPath) { Remove-Item -LiteralPath $readyPath -Force -ErrorAction SilentlyContinue }",
		"  if (Test-Path -LiteralPath $oldPath) { Remove-Item -LiteralPath $oldPath -Force }",
		"  if (Test-Path -LiteralPath $backupPath) {",
		"    Move-Item -LiteralPath $backupPath -Destination $oldPath -Force",
		"    " + start,
		"  }",
		"  Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue",
		"  throw",
		"}",
		"",
	}, "\r\n")
}

func psQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func psQuotedArray(values []string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = psQuote(value)
	}
	return "@(" + strings.Join(quoted, ", ") + ")"
}
