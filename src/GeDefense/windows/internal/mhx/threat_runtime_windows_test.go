// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncVgtMhxFirewallScriptASTAndSnapshotBounds(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", "xdr", "Sync-VgtMhxFirewall.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read Sync-VgtMhxFirewall.ps1 failed: %v", err)
	}
	content := string(raw)
	for _, needle := range []string{
		"-CimSession",
		"-RemoteDynamicKeywordAddresses",
		"[Console]::Error.WriteLine",
		"(actual=$($indicators.Count), expected=$ExpectedIndicators)",
	} {
		if !strings.Contains(content, needle) {
			t.Fatalf("Sync-VgtMhxFirewall.ps1 is missing expected hardening token %q", needle)
		}
	}

	tmpDir := t.TempDir()
	snapshotPath := filepath.Join(tmpDir, "snapshot.json")

	psScript := `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:VGT_SCRIPT_PATH, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
    throw "AST errors: $($errors | Out-String)"
}
foreach ($fnName in @('Test-Cidr', 'Get-BlockGenerationHash', 'Test-FixedTimeString', 'Read-EnforcementSnapshot')) {
    $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true) | Select-Object -First 1
    if (-not $fn) { throw "$fnName function AST missing" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$indicators = @('192.0.2.10/32', '198.51.100.20/32')
$computedGen = Get-BlockGenerationHash -Indicators $indicators
$snapPayload = @{
    schemaVersion = 2
    generationSha256 = $computedGen
    protectionGenerationSha256 = ('b' * 64)
    protectedPrefixCount = 1
    blockingFeedCount = 1
    blockIndicators = $indicators
} | ConvertTo-Json -Depth 4
Set-Content -LiteralPath $env:VGT_SNAPSHOT_PATH -Value $snapPayload -Encoding UTF8
$maximumIndicators = 250000
$maximumBlockingFeeds = 9
$ExpectedGeneration = $computedGen
$MaxEntriesPerRule = 256
$ExpectedIndicators = 2
$ok = Read-EnforcementSnapshot -Path $env:VGT_SNAPSHOT_PATH
if ($ok.Indicators.Count -ne 2) { throw "Unexpected indicator count: $($ok.Indicators.Count)" }
$ExpectedIndicators = 5
$mismatchMsg = ''
try {
    [void](Read-EnforcementSnapshot -Path $env:VGT_SNAPSHOT_PATH)
    throw 'Expected mismatch rejection did not trigger'
} catch {
    $mismatchMsg = $_.Exception.Message
}
if ($mismatchMsg -notlike '*actual=2, expected=5*') {
    throw "Mismatch error missing diagnostic counts: $mismatchMsg"
}
Write-Output 'SYNC_SCRIPT_CHECK_OK'
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psScript)
	cmd.Env = append(os.Environ(),
		"VGT_SCRIPT_PATH="+scriptPath,
		"VGT_SNAPSHOT_PATH="+snapshotPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SYNC_SCRIPT_CHECK_OK") {
		t.Fatalf("PowerShell AST/snapshot harness failed: err=%v out=%s", err, string(out))
	}
}
