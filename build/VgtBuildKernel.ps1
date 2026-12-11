# STATUS: PLATIN VGT SUPREME
#Requires -Version 5.1
<#
.SYNOPSIS
    Preflight and build gate for the GeDefense kernel components
    (VgtElam.sys ELAM driver and VgtShield.sys Rust KMDF driver).

.DESCRIPTION
    The GeDefense kernel components require the Windows Driver Kit (kernel
    headers/libraries under ...\Windows Kits\10\Include\<ver>\km), Visual Studio
    driver build tools and - for VgtShield.sys - an approved windows-drivers-rs
    integration plus a nightly Rust toolchain.

    This script NEVER reports a build that did not run. Behaviour:
      * without -BuildRequested: print the honest preflight matrix, exit 0;
      * with -BuildRequested and any missing prerequisite: print BLOCKED with
        the exact missing paths/commands, exit 2;
      * with -BuildRequested, all prerequisites present but compilation fails:
        exit 1;
      * only a real, successful MSBuild/cargo invocation exits 0.

    Signing, test-signing, bcdedit and driver installation are deliberately NOT
    part of this script. See docs/KERNEL-PHASE3-ELAM.md and
    docs/KERNEL-VGTSHIELD-DESIGN.md.

.PARAMETER Component
    Elam, Shield or All (default: All).

.PARAMETER BuildRequested
    Attempt an actual build. Without this switch the script only reports state.

.PARAMETER Configuration
    Debug or Release (default: Release).

.PARAMETER Arch
    x64 (default) or arm64. ARM64 is not implemented (preflight only).

.PARAMETER AsJson
    Emit the report as JSON instead of human-readable text.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File build\VgtBuildKernel.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File build\VgtBuildKernel.ps1 -BuildRequested -Component Elam
#>
[CmdletBinding()]
param(
    [ValidateSet('Elam', 'Shield', 'All')]
    [string]$Component = 'All',

    [switch]$BuildRequested,

    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [ValidateSet('x64', 'arm64')]
    [string]$Arch = 'x64',

    [switch]$AsJson
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:Results = @()
$script:ExitCode = 0

function New-Result {
    param(
        [string]$Component,
        [string]$Status,
        [string]$Detail,
        [string]$Evidence
    )
    return [PSCustomObject]@{
        Component = $Component
        Status    = $Status
        Detail    = $Detail
        Evidence  = $Evidence
    }
}

function Add-Result {
    param(
        [string]$Component,
        [string]$Status,
        [string]$Detail,
        [string]$Evidence
    )
    $script:Results += New-Result -Component $Component -Status $Status -Detail $Detail -Evidence $Evidence
}

function Test-CommandExists {
    param([string]$Name)
    $command = Get-Command -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        return $null
    }
    return $command.Source
}

function Get-WdkState {
    # WDKContentRoot is set by the VS "Windows Driver" workload; otherwise the
    # default Windows Kits installation is probed directly.
    $kitsRoot = $null
    if (-not [string]::IsNullOrWhiteSpace($env:WDKContentRoot)) {
        if (Test-Path -LiteralPath $env:WDKContentRoot -PathType Container) {
            $kitsRoot = $env:WDKContentRoot
        }
    }
    if ($null -eq $kitsRoot) {
        $candidate = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
        if (Test-Path -LiteralPath $candidate -PathType Container) {
            $kitsRoot = $candidate
        }
    }

    $state = [PSCustomObject]@{
        Available   = $false
        KitsRoot    = ''
        Version     = ''
        IncludeKernel = ''
        LibKernel     = ''
        Missing       = @()
    }
    if ($null -eq $kitsRoot) {
        $state.Missing += 'Windows Kits\10 not found (no Windows SDK/WDK installed)'
        return $state
    }
    $state.KitsRoot = $kitsRoot

    $includeRoot = Join-Path $kitsRoot 'Include'
    $libRoot = Join-Path $kitsRoot 'Lib'
    $versions = @()
    if (Test-Path -LiteralPath $includeRoot -PathType Container) {
        $versions = @(Get-ChildItem -LiteralPath $includeRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    }
    $kernelVersions = @()
    foreach ($version in $versions) {
        $kmInclude = Join-Path $includeRoot (Join-Path $version 'km')
        $kmLib = Join-Path $libRoot (Join-Path $version 'km')
        if ((Test-Path -LiteralPath $kmInclude -PathType Container) -and (Test-Path -LiteralPath $kmLib -PathType Container)) {
            $kernelVersions += $version
        }
    }

    if ($kernelVersions.Count -eq 0) {
        $state.Missing += 'No WDK kernel headers/libraries found: <Windows Kits>\10\Include\<ver>\km is absent for every SDK version'
        return $state
    }

    # Prefer the newest installed kernel ABI version (10.0.26100.0 expected).
    $selected = $kernelVersions[0]
    foreach ($candidate in $kernelVersions) {
        if ([string]::CompareOrdinal($candidate, $selected) -gt 0) {
            $selected = $candidate
        }
    }
    $state.Version = $selected
    $state.IncludeKernel = Join-Path $includeRoot (Join-Path $selected 'km')
    $state.LibKernel = Join-Path $libRoot (Join-Path $selected 'km')
    $state.Available = $true
    return $state
}

function Test-ElamCertificateProvisioned {
    $resourcePath = Join-Path $script:RepoRoot 'src\GeDefense\kernel\VgtElam\VgtElam.rc'
    if (-not (Test-Path -LiteralPath $resourcePath -PathType Leaf)) {
        return [PSCustomObject]@{ Provisioned = $false; Detail = "missing resource file: $resourcePath" }
    }
    $content = Get-Content -LiteralPath $resourcePath -Raw -ErrorAction Stop
    $placeholder = 'L"0000000000000000000000000000000000000000000000000000000000000000\0"'
    if ($content.IndexOf($placeholder, [System.StringComparison]::Ordinal) -ge 0) {
        return [PSCustomObject]@{
            Provisioned = $false
            Detail      = 'ELAM certificate resource still contains the all-zero template hash (MicrosoftElamCertificateInfo)'
        }
    }
    return [PSCustomObject]@{ Provisioned = $true; Detail = 'ELAM certificate resource hash replaced' }
}

function Get-ElamState {
    $wdk = Get-WdkState
    $msbuild = Test-CommandExists -Name 'msbuild.exe'
    $projectPath = Join-Path $script:RepoRoot 'src\GeDefense\kernel\VgtElam\VgtElam.vcxproj'
    $projectExists = Test-Path -LiteralPath $projectPath -PathType Leaf
    $certificate = Test-ElamCertificateProvisioned
    $missing = @()
    if (-not $wdk.Available) {
        $missing += $wdk.Missing
    }
    if ($null -eq $msbuild) {
        $missing += 'msbuild.exe not on PATH (install Visual Studio with the "Windows Driver" workload)'
    }
    if (-not $projectExists) {
        $missing += "project file missing: $projectPath"
    }
    if (-not $certificate.Provisioned) {
        $missing += $certificate.Detail
    }
    return [PSCustomObject]@{
        Component   = 'VgtElam.sys'
        Ready       = ($missing.Count -eq 0)
        Missing     = $missing
        Wdk         = $wdk
        MsBuild     = $msbuild
        ProjectPath = $projectPath
    }
}

function Get-ShieldState {
    $wdk = Get-WdkState
    $cargo = Test-CommandExists -Name 'cargo.exe'
    $rustup = Test-CommandExists -Name 'rustup.exe'
    $cargoManifest = Join-Path $script:RepoRoot 'src\GeDefense\kernel\VgtShield\Cargo.toml'
    $missing = @()
    if (-not $wdk.Available) {
        $missing += $wdk.Missing
    }
    if ($null -eq $cargo) {
        $missing += 'cargo.exe not on PATH (install Rust)'
    }
    if ($null -eq $rustup) {
        $missing += 'rustup.exe not on PATH (nightly toolchain management required by windows-drivers-rs)'
    }
    if (-not (Test-Path -LiteralPath $cargoManifest -PathType Leaf)) {
        $missing += "Cargo.toml missing: $cargoManifest"
    }
    $missing += 'windows-drivers-rs integration (wdk / wdk-sys / wdk-build) is not enabled: repository dependency policy requires an approved, reviewed, vendored copy'

    if ($null -ne $rustup) {
        $toolchains = & $rustup toolchain list 2>$null
        $hasNightly = $false
        foreach ($line in @($toolchains)) {
            if ($line -match '^nightly') { $hasNightly = $true }
        }
        if (-not $hasNightly) {
            $missing += 'no nightly Rust toolchain installed (rustup toolchain install nightly)'
        }
    }

    return [PSCustomObject]@{
        Component   = 'VgtShield.sys'
        Ready       = ($missing.Count -eq 0)
        Missing     = $missing
        Wdk         = $wdk
        Cargo       = $cargo
        Rustup      = $rustup
        Manifest    = $cargoManifest
    }
}

function Invoke-ElamBuild {
    param([PSCustomObject]$ElamState)
    & $ElamState.MsBuild $ElamState.ProjectPath "/p:Configuration=$Configuration" "/p:Platform=$Arch" "/p:DriverTargetPlatform=Desktop" '/m'
    return $LASTEXITCODE
}

function Invoke-ShieldBuild {
    param([PSCustomObject]$ShieldState)
    # windows-drivers-rs requires a nightly toolchain and the WDK environment;
    # build.rs fails deterministically with a BLOCKED report while the
    # dependency integration is not enabled.
    & $ShieldState.Cargo '+nightly' 'build' '--release' '--manifest-path' $ShieldState.Manifest
    return $LASTEXITCODE
}

function Write-Report {
    param([switch]$Json)
    if ($Json) {
        $payload = [PSCustomObject]@{
            Script         = 'VgtBuildKernel.ps1'
            RepoRoot       = $script:RepoRoot
            BuildRequested = [bool]$BuildRequested
            ExitCode       = $script:ExitCode
            Results        = $script:Results
        }
        $payload | ConvertTo-Json -Depth 8
        return
    }
    Write-Host ''
    Write-Host '============================================================'
    Write-Host ' GeDefense Kernel Build Gate (VgtElam.sys / VgtShield.sys)'
    Write-Host '============================================================'
    Write-Host (" Repo:    {0}" -f $script:RepoRoot)
    Write-Host (" Mode:    {0}" -f $(if ($BuildRequested) { 'BUILD (requested)' } else { 'PREFLIGHT ONLY' }))
    Write-Host (" Config:  {0} {1}" -f $Arch, $Configuration)
    Write-Host '------------------------------------------------------------'
    foreach ($result in $script:Results) {
        Write-Host (" [{0}] {1}" -f $result.Status, $result.Component)
        Write-Host ("        {0}" -f $result.Detail)
        if (-not [string]::IsNullOrWhiteSpace($result.Evidence)) {
            foreach ($line in ($result.Evidence -split "`n")) {
                Write-Host ("        - {0}" -f $line.Trim())
            }
        }
    }
    Write-Host '============================================================'
    Write-Host (" ExitCode: {0}" -f $script:ExitCode)
    Write-Host '============================================================'
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
$needElam = ($Component -eq 'Elam' -or $Component -eq 'All')
$needShield = ($Component -eq 'Shield' -or $Component -eq 'All')
$blocked = $false

if ($Arch -ne 'x64') {
    Add-Result -Component 'All' -Status 'BLOCKED' -Detail "Architecture $Arch is not implemented; only x64 has a verified ABI design." -Evidence ''
    $blocked = $true
}

if ($needElam) {
    $elam = Get-ElamState
    if ($elam.Ready) {
        Add-Result -Component 'VgtElam.sys' -Status 'READY' -Detail "Prerequisites satisfied (WDK $($elam.Wdk.Version), msbuild)." -Evidence ''
    } else {
        Add-Result -Component 'VgtElam.sys' -Status 'BLOCKED' -Detail 'Kernel driver build prerequisites are missing.' -Evidence ($elam.Missing -join "`n")
        $blocked = $true
    }
}

if ($needShield) {
    $shield = Get-ShieldState
    if ($shield.Ready) {
        Add-Result -Component 'VgtShield.sys' -Status 'READY' -Detail 'Prerequisites satisfied.' -Evidence ''
    } else {
        Add-Result -Component 'VgtShield.sys' -Status 'BLOCKED' -Detail 'Rust KMDF build prerequisites are missing.' -Evidence ($shield.Missing -join "`n")
        $blocked = $true
    }
}

if (-not $BuildRequested) {
    if ($blocked) {
        Add-Result -Component 'Gate' -Status 'PREFLIGHT-BLOCKED' -Detail 'A real build would be BLOCKED on this host; re-run with -BuildRequested to receive exit code 2.' -Evidence 'No compiler was invoked; no artifact was produced.'
    } else {
        Add-Result -Component 'Gate' -Status 'PREFLIGHT-READY' -Detail 'All prerequisites are satisfied; re-run with -BuildRequested to build.' -Evidence ''
    }
    $script:ExitCode = 0
    Write-Report -Json:$AsJson
    exit $script:ExitCode
}

# ---------------------------------------------------------------------------
# Build (only reached with -BuildRequested)
# ---------------------------------------------------------------------------
if ($blocked) {
    Add-Result -Component 'Gate' -Status 'BUILD-BLOCKED' -Detail 'Build requested but prerequisites are missing. No compiler was invoked and no artifact was produced.' -Evidence ''
    $script:ExitCode = 2
    Write-Report -Json:$AsJson
    exit $script:ExitCode
}

$buildExit = 0
if ($needElam) {
    $elam = Get-ElamState
    Add-Result -Component 'VgtElam.sys' -Status 'BUILDING' -Detail "Invoking MSBuild: $($elam.ProjectPath)" -Evidence ''
    $elamExit = Invoke-ElamBuild -ElamState $elam
    if ($elamExit -ne 0) {
        Add-Result -Component 'VgtElam.sys' -Status 'BUILD-FAILED' -Detail "MSBuild exit code $elamExit" -Evidence ''
        $buildExit = 1
    } else {
        Add-Result -Component 'VgtElam.sys' -Status 'BUILD-OK' -Detail 'MSBuild reported success. Signing is a separate, external step.' -Evidence ''
    }
}

if ($needShield) {
    $shield = Get-ShieldState
    Add-Result -Component 'VgtShield.sys' -Status 'BUILDING' -Detail "Invoking cargo: $($shield.Manifest)" -Evidence ''
    $shieldExit = Invoke-ShieldBuild -ShieldState $shield
    if ($shieldExit -ne 0) {
        Add-Result -Component 'VgtShield.sys' -Status 'BUILD-FAILED' -Detail "cargo exit code $shieldExit (build.rs gate reports BLOCKED while the WDK integration is not enabled)" -Evidence ''
        $buildExit = 1
    } else {
        Add-Result -Component 'VgtShield.sys' -Status 'BUILD-OK' -Detail 'cargo reported success. Driver Verifier matrix and signing remain external gates.' -Evidence ''
    }
}

$script:ExitCode = $buildExit
Write-Report -Json:$AsJson
exit $script:ExitCode
