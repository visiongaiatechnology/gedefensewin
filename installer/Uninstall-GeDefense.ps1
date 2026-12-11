# STATUS: DIAMANT VGT SUPREME
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z]:\\[^\r\n\0]+$')][string]$PayloadRoot,
    [ValidatePattern('^$|^[A-Za-z]:\\[^\r\n\0"]+\.log$')][string]$DiagnosticLogPath = '',
    [switch]$PurgeData,
    [switch]$KeepPublisherTrust,
    [switch]$KeepOperatorGroup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$serviceName = 'VGTGeDefense'
$installRoot = Join-Path $env:ProgramFiles 'VGT\GeDefense'
$programDataVgtRoot = Join-Path $env:ProgramData 'VGT'
$dataRoot = Join-Path $env:ProgramData 'VGT\GeDefense'
$securityCenterRoot = Join-Path $env:ProgramData 'VGT\SecurityCenter'
$installerCacheRoot = Join-Path $env:ProgramData 'VGT\InstallerCache'
$brandingRoot = Join-Path $env:ProgramData 'VGT\Branding'
$installerLogRoot = Join-Path $env:ProgramData 'VGT\InstallerLogs'
$installerLog = Join-Path $installerLogRoot 'uninstall.log'
$startMenu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\VGT'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VGTGeDefense'
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$stateKey = 'HKLM:\SOFTWARE\VGT\GeDefense'
# Product-owned AMSI provider identity (COM CLSID). Must match
# src/GeDefense/amsi-provider/src/ffi.rs (PROVIDER_CLSID) and
# installer/Install-GeDefense.ps1.
$amsiProviderClsid = '{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}'
$amsiProviderKeyRoot = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
$amsiClassesKeyRoot = 'HKLM:\SOFTWARE\Classes\CLSID'
$operatorGroup = 'VGT GeDefense Operators'
$resolvedDiagnosticLog = ''
$script:uninstallLogReady = $false
$script:uninstallLogBuffer = [Collections.Generic.List[string]]::new()
$safetyModule = Join-Path $PSScriptRoot 'InstallerSafety.psm1'
if (-not (Test-Path -LiteralPath $safetyModule -PathType Leaf)) { throw [IO.FileNotFoundException]::new('Installer safety module is missing.') }
Import-Module -Name $safetyModule -Force

function Write-VgtLogLine {
    param([Parameter(Mandatory)][string]$Line)
    if ($resolvedDiagnosticLog) {
        try {
            Add-Content -LiteralPath $resolvedDiagnosticLog -Value $Line -Encoding UTF8 -ErrorAction Stop
        } catch {
            Start-Sleep -Milliseconds 50
            try { Add-Content -LiteralPath $resolvedDiagnosticLog -Value $Line -Encoding UTF8 -ErrorAction SilentlyContinue } catch {}
        }
    }
    try {
        Add-Content -LiteralPath $installerLog -Value $Line -Encoding UTF8 -ErrorAction SilentlyContinue
    } catch {}
}

function Write-VgtUninstallPhase {
    param([Parameter(Mandatory)][string]$Phase,[Parameter(Mandatory)][string]$State,[AllowEmptyString()][string]$Detail = '')
    $safeDetail = if ($Detail) { $Detail.Replace("`r",' ').Replace("`n",' ') } else { '' }
    $line = '{0}|{1}|{2}|{3}' -f [DateTime]::UtcNow.ToString('o'),$Phase,$State,$safeDetail
    if (-not $script:uninstallLogReady) {
        [void]$script:uninstallLogBuffer.Add($line)
        return
    }
    Write-VgtLogLine -Line $line
}

function Remove-VgtTreeSafely {
    param([Parameter(Mandatory)][string]$Path)
    if (-not [IO.Directory]::Exists($Path)) { return }
    foreach ($child in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)) {
        if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            # Never recurse through a junction/reparse point: remove the link only.
            [IO.Directory]::Delete($child.FullName,$false)
        } elseif ($child.PSIsContainer) {
            Remove-VgtTreeSafely -Path $child.FullName
        } else {
            Remove-Item -LiteralPath $child.FullName -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
}

function Remove-VgtSecretFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $length = (Get-Item -LiteralPath $Path).Length
        if ($length -gt 0 -and $length -le 1048576) {
            $random = New-Object byte[] ([int]$length)
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($random) } finally { $rng.Dispose() }
            [IO.File]::WriteAllBytes($Path,$random)
        }
    } catch {}
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return -not (Test-Path -LiteralPath $Path)
}

function Initialize-VgtUninstallLogging {
    $programDataRoot = [IO.Path]::GetFullPath($env:ProgramData)
    $localAppDataRoot = [IO.Path]::GetFullPath([Environment]::GetFolderPath('LocalApplicationData'))
    if ([string]::IsNullOrWhiteSpace($programDataRoot) -or [string]::IsNullOrWhiteSpace($localAppDataRoot)) { throw [IO.InvalidDataException]::new('ProgramData/LocalAppData environment is unavailable.') }
    Assert-VgtNoReparseTraversal -Path $installRoot -AllowedRoot ([IO.Path]::GetFullPath($env:ProgramFiles))
    Assert-VgtNoReparseTraversal -Path $programDataVgtRoot -AllowedRoot $programDataRoot
    Assert-VgtNoReparseTraversal -Path $dataRoot -AllowedRoot $programDataRoot
    Assert-VgtNoReparseTraversal -Path $securityCenterRoot -AllowedRoot $programDataRoot
    Assert-VgtNoReparseTraversal -Path $brandingRoot -AllowedRoot $programDataRoot
    Assert-VgtNoReparseTraversal -Path $installerLogRoot -AllowedRoot $programDataRoot
    Assert-VgtNoReparseTraversal -Path $startMenu -AllowedRoot $programDataRoot
    if ($DiagnosticLogPath) {
        $diagnosticRoot = [IO.Path]::GetFullPath((Join-Path $localAppDataRoot 'VGT\InstallerDiagnostics')).TrimEnd('\') + '\'
        $candidateDiagnosticLog = [IO.Path]::GetFullPath($DiagnosticLogPath)
        if (-not $candidateDiagnosticLog.StartsWith($diagnosticRoot,[StringComparison]::OrdinalIgnoreCase)) { throw [Security.SecurityException]::new('Diagnostic log path escaped the user diagnostic jail.') }
        Assert-VgtNoReparseTraversal -Path $candidateDiagnosticLog -AllowedRoot $localAppDataRoot
        New-VgtSafeDirectory -Path ([IO.Path]::GetDirectoryName($candidateDiagnosticLog)) -AllowedRoot $localAppDataRoot | Out-Null
        $script:resolvedDiagnosticLog = $candidateDiagnosticLog
    }
    New-VgtSafeDirectory -Path $programDataVgtRoot -AllowedRoot $programDataRoot | Out-Null
    # Uninstall hardening is defense-in-depth only: it must never abort a valid
    # uninstall on a pre-existing user-owned product root, so the owner takeover
    # step is skipped here (the DACL is still replaced and read-back verified).
    Set-VgtRestrictedAcl -Path $programDataVgtRoot -SkipOwnerHardening -ErrorAction Stop | Out-Null
    New-VgtSafeDirectory -Path $installerLogRoot -AllowedRoot $programDataRoot | Out-Null
    Set-VgtRestrictedAcl -Path $installerLogRoot -SkipOwnerHardening -ErrorAction Stop | Out-Null
    Assert-VgtSafeFileTarget -Path $installerLog -AllowedRoot $installerLogRoot | Out-Null
    $script:uninstallLogReady = $true
    foreach ($bufferedLine in $script:uninstallLogBuffer) { Write-VgtLogLine -Line $bufferedLine }
    $script:uninstallLogBuffer.Clear()
    Write-VgtUninstallPhase -Phase 'Logging' -State 'OK' -Detail ('persistent log: {0}' -f $installerLog)
}

# Remove-VgtAmsiProvider de-registers only the product-owned AMSI provider. The
# CLSID is a build constant, and the InprocServer32 path is compared against the
# product's own bin directory before anything is deleted: a foreign COM
# registration under the same CLSID is retained and reported as WARN.
function Remove-VgtAmsiProvider {
    param([Parameter(Mandatory)][string]$InstallRoot)
    $providerKey = Join-Path $amsiProviderKeyRoot $amsiProviderClsid
    $clsidKey = Join-Path $amsiClassesKeyRoot $amsiProviderClsid
    $inprocServerKey = Join-Path $clsidKey 'InprocServer32'
    $removed = $false
    $retained = $false
    if (Test-Path -LiteralPath $inprocServerKey) {
        $registeredDll = ''
        try { $registeredDll = [string](Get-Item -LiteralPath $inprocServerKey -ErrorAction Stop).GetValue('') } catch { $registeredDll = '' }
        $owned = $false
        if ($registeredDll) {
            $expectedPrefix = [IO.Path]::GetFullPath((Join-Path $InstallRoot 'bin')).TrimEnd('\') + '\'
            try { $owned = [IO.Path]::GetFullPath($registeredDll).StartsWith($expectedPrefix,[StringComparison]::OrdinalIgnoreCase) } catch { $owned = $false }
        }
        if ($owned) {
            Remove-Item -LiteralPath $clsidKey -Recurse -Force -ErrorAction Stop
            $removed = $true
        } else {
            $retained = $true
            Write-VgtUninstallPhase -Phase 'AmsiProvider' -State 'WARN' -Detail 'foreign CLSID registration retained'
        }
    }
    if (Test-Path -LiteralPath $providerKey) {
        Remove-Item -LiteralPath $providerKey -Recurse -Force -ErrorAction Stop
        $removed = $true
    }
    if (Test-Path -LiteralPath $stateKey) {
        foreach ($propertyName in @('AmsiProviderClsid','AmsiProviderDll')) {
            try { Remove-ItemProperty -LiteralPath $stateKey -Name $propertyName -ErrorAction SilentlyContinue } catch {}
        }
    }
    if ($removed) {
        Write-VgtUninstallPhase -Phase 'AmsiProvider' -State 'OK' -Detail 'AMSI provider registration removed'
    } elseif (-not $retained) {
        Write-VgtUninstallPhase -Phase 'AmsiProvider' -State 'ABSENT' -Detail 'no product AMSI provider registration present'
    }
}

trap {
    try {
        $msg = if ($_.Exception) { $_.Exception.Message } else { 'Unknown uninstaller exception' }
        if ($script:uninstallLogReady) {
            Write-VgtUninstallPhase -Phase 'Uninstaller' -State 'FAILED' -Detail $msg
        } elseif ($resolvedDiagnosticLog) {
            try { Add-Content -LiteralPath $resolvedDiagnosticLog -Value ('{0}|Uninstaller|FAILED|{1}' -f [DateTime]::UtcNow.ToString('o'),$msg.Replace("`r",' ').Replace("`n",' ')) -Encoding UTF8 -ErrorAction SilentlyContinue } catch {}
        }
    } catch {}
    exit 90
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw [Security.SecurityException]::new('Administrative token required.') }
$resolvedPayload = (Resolve-Path -LiteralPath $PayloadRoot -ErrorAction Stop).Path
# Two supported trust modes:
#   1. Full signed payload (standalone installer / Bootstrap path): the release
#      certificate, the signed payload catalog and the catalog verification must
#      all succeed.
#   2. Installed maintenance mode (Inno uninstaller): the install transaction
#      stored the signed uninstaller, the verified release certificate and a
#      thumbprint marker under {app}\installer. The marker is bound to the
#      certificate thumbprint and the running script must be Valid and signed by
#      exactly that certificate.
$catalogCertificatePath = Join-Path $resolvedPayload 'vgt-release.cer'
$catalogPath = Join-Path $resolvedPayload 'vgt-payload.cat'
$fullPayloadMode = (Test-Path -LiteralPath $catalogCertificatePath -PathType Leaf) -and (Test-Path -LiteralPath $catalogPath -PathType Leaf)
if ($fullPayloadMode) {
    $trustedCertificatePath = $catalogCertificatePath
} else {
    $supportDirectory = Join-Path $resolvedPayload 'installer'
    $trustedCertificatePath = Join-Path $supportDirectory 'vgt-release.cer'
    $trustMarkerPath = Join-Path $supportDirectory 'release-trust.txt'
    if (-not (Test-Path -LiteralPath $trustedCertificatePath -PathType Leaf) -or -not (Test-Path -LiteralPath $trustMarkerPath -PathType Leaf)) {
        throw [IO.FileNotFoundException]::new('Signed uninstall payload trust anchor is incomplete.')
    }
    Assert-VgtNoReparseTraversal -Path $trustMarkerPath -AllowedRoot $resolvedPayload
    Assert-VgtNoReparseTraversal -Path $trustedCertificatePath -AllowedRoot $resolvedPayload
    $markerThumbprint = (Get-Content -LiteralPath $trustMarkerPath -Raw -Encoding ASCII).Trim().ToUpperInvariant()
    if ($markerThumbprint -notmatch '^[A-F0-9]{40}$') { throw [Security.SecurityException]::new('Installed uninstaller trust marker is invalid.') }
}
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($trustedCertificatePath)
if (-not $fullPayloadMode -and $certificate.Thumbprint.ToUpperInvariant() -ne $markerThumbprint) {
    throw [Security.SecurityException]::new('Installed uninstaller trust marker does not match the release certificate.')
}
$signature = Get-AuthenticodeSignature -LiteralPath $PSCommandPath
if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) { throw [Security.SecurityException]::new('Uninstaller signature validation failed.') }
if ($fullPayloadMode) {
    $catalogSignature = Get-AuthenticodeSignature -LiteralPath $catalogPath
    if ($catalogSignature.Status -ne 'Valid' -or -not $catalogSignature.SignerCertificate -or $catalogSignature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) { throw [Security.SecurityException]::new('Uninstall catalog signer validation failed.') }
    $catalog = Test-FileCatalog -Path $resolvedPayload -CatalogFilePath $catalogPath -Detailed
    if ($catalog.Status -ne 'Valid') { throw [Security.SecurityException]::new('Uninstall payload catalog validation failed.') }
}

# Paths are validated (and the restricted uninstall log is created) before the
# first persistent write or removal.
Initialize-VgtUninstallLogging
Write-VgtUninstallPhase -Phase 'Elevation' -State 'OK' -Detail $identity.Name
Write-VgtUninstallPhase -Phase 'PayloadTrust' -State 'OK' -Detail $certificate.Thumbprint

foreach ($processName in @('GeDefenseTray','GeDefenseCenter')) {
    foreach ($process in @(Get-Process -Name $processName -ErrorAction SilentlyContinue)) {
        $expectedPath = Join-Path $installRoot ("bin\{0}.exe" -f $processName)
        $actualPath = try { [IO.Path]::GetFullPath($process.Path) } catch { '' }
        if ($actualPath -and $actualPath.Equals([IO.Path]::GetFullPath($expectedPath),[StringComparison]::OrdinalIgnoreCase)) {
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
        }
    }
}

$protectionScript = Join-Path $installRoot 'xdr\Set-VgtMhxProtection.ps1'
if (Test-Path -LiteralPath $protectionScript -PathType Leaf) {
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File $protectionScript -Mode Restore | Out-Null
}
$appControlScript = Join-Path $installRoot 'xdr\Set-VgtMhxAppControl.ps1'
if (Test-Path -LiteralPath $appControlScript -PathType Leaf) {
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File $appControlScript -Action Remove | Out-Null
}
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -like 'VGT GeDefense Threat Intelligence *' -or $_.Group -in @('VGT GeDefense Sovereign','VGT GeDefense Sovereign Allows') } | Remove-NetFirewallRule -ErrorAction SilentlyContinue

if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    & "$env:SystemRoot\System32\sc.exe" delete $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw [InvalidOperationException]::new('Service removal failed.') }
    Write-VgtUninstallPhase -Phase 'Service' -State 'OK' -Detail 'removed'
}
Get-ScheduledTask -TaskName 'VGT GeDefense*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $startMenu) { Remove-Item -LiteralPath $startMenu -Recurse -Force }
if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey -Force }
if (Test-Path -LiteralPath $runKey) { Remove-ItemProperty -LiteralPath $runKey -Name 'VGTGeDefenseTray' -ErrorAction SilentlyContinue }
Write-VgtUninstallPhase -Phase 'Registration' -State 'OK' -Detail 'shortcuts, run key and uninstall key removed'
Remove-VgtAmsiProvider -InstallRoot $installRoot

# Only remove local group members/groups that this product provably created.
$state = $null
if (Test-Path -LiteralPath $stateKey) {
    try { $state = Get-ItemProperty -LiteralPath $stateKey -ErrorAction Stop } catch { $state = $null }
}
if (Get-LocalGroup -Name $operatorGroup -ErrorAction SilentlyContinue) {
    if ($KeepOperatorGroup) {
        Write-VgtUninstallPhase -Phase 'OperatorGroup' -State 'KEPT' -Detail 'explicitly retained'
    } elseif ($null -eq $state -or -not (@($state.PSObject.Properties.Name) -contains 'OperatorGroupCreated')) {
        # Older installations did not record product ownership: never delete a
        # group that might have existed before GeDefense was installed.
        Write-VgtUninstallPhase -Phase 'OperatorGroup' -State 'RETAINED' -Detail 'no product ownership marker (pre-5.1.3 install)'
    } else {
        $recordedMembers = @()
        if (@($state.PSObject.Properties.Name) -contains 'InstallerAddedMembers' -and $state.InstallerAddedMembers) {
            $recordedMembers = @([string]$state.InstallerAddedMembers -split ';' | Where-Object { $_ -match '^S-1-(?:\d+-)+\d+$' })
        }
        foreach ($memberSid in $recordedMembers) {
            try {
                $match = @(Get-LocalGroupMember -Group $operatorGroup -ErrorAction Stop | Where-Object { [string]$_.SID.Value -eq $memberSid })
                foreach ($entry in $match) { Remove-LocalGroupMember -Group $operatorGroup -Member $entry -ErrorAction Stop }
            } catch {
                Write-VgtUninstallPhase -Phase 'OperatorGroup' -State 'WARN' -Detail ('could not remove recorded member {0}' -f $memberSid)
            }
        }
        $remaining = @(Get-LocalGroupMember -Group $operatorGroup -ErrorAction SilentlyContinue)
        $createdByProduct = ([int]$state.OperatorGroupCreated -eq 1)
        if ($createdByProduct -and $remaining.Count -eq 0) {
            try {
                Remove-LocalGroup -Name $operatorGroup -ErrorAction Stop
                Write-VgtUninstallPhase -Phase 'OperatorGroup' -State 'OK' -Detail 'product-created group removed'
            } catch {
                Write-VgtUninstallPhase -Phase 'OperatorGroup' -State 'WARN' -Detail 'product-created group removal failed'
            }
        } else {
            Write-VgtUninstallPhase -Phase 'OperatorGroup' -State 'RETAINED' -Detail ('remaining members: {0}' -f $remaining.Count)
        }
    }
}

if (Test-Path -LiteralPath $installRoot) {
    $installedSetup = Join-Path $installRoot 'GeDefense-Setup.exe'
    # Never delete the running Inno Setup uninstaller (unins000.exe/.dat) or the
    # support scripts this process is executing from; Inno removes them itself
    # after this transaction returns (FIND-WIN-014).
    $preservedNames = @('GeDefense-Setup.exe','unins000.exe','unins000.dat','unins001.exe','unins001.dat','installer')
    Get-ChildItem -LiteralPath $installRoot -Force | Where-Object { $preservedNames -notcontains $_.Name } | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            [IO.Directory]::Delete($_.FullName,$false)
        } elseif ($_.PSIsContainer) {
            Remove-VgtTreeSafely -Path $_.FullName
        } else {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $installedSetup -PathType Leaf) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VgtPendingDelete {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string existingName, string newName, int flags);
    public static bool Schedule(string path) { return MoveFileEx(path, null, 4); }
}
'@
        if (-not [VgtPendingDelete]::Schedule($installedSetup)) {
            # The standalone setup can be the currently running uninstaller; a
            # pending delete failure must not break the completed uninstall.
            Write-VgtUninstallPhase -Phase 'ProgramFiles' -State 'WARN' -Detail 'setup delete-on-reboot could not be scheduled'
        }
    }
    Write-VgtUninstallPhase -Phase 'ProgramFiles' -State 'OK' -Detail $installRoot
}

# Remove only the publisher trust anchor that matches the signed payload
# certificate.
$publisherStorePath = "Cert:\LocalMachine\TrustedPublisher\$($certificate.Thumbprint)"
if ($KeepPublisherTrust) {
    Write-VgtUninstallPhase -Phase 'PublisherTrust' -State 'KEPT' -Detail 'explicitly retained'
} elseif (Test-Path -LiteralPath $publisherStorePath) {
    $stored = Get-Item -LiteralPath $publisherStorePath -ErrorAction Stop
    if ($stored.Thumbprint -eq $certificate.Thumbprint) {
        Remove-Item -LiteralPath $publisherStorePath -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $publisherStorePath) { throw [Security.SecurityException]::new('Publisher trust anchor removal failed.') }
        Write-VgtUninstallPhase -Phase 'PublisherTrust' -State 'OK' -Detail $certificate.Thumbprint
    } else {
        Write-VgtUninstallPhase -Phase 'PublisherTrust' -State 'SKIPPED' -Detail 'thumbprint mismatch'
    }
} else {
    Write-VgtUninstallPhase -Phase 'PublisherTrust' -State 'ABSENT' -Detail $certificate.Thumbprint
}

# Root-store trust (FIND-WIN-014): the Inno beta certificate import recorded a
# marker with the imported thumbprint. The Root certificate is removed only when
# the marker proves that this product imported exactly this certificate; a
# machine-wide Root anchor is never touched blindly.
$rootTrustMarkerName = 'RootCertImportedThumbprint'
$rootStorePath = "Cert:\LocalMachine\Root\$($certificate.Thumbprint)"
$rootTrustMarker = $null
if (Test-Path -LiteralPath $stateKey) {
    $stateItem = Get-ItemProperty -LiteralPath $stateKey -ErrorAction SilentlyContinue
    if ($null -ne $stateItem -and $null -ne $stateItem.PSObject.Properties[$rootTrustMarkerName]) { $rootTrustMarker = [string]$stateItem.$rootTrustMarkerName }
}
if ($KeepPublisherTrust) {
    Write-VgtUninstallPhase -Phase 'RootTrust' -State 'KEPT' -Detail 'explicitly retained'
} elseif ([string]::IsNullOrWhiteSpace($rootTrustMarker)) {
    Write-VgtUninstallPhase -Phase 'RootTrust' -State 'ABSENT' -Detail 'no product import marker; machine Root store untouched'
} elseif ($rootTrustMarker.Trim().ToUpperInvariant() -ne ([string]$certificate.Thumbprint).ToUpperInvariant()) {
    Write-VgtUninstallPhase -Phase 'RootTrust' -State 'SKIPPED' -Detail 'marker thumbprint mismatch; machine Root store untouched'
} elseif (Test-Path -LiteralPath $rootStorePath) {
    $storedRoot = Get-Item -LiteralPath $rootStorePath -ErrorAction Stop
    if ($storedRoot.Thumbprint -ne $certificate.Thumbprint) { throw [Security.SecurityException]::new('Root trust anchor thumbprint mismatch during removal.') }
    Remove-Item -LiteralPath $rootStorePath -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $rootStorePath) { throw [Security.SecurityException]::new('Root trust anchor removal failed.') }
    Write-VgtUninstallPhase -Phase 'RootTrust' -State 'OK' -Detail ('product-imported Root anchor removed: {0}' -f $certificate.Thumbprint)
} else {
    Write-VgtUninstallPhase -Phase 'RootTrust' -State 'ABSENT' -Detail 'product-imported Root anchor already absent'
}

# Runtime credential: overwrite with random bytes, then delete. Evidence/Titan
# data is retained unless -PurgeData is requested so upgrades/reinstalls and
# forensic review do not lose the chain.
$tokenPath = Join-Path $dataRoot 'dashboard.token'
if (Test-Path -LiteralPath $tokenPath -PathType Leaf) {
    if (Remove-VgtSecretFile -Path $tokenPath) {
        Write-VgtUninstallPhase -Phase 'RuntimeToken' -State 'OK' -Detail 'overwritten and removed'
    } else {
        Write-VgtUninstallPhase -Phase 'RuntimeToken' -State 'WARN' -Detail 'token removal incomplete'
    }
} else {
    Write-VgtUninstallPhase -Phase 'RuntimeToken' -State 'ABSENT' -Detail 'no dashboard token present'
}
if ($PurgeData) {
    $programDataRoot = [IO.Path]::GetFullPath($env:ProgramData)
    foreach ($purgeTarget in @($dataRoot,$securityCenterRoot,$installerCacheRoot)) {
        if (-not (Test-Path -LiteralPath $purgeTarget)) { continue }
        Assert-VgtNoReparseTraversal -Path $purgeTarget -AllowedRoot $programDataRoot
        Remove-VgtTreeSafely -Path $purgeTarget
        Write-VgtUninstallPhase -Phase 'RuntimeData' -State 'OK' -Detail ('purged: {0}' -f $purgeTarget)
    }
} else {
    Write-VgtUninstallPhase -Phase 'RuntimeData' -State 'RETAINED' -Detail 'use -PurgeData to remove evidence/runtime data'
}
if (Test-Path -LiteralPath $stateKey) { Remove-Item -LiteralPath $stateKey -Force -ErrorAction SilentlyContinue }
Write-VgtUninstallPhase -Phase 'Uninstaller' -State 'COMPLETE' -Detail 'GeDefense removed'
