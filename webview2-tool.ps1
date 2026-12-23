<#
.SYNOPSIS
    WebView2 No-Edge Tool - Interactive TUI & CLI utility to install, repair,
    and verify Microsoft Edge WebView2 Runtime without Microsoft Edge browser.

.DESCRIPTION
    Provides both an interactive terminal dashboard and non-interactive CLI flags
    for installing the official Microsoft Evergreen Standalone WebView2 Runtime
    (x64, x86, ARM64), enforcing HKLM EdgeUpdate No-Edge Group Policy, verifying
    PE Authenticode signatures via WinVerifyTrust, and probing CoreWebView2 COM
    initialization live.

.EXAMPLE
    .\webview2-tool.ps1
    Launches the interactive TUI dashboard.

.EXAMPLE
    .\webview2-tool.ps1 -CheckOnly
    Runs a read-only health check and live COM probe.

.EXAMPLE
    .\webview2-tool.ps1 -Install -Scope System -Arch Auto
    Installs or repairs WebView2 Runtime without Microsoft Edge.

.EXAMPLE
    .\webview2-tool.ps1 -CheckOnly -Json
    Outputs structured JSON diagnostics for automation/CI.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$CheckOnly,

    [Parameter(Mandatory = $false)]
    [switch]$Install,

    [Parameter(Mandatory = $false)]
    [switch]$ForceReinstall,

    [Parameter(Mandatory = $false)]
    [switch]$ApplyPolicyOnly,

    [Parameter(Mandatory = $false)]
    [switch]$RemovePolicy,

    [Parameter(Mandatory = $false)]
    [ValidateSet('System', 'User')]
    [string]$Scope = 'System',

    [Parameter(Mandatory = $false)]
    [ValidateSet('Auto', 'x64', 'x86', 'arm64')]
    [string]$Arch = 'Auto',

    [Parameter(Mandatory = $false)]
    [string]$InstallerUrl = '',

    [Parameter(Mandatory = $false)]
    [string]$InstallerPath = '',

    [Parameter(Mandatory = $false)]
    [string]$ExportJsonPath = '',

    [Parameter(Mandatory = $false)]
    [switch]$Json,

    [Parameter(Mandatory = $false)]
    [switch]$NoBanner,

    [Parameter(Mandatory = $false)]
    [switch]$AutoElevate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
} catch {
}

$modulePath = Join-Path $PSScriptRoot 'src\WebView2NoEdge.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "Core module not found: $modulePath"
    exit 1
}

Import-Module -Name $modulePath -Force

function Request-ElevatedRelaunch {
    param(
        [string[]]$ForwardArguments
    )

    $shellExe = if (Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue) {
        (Get-Command 'pwsh.exe').Source
    } else {
        'powershell.exe'
    }

    $quotedScript = if ($PSCommandPath -match '\s') { '"' + $PSCommandPath + '"' } else { $PSCommandPath }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $quotedScript)
    if ($null -ne $ForwardArguments -and $ForwardArguments.Count -gt 0) {
        foreach ($fa in $ForwardArguments) {
            if ($fa -match '\s' -and -not ($fa.StartsWith('"') -and $fa.EndsWith('"'))) {
                $argList += ('"' + $fa + '"')
            } else {
                $argList += $fa
            }
        }
    }

    try {
        $tempRootPrefix = [System.IO.Path]::GetTempPath().TrimEnd('\')
        $inTempDir = $PSScriptRoot.StartsWith($tempRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)
        $proc = Start-Process -FilePath $shellExe -ArgumentList $argList -Verb RunAs -PassThru
        if ($null -ne $proc) {
            if ($inTempDir) {
                Write-Host '  Elevated session started. Keeping temporary bootstrap files until it exits...' -ForegroundColor DarkGray
                $proc.WaitForExit()
            }
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Write-ToolHeader {
    param(
        [PSCustomObject]$Status,
        [string]$CurrentScope,
        [string]$CurrentArch
    )

    $resolvedArch = if ($CurrentArch -eq 'Auto') {
        "Auto ($($Status.SystemArchitecture))"
    } else {
        $CurrentArch
    }

    Write-Host ''
    Write-Host '+------------------------------------------------------------------+' -ForegroundColor Cyan
    Write-Host '|            WEBVIEW2 NO-EDGE TOOL  v1.0.0  (by lehieira)          |' -ForegroundColor Cyan
    Write-Host '|  Evergreen Standalone Runtime | WinVerifyTrust | Live COM Probe  |' -ForegroundColor DarkCyan
    Write-Host '+------------------------------------------------------------------+' -ForegroundColor Cyan

    $privText  = if ($Status.IsAdministrator) { 'Administrator (UAC Elevated)' } else { 'Standard User (Non-Admin)' }
    $privColor = if ($Status.IsAdministrator) { 'Green' } else { 'Yellow' }

    $wv2Text  = if ($Status.WebView2Installed) { "Installed v$($Status.WebView2Version) [$($Status.WebView2Scope)]" } else { 'Not Installed' }
    $wv2Color = if ($Status.WebView2Installed -and $Status.SignatureValid) { 'Green' } else { 'Red' }

    $edgeText  = if ($Status.EdgeBrowserPresent) { 'Detected (Browser Present)' } else { 'Absent (Clean No-Edge)' }
    $edgeColor = if ($Status.EdgeBrowserPresent) { 'Red' } else { 'Green' }

    $polText  = if ($Status.NoEdgePolicyConfigured) { 'Active (HKLM EdgeUpdate)' } else { 'Not Configured' }
    $polColor = if ($Status.NoEdgePolicyConfigured) { 'Green' } else { 'Yellow' }

    Write-Host -NoNewline '  Privileges     : '; Write-Host $privText -ForegroundColor $privColor
    Write-Host -NoNewline '  WebView2       : '; Write-Host $wv2Text -ForegroundColor $wv2Color
    Write-Host -NoNewline '  Microsoft Edge : '; Write-Host $edgeText -ForegroundColor $edgeColor
    Write-Host -NoNewline '  No-Edge Policy : '; Write-Host $polText -ForegroundColor $polColor
    Write-Host -NoNewline '  Target Config  : '; Write-Host ("Scope={0} | Arch={1} | PS={2}" -f $CurrentScope, $resolvedArch, $PSVersionTable.PSVersion.ToString()) -ForegroundColor Gray
    Write-Host '+------------------------------------------------------------------+' -ForegroundColor DarkGray
}

function Write-VerificationReport {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Result
    )

    $statusColor = if ($Result.Succeeded) { 'Green' } else { 'Red' }

    Write-Output '===================================================================='
    Write-Output ' Microsoft Edge WebView2 Runtime (No-Edge) Report'
    Write-Output '===================================================================='
    Write-Output ("Outcome            : {0}" -f $Result.Outcome)
    Write-Output ("Succeeded          : {0}" -f $Result.Succeeded)
    Write-Output ("WebView2 Installed : {0} (Version: {1}, Scope: {2})" -f $Result.Status.WebView2Installed, $Result.Status.WebView2Version, $Result.Status.WebView2Scope)
    Write-Output ("Binary Files       : EXE={0}, x64DLL={1}, x86DLL={2}, arm64DLL={3}" -f $Result.Status.ExeExists, $Result.Status.EmbeddedDllX64Exists, $Result.Status.EmbeddedDllX86Exists, $Result.Status.EmbeddedDllArm64Exists)
    Write-Output ("Authenticode Sign  : {0} ({1})" -f $Result.Status.SignatureValid, $Result.Status.SignatureSubject)
    Write-Output ("COM Runtime Probe  : Succeeded={0}, HR={1}, Version={2}" -f $Result.Probe.Succeeded, $Result.Probe.HResultHex, $Result.Probe.BrowserVersion)
    Write-Output ("Edge Browser Found : {0}" -f $Result.Status.EdgeBrowserPresent)
    Write-Output ("No-Edge Policy Set : {0}" -f $Result.Status.NoEdgePolicyConfigured)
    Write-Output ("Summary            : {0}" -f $Result.Message)
    Write-Output '===================================================================='

    if (-not $Json) {
        $badge = if ($Result.Succeeded) { '[PASS]' } else { '[WARN]' }
        Write-Host ("{0} {1}" -f $badge, $Result.Message) -ForegroundColor $statusColor
    }
}

function Invoke-PolicyAction {
    param(
        [ValidateSet('Apply', 'Remove')]
        [string]$Action
    )

    $status = Get-WebView2EdgeStatus
    $probe = if ($status.EmbeddedDllActiveExists) {
        Test-WebView2RuntimeExecution -EmbeddedDllPath $status.EmbeddedDllActivePath
    } else {
        [PSCustomObject]@{
            Succeeded      = $false
            HResult        = -2147024894
            HResultHex     = '0x80070002'
            BrowserVersion = ''
            ErrorMessage   = 'EmbeddedBrowserWebView.dll not found.'
        }
    }

    if (-not (Test-IsAdministrator)) {
        $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe
        return [PSCustomObject]@{
            Succeeded = $false
            Outcome   = 'RequiresAdministrator'
            Message   = "Administrator privileges (UAC) are required to $($Action.ToLowerInvariant()) HKLM EdgeUpdate policies."
            Status    = $status
            Probe     = $probe
            Decision  = $decision
        }
    }

    if ($Action -eq 'Apply') {
        $null = Set-NoEdgeUpdatePolicy
        $postStatus = Get-WebView2EdgeStatus
        $postDecision = Resolve-WebView2HealthDecision -Status $postStatus -ProbeResult $probe
        return [PSCustomObject]@{
            Succeeded = [bool]$postStatus.NoEdgePolicyConfigured
            Outcome   = if ($postStatus.NoEdgePolicyConfigured) { 'PolicyApplied' } else { 'PolicyApplyFailed' }
            Message   = if ($postStatus.NoEdgePolicyConfigured) {
                'Applied HKLM EdgeUpdate No-Edge Group Policy (blocks Edge browser, allows WebView2 Runtime).'
            } else {
                'Failed to verify all HKLM EdgeUpdate policy entries after write.'
            }
            Status    = $postStatus
            Probe     = $probe
            Decision  = $postDecision
        }
    }

    $rem = Remove-NoEdgeUpdatePolicy
    $postStatus = Get-WebView2EdgeStatus
    $postDecision = Resolve-WebView2HealthDecision -Status $postStatus -ProbeResult $probe
    return [PSCustomObject]@{
        Succeeded = $true
        Outcome   = 'PolicyRemoved'
        Message   = ("Removed {0} No-Edge policy entries from HKLM EdgeUpdate." -f $rem.RemovedKeys.Count)
        Status    = $postStatus
        Probe     = $probe
        Decision  = $postDecision
    }
}

function Start-InteractiveDashboard {
    param(
        [string]$InitialScope,
        [string]$InitialArch
    )

    $activeScope = $InitialScope
    $activeArch = $InitialArch

    while ($true) {
        if (-not $NoBanner) {
            try { Clear-Host } catch { }
        }

        $status = Get-WebView2EdgeStatus
        Write-ToolHeader -Status $status -CurrentScope $activeScope -CurrentArch $activeArch

        Write-Host ''
        Write-Host '  [1] Health Check & Live COM Probe (Read-Only)' -ForegroundColor White
        Write-Host '  [2] Smart Install / Repair WebView2 (No-Edge)' -ForegroundColor Green
        Write-Host '  [3] Force Clean Reinstall WebView2 (Evergreen Standalone)' -ForegroundColor Yellow
        Write-Host '  [4] Apply No-Edge Group Policy Only (HKLM)' -ForegroundColor Cyan
        Write-Host '  [5] Remove No-Edge Group Policy (HKLM)' -ForegroundColor Magenta
        Write-Host '  [6] Export Diagnostic Report (JSON)' -ForegroundColor White
        Write-Host '  [7] Toggle Scope (System/User) or Architecture (Auto/x64/x86/arm64)' -ForegroundColor Gray
        if (-not $status.IsAdministrator) {
            Write-Host '  [8] Relaunch as Administrator (UAC)' -ForegroundColor Yellow
        }
        Write-Host '  [0] Exit' -ForegroundColor DarkGray
        Write-Host ''

        $choice = Read-Host '  Select an option'
        Write-Host ''

        switch ($choice.Trim()) {
            '1' {
                Write-Host '  Running full inspection and live COM probe...' -ForegroundColor Cyan
                $res = Install-WebView2WithoutEdge -CheckOnly -Scope $activeScope -Arch $activeArch
                Write-VerificationReport -Result $res
            }
            '2' {
                if ($activeScope -eq 'System' -and -not (Test-IsAdministrator)) {
                    $elev = Read-Host '  System-level install needs Administrator. Relaunch with UAC now? (Y/N)'
                    if ($elev -match '^[Yy]') {
                        if (Request-ElevatedRelaunch -ForwardArguments @('-Scope', $activeScope, '-Arch', $activeArch)) {
                            return 0
                        }
                        Write-Host '  [WARN] UAC elevation was cancelled.' -ForegroundColor Yellow
                    }
                } else {
                    Write-Host "  Running Smart Install / Repair (Scope=$activeScope, Arch=$activeArch)..." -ForegroundColor Cyan
                    $res = Install-WebView2WithoutEdge -Scope $activeScope -Arch $activeArch
                    Write-VerificationReport -Result $res
                }
            }
            '3' {
                $confirm = Read-Host "  Confirm Force Clean Reinstall (Scope=$activeScope, Arch=$activeArch)? (Y/N)"
                if ($confirm -match '^[Yy]') {
                    if ($activeScope -eq 'System' -and -not (Test-IsAdministrator)) {
                        $elev = Read-Host '  System-level reinstall needs Administrator. Relaunch with UAC now? (Y/N)'
                        if ($elev -match '^[Yy]') {
                            if (Request-ElevatedRelaunch -ForwardArguments @('-Scope', $activeScope, '-Arch', $activeArch)) {
                                return 0
                            }
                            Write-Host '  [WARN] UAC elevation was cancelled.' -ForegroundColor Yellow
                        }
                    } else {
                        Write-Host '  Downloading, verifying signature, and reinstalling WebView2...' -ForegroundColor Cyan
                        $res = Install-WebView2WithoutEdge -ForceReinstall -Scope $activeScope -Arch $activeArch
                        Write-VerificationReport -Result $res
                    }
                } else {
                    Write-Host '  Cancelled.' -ForegroundColor Gray
                }
            }
            '4' {
                $res = Invoke-PolicyAction -Action 'Apply'
                Write-VerificationReport -Result $res
            }
            '5' {
                $confirm = Read-Host '  Confirm removing the 4 HKLM No-Edge policy entries? (Y/N)'
                if ($confirm -match '^[Yy]') {
                    $res = Invoke-PolicyAction -Action 'Remove'
                    Write-VerificationReport -Result $res
                } else {
                    Write-Host '  Cancelled.' -ForegroundColor Gray
                }
            }
            '6' {
                $defaultPath = Join-Path (Get-Location).Path ("webview2-diagnostic-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
                $inputPath = Read-Host "  Output JSON path [Enter for: $defaultPath]"
                $targetPath = if ([string]::IsNullOrWhiteSpace($inputPath)) { $defaultPath } else { $inputPath.Trim() }
                $res = Install-WebView2WithoutEdge -CheckOnly -Scope $activeScope -Arch $activeArch
                $saved = Export-WebView2DiagnosticReport -Report $res -OutputPath $targetPath
                Write-Host "  [PASS] Diagnostic JSON saved to: $saved" -ForegroundColor Green
            }
            '7' {
                $newScope = Read-Host "  Enter Scope (System / User) [current: $activeScope]"
                if ($newScope -in @('System', 'User')) {
                    $activeScope = $newScope
                }
                $newArch = Read-Host "  Enter Arch (Auto / x64 / x86 / arm64) [current: $activeArch]"
                if ($newArch -in @('Auto', 'x64', 'x86', 'arm64')) {
                    $activeArch = $newArch
                }
                Write-Host "  Updated target config -> Scope=$activeScope | Arch=$activeArch" -ForegroundColor Cyan
            }
            '8' {
                if (-not (Test-IsAdministrator)) {
                    if (Request-ElevatedRelaunch -ForwardArguments @('-Scope', $activeScope, '-Arch', $activeArch)) {
                        return 0
                    }
                    Write-Host '  [WARN] UAC elevation was cancelled.' -ForegroundColor Yellow
                }
            }
            '0' {
                Write-Host '  Goodbye.' -ForegroundColor Cyan
                return 0
            }
            default {
                Write-Host '  Invalid option. Please choose 0-8.' -ForegroundColor Yellow
            }
        }

        Write-Host ''
        $null = Read-Host '  Press Enter to continue'
    }
}

$isCliMode = ($CheckOnly -or $Install -or $ForceReinstall -or $ApplyPolicyOnly -or $RemovePolicy -or $Json -or -not [string]::IsNullOrWhiteSpace($ExportJsonPath))

if (-not $isCliMode) {
    $tuiExit = Start-InteractiveDashboard -InitialScope $Scope -InitialArch $Arch
    exit $tuiExit
}

$needsAdmin = ($ApplyPolicyOnly -or $RemovePolicy -or (($Install -or $ForceReinstall) -and $Scope -eq 'System'))
if ($AutoElevate -and $needsAdmin -and -not (Test-IsAdministrator)) {
    $forward = New-Object System.Collections.Generic.List[string]
    if ($CheckOnly) { $forward.Add('-CheckOnly') }
    if ($Install) { $forward.Add('-Install') }
    if ($ForceReinstall) { $forward.Add('-ForceReinstall') }
    if ($ApplyPolicyOnly) { $forward.Add('-ApplyPolicyOnly') }
    if ($RemovePolicy) { $forward.Add('-RemovePolicy') }
    $forward.Add('-Scope'); $forward.Add($Scope)
    $forward.Add('-Arch'); $forward.Add($Arch)
    if (-not [string]::IsNullOrWhiteSpace($InstallerUrl)) { $forward.Add('-InstallerUrl'); $forward.Add($InstallerUrl) }
    if (-not [string]::IsNullOrWhiteSpace($InstallerPath)) { $forward.Add('-InstallerPath'); $forward.Add($InstallerPath) }
    if (-not [string]::IsNullOrWhiteSpace($ExportJsonPath)) { $forward.Add('-ExportJsonPath'); $forward.Add($ExportJsonPath) }
    if ($Json) { $forward.Add('-Json') }
    if ($NoBanner) { $forward.Add('-NoBanner') }

    if (Request-ElevatedRelaunch -ForwardArguments $forward.ToArray()) {
        exit 0
    }
}

try {
    if ($ApplyPolicyOnly) {
        $result = Invoke-PolicyAction -Action 'Apply'
    } elseif ($RemovePolicy) {
        $result = Invoke-PolicyAction -Action 'Remove'
    } else {
        $effectiveCheckOnly = $CheckOnly -or (-not $Install -and -not $ForceReinstall)
        $result = Install-WebView2WithoutEdge `
            -CheckOnly:$effectiveCheckOnly `
            -ForceReinstall:$ForceReinstall `
            -Scope $Scope `
            -Arch $Arch `
            -InstallerUrl $InstallerUrl `
            -InstallerPath $InstallerPath
    }

    if (-not [string]::IsNullOrWhiteSpace($ExportJsonPath)) {
        $null = Export-WebView2DiagnosticReport -Report $result -OutputPath $ExportJsonPath
    }

    if ($Json) {
        $result | ConvertTo-Json -Depth 6
    } else {
        Write-VerificationReport -Result $result
    }

    if ($result.Succeeded) {
        exit 0
    }
    exit 1
} catch {
    $safeError = [PSCustomObject]@{
        Succeeded = $false
        Outcome   = 'UnhandledError'
        Message   = $_.Exception.Message
    }
    if ($Json) {
        $safeError | ConvertTo-Json -Depth 4
    } else {
        Write-Error ("WebView2 No-Edge Tool failed: {0}" -f $safeError.Message)
    }
    exit 1
}
