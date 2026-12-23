<#
.SYNOPSIS
    One-liner remote bootstrapper for WebView2 No-Edge Tool.

.EXAMPLE
    irm https://raw.githubusercontent.com/lehieira/Webview2/main/install.ps1 | iex

.EXAMPLE
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/lehieira/Webview2/main/install.ps1))) -CheckOnly

.EXAMPLE
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/lehieira/Webview2/main/install.ps1))) -Install -Scope System -AutoElevate
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Ref = 'main',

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
    [switch]$Json,

    [Parameter(Mandatory = $false)]
    [switch]$AutoElevate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ([string]::IsNullOrWhiteSpace($Ref) -or $Ref -notmatch '^[A-Za-z0-9._/\-]+$' -or $Ref.Contains('..')) {
    throw "Invalid Git ref specified: $Ref"
}

try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
} catch {
}

$baseUrl = "https://raw.githubusercontent.com/lehieira/Webview2/$Ref"
$tempRoot = Join-Path $env:TEMP ('WebView2NoEdge_' + [guid]::NewGuid().ToString('N').Substring(0, 10))
$srcDir = Join-Path $tempRoot 'src'

New-Item -ItemType Directory -Path $srcDir -Force | Out-Null

try {
    $files = @(
        @{ Remote = "$baseUrl/src/WebView2NoEdge.psm1"; Local = (Join-Path $srcDir 'WebView2NoEdge.psm1') },
        @{ Remote = "$baseUrl/webview2-tool.ps1";       Local = (Join-Path $tempRoot 'webview2-tool.ps1') }
    )

    foreach ($item in $files) {
        $uri = $null
        if (-not [System.Uri]::TryCreate($item.Remote, [System.UriKind]::Absolute, [ref]$uri) -or
            $uri.Scheme -ne 'https' -or
            $uri.DnsSafeHost.ToLowerInvariant() -ne 'raw.githubusercontent.com') {
            throw "Refused untrusted download URL: $($item.Remote)"
        }

        $downloaded = $false
        $lastErr = $null
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $wc = New-Object System.Net.WebClient
            try {
                $wc.Headers.Add('User-Agent', 'WebView2NoEdge-Installer/1.0')
                $wc.DownloadFile($item.Remote, $item.Local)
                $downloaded = $true
                break
            } catch {
                $lastErr = $_
                if ($attempt -lt 3) {
                    Start-Sleep -Seconds ($attempt * 2)
                }
            } finally {
                $wc.Dispose()
            }
        }
        if (-not $downloaded) {
            throw "Failed to download '$($item.Remote)': $($lastErr.Exception.Message)"
        }
        try { Unblock-File -LiteralPath $item.Local -ErrorAction SilentlyContinue } catch {}
    }

    $toolScript = Join-Path $tempRoot 'webview2-tool.ps1'

    # Ensure downloaded script & module can execute even on fresh Windows (ExecutionPolicy = Restricted)
    $canRunInProcess = $false
    try {
        $curPolicy = Get-ExecutionPolicy -ErrorAction SilentlyContinue
        if ($curPolicy -in @('Bypass', 'Unrestricted')) {
            $canRunInProcess = $true
        } else {
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop
            $newPolicy = Get-ExecutionPolicy -ErrorAction SilentlyContinue
            if ($newPolicy -in @('Bypass', 'Unrestricted')) {
                $canRunInProcess = $true
            }
        }
    } catch {
        $canRunInProcess = $false
    }

    if ($canRunInProcess) {
        $invokeParams = @{
            Scope = $Scope
            Arch  = $Arch
        }
        if ($CheckOnly)       { $invokeParams['CheckOnly'] = $true }
        if ($Install)         { $invokeParams['Install'] = $true }
        if ($ForceReinstall)  { $invokeParams['ForceReinstall'] = $true }
        if ($ApplyPolicyOnly) { $invokeParams['ApplyPolicyOnly'] = $true }
        if ($RemovePolicy)    { $invokeParams['RemovePolicy'] = $true }
        if ($Json)            { $invokeParams['Json'] = $true }
        if ($AutoElevate)     { $invokeParams['AutoElevate'] = $true }

        $global:LASTEXITCODE = 0
        & $toolScript @invokeParams
        $exitVar = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        if ($null -ne $exitVar -and $null -ne $exitVar.Value -and [int]$exitVar.Value -ne 0) {
            exit ([int]$exitVar.Value)
        }
    } else {
        $shellExe = if ($PSVersionTable.PSEdition -eq 'Core') {
            (Get-Process -Id $PID).Path
        } else {
            Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        }
        $cliArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $toolScript, '-Scope', $Scope, '-Arch', $Arch)
        if ($CheckOnly)       { $cliArgs += '-CheckOnly' }
        if ($Install)         { $cliArgs += '-Install' }
        if ($ForceReinstall)  { $cliArgs += '-ForceReinstall' }
        if ($ApplyPolicyOnly) { $cliArgs += '-ApplyPolicyOnly' }
        if ($RemovePolicy)    { $cliArgs += '-RemovePolicy' }
        if ($Json)            { $cliArgs += '-Json' }
        if ($AutoElevate)     { $cliArgs += '-AutoElevate' }

        & $shellExe @cliArgs
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
    }
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
