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

if ([string]::IsNullOrWhiteSpace($Ref) -or $Ref -notmatch '^[A-Za-z0-9._/\-]+$' -or $Ref.Contains('..')) {
    throw "Invalid Git ref specified: $Ref"
}

[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

$baseUrl = "https://raw.githubusercontent.com/lehieira/Webview2/$Ref"
$tempRoot = Join-Path $env:TEMP ('WebView2NoEdge_' + [guid]::NewGuid().ToString('N').Substring(0, 10))
$srcDir = Join-Path $tempRoot 'src'

New-Item -ItemType Directory -Path $srcDir -Force | Out-Null

try {
    $files = @(
        @{ Remote = "$baseUrl/src/WebView2NoEdge.psm1"; Local = (Join-Path $srcDir 'WebView2NoEdge.psm1') },
        @{ Remote = "$baseUrl/webview2-tool.ps1";       Local = (Join-Path $tempRoot 'webview2-tool.ps1') }
    )

    $wc = New-Object System.Net.WebClient
    try {
        foreach ($item in $files) {
            $uri = $null
            if (-not [System.Uri]::TryCreate($item.Remote, [System.UriKind]::Absolute, [ref]$uri) -or
                $uri.Scheme -ne 'https' -or
                $uri.DnsSafeHost.ToLowerInvariant() -ne 'raw.githubusercontent.com') {
                throw "Refused untrusted download URL: $($item.Remote)"
            }
            $wc.DownloadFile($item.Remote, $item.Local)
        }
    } finally {
        $wc.Dispose()
    }

    $toolScript = Join-Path $tempRoot 'webview2-tool.ps1'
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
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
