$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'src\WebView2NoEdge.psm1'
$entryScriptPath = Join-Path $repoRoot 'webview2-tool.ps1'

if (Test-Path -LiteralPath $modulePath) {
    Import-Module -Name $modulePath -Force
}

Describe 'WebView2NoEdge Architecture & URL Mapping (AC-01)' {
    Context 'Get-WebView2InstallerUrl (AC-01)' {
        It 'returns official Microsoft Evergreen Standalone URL for x64' {
            Get-WebView2InstallerUrl -Arch 'x64' | Should Be 'https://go.microsoft.com/fwlink/?linkid=2124701'
        }

        It 'returns official Microsoft Evergreen Standalone URL for x86' {
            Get-WebView2InstallerUrl -Arch 'x86' | Should Be 'https://go.microsoft.com/fwlink/?linkid=2099617'
        }

        It 'returns official Microsoft Evergreen Standalone URL for arm64' {
            Get-WebView2InstallerUrl -Arch 'arm64' | Should Be 'https://go.microsoft.com/fwlink/?linkid=2099616'
        }

        It 'auto-detects current architecture and returns a valid Microsoft HTTPS URL' {
            $detectedArch = Get-SystemArchitecture
            @('x64', 'x86', 'arm64') -contains $detectedArch | Should Be $true
            $autoUrl = Get-WebView2InstallerUrl -Arch 'Auto'
            $expectedUrl = Get-WebView2InstallerUrl -Arch $detectedArch
            $autoUrl | Should Be $expectedUrl
            Test-ValidInstallerSource -Url $autoUrl | Should Be $true
        }

        It 'rejects unsupported architecture names' {
            { Get-WebView2InstallerUrl -Arch 'mips64' } | Should Throw 'Cannot validate argument on parameter'
        }
    }
}

Describe 'WebView2NoEdge Security & Validation (AC-02, AC-03)' {
    Context 'Test-ValidInstallerSource (AC-02)' {
        It 'accepts official Microsoft fwlink Evergreen Standalone HTTPS URLs' {
            Test-ValidInstallerSource -Url 'https://go.microsoft.com/fwlink/?linkid=2124701' | Should Be $true
            Test-ValidInstallerSource -Url 'https://go.microsoft.com/fwlink/?linkid=2099617' | Should Be $true
            Test-ValidInstallerSource -Url 'https://go.microsoft.com/fwlink/?linkid=2099616' | Should Be $true
        }

        It 'accepts official Microsoft delivery CDN HTTPS URL' {
            Test-ValidInstallerSource -Url 'https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/test/MicrosoftEdgeWebView2RuntimeInstallerX64.exe' | Should Be $true
        }

        It 'rejects insecure HTTP URL even for Microsoft host' {
            Test-ValidInstallerSource -Url 'http://go.microsoft.com/fwlink/?linkid=2124701' | Should Be $false
        }

        It 'rejects non-443 ports and embedded credentials in URL' {
            Test-ValidInstallerSource -Url 'https://go.microsoft.com:8443/fwlink/?linkid=2124701' | Should Be $false
            Test-ValidInstallerSource -Url 'https://user:pass@go.microsoft.com/fwlink/?linkid=2124701' | Should Be $false
        }

        It 'rejects spoofed lookalike domains and third-party hosts' {
            Test-ValidInstallerSource -Url 'https://microsoft.com.evil.example/installer.exe' | Should Be $false
            Test-ValidInstallerSource -Url 'https://evil.example.com/MicrosoftEdgeWebView2RuntimeInstallerX64.exe' | Should Be $false
            Test-ValidInstallerSource -Url 'https://notmsedge.net/installer.exe' | Should Be $false
        }

        It 'rejects empty, malformed, or UNC file URLs' {
            Test-ValidInstallerSource -Url '' | Should Be $false
            Test-ValidInstallerSource -Url 'file://server/share/setup.exe' | Should Be $false
            Test-ValidInstallerSource -Url 'not-a-valid-url' | Should Be $false
        }
    }

    Context 'Test-MicrosoftFileSignature (AC-03)' {
        It 'rejects non-existent file path' {
            $missingPath = Join-Path $env:TEMP ('nonexistent_' + [guid]::NewGuid().ToString('N') + '.exe')
            $res = Test-MicrosoftFileSignature -FilePath $missingPath
            $res.IsValid | Should Be $false
            $res.Reason | Should Not BeNullOrEmpty
        }

        It 'rejects unsigned fake executable file' {
            $fakeExe = Join-Path $env:TEMP ('unsigned_wv2_' + [guid]::NewGuid().ToString('N') + '.exe')
            try {
                [System.IO.File]::WriteAllText($fakeExe, 'MZ-FAKE-UNSIGNED-PAYLOAD')
                $res = Test-MicrosoftFileSignature -FilePath $fakeExe
                $res.IsValid | Should Be $false
                $res.Reason | Should Not BeNullOrEmpty
            } finally {
                Remove-Item -LiteralPath $fakeExe -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'WebView2NoEdge Health Decision, Policy & Admin Guards (AC-04)' {
    Context 'Get-NoEdgePolicySpec (AC-04)' {
        It 'returns the exact HKLM EdgeUpdate policy keys blocking Edge while allowing WebView2' {
            $spec = Get-NoEdgePolicySpec
            $spec.RegistryPath | Should Be 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate'
            $spec.Values['InstallDefault'] | Should Be 0
            $spec.Values['Install{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'] | Should Be 0
            $spec.Values['Install{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'] | Should Be 1
            $spec.Values['DoNotUpdateToEdgeWithChromium'] | Should Be 1
        }
    }

    Context 'Resolve-WebView2HealthDecision (AC-04)' {
        It 'returns HealthyNoActionNeeded when WebView2 is valid, COM succeeds, Edge is absent, and policy is set' {
            $status = [PSCustomObject]@{
                WebView2Installed      = $true
                WebView2Version        = '158.0.4370.61'
                ExeExists              = $true
                EmbeddedDllActiveExists = $true
                EmbeddedDllX64Exists   = $true
                EmbeddedDllX86Exists   = $true
                SignatureValid         = $true
                EdgeBrowserPresent     = $false
                NoEdgePolicyConfigured = $true
            }
            $probe = [PSCustomObject]@{
                Succeeded      = $true
                HResult        = 0
                BrowserVersion = '158.0.4370.61'
                ErrorMessage   = ''
            }

            $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe
            $decision.IsHealthy | Should Be $true
            $decision.Action | Should Be 'HealthyNoActionNeeded'
            $decision.Reasons.Count | Should Be 0
        }

        It 'returns NeedsInstallOrRepair when EmbeddedBrowserWebView.dll is missing or COM probe fails' {
            $status = [PSCustomObject]@{
                WebView2Installed      = $true
                WebView2Version        = '158.0.4370.61'
                ExeExists              = $true
                EmbeddedDllActiveExists = $false
                EmbeddedDllX64Exists   = $false
                EmbeddedDllX86Exists   = $true
                SignatureValid         = $true
                EdgeBrowserPresent     = $false
                NoEdgePolicyConfigured = $true
            }
            $probe = [PSCustomObject]@{
                Succeeded      = $false
                HResult        = -2147024894
                BrowserVersion = ''
                ErrorMessage   = 'File not found'
            }

            $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe
            $decision.IsHealthy | Should Be $false
            $decision.Action | Should Be 'NeedsInstallOrRepair'
            $decision.Reasons.Count | Should BeGreaterThan 0
        }

        It 'returns NeedsInstallOrRepair when No-Edge Policy is missing' {
            $status = [PSCustomObject]@{
                WebView2Installed      = $true
                WebView2Version        = '158.0.4370.61'
                ExeExists              = $true
                EmbeddedDllActiveExists = $true
                EmbeddedDllX64Exists   = $true
                EmbeddedDllX86Exists   = $true
                SignatureValid         = $true
                EdgeBrowserPresent     = $false
                NoEdgePolicyConfigured = $false
            }
            $probe = [PSCustomObject]@{
                Succeeded      = $true
                HResult        = 0
                BrowserVersion = '158.0.4370.61'
                ErrorMessage   = ''
            }

            $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe
            $decision.IsHealthy | Should Be $false
            $decision.Action | Should Be 'NeedsInstallOrRepair'
        }

        It 'returns EdgeDetectedViolation when Microsoft Edge browser is present' {
            $status = [PSCustomObject]@{
                WebView2Installed      = $true
                WebView2Version        = '158.0.4370.61'
                ExeExists              = $true
                EmbeddedDllActiveExists = $true
                EmbeddedDllX64Exists   = $true
                EmbeddedDllX86Exists   = $true
                SignatureValid         = $true
                EdgeBrowserPresent     = $true
                NoEdgePolicyConfigured = $true
            }
            $probe = [PSCustomObject]@{
                Succeeded      = $true
                HResult        = 0
                BrowserVersion = '158.0.4370.61'
                ErrorMessage   = ''
            }

            $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe
            $decision.IsHealthy | Should Be $false
            $decision.Action | Should Be 'EdgeDetectedViolation'
        }

        It 'returns NeedsInstallOrRepair when ForceReinstall is requested even if healthy' {
            $status = [PSCustomObject]@{
                WebView2Installed      = $true
                WebView2Version        = '158.0.4370.61'
                ExeExists              = $true
                EmbeddedDllActiveExists = $true
                EmbeddedDllX64Exists   = $true
                EmbeddedDllX86Exists   = $true
                SignatureValid         = $true
                EdgeBrowserPresent     = $false
                NoEdgePolicyConfigured = $true
            }
            $probe = [PSCustomObject]@{
                Succeeded      = $true
                HResult        = 0
                BrowserVersion = '158.0.4370.61'
                ErrorMessage   = ''
            }

            $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe -ForceReinstall
            $decision.Action | Should Be 'NeedsInstallOrRepair'
        }
    }

    Context 'Admin & Security Guards (AC-02, AC-03, AC-04)' {
        It 'blocks Set-NoEdgeUpdatePolicy when process is not Administrator' {
            Mock -ModuleName WebView2NoEdge -CommandName Test-IsAdministrator -MockWith { return $false }
            { Set-NoEdgeUpdatePolicy } | Should Throw
        }

        It 'blocks Remove-NoEdgeUpdatePolicy when process is not Administrator' {
            Mock -ModuleName WebView2NoEdge -CommandName Test-IsAdministrator -MockWith { return $false }
            { Remove-NoEdgeUpdatePolicy } | Should Throw
        }

        It 'blocks System-level ForceReinstall when process is not Administrator' {
            Mock -ModuleName WebView2NoEdge -CommandName Test-IsAdministrator -MockWith { return $false }

            $result = Install-WebView2WithoutEdge -Scope System -ForceReinstall
            $result.Succeeded | Should Be $false
            $result.Outcome | Should Be 'RequiresAdministrator'
        }

        It 'blocks installation when InstallerUrl fails whitelist validation' {
            Mock -ModuleName WebView2NoEdge -CommandName Test-IsAdministrator -MockWith { return $true }

            $result = Install-WebView2WithoutEdge -Scope System -ForceReinstall -InstallerUrl 'https://evil.example.com/fake.exe'
            $result.Succeeded | Should Be $false
            $result.Outcome | Should Be 'InvalidInstallerSource'
        }

        It 'blocks installation when local InstallerPath has invalid signature' {
            Mock -ModuleName WebView2NoEdge -CommandName Test-IsAdministrator -MockWith { return $true }
            $fakeExe = Join-Path $env:TEMP ('fake_local_wv2_' + [guid]::NewGuid().ToString('N') + '.exe')
            try {
                [System.IO.File]::WriteAllText($fakeExe, 'UNSIGNED')
                $result = Install-WebView2WithoutEdge -Scope System -ForceReinstall -InstallerPath $fakeExe
                $result.Succeeded | Should Be $false
                $result.Outcome | Should Be 'InvalidInstallerSignature'
            } finally {
                Remove-Item -LiteralPath $fakeExe -Force -ErrorAction SilentlyContinue
            }
        }

        It 'exports valid JSON diagnostic report to a target file' {
            $outFile = Join-Path $env:TEMP ('wv2_diag_report_' + [guid]::NewGuid().ToString('N') + '.json')
            try {
                $mockReport = [PSCustomObject]@{
                    Succeeded = $true
                    Outcome   = 'HealthyNoActionNeeded'
                    Message   = 'Test report'
                }
                $writtenPath = Export-WebView2DiagnosticReport -Report $mockReport -OutputPath $outFile
                Test-Path -LiteralPath $writtenPath -PathType Leaf | Should Be $true
                $parsed = (Get-Content -LiteralPath $writtenPath -Raw) | ConvertFrom-Json
                $parsed.Succeeded | Should Be $true
                $parsed.Outcome | Should Be 'HealthyNoActionNeeded'
                $parsed.GeneratedAtUtc | Should Not BeNullOrEmpty
            } finally {
                Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'CLI Entry-Point Contract (AC-05)' {
    It 'runs webview2-tool.ps1 -CheckOnly -Json and returns valid structured JSON' {
        Test-Path -LiteralPath $entryScriptPath | Should Be $true
        $jsonLines = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $entryScriptPath -CheckOnly -Json
        $parsed = ($jsonLines -join "`n") | ConvertFrom-Json
        $null -ne $parsed.Succeeded | Should Be $true
        $parsed.Outcome | Should Not BeNullOrEmpty
        $null -ne $parsed.Status | Should Be $true
        $null -ne $parsed.Probe | Should Be $true
        $null -ne $parsed.Decision | Should Be $true
    }

    It 'stores all PowerShell scripts and modules as pure ASCII UTF-8 without BOM so PS 5.1 irm | iex parses cleanly' {
        $psFiles = @(Get-ChildItem $repoRoot -Recurse -File -Include '*.ps1','*.psm1' | Where-Object {
            $_.FullName -notmatch '\\\.git\\'
        })
        $psFiles.Count | Should BeGreaterThan 0
        foreach ($f in $psFiles) {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should Be $false
            ($bytes | Where-Object { $_ -gt 127 }).Count | Should Be 0

            $rawText = [System.Text.Encoding]::UTF8.GetString($bytes)
            $tokens = $null; $parseErrors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseInput($rawText, [ref]$tokens, [ref]$parseErrors)
            $parseErrors.Count | Should Be 0
        }
    }
}

Describe 'Live No-Edge Machine Integration Verification (AC-05)' -Tag 'LiveNoEdgeMachine' {
    It 'confirms live WebView2 Runtime is healthy, Microsoft-signed, COM-verified, and Edge browser is absent' {
        $status = Get-WebView2EdgeStatus
        $status.WebView2Installed | Should Be $true
        $status.WebView2Version | Should Not BeNullOrEmpty
        $status.ExeExists | Should Be $true
        $status.EmbeddedDllActiveExists | Should Be $true
        $status.SignatureValid | Should Be $true
        $status.EdgeBrowserPresent | Should Be $false
        $status.NoEdgePolicyConfigured | Should Be $true

        $probe = Test-WebView2RuntimeExecution -EmbeddedDllPath $status.EmbeddedDllActivePath
        $probe.Succeeded | Should Be $true
        $probe.HResult | Should Be 0
        $probe.BrowserVersion | Should Be $status.WebView2Version
    }

    It 'runs webview2-tool.ps1 -CheckOnly -Json cleanly with exit code 0 on this No-Edge machine' {
        $jsonText = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $entryScriptPath -CheckOnly -Json
        $LASTEXITCODE | Should Be 0
        $parsed = ($jsonText -join "`n") | ConvertFrom-Json
        $parsed.Succeeded | Should Be $true
        $parsed.Outcome | Should Be 'HealthyNoActionNeeded'
        $parsed.Status.EdgeBrowserPresent | Should Be $false
        $parsed.Probe.HResult | Should Be 0
    }
}
