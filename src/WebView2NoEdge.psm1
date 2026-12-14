Set-StrictMode -Version Latest

$script:ToolVersion = '1.0.0'
$script:EvergreenStandaloneUrls = @{
    'x64'   = 'https://go.microsoft.com/fwlink/?linkid=2124701'
    'x86'   = 'https://go.microsoft.com/fwlink/?linkid=2099617'
    'arm64' = 'https://go.microsoft.com/fwlink/?linkid=2099616'
}
$script:WebView2AppId = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$script:EdgeBrowserAppId = '{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'
$script:EdgeUpdatePolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate'

function Initialize-WebView2NativeInterop {
    if ('WebView2NoEdge.NativeHelper' -as [type]) {
        return
    }

    $pragmaStart = ''
    $pragmaEnd = ''
    if ($null -ne ('System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type])) {
        $pragmaStart = '#pragma warning disable SYSLIB0057'
        $pragmaEnd = '#pragma warning restore SYSLIB0057'
    }

    $csharp = @"
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Threading;

namespace WebView2NoEdge {
    [ComImport, Guid("4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
        [PreserveSig]
        int Invoke(int errorCode, [MarshalAs(UnmanagedType.Interface)] ICoreWebView2Environment createdEnvironment);
    }

    [ComImport, Guid("b96d755e-0319-4e92-a296-23436f46a1fc"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ICoreWebView2Environment {
        void CreateCoreWebView2Controller(IntPtr parentWindow, IntPtr handler);
        void CreateWebResourceResponse(IntPtr content, int statusCode, [MarshalAs(UnmanagedType.LPWStr)] string reasonPhrase, [MarshalAs(UnmanagedType.LPWStr)] string headers, out IntPtr response);
        void get_BrowserVersionString([MarshalAs(UnmanagedType.LPWStr)] out string versionInfo);
    }

    public sealed class EnvironmentCompletedHandler : ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
        public int ResultHr = unchecked((int)0x80004005);
        public string BrowserVersion = string.Empty;
        public string ErrorMessage = string.Empty;
        public readonly ManualResetEventSlim Completed = new ManualResetEventSlim(false);

        public int Invoke(int errorCode, ICoreWebView2Environment createdEnvironment) {
            ResultHr = errorCode;
            if (errorCode == 0 && createdEnvironment != null) {
                try {
                    string ver;
                    createdEnvironment.get_BrowserVersionString(out ver);
                    BrowserVersion = ver ?? string.Empty;
                } catch (Exception ex) {
                    ResultHr = unchecked((int)0x80004005);
                    ErrorMessage = ex.Message;
                }
            } else if (errorCode != 0) {
                ErrorMessage = "CreateWebViewEnvironmentWithOptionsInternal callback returned HRESULT 0x" + errorCode.ToString("X8");
            }
            Completed.Set();
            return 0;
        }
    }

    public sealed class ProbeOutcome {
        public bool Succeeded;
        public int HResult;
        public string BrowserVersion;
        public string ErrorMessage;
    }

    public sealed class SignatureOutcome {
        public bool IsValid;
        public int WinTrustStatus;
        public string Subject;
        public string Issuer;
        public string Reason;
    }

    public static class NativeHelper {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibrary(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("user32.dll")]
        private static extern bool PeekMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax, uint wRemoveMsg);

        [DllImport("user32.dll")]
        private static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll")]
        private static extern IntPtr DispatchMessage(ref MSG lpMsg);

        [StructLayout(LayoutKind.Sequential)]
        private struct MSG {
            public IntPtr hwnd;
            public uint message;
            public IntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public int ptX;
            public int ptY;
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        private delegate int CreateEnvInternalDelegate(
            [MarshalAs(UnmanagedType.Bool)] bool checkRunningInstance,
            int runtimeType,
            [MarshalAs(UnmanagedType.LPWStr)] string userDataFolder,
            IntPtr environmentOptions,
            ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler handler);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        public static SignatureOutcome VerifyMicrosoftSignature(string filePath) {
            var outcome = new SignatureOutcome {
                IsValid = false,
                WinTrustStatus = -1,
                Subject = string.Empty,
                Issuer = string.Empty,
                Reason = string.Empty
            };

            if (string.IsNullOrWhiteSpace(filePath) || !System.IO.File.Exists(filePath)) {
                outcome.Reason = "File does not exist.";
                return outcome;
            }

            var fileInfo = new WINTRUST_FILE_INFO {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                pcwszFilePath = filePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            IntPtr pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try {
                Marshal.StructureToPtr(fileInfo, pFileInfo, false);

                var trustData = new WINTRUST_DATA {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    pPolicyCallbackData = IntPtr.Zero,
                    pSIPClientData = IntPtr.Zero,
                    dwUIChoice = 2,            // WTD_UI_NONE
                    fdwRevocationChecks = 0,   // WTD_REVOKE_NONE (supports offline verify)
                    dwUnionChoice = 1,         // WTD_CHOICE_FILE
                    pFile = pFileInfo,
                    dwStateAction = 1,         // WTD_STATEACTION_VERIFY
                    hWVTStateData = IntPtr.Zero,
                    pwszURLReference = null,
                    dwProvFlags = 0x00000010,  // WTD_SAFER_FLAG
                    dwUIContext = 0,
                    pSignatureSettings = IntPtr.Zero
                };

                var actionGuid = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");
                uint trustStatus = WinVerifyTrust(IntPtr.Zero, actionGuid, ref trustData);

                trustData.dwStateAction = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(IntPtr.Zero, actionGuid, ref trustData);

                outcome.WinTrustStatus = unchecked((int)trustStatus);
                if (trustStatus != 0) {
                    outcome.Reason = "WinVerifyTrust failed with status 0x" + trustStatus.ToString("X8");
                    return outcome;
                }

$pragmaStart
                X509Certificate rawCert = X509Certificate.CreateFromSignedFile(filePath);
                var cert = new X509Certificate2(rawCert);
$pragmaEnd
                outcome.Subject = cert.Subject ?? string.Empty;
                outcome.Issuer = cert.Issuer ?? string.Empty;

                bool isMicrosoftSubject = outcome.Subject.IndexOf("CN=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!isMicrosoftSubject) {
                    outcome.Reason = "Certificate subject is not Microsoft Corporation: " + outcome.Subject;
                    return outcome;
                }

                outcome.IsValid = true;
                outcome.Reason = "Valid Microsoft Authenticode signature.";
                return outcome;
            } catch (Exception ex) {
                outcome.Reason = "Signature verification error: " + ex.Message;
                return outcome;
            } finally {
                Marshal.FreeCoTaskMem(pFileInfo);
            }
        }

        public static ProbeOutcome ProbeCreateEnvironment(string embeddedDllPath, string userDataFolder, int timeoutMs) {
            var result = new ProbeOutcome {
                Succeeded = false,
                HResult = unchecked((int)0x80004005),
                BrowserVersion = string.Empty,
                ErrorMessage = string.Empty
            };

            if (string.IsNullOrWhiteSpace(embeddedDllPath) || !System.IO.File.Exists(embeddedDllPath)) {
                result.HResult = unchecked((int)0x80070002);
                result.ErrorMessage = "EmbeddedBrowserWebView.dll not found.";
                return result;
            }

            var worker = new Thread(() => {
                try {
                    IntPtr hMod = LoadLibrary(embeddedDllPath);
                    if (hMod == IntPtr.Zero) {
                        int err = Marshal.GetLastWin32Error();
                        result.HResult = unchecked((int)(0x80070000u | (uint)(err & 0xFFFF)));
                        result.ErrorMessage = "LoadLibrary failed with Win32 error " + err;
                        return;
                    }

                    IntPtr procPtr = GetProcAddress(hMod, "CreateWebViewEnvironmentWithOptionsInternal");
                    if (procPtr == IntPtr.Zero) {
                        int err = Marshal.GetLastWin32Error();
                        result.HResult = unchecked((int)(0x80070000u | (uint)(err & 0xFFFF)));
                        result.ErrorMessage = "CreateWebViewEnvironmentWithOptionsInternal export not found.";
                        return;
                    }

                    var createFn = (CreateEnvInternalDelegate)Marshal.GetDelegateForFunctionPointer(procPtr, typeof(CreateEnvInternalDelegate));
                    var handler = new EnvironmentCompletedHandler();
                    int callHr = createFn(true, 0, userDataFolder, IntPtr.Zero, handler);
                    if (callHr != 0) {
                        result.HResult = callHr;
                        result.ErrorMessage = "CreateWebViewEnvironmentWithOptionsInternal call returned HRESULT 0x" + callHr.ToString("X8");
                        return;
                    }

                    DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                    while (!handler.Completed.IsSet && DateTime.UtcNow < deadline) {
                        MSG msg;
                        while (PeekMessage(out msg, IntPtr.Zero, 0, 0, 1)) {
                            TranslateMessage(ref msg);
                            DispatchMessage(ref msg);
                        }
                        Thread.Sleep(15);
                    }

                    if (!handler.Completed.IsSet) {
                        result.HResult = unchecked((int)0x800705B4);
                        result.ErrorMessage = "Timed out waiting for CoreWebView2Environment callback.";
                        return;
                    }

                    result.HResult = handler.ResultHr;
                    result.BrowserVersion = handler.BrowserVersion;
                    result.ErrorMessage = handler.ErrorMessage;
                    result.Succeeded = (handler.ResultHr == 0 && !string.IsNullOrWhiteSpace(handler.BrowserVersion));
                } catch (Exception ex) {
                    result.HResult = unchecked((int)0x80004005);
                    result.ErrorMessage = ex.Message;
                }
            });

            worker.SetApartmentState(ApartmentState.STA);
            worker.Start();
            worker.Join();
            return result;
        }
    }
}
"@

    Add-Type -TypeDefinition $csharp -Language CSharp -ErrorAction Stop
}

function Get-SystemArchitecture {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $rtType = 'System.Runtime.InteropServices.RuntimeInformation' -as [type]
        if ($null -ne $rtType) {
            $osArch = [string]([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture)
            switch ($osArch.ToLowerInvariant()) {
                'arm64' { return 'arm64' }
                'x64'   { return 'x64' }
                'x86'   { return 'x86' }
            }
        }
    } catch {
        # Fallback to environment variable detection below.
    }

    $rawArch = if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
        $env:PROCESSOR_ARCHITEW6432
    } else {
        $env:PROCESSOR_ARCHITECTURE
    }

    switch ([string]$rawArch) {
        'ARM64' { return 'arm64' }
        'AMD64' { return 'x64' }
        'x86'   { return 'x86' }
        default { return 'x64' }
    }
}

function Get-ProcessArchitecture {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $rtType = 'System.Runtime.InteropServices.RuntimeInformation' -as [type]
        if ($null -ne $rtType) {
            $procArch = [string]([System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture)
            switch ($procArch.ToLowerInvariant()) {
                'arm64' { return 'arm64' }
                'x64'   { return 'x64' }
                'x86'   { return 'x86' }
            }
        }
    } catch {
        # Fallback to pointer size check below.
    }

    if ([IntPtr]::Size -eq 8) {
        return 'x64'
    }
    return 'x86'
}

function Get-WebView2InstallerUrl {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateSet('Auto', 'x64', 'x86', 'arm64')]
        [string]$Arch = 'Auto'
    )

    $resolvedArch = if ($Arch -eq 'Auto') {
        Get-SystemArchitecture
    } else {
        $Arch.ToLowerInvariant()
    }

    if (-not $script:EvergreenStandaloneUrls.ContainsKey($resolvedArch)) {
        throw [System.ArgumentOutOfRangeException]::new('Arch', "Unsupported architecture: $resolvedArch")
    }

    return [string]$script:EvergreenStandaloneUrls[$resolvedArch]
}

function Test-ValidInstallerSource {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$Url
    )

    if ([string]::IsNullOrWhiteSpace($Url)) {
        return $false
    }

    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }

    if ($uri.Scheme -ne 'https') {
        return $false
    }

    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        return $false
    }

    if ($uri.Port -ne 443) {
        return $false
    }

    $hostLower = $uri.DnsSafeHost.ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($hostLower)) {
        return $false
    }

    $isAllowedHost = (
        $hostLower -eq 'go.microsoft.com' -or
        $hostLower -eq 'microsoft.com' -or
        $hostLower.EndsWith('.microsoft.com') -or
        $hostLower.EndsWith('.msedge.net')
    )

    return $isAllowedHost
}

function Test-MicrosoftFileSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$FilePath
    )

    Initialize-WebView2NativeInterop

    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [PSCustomObject]@{
            IsValid        = $false
            WinTrustStatus = -1
            Subject        = ''
            Issuer         = ''
            Reason         = 'File does not exist.'
        }
    }

    $resolved = (Resolve-Path -LiteralPath $FilePath).Path
    $res = [WebView2NoEdge.NativeHelper]::VerifyMicrosoftSignature($resolved)

    return [PSCustomObject]@{
        IsValid        = [bool]$res.IsValid
        WinTrustStatus = [int]$res.WinTrustStatus
        Subject        = [string]$res.Subject
        Issuer         = [string]$res.Issuer
        Reason         = [string]$res.Reason
    }
}

function Test-IsAdministrator {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-NoEdgePolicySpec {
    [CmdletBinding()]
    param()

    return [PSCustomObject]@{
        RegistryPath = $script:EdgeUpdatePolicyPath
        Values       = [ordered]@{
            'InstallDefault'                     = 0
            "Install$($script:EdgeBrowserAppId)" = 0
            "Install$($script:WebView2AppId)"    = 1
            'DoNotUpdateToEdgeWithChromium'      = 1
        }
    }
}

function Set-NoEdgeUpdatePolicy {
    [CmdletBinding()]
    param()

    if (-not (Test-IsAdministrator)) {
        throw [System.UnauthorizedAccessException]::new('Administrator privileges are required to configure HKLM EdgeUpdate policies.')
    }

    $spec = Get-NoEdgePolicySpec
    if (-not (Test-Path -LiteralPath $spec.RegistryPath)) {
        New-Item -Path $spec.RegistryPath -Force | Out-Null
    }

    foreach ($entry in $spec.Values.GetEnumerator()) {
        New-ItemProperty -Path $spec.RegistryPath -Name $entry.Key -Value ([int]$entry.Value) -PropertyType DWord -Force | Out-Null
    }

    return $spec
}

function Remove-NoEdgeUpdatePolicy {
    [CmdletBinding()]
    param()

    if (-not (Test-IsAdministrator)) {
        throw [System.UnauthorizedAccessException]::new('Administrator privileges are required to remove HKLM EdgeUpdate policies.')
    }

    $spec = Get-NoEdgePolicySpec
    $removed = New-Object System.Collections.Generic.List[string]
    $skipped = New-Object System.Collections.Generic.List[string]

    if (Test-Path -LiteralPath $spec.RegistryPath) {
        $existingProps = Get-ItemProperty -LiteralPath $spec.RegistryPath -ErrorAction SilentlyContinue
        foreach ($entry in $spec.Values.GetEnumerator()) {
            $hasProp = ($null -ne $existingProps) -and ($null -ne $existingProps.PSObject.Properties[$entry.Key])
            if ($hasProp) {
                Remove-ItemProperty -LiteralPath $spec.RegistryPath -Name $entry.Key -Force -ErrorAction Stop
                $removed.Add($entry.Key)
            } else {
                $skipped.Add($entry.Key)
            }
        }
    } else {
        foreach ($entry in $spec.Values.GetEnumerator()) {
            $skipped.Add($entry.Key)
        }
    }

    return [PSCustomObject]@{
        RegistryPath = $spec.RegistryPath
        RemovedKeys  = @($removed)
        SkippedKeys  = @($skipped)
    }
}

function Get-WebView2EdgeStatus {
    [CmdletBinding()]
    param()

    $sysArch = Get-SystemArchitecture
    $procArch = Get-ProcessArchitecture

    $wv2RegCandidates = @(
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$($script:WebView2AppId)",
        "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$($script:WebView2AppId)",
        "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$($script:WebView2AppId)"
    )

    $wv2Version = ''
    $wv2Location = ''
    $wv2RegistryPath = ''
    $wv2Scope = 'None'

    foreach ($candidate in $wv2RegCandidates) {
        if (Test-Path -LiteralPath $candidate) {
            $props = Get-ItemProperty -LiteralPath $candidate -ErrorAction SilentlyContinue
            if ($null -ne $props -and $null -ne $props.PSObject.Properties['pv'] -and -not [string]::IsNullOrWhiteSpace($props.pv) -and $props.pv -ne '0.0.0.0') {
                $wv2Version = [string]$props.pv
                $wv2Location = if ($props.PSObject.Properties['location']) { [string]$props.location } else { '' }
                $wv2RegistryPath = $candidate
                $wv2Scope = if ($candidate.StartsWith('HKCU:')) { 'User' } else { 'System' }
                break
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($wv2Location) -and -not [string]::IsNullOrWhiteSpace($wv2Version)) {
        $defaultBase = if ($wv2Scope -eq 'User') {
            Join-Path $env:LOCALAPPDATA 'Microsoft\EdgeWebView\Application'
        } else {
            'C:\Program Files (x86)\Microsoft\EdgeWebView\Application'
        }
        $wv2Location = $defaultBase
    }

    $versionDir = if (-not [string]::IsNullOrWhiteSpace($wv2Location) -and -not [string]::IsNullOrWhiteSpace($wv2Version)) {
        Join-Path $wv2Location $wv2Version
    } else {
        ''
    }

    $exePath = if ($versionDir) { Join-Path $versionDir 'msedgewebview2.exe' } else { '' }
    $dllX64Path = if ($versionDir) { Join-Path $versionDir 'EBWebView\x64\EmbeddedBrowserWebView.dll' } else { '' }
    $dllX86Path = if ($versionDir) { Join-Path $versionDir 'EBWebView\x86\EmbeddedBrowserWebView.dll' } else { '' }
    $dllArm64Path = if ($versionDir) { Join-Path $versionDir 'EBWebView\arm64\EmbeddedBrowserWebView.dll' } else { '' }

    $exeExists = (-not [string]::IsNullOrWhiteSpace($exePath)) -and (Test-Path -LiteralPath $exePath -PathType Leaf)
    $dllX64Exists = (-not [string]::IsNullOrWhiteSpace($dllX64Path)) -and (Test-Path -LiteralPath $dllX64Path -PathType Leaf)
    $dllX86Exists = (-not [string]::IsNullOrWhiteSpace($dllX86Path)) -and (Test-Path -LiteralPath $dllX86Path -PathType Leaf)
    $dllArm64Exists = (-not [string]::IsNullOrWhiteSpace($dllArm64Path)) -and (Test-Path -LiteralPath $dllArm64Path -PathType Leaf)

    $activeDllPath = switch ($procArch) {
        'arm64' { if ($dllArm64Exists) { $dllArm64Path } else { $dllX64Path } }
        'x86'   { $dllX86Path }
        default { $dllX64Path }
    }
    $activeDllExists = (-not [string]::IsNullOrWhiteSpace($activeDllPath)) -and (Test-Path -LiteralPath $activeDllPath -PathType Leaf)

    $sigValid = $false
    $sigSubject = ''
    $sigReason = 'WebView2 binaries missing.'
    if ($exeExists -and $activeDllExists) {
        $exeSig = Test-MicrosoftFileSignature -FilePath $exePath
        $dllSig = Test-MicrosoftFileSignature -FilePath $activeDllPath
        $sigValid = ($exeSig.IsValid -and $dllSig.IsValid)
        $sigSubject = $exeSig.Subject
        $sigReason = if ($sigValid) {
            "Valid Microsoft Authenticode signature on EXE and $procArch DLL."
        } else {
            "EXE: $($exeSig.Reason); DLL: $($dllSig.Reason)"
        }
    }

    # Check Microsoft Edge browser absence
    $edgeEvidence = New-Object System.Collections.Generic.List[string]
    $edgeExePaths = @(
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
    )
    foreach ($ep in $edgeExePaths) {
        if (Test-Path -LiteralPath $ep -PathType Leaf) {
            $edgeEvidence.Add("File:$ep")
        }
    }

    $edgeRegPaths = @(
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$($script:EdgeBrowserAppId)",
        "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$($script:EdgeBrowserAppId)",
        "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$($script:EdgeBrowserAppId)"
    )
    foreach ($erp in $edgeRegPaths) {
        if (Test-Path -LiteralPath $erp) {
            $epProps = Get-ItemProperty -LiteralPath $erp -ErrorAction SilentlyContinue
            if ($null -ne $epProps -and $null -ne $epProps.PSObject.Properties['pv'] -and -not [string]::IsNullOrWhiteSpace($epProps.pv) -and $epProps.pv -ne '0.0.0.0') {
                $edgeEvidence.Add("Registry:$erp (pv=$($epProps.pv))")
            }
        }
    }

    $edgeAppx = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object {
        $null -ne $_ -and ($_.Name -eq 'Microsoft.MicrosoftEdge.Stable' -or $_.Name -eq 'Microsoft.MicrosoftEdge')
    })
    foreach ($pkg in $edgeAppx) {
        if ($null -ne $pkg) {
            $edgeEvidence.Add("Appx:$($pkg.PackageFullName)")
        }
    }

    # Check No-Edge Update Policy
    $policySpec = Get-NoEdgePolicySpec
    $policyConfigured = $false
    $missingPolicies = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $policySpec.RegistryPath) {
        $policyProps = Get-ItemProperty -LiteralPath $policySpec.RegistryPath -ErrorAction SilentlyContinue
        $allMatch = ($null -ne $policyProps)
        foreach ($entry in $policySpec.Values.GetEnumerator()) {
            $propObj = if ($null -ne $policyProps) { $policyProps.PSObject.Properties[$entry.Key] } else { $null }
            if ($null -eq $propObj -or ([int]$propObj.Value -ne [int]$entry.Value)) {
                $allMatch = $false
                $missingPolicies.Add("$($entry.Key) != $($entry.Value)")
            }
        }
        $policyConfigured = $allMatch
    } else {
        $missingPolicies.Add("Missing key $($policySpec.RegistryPath)")
    }

    return [PSCustomObject]@{
        SystemArchitecture      = $sysArch
        ProcessArchitecture     = $procArch
        IsAdministrator         = (Test-IsAdministrator)
        WebView2Installed       = (-not [string]::IsNullOrWhiteSpace($wv2Version))
        WebView2Version         = $wv2Version
        WebView2Scope           = $wv2Scope
        RegistryPath            = $wv2RegistryPath
        InstallLocation         = $wv2Location
        ExePath                 = $exePath
        ExeExists               = $exeExists
        EmbeddedDllActivePath   = $activeDllPath
        EmbeddedDllActiveExists = $activeDllExists
        EmbeddedDllX64Path      = $dllX64Path
        EmbeddedDllX64Exists    = $dllX64Exists
        EmbeddedDllX86Path      = $dllX86Path
        EmbeddedDllX86Exists    = $dllX86Exists
        EmbeddedDllArm64Path    = $dllArm64Path
        EmbeddedDllArm64Exists  = $dllArm64Exists
        SignatureValid          = $sigValid
        SignatureSubject        = $sigSubject
        SignatureReason         = $sigReason
        EdgeBrowserPresent      = ($edgeEvidence.Count -gt 0)
        EdgeBrowserEvidence     = @($edgeEvidence)
        NoEdgePolicyConfigured  = $policyConfigured
        MissingPolicies         = @($missingPolicies)
    }
}

function Test-WebView2RuntimeExecution {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$EmbeddedDllPath,

        [Parameter(Mandatory = $false)]
        [ValidateRange(2000, 60000)]
        [int]$TimeoutMs = 12000
    )

    Initialize-WebView2NativeInterop

    if ([string]::IsNullOrWhiteSpace($EmbeddedDllPath)) {
        $status = Get-WebView2EdgeStatus
        $EmbeddedDllPath = $status.EmbeddedDllActivePath
    }

    if ([string]::IsNullOrWhiteSpace($EmbeddedDllPath) -or -not (Test-Path -LiteralPath $EmbeddedDllPath -PathType Leaf)) {
        return [PSCustomObject]@{
            Succeeded      = $false
            HResult        = -2147024894
            HResultHex     = '0x80070002'
            BrowserVersion = ''
            ErrorMessage   = 'EmbeddedBrowserWebView.dll not found.'
        }
    }

    $tempUserData = Join-Path $env:TEMP ('wv2_probe_' + [guid]::NewGuid().ToString('N').Substring(0, 12))
    New-Item -ItemType Directory -Path $tempUserData -Force | Out-Null

    try {
        $probe = [WebView2NoEdge.NativeHelper]::ProbeCreateEnvironment($EmbeddedDllPath, $tempUserData, $TimeoutMs)
        $hex = '0x' + ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$probe.HResult), 0))).ToString('X8')
        return [PSCustomObject]@{
            Succeeded      = [bool]$probe.Succeeded
            HResult        = [int]$probe.HResult
            HResultHex     = $hex
            BrowserVersion = [string]$probe.BrowserVersion
            ErrorMessage   = [string]$probe.ErrorMessage
        }
    } finally {
        Remove-Item -LiteralPath $tempUserData -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Resolve-WebView2HealthDecision {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Status,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$ProbeResult,

        [Parameter(Mandatory = $false)]
        [switch]$ForceReinstall
    )

    $reasons = New-Object System.Collections.Generic.List[string]

    $hasActiveDll = if ($null -ne $Status.PSObject.Properties['EmbeddedDllActiveExists']) {
        [bool]$Status.EmbeddedDllActiveExists
    } else {
        [bool]$Status.EmbeddedDllX64Exists
    }

    if ($Status.EdgeBrowserPresent) {
        $reasons.Add('Microsoft Edge browser was detected on this machine.')
    }
    if (-not $Status.WebView2Installed) {
        $reasons.Add('WebView2 Runtime registry entry is missing.')
    }
    if (-not $Status.ExeExists) {
        $reasons.Add('msedgewebview2.exe is missing.')
    }
    if (-not $hasActiveDll) {
        $reasons.Add('EBWebView EmbeddedBrowserWebView.dll is missing for the active architecture.')
    }
    if (-not $Status.SignatureValid) {
        $reasons.Add('Microsoft Authenticode signature check failed for WebView2 binaries.')
    }
    if (-not $ProbeResult.Succeeded -or $ProbeResult.HResult -ne 0) {
        $reasons.Add("CoreWebView2Environment COM probe failed (HR=$($ProbeResult.HResult)): $($ProbeResult.ErrorMessage)")
    }
    if (-not $Status.NoEdgePolicyConfigured) {
        $reasons.Add('No-Edge EdgeUpdate policy is not fully configured.')
    }

    if ($Status.EdgeBrowserPresent) {
        return [PSCustomObject]@{
            IsHealthy = $false
            Action    = 'EdgeDetectedViolation'
            Reasons   = @($reasons)
        }
    }

    if ($reasons.Count -gt 0) {
        return [PSCustomObject]@{
            IsHealthy = $false
            Action    = 'NeedsInstallOrRepair'
            Reasons   = @($reasons)
        }
    }

    if ($ForceReinstall) {
        $reasons.Add('ForceReinstall was explicitly requested.')
        return [PSCustomObject]@{
            IsHealthy = $true
            Action    = 'NeedsInstallOrRepair'
            Reasons   = @($reasons)
        }
    }

    return [PSCustomObject]@{
        IsHealthy = $true
        Action    = 'HealthyNoActionNeeded'
        Reasons   = @()
    }
}

function Invoke-VerifiedInstallerDownload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    if (-not (Test-ValidInstallerSource -Url $Url)) {
        throw [System.ArgumentException]::new("Installer URL is not in the trusted Microsoft HTTPS whitelist: $Url")
    }

    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

    $currentUrl = $Url
    $maxRedirects = 5
    for ($hop = 0; $hop -lt $maxRedirects; $hop++) {
        $req = [System.Net.HttpWebRequest]::Create($currentUrl)
        $req.Method = 'HEAD'
        $req.AllowAutoRedirect = $false
        $req.Timeout = 15000
        try {
            $resp = $req.GetResponse()
            $statusCode = [int]$resp.StatusCode
            $location = $resp.Headers['Location']
            $resp.Close()
        } catch [System.Net.WebException] {
            if ($null -ne $_.Exception.Response) {
                $statusCode = [int]$_.Exception.Response.StatusCode
                $location = $_.Exception.Response.Headers['Location']
                $_.Exception.Response.Close()
            } else {
                throw
            }
        }

        if ($statusCode -in @(301, 302, 303, 307, 308) -and -not [string]::IsNullOrWhiteSpace($location)) {
            $nextUri = New-Object System.Uri([System.Uri]$currentUrl, $location)
            $nextUrl = $nextUri.AbsoluteUri
            if (-not (Test-ValidInstallerSource -Url $nextUrl)) {
                throw [System.Security.SecurityException]::new("Redirect target is outside trusted Microsoft HTTPS whitelist: $nextUrl")
            }
            $currentUrl = $nextUrl
        } else {
            break
        }
    }

    $wc = New-Object System.Net.WebClient
    try {
        $wc.DownloadFile($currentUrl, $DestinationPath)
    } finally {
        $wc.Dispose()
    }

    return $currentUrl
}

function Install-WebView2WithoutEdge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$CheckOnly,

        [Parameter(Mandatory = $false)]
        [switch]$ForceReinstall,

        [Parameter(Mandatory = $false)]
        [ValidateSet('System', 'User')]
        [string]$Scope = 'System',

        [Parameter(Mandatory = $false)]
        [ValidateSet('Auto', 'x64', 'x86', 'arm64')]
        [string]$Arch = 'Auto',

        [Parameter(Mandatory = $false)]
        [string]$InstallerUrl = '',

        [Parameter(Mandatory = $false)]
        [string]$InstallerPath = ''
    )

    $effectiveUrl = if ([string]::IsNullOrWhiteSpace($InstallerUrl)) {
        Get-WebView2InstallerUrl -Arch $Arch
    } else {
        $InstallerUrl
    }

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

    $decision = Resolve-WebView2HealthDecision -Status $status -ProbeResult $probe -ForceReinstall:$ForceReinstall

    if ($CheckOnly) {
        return [PSCustomObject]@{
            Succeeded = [bool]$decision.IsHealthy
            Outcome   = [string]$decision.Action
            Message   = if ($decision.IsHealthy) { 'WebView2 Runtime is healthy and Microsoft Edge browser is absent.' } else { ($decision.Reasons -join '; ') }
            Status    = $status
            Probe     = $probe
            Decision  = $decision
        }
    }

    if ($decision.Action -eq 'HealthyNoActionNeeded') {
        return [PSCustomObject]@{
            Succeeded = $true
            Outcome   = 'HealthyNoActionNeeded'
            Message   = "WebView2 Runtime $($status.WebView2Version) is already installed, verified via COM (HR=0x00000000), and Microsoft Edge browser is absent. No reinstall needed."
            Status    = $status
            Probe     = $probe
            Decision  = $decision
        }
    }

    if ($decision.Action -eq 'EdgeDetectedViolation' -and -not $ForceReinstall) {
        return [PSCustomObject]@{
            Succeeded = $false
            Outcome   = 'EdgeDetectedViolation'
            Message   = 'Microsoft Edge browser was detected. Automated Edge removal is out of scope.'
            Status    = $status
            Probe     = $probe
            Decision  = $decision
        }
    }

    if ($Scope -eq 'System' -and -not (Test-IsAdministrator)) {
        return [PSCustomObject]@{
            Succeeded = $false
            Outcome   = 'RequiresAdministrator'
            Message   = 'System-level WebView2 installation and HKLM policy configuration require an elevated Administrator PowerShell session (UAC).'
            Status    = $status
            Probe     = $probe
            Decision  = $decision
        }
    }

    $downloadedTempDir = ''
    $effectiveInstaller = ''

    try {
        if (-not [string]::IsNullOrWhiteSpace($InstallerPath)) {
            if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
                return [PSCustomObject]@{
                    Succeeded = $false
                    Outcome   = 'InvalidInstallerSignature'
                    Message   = "Specified local installer file does not exist: $InstallerPath"
                    Status    = $status
                    Probe     = $probe
                    Decision  = $decision
                }
            }
            $sigCheck = Test-MicrosoftFileSignature -FilePath $InstallerPath
            if (-not $sigCheck.IsValid) {
                return [PSCustomObject]@{
                    Succeeded = $false
                    Outcome   = 'InvalidInstallerSignature'
                    Message   = "Local installer failed Microsoft Authenticode signature verification: $($sigCheck.Reason)"
                    Status    = $status
                    Probe     = $probe
                    Decision  = $decision
                }
            }
            $effectiveInstaller = (Resolve-Path -LiteralPath $InstallerPath).Path
        } else {
            if (-not (Test-ValidInstallerSource -Url $effectiveUrl)) {
                return [PSCustomObject]@{
                    Succeeded = $false
                    Outcome   = 'InvalidInstallerSource'
                    Message   = "Installer URL rejected by Microsoft HTTPS whitelist: $effectiveUrl"
                    Status    = $status
                    Probe     = $probe
                    Decision  = $decision
                }
            }

            $resolvedArchTag = if ($Arch -eq 'Auto') { Get-SystemArchitecture } else { $Arch.ToLowerInvariant() }
            $downloadedTempDir = Join-Path $env:TEMP ('wv2_dl_' + [guid]::NewGuid().ToString('N').Substring(0, 10))
            New-Item -ItemType Directory -Path $downloadedTempDir -Force | Out-Null
            $effectiveInstaller = Join-Path $downloadedTempDir ("MicrosoftEdgeWebView2RuntimeInstaller_{0}.exe" -f $resolvedArchTag)

            $null = Invoke-VerifiedInstallerDownload -Url $effectiveUrl -DestinationPath $effectiveInstaller

            $sigCheck = Test-MicrosoftFileSignature -FilePath $effectiveInstaller
            if (-not $sigCheck.IsValid) {
                return [PSCustomObject]@{
                    Succeeded = $false
                    Outcome   = 'InvalidInstallerSignature'
                    Message   = "Downloaded installer failed Microsoft Authenticode signature verification: $($sigCheck.Reason)"
                    Status    = $status
                    Probe     = $probe
                    Decision  = $decision
                }
            }
        }

        if ($Scope -eq 'System') {
            $null = Set-NoEdgeUpdatePolicy
        }

        $installArgs = @('/silent', '/install')
        $proc = Start-Process -FilePath $effectiveInstaller -ArgumentList $installArgs -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0) {
            return [PSCustomObject]@{
                Succeeded = $false
                Outcome   = 'InstallerFailed'
                Message   = "WebView2 Evergreen Standalone installer exited with code $($proc.ExitCode)."
                Status    = $status
                Probe     = $probe
                Decision  = $decision
            }
        }

        $postStatus = Get-WebView2EdgeStatus
        $postProbe = Test-WebView2RuntimeExecution -EmbeddedDllPath $postStatus.EmbeddedDllActivePath
        $postDecision = Resolve-WebView2HealthDecision -Status $postStatus -ProbeResult $postProbe

        return [PSCustomObject]@{
            Succeeded = [bool]$postDecision.IsHealthy
            Outcome   = if ($postDecision.IsHealthy) { 'InstalledAndVerified' } else { 'PostInstallVerificationFailed' }
            Message   = if ($postDecision.IsHealthy) {
                "Installed and verified WebView2 Runtime $($postStatus.WebView2Version) without Microsoft Edge."
            } else {
                'Post-install verification failed: ' + ($postDecision.Reasons -join '; ')
            }
            Status    = $postStatus
            Probe     = $postProbe
            Decision  = $postDecision
        }
    } finally {
        if (-not [string]::IsNullOrWhiteSpace($downloadedTempDir) -and (Test-Path -LiteralPath $downloadedTempDir)) {
            Remove-Item -LiteralPath $downloadedTempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Export-WebView2DiagnosticReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Report,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$OutputPath
    )

    $fullPath = [System.IO.Path]::GetFullPath($OutputPath)
    $parentDir = Split-Path -Parent $fullPath
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    $envelope = [ordered]@{
        ToolVersion       = $script:ToolVersion
        GeneratedAtUtc    = (Get-Date).ToUniversalTime().ToString('o')
        SystemArch        = Get-SystemArchitecture
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        Succeeded         = if ($null -ne $Report.PSObject.Properties['Succeeded']) { [bool]$Report.Succeeded } else { $false }
        Outcome           = if ($null -ne $Report.PSObject.Properties['Outcome']) { [string]$Report.Outcome } else { '' }
        Message           = if ($null -ne $Report.PSObject.Properties['Message']) { [string]$Report.Message } else { '' }
        Status            = if ($null -ne $Report.PSObject.Properties['Status']) { $Report.Status } else { $null }
        Probe             = if ($null -ne $Report.PSObject.Properties['Probe']) { $Report.Probe } else { $null }
        Decision          = if ($null -ne $Report.PSObject.Properties['Decision']) { $Report.Decision } else { $null }
    }

    $jsonContent = $envelope | ConvertTo-Json -Depth 6
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($fullPath, $jsonContent, $utf8NoBom)

    return $fullPath
}

Export-ModuleMember -Function @(
    'Get-SystemArchitecture',
    'Get-ProcessArchitecture',
    'Get-WebView2InstallerUrl',
    'Test-ValidInstallerSource',
    'Test-MicrosoftFileSignature',
    'Test-IsAdministrator',
    'Get-NoEdgePolicySpec',
    'Set-NoEdgeUpdatePolicy',
    'Remove-NoEdgeUpdatePolicy',
    'Get-WebView2EdgeStatus',
    'Test-WebView2RuntimeExecution',
    'Resolve-WebView2HealthDecision',
    'Install-WebView2WithoutEdge',
    'Export-WebView2DiagnosticReport'
)
