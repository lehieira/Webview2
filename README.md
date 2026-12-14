<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg" />
  <img alt="WebView2 No-Edge Tool Banner" src="assets/banner-dark.svg" width="100%" />
</picture>

<br />

<p>
  <a href="https://github.com/lehieira/Webview2/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/lehieira/Webview2/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="MIT License" />
  </a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20LTSC-0078D6?style=for-the-badge&logo=windows11&logoColor=white" alt="Windows 10 / 11 / LTSC" />
  <img src="https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?style=for-the-badge&logo=powershell&logoColor=white" alt="PowerShell 5.1 and 7+" />
  <img src="https://img.shields.io/badge/Arch-x64%20%7C%20x86%20%7C%20ARM64-0F766E?style=for-the-badge" alt="x64, x86, ARM64" />
</p>

<p>
  <strong>Install, repair, and COM-verify Microsoft Edge WebView2 Runtime on Windows without bringing back the Microsoft Edge browser.</strong>
</p>

<p>
  <a href="#-quick-start">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="#-features">Features</a>
  &nbsp;&middot;&nbsp;
  <a href="#-how-it-works">How It Works</a>
  &nbsp;&middot;&nbsp;
  <a href="#-cli-reference">CLI Reference</a>
  &nbsp;&middot;&nbsp;
  <a href="#-no-edge-group-policy">Group Policy</a>
  &nbsp;&middot;&nbsp;
  <a href="#-faq--troubleshooting">FAQ</a>
</p>

</div>

---

## Why WebView2 No-Edge?

Many modern Windows desktop apps (**Tauri**, **WinUI 3**, **Microsoft Office**, **Discord**, **PowerToys**, **Windows Widgets**, and native installers) require **Microsoft Edge WebView2 Runtime** to render embedded web UIs. On debloated Windows installs or **Windows 11 IoT LTSC**, removing Microsoft Edge often breaks WebView2 or makes standard installers pull the full Edge browser back in.

**WebView2 No-Edge** solves this cleanly with **zero external dependencies**:
- Locks `EdgeUpdate` Group Policy so **Edge browser stays blocked** while **WebView2 Runtime installs and updates independently**.
- Downloads Microsoft's official **Evergreen Standalone Installer** for your exact architecture (`x64`, `x86`, or `ARM64`) through a strict HTTPS domain & redirect whitelist.
- Cryptographically verifies the installer PE binary via native Windows **`wintrust.dll!WinVerifyTrust`** (`CN=Microsoft Corporation`) before executing anything.
- Proves the runtime truly works by invoking **`CreateWebViewEnvironmentWithOptionsInternal`** via COM in an STA thread (`HR = 0x00000000`) and confirming Edge remains absent.

---

## ⚡ Quick Start

### Option 1 — One-Liner (PowerShell)

Run directly from **Windows PowerShell 5.1** or **PowerShell 7+** to open the interactive dashboard:

```powershell
irm https://raw.githubusercontent.com/lehieira/Webview2/main/install.ps1 | iex
```

Or run a non-interactive read-only health check in one line:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lehieira/Webview2/main/install.ps1))) -CheckOnly
```

### Option 2 — Clone & 1-Click Launch

```powershell
git clone https://github.com/lehieira/Webview2.git
cd Webview2
.\Run-WebView2Tool.cmd
```

> [!TIP]
> Double-clicking **`Run-WebView2Tool.cmd`** automatically detects `pwsh.exe` (falling back to built-in `powershell.exe`), bypasses local script execution policy for the current run, and launches the interactive TUI.

### Option 3 — Direct CLI Automation

```powershell
# Read-only health check + live COM probe
.\webview2-tool.ps1 -CheckOnly

# Smart install/repair at System level (auto-elevates via UAC)
.\webview2-tool.ps1 -Install -Scope System -Arch Auto -AutoElevate

# Force clean reinstall & export structured JSON report
.\webview2-tool.ps1 -ForceReinstall -Scope System -ExportJsonPath .\report.json
```

---

## 🖥️ Terminal Preview

<div align="center">
  <img src="assets/terminal-preview.svg" alt="WebView2 No-Edge Interactive Terminal Dashboard Preview" width="90%" />
</div>

---

## ✨ Features

| Category | Capability | Details |
| :--- | :--- | :--- |
| **Zero-Bloat Policy** | HKLM `EdgeUpdate` Lock | Blocks Microsoft Edge browser (`{56EB18F8-...}=0`) while permitting WebView2 Runtime (`{F3017226-...}=1`). Reversible anytime via `-RemovePolicy`. |
| **Supply-Chain Security** | Strict HTTPS Whitelist | Enforces TLS 1.2+, HTTPS port 443, and Microsoft-only domains (`*.microsoft.com`, `*.msedge.net`) on both initial URL and **every HTTP redirect hop**. |
| **Cryptographic Guard** | Native `WinVerifyTrust` | Verifies PE Authenticode integrity through `wintrust.dll` + `X509Certificate2` subject match (`CN=Microsoft Corporation`) before launching `/silent /install`. |
| **Live Runtime Proof** | Real COM STA Probe | Loads `EmbeddedBrowserWebView.dll` and invokes `CreateWebViewEnvironmentWithOptionsInternal` in an STA thread, verifying `HR=0x00000000` and `BrowserVersionString`. |
| **Multi-Architecture** | `x64` · `x86` · `ARM64` | Auto-detects host OS and process architecture, mapping to Microsoft's verified Evergreen Standalone installers. Supports offline signed `.exe` via `-InstallerPath`. |
| **Dual UX & CI Ready** | Interactive TUI + CLI | Interactive colorized dashboard with UAC helper, plus clean `-Json` automation output and deterministic exit codes (`0` = healthy/installed, `1` = action needed/failed). |

---

## 🛡️ How It Works

```mermaid
flowchart TD
    A["Launch Tool (TUI / CLI / 1-Liner)"] --> B["Inspect Registry, Binaries & Edge Absence"]
    B --> C["Verify Authenticode via WinVerifyTrust"]
    C --> D["Live COM STA Probe (HR == 0x00000000)"]
    D --> E{"Health Decision"}

    E -->|"Healthy & No Edge"| F["Exit 0: HealthyNoActionNeeded"]
    E -->|"Edge Browser Found"| G["Exit 1: EdgeDetectedViolation"]
    E -->|"Missing / Broken / ForceReinstall"| H{"Scope == System & Admin?"}

    H -->|"No (Non-Admin)"| I["Block Safely: RequiresAdministrator"]
    H -->|"Yes / User Scope"| J["Validate Microsoft HTTPS URL & Redirect Hops"]

    J --> K["Download Evergreen Standalone Installer"]
    K --> L["Verify PE Signature (CN=Microsoft Corporation)"]
    L -->|"Invalid"| M["Abort & Delete Temp File"]
    L -->|"Valid"| N["Apply HKLM No-Edge Group Policy"]
    N --> O["Run /silent /install"]
    O --> P["Post-Install COM Probe & No-Edge Verification"]
    P --> Q["Clean Temp Files & Output Report"]
```

---

## 📘 CLI Reference

### Parameters for `webview2-tool.ps1`

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-CheckOnly` | `switch` | `false` | Runs read-only inspection, Authenticode check, Edge check, and live COM probe. |
| `-Install` | `switch` | `false` | Smart install/repair — installs only if WebView2 is missing, unhealthy, or policy is incomplete. |
| `-ForceReinstall` | `switch` | `false` | Forces a clean Evergreen Standalone reinstall even if WebView2 is currently healthy. |
| `-ApplyPolicyOnly` | `switch` | `false` | Writes only the 4 HKLM `EdgeUpdate` No-Edge policy values (requires Administrator). |
| `-RemovePolicy` | `switch` | `false` | Safely removes only the 4 managed No-Edge policy values (requires Administrator). |
| `-Scope` | `System \| User` | `System` | Target installation scope (`System` requires UAC Admin; `User` installs per-user). |
| `-Arch` | `Auto \| x64 \| x86 \| arm64` | `Auto` | Target Evergreen Standalone architecture (`Auto` detects OS architecture). |
| `-InstallerPath` | `string` | `""` | Path to a local offline Microsoft-signed Evergreen Standalone `.exe` (still verified via `WinVerifyTrust`). |
| `-InstallerUrl` | `string` | Microsoft fwlink | Custom HTTPS installer URL (must pass Microsoft domain whitelist). |
| `-ExportJsonPath` | `string` | `""` | Saves a sanitized JSON diagnostic report to the given path. |
| `-Json` | `switch` | `false` | Outputs structured JSON only to `stdout` (ideal for scripts & CI pipelines). |
| `-AutoElevate` | `switch` | `false` | Automatically triggers UAC elevation when a CLI operation requires Administrator privileges. |

### Common Examples

```powershell
# 1. Machine-readable JSON health check (great for CI / monitoring)
.\webview2-tool.ps1 -CheckOnly -Json

# 2. Per-user installation without Administrator privileges
.\webview2-tool.ps1 -Install -Scope User

# 3. Offline installation from a pre-downloaded Microsoft installer
.\webview2-tool.ps1 -ForceReinstall -Scope System -InstallerPath "C:\Downloads\MicrosoftEdgeWebView2RuntimeInstallerX64.exe"

# 4. Lock EdgeUpdate policy only (prevent Windows Update from reinstalling Edge)
.\webview2-tool.ps1 -ApplyPolicyOnly -AutoElevate

# 5. Revert No-Edge policy back to Windows defaults
.\webview2-tool.ps1 -RemovePolicy -AutoElevate
```

---

## 🔐 No-Edge Group Policy

When running at `System` scope (or `-ApplyPolicyOnly`), the tool configures the following official Microsoft `EdgeUpdate` policy keys at:

`HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate`

| Value Name | Type | Value | Purpose |
| :--- | :--- | :---: | :--- |
| `InstallDefault` | `REG_DWORD` | `0` | Disables implicit installation of new EdgeUpdate products by default. |
| `Install{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}` | `REG_DWORD` | `0` | Explicitly **blocks** the Microsoft Edge stable browser (`msedge.exe`). |
| `Install{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` | `REG_DWORD` | `1` | Explicitly **allows** Microsoft Edge WebView2 Runtime to install & update. |
| `DoNotUpdateToEdgeWithChromium` | `REG_DWORD` | `1` | Prevents Windows Update from automatically pushing Chromium Edge. |

### Official Evergreen Standalone Endpoints

| Architecture | Official Microsoft Redirect Endpoint | Verified Target Binary |
| :---: | :--- | :--- |
| **x64** | `https://go.microsoft.com/fwlink/?linkid=2124701` | `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` |
| **x86** | `https://go.microsoft.com/fwlink/?linkid=2099617` | `MicrosoftEdgeWebView2RuntimeInstallerX86.exe` |
| **ARM64** | `https://go.microsoft.com/fwlink/?linkid=2099616` | `MicrosoftEdgeWebView2RuntimeInstallerARM64.exe` |

---

## 🧪 Testing & Development

This repository uses **Pester** for unit, security guard, policy, and live COM integration tests, verified automatically via [GitHub Actions CI](.github/workflows/ci.yml).

```powershell
# Run full Pester test suite (28 tests on a No-Edge Windows machine)
Invoke-Pester -Script .\tests\WebView2NoEdge.Tests.ps1

# Run unit + security + CLI contract tests only (e.g., on machines that still have Edge)
Invoke-Pester -Script .\tests\WebView2NoEdge.Tests.ps1 -ExcludeTag 'LiveNoEdgeMachine'
```

### Project Structure

```text
Webview2/
├── src/
│   └── WebView2NoEdge.psm1        # Core engine (WinVerifyTrust, COM STA probe, Policy, Multi-Arch)
├── tests/
│   └── WebView2NoEdge.Tests.ps1   # 28 Pester tests (Unit, Security Guards, CLI & Live COM Probe)
├── assets/
│   ├── banner-dark.svg            # Adaptive Hero Banner (GitHub Dark Theme)
│   ├── banner-light.svg           # Adaptive Hero Banner (GitHub Light Theme)
│   └── terminal-preview.svg       # TUI Terminal Dashboard Vector Preview
├── .github/workflows/
│   └── ci.yml                     # Windows PowerShell 5.1 & PowerShell 7 CI pipeline
├── webview2-tool.ps1              # Interactive TUI Dashboard & CLI Entry-Point
├── Run-WebView2Tool.cmd           # 1-Click Windows Launcher
├── install.ps1                    # Remote 1-Liner Bootstrapper (irm | iex)
├── LICENSE                        # MIT License
└── README.md
```

---

## ❓ FAQ & Troubleshooting

<details>
<summary><strong>Does this tool uninstall Microsoft Edge for me?</strong></summary>

No — by design, automated removal of Microsoft Edge is intentionally out of scope to keep the tool safe, predictable, and non-destructive. If Edge is detected, the tool reports `EdgeDetectedViolation`. You can still run `-ForceReinstall` if you explicitly want to repair WebView2 Runtime.
</details>

<details>
<summary><strong>Why does System-level install require Administrator (UAC), and can I install without Admin?</strong></summary>

Writing to `C:\Program Files (x86)\Microsoft\EdgeWebView` and `HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate` requires Administrator privileges. If you don't have Admin rights, pass `-Scope User` (or toggle Scope to `User` in the TUI) to install WebView2 Runtime for your current user profile only.
</details>

<details>
<summary><strong>Will Windows PowerShell 5.1 ExecutionPolicy block running the script?</strong></summary>

Running via `Run-WebView2Tool.cmd` or the `irm ... | iex` one-liner works out of the box without permanently weakening your system ExecutionPolicy. If invoking `webview2-tool.ps1` directly, use:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\webview2-tool.ps1 -CheckOnly
```
</details>

<details>
<summary><strong>How does the tool verify WebView2 actually works (not just checking files)?</strong></summary>

Rather than trusting Registry keys alone (which can remain orphaned after aggressive OS debloaters), the tool loads `EBWebView\<arch>\EmbeddedBrowserWebView.dll` and invokes the native `CreateWebViewEnvironmentWithOptionsInternal` entry point inside an STA message-pumping thread, confirming `S_OK (0x00000000)` and reading the live `BrowserVersionString` before removing the temporary user data folder.
</details>

---

<div align="center">

Made with precision by [**lehieira**](https://github.com/lehieira) &middot; Released under the [MIT License](LICENSE)

</div>
