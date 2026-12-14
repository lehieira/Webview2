@echo off
setlocal EnableExtensions

title WebView2 No-Edge Tool

set "SCRIPT_DIR=%~dp0"
set "TOOL_SCRIPT=%SCRIPT_DIR%webview2-tool.ps1"

if not exist "%TOOL_SCRIPT%" (
    echo [ERROR] Could not find "%TOOL_SCRIPT%".
    pause
    exit /b 1
)

where pwsh.exe >nul 2>&1
if %ERRORLEVEL%==0 (
    pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%TOOL_SCRIPT%" %*
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%TOOL_SCRIPT%" %*
)

set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [INFO] Tool exited with code %EXIT_CODE%.
    pause
)

exit /b %EXIT_CODE%
