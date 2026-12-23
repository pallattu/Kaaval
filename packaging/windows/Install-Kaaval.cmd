@echo off
setlocal
REM Launches install-windows.ps1 with a standard Windows UAC elevation prompt.
REM Existing settings are preserved and DNS settings are not modified automatically.

set "SCRIPT_DIR=%~dp0"
set "PS_SCRIPT=%SCRIPT_DIR%install-windows.ps1"

if not exist "%PS_SCRIPT%" (
  echo Missing install-windows.ps1 next to Install-Kaaval.cmd.
  pause
  exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"\"%PS_SCRIPT%\"\"'"

if errorlevel 1 (
  echo Kaaval setup was cancelled or could not request administrator permission.
  pause
  exit /b 1
)
