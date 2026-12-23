#Requires -Version 5.1
<#
.SYNOPSIS
    Installs Kaaval and registers a Windows background startup task.
.DESCRIPTION
    Copies kaaval.exe into Program Files, initializes configuration in ProgramData
    if missing (preserving existing rules and settings on upgrade), validates the
    config, and registers the "Kaaval" Scheduled Task. Does not alter Windows DNS
    settings automatically.
#>
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "kaaval.exe"),
    [string]$InstallDir = (Join-Path $env:ProgramFiles "Kaaval"),
    [string]$DataDir = (Join-Path $env:ProgramData "Kaaval"),
    [switch]$LoopbackOnly
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "kaaval.exe not found at '$BinaryPath'."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Run this script from an elevated (Administrator) PowerShell window."
}

$targetBin = Join-Path $InstallDir "kaaval.exe"
$configPath = Join-Path $DataDir "kaaval.conf"
$taskName = "Kaaval"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Stop any running Kaaval task before replacing the executable.
$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing) {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

Copy-Item -LiteralPath $BinaryPath -Destination $targetBin -Force

if (-not (Test-Path -LiteralPath $configPath)) {
    if ($LoopbackOnly) {
        & $targetBin init --dir $DataDir
    } else {
        & $targetBin init --dir $DataDir --household
    }
    if ($LASTEXITCODE -ne 0) {
        throw "kaaval init failed with exit code $LASTEXITCODE."
    }
} else {
    Write-Host "Keeping existing configuration at $configPath"
}

& $targetBin check --config $configPath
if ($LASTEXITCODE -ne 0) {
    throw "Configuration validation failed. Existing files were left untouched."
}

$action = New-ScheduledTaskAction -Execute $targetBin -Argument "start --config `"$configPath`"" -WorkingDirectory $DataDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Kaaval local-first DNS filtering and home security service" -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 2
$taskInfo = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
if ($taskInfo.State -notin @("Running", "Ready")) {
    throw "Scheduled task '$taskName' is in unexpected state '$($taskInfo.State)'. Check Event Viewer or run '$targetBin check --config `"$configPath`"'."
}

Write-Host ""
Write-Host "Kaaval installed and started."
Write-Host "Service:   $taskName ($($taskInfo.State))"
Write-Host "Dashboard: http://127.0.0.1:8080"
Write-Host "Config:    $configPath"
Write-Host "Uninstall: Run uninstall-windows.ps1 as Administrator"
Write-Host "DNS settings were not modified automatically. Test with one device first before changing router or adapter DNS."
