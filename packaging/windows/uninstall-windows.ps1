#Requires -Version 5.1
<#
.SYNOPSIS
    Stops and removes the Kaaval Windows background task.
.DESCRIPTION
    Warns you to restore DNS settings first, stops and unregisters the "Kaaval"
    Scheduled Task, and removes Program Files binaries while preserving ProgramData
    settings and backups unless -PurgeData is passed.
#>
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "Kaaval"),
    [string]$DataDir = (Join-Path $env:ProgramData "Kaaval"),
    [switch]$PurgeData,
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Run this script from an elevated (Administrator) PowerShell window."
}

if (-not $Force) {
    Write-Warning "Restore your router and Windows adapter DNS settings back to Automatic BEFORE uninstalling Kaaval so browsing continues smoothly."
    $answer = Read-Host "Continue removing Kaaval? (y/N)"
    if ($answer -notin @("y", "Y", "yes", "YES")) {
        Write-Host "Uninstall cancelled."
        exit 0
    }
}

$taskName = "Kaaval"
$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing) {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "Removed scheduled task '$taskName'."
}

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Host "Removed $InstallDir."
}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
    Write-Host "Removed $DataDir."
} elseif (Test-Path -LiteralPath $DataDir) {
    Write-Host "Preserved settings and backups at $DataDir (pass -PurgeData to delete)."
}
