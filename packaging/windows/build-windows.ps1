#Requires -Version 5.1
<#
.SYNOPSIS
    Stages and zips the Windows x86_64 release bundle with a SHA-256 checksum.
#>
param(
    [string]$BinaryPath = "target\x86_64-pc-windows-msvc\release\kaaval.exe",
    [string]$ArtifactName = "kaaval-windows-x86_64"
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$resolvedBin = if ([System.IO.Path]::IsPathRooted($BinaryPath)) { $BinaryPath } else { Join-Path $repoRoot $BinaryPath }
if (-not (Test-Path -LiteralPath $resolvedBin)) {
    throw "Binary not found at '$resolvedBin'."
}

$distDir = Join-Path $repoRoot "dist"
$stageDir = Join-Path $distDir $ArtifactName
$zipPath = Join-Path $distDir "$ArtifactName.zip"
$shaPath = "$zipPath.sha256"

if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
if (Test-Path -LiteralPath $shaPath) { Remove-Item -LiteralPath $shaPath -Force }

New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
Copy-Item -LiteralPath $resolvedBin -Destination (Join-Path $stageDir "kaaval.exe")
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Install-Kaaval.cmd") -Destination $stageDir
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "install-windows.ps1") -Destination $stageDir
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "uninstall-windows.ps1") -Destination $stageDir

foreach ($doc in @("LICENSE", "docs\THIRD_PARTY_NOTICES.md", "docs\THIRD_PARTY_LICENSES.txt", "README.md", "docs\setup-guide.md", "docs\packaging.md", "docs\recovery.md")) {
    Copy-Item -LiteralPath (Join-Path $repoRoot $doc) -Destination $stageDir
}

Compress-Archive -Path $stageDir -DestinationPath $zipPath -CompressionLevel Optimal
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
Set-Content -LiteralPath $shaPath -Value "$hash  $ArtifactName.zip" -NoNewline -Encoding ASCII

Write-Host "Created $zipPath"
Write-Host "Created $shaPath"
