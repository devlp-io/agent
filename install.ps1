<#
.SYNOPSIS
    SOM-SCAN installer for Windows (PowerShell).
.DESCRIPTION
    Puts `somscan` on the user PATH so `somscan`, `somscan web`, and remote CLI commands
    work from any directory in PowerShell, cmd, or Windows Terminal.
#>
param(
    [switch]$NoToolkits,
    [string]$Prefix = "$env:LOCALAPPDATA\Programs\somscan"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "========================================================"
Write-Host "  SOM-SCAN installer"
Write-Host "  repo: $ScriptDir"
Write-Host "========================================================"

$Bin = Join-Path $Prefix "bin"
New-Item -ItemType Directory -Force -Path $Bin | Out-Null

$Cmd = Join-Path $Bin "somscan.cmd"
@"
@echo off
call "$ScriptDir\somscan.bat" %*
"@ | Set-Content -Path $Cmd -Encoding ASCII

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @($UserPath -split ";" | Where-Object { $_ })
if ($parts -notcontains $Bin) {
    $newPath = (($parts + $Bin) -join ";")
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
}

Write-Host ""
Write-Host "[OK] installed: $Cmd"
Write-Host "     somscan            prepare & start DB + Go backend + Next.js web (via WSL)"
Write-Host "     somscan web        start Next.js web dev server only"
Write-Host "     somscan connect    connect remote CLI with an admin token"
Write-Host ""
Write-Host "Open a NEW terminal (so PATH refreshes), then run: somscan"
