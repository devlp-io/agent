<#
.SYNOPSIS
    SOM-SCAN launcher for Windows Terminal / PowerShell.
.DESCRIPTION
    Supports `somscan` (via WSL2), `somscan web` (native Node.js), and all remote CLI commands.
#>

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Bat = Join-Path $ScriptDir "somscan.bat"
& cmd.exe /c "`"$Bat`" $($args -join ' ')"
exit $LASTEXITCODE
