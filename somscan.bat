@echo off
rem SOM-SCAN launcher for Windows (PowerShell, cmd, Windows Terminal).
setlocal EnableExtensions

set "DIR=%~dp0"
set "ARG1=%~1"

if /I "%ARG1%"=="web" goto web_only
if /I "%ARG1%"=="connect" goto py_cli
if /I "%ARG1%"=="login" goto py_cli
if /I "%ARG1%"=="logout" goto py_cli
if /I "%ARG1%"=="profiles" goto py_cli
if /I "%ARG1%"=="whoami" goto py_cli
if /I "%ARG1%"=="switch" goto py_cli
if /I "%ARG1%"=="status" goto py_cli
if /I "%ARG1%"=="devices" goto py_cli
if /I "%ARG1%"=="tasks" goto py_cli
if /I "%ARG1%"=="gui" goto py_cli
if /I "%ARG1%"=="-h" goto py_cli
if /I "%ARG1%"=="--help" goto py_cli
if /I "%ARG1%"=="-v" goto py_cli
if /I "%ARG1%"=="--version" goto py_cli

where wsl.exe >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    for /f "delims=" %%P in ('wsl wslpath -u "%DIR%"') do set "WSL_DIR=%%P"
    wsl bash -lc "cd '%WSL_DIR%' && ./somscan %*"
    exit /b %ERRORLEVEL%
)

echo [somscan] Full stack on Windows requires WSL2 (Ubuntu). Run 'wsl --install' or use 'somscan web' / 'somscan connect'.
exit /b 1

:web_only
where npm.cmd >nul 2>&1 || (
    echo [somscan] Node.js / npm is required for 'somscan web'. Install from https://nodejs.org
    exit /b 1
)
pushd "%DIR%web"
if not exist "node_modules\.bin\next.cmd" (
    echo [somscan] Installing frontend dependencies...
    call npm.cmd ci --ignore-scripts
    if errorlevel 1 exit /b 1
)
echo [somscan] Starting Next.js web dev server at http://localhost:3000
call npm.cmd run dev -- -p 3000
popd
exit /b %ERRORLEVEL%

:py_cli
where py.exe >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    py -3 "%DIR%somscan.py" %*
    exit /b %ERRORLEVEL%
)
where python.exe >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    python.exe "%DIR%somscan.py" %*
    exit /b %ERRORLEVEL%
)
echo [somscan] Python 3.10+ is required. Install from https://python.org
exit /b 1
