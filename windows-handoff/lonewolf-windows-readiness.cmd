@echo off
setlocal

set "REPO_PATH=C:\Users\Vital\lonewolf-server"
set "NODE_MAJOR="
set "LOG_FILE="

if not "%~1"=="" set "REPO_PATH=%~1"
if not "%~2"=="" set "NODE_MAJOR=%~2"
if not "%~3"=="" set "LOG_FILE=%~3"
if "%LOG_FILE%"=="" set "LOG_FILE=%TEMP%\lonewolf-windows-readiness-%RANDOM%.log"

if "%NODE_MAJOR%"=="" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lonewolf-windows-readiness.ps1" -RepoPath "%REPO_PATH%" -Iterations 20 > "%LOG_FILE%" 2>&1
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lonewolf-windows-readiness.ps1" -RepoPath "%REPO_PATH%" -Iterations 20 -NodeMajor "%NODE_MAJOR%" > "%LOG_FILE%" 2>&1
)

set "RC=%ERRORLEVEL%"
if exist "%LOG_FILE%" type "%LOG_FILE%"
echo LOG_FILE=%LOG_FILE%
echo EXIT_CODE=%RC%
exit /b %RC%
