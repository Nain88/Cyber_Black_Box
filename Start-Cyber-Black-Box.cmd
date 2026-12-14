@echo off
setlocal
cd /d "%~dp0"
if not "%~1"=="" (
 powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start.ps1" %*
 exit /b
)
if not exist ".venv\Scripts\python.exe" call Setup-Cyber-Black-Box.cmd
".venv\Scripts\python.exe" scripts\manage.py start
if errorlevel 1 pause
