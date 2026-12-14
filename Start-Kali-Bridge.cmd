@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" call Setup-Cyber-Black-Box.cmd
".venv\Scripts\python.exe" scripts\manage.py bridge
if errorlevel 1 pause
