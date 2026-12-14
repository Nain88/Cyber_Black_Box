@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" call Setup-Cyber-Black-Box.cmd
".venv\Scripts\python.exe" scripts\manage.py restart
if errorlevel 1 pause
