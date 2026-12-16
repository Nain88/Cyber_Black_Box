@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
 echo Run Setup-Cyber-Black-Box.cmd on the main computer first.
 pause
 exit /b 1
)
echo Keep the Windows dashboard running on 127.0.0.1:8765.
".venv\Scripts\python.exe" -m cbb.lan_receiver
if errorlevel 1 (
 pause
 exit /b 1
)
