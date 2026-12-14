@echo off
setlocal
cd /d "%~dp0" || exit /b 2
if not exist ".venv\Scripts\python.exe" (
    echo Missing local Python environment. Run Setup-Cyber-Black-Box.cmd first.
    pause
    exit /b 2
)
".venv\Scripts\python.exe" scripts\check_setup.py --save --html
set "result=%errorlevel%"
echo.
echo Open work\diagnostics to review the dated reports.
echo See docs\SETUP_CHECK.md for troubleshooting.
pause
exit /b %result%
