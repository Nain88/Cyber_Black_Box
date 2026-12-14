@echo off
setlocal
cd /d "%~dp0"
set "failed=0"
".venv\Scripts\python.exe" -m pytest -q || set "failed=1"
call pnpm.cmd --dir web test || set "failed=1"
call pnpm.cmd --dir web build || set "failed=1"
".venv\Scripts\python.exe" scripts\audit_smoke.py || set "failed=1"
".venv\Scripts\python.exe" scripts\evidence_soak.py --seconds 60 --readers 2 || set "failed=1"
echo Failure flag: %failed%
pause
exit /b %failed%
