@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" py -3.12 -m venv .venv
".venv\Scripts\python.exe" -m pip install -r requirements.lock || exit /b 1
call pnpm.cmd --dir web install --frozen-lockfile || exit /b 1
call pnpm.cmd --dir web build || exit /b 1
".venv\Scripts\python.exe" -m pip check
