@echo off
REM EZSecure Wi-Fi scanner launcher (Windows). Double-click this file to start.
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3 is needed. Install it from https://www.python.org/downloads/ & pause & exit /b 1)
if not exist .venv (
  echo First-time setup, this takes about a minute...
  python -m venv .venv
)
call .venv\Scripts\activate
pip install -q -r requirements-scanner.txt
python local_scanner.py
pause
