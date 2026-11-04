@echo off
cd /d "%~dp0"
if not exist .venv (py -m venv .venv)
call .venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m app.security check-admin
if errorlevel 1 (
  echo First run: python -m app.security setup-admin
  pause
  exit /b 1
)
set BUGHUNT_AUTH_REQUIRED=1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
