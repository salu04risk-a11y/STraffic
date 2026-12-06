@echo off
title STRAFFIC Python FastAPI Engine
cd /d "%~dp0"

set "INSTALL_DEPS=0"
if /I "%~1"=="--install" set "INSTALL_DEPS=1"

if not exist ".venv\Scripts\python.exe" (
  echo Creating Python virtual environment...
  python -m venv .venv
  if errorlevel 1 (
    echo Failed to create Python virtual environment. Ensure Python 3.11 is installed and on PATH.
    exit /b 1
  )
  set "INSTALL_DEPS=1"
)

call .venv\Scripts\activate.bat

if "%INSTALL_DEPS%"=="0" (
  python -c "import fastapi, uvicorn, pydantic, scapy, aiosqlite" >nul 2>&1
  if errorlevel 1 set "INSTALL_DEPS=1"
)

if "%INSTALL_DEPS%"=="1" (
  echo Installing Python dependencies from requirements.txt...
  python -m pip install --upgrade pip
  pip install -r requirements.txt
  if errorlevel 1 (
    echo Failed to install Python dependencies.
    exit /b 1
  )
)

echo Starting STRAFFIC FastAPI backend on http://127.0.0.1:8000 ...
uvicorn app.main:app --host 127.0.0.1 --port 8000
