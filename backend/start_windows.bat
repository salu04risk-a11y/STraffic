@echo off
title STRAFFIC Python FastAPI Engine
cd /d "%~dp0"

if not exist ".venv" (
  echo Creating Python virtual environment...
  python -m venv .venv
)

call .venv\Scripts\activate.bat
pip install -r requirements.txt

echo Starting STRAFFIC FastAPI backend on http://127.0.0.1:8000 ...
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
