@echo off
title STRAFFIC Platform Launcher
cd /d "%~dp0"

start "STRAFFIC FastAPI Engine (:8000)" cmd /k "cd backend && call start_windows.bat"

if not exist "node_modules" (
  echo Installing Node.js dependencies...
  call npm install
)

echo Starting STRAFFIC SOC Frontend on http://localhost:3000 ...
start "STRAFFIC SOC Frontend (:3000)" cmd /k "npm run dev"
