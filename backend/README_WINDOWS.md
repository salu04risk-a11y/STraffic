# Running STRAFFIC Locally on Windows 10 / 11

## Prerequisites

1. **Node.js 20+** (for the React + Chart.js SOC dashboard and Express bridge)
2. **Python 3.11+** (for the FastAPI security engine & SQLite persistence)
3. **Npcap** (optional for Phase 1; required in Phase 2 for live Scapy packet capture on Windows)

## Quick Start

### Option A: One-Click Windows Launcher
Double-click `start_windows.bat` in the project root. It launches:
- **Python FastAPI Engine** on `http://127.0.0.1:8000` (Swagger docs at `http://127.0.0.1:8000/docs`)
- **React + Chart.js SOC Frontend** on `http://localhost:3000`

### Option B: Manual Terminals
1. Start the Python backend:
   ```cmd
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. Start the frontend:
   ```cmd
   npm install
   npm run dev
   ```
3. Open `http://localhost:3000` and check **System Configuration** to verify FastAPI connectivity.
