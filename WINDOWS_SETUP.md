# STRAFFIC — Windows 10 / 11 Local Deployment & Setup Guide

> **Scope & Status Notice:** STRAFFIC has been developed and audited inside the AI Studio Linux development environment. **Windows-specific execution (Npcap driver capture, Windows adapter discovery via `get_windows_if_list()`, and Windows Defender Firewall PowerShell enforcement) has not yet been tested on a physical Windows host.** Automated Windows Defender Firewall blocking remains intentionally disabled (`dry_run=True` preview only).

---

## 1. Prerequisites (Windows 10 / 11 x64)

1. **Node.js 20.x LTS or 22.x LTS** (includes `npm`)
   - Verify: `node -v` and `npm -v`
2. **Python 3.11 (64-bit)** (with `pip` and `venv` included; check **"Add python.exe to PATH"** during installation)
   - Verify: `py -3.11 --version` or `python --version`
3. **Npcap** (required only for **REAL MODE** live Scapy packet capture; **not** required for **DEMO MODE** or `.pcap` file uploads)
   - Download from [https://npcap.com](https://npcap.com)
   - During installation, **enable**:
     - `Install Npcap in WinPcap API-compatible Mode`
     - Optional for loopback testing: `Support loopback traffic`

---

## 2. Installation Commands

Open **Command Prompt (`cmd.exe`)** or **PowerShell** inside the exported STRAFFIC project root folder:

### A. Install Python Backend Dependencies
```cmd
cd backend
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cd ..
```

`backend/requirements.txt` installs:
- `fastapi>=0.115.0`
- `uvicorn[standard]>=0.32.0` (includes `websockets` / `wsproto` for `/ws/telemetry`)
- `pydantic>=2.9.0`
- `scapy>=2.6.0`
- `aiosqlite>=0.20.0`

### B. Install Frontend Node.js Dependencies
```cmd
npm install
```

---

## 3. Environment Setup

Create a `.env` file in the project root by copying `.env.example`:

```cmd
copy .env.example .env
```

Recommended local `.env` values for Windows:

```dotenv
# Optional / unused by STRAFFIC core engine
GEMINI_API_KEY=""

# Express + Vite frontend URL
PORT=3000
APP_URL="http://localhost:3000"

# Local Python FastAPI engine URL (loopback only)
STRAFFIC_API_URL="http://127.0.0.1:8000"

# Optional absolute or relative SQLite file path for the Python backend
STRAFFIC_DB_PATH="backend/straffic.db"
```

> **Note:** On the first run of `uvicorn app.main:app`, FastAPI automatically initializes the SQLite database (`straffic.db` in the working directory unless `STRAFFIC_DB_PATH` is set) with WAL mode and seeds the 9 default detection rules (zero fake alerts).

---

## 4. Startup Instructions

The frontend and backend are independent processes and can be started in any order.

### Option A: Two Manual Terminals (Recommended for Live Capture)

**Terminal 1 — Python FastAPI + Scapy Engine**  
*(Open Command Prompt or PowerShell **As Administrator** if you plan to run live Scapy packet capture via Npcap)*:
```cmd
cd backend
.venv\Scripts\activate
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
*(Avoid `--reload` during live Scapy capture on Windows so child reload workers do not hold duplicate Npcap adapter handles.)*

**Terminal 2 — React + Chart.js SOC Frontend & Express Bridge**:
```cmd
npm run dev
```
*(Use `npm run dev`, which executes `tsx server.ts`. Do not use `npm start` unless `server.ts` has been updated to invoke `tsx` or precompiled JavaScript.)*

### Option B: One-Click Batch Launcher
Double-click `start_windows.bat` in the project root (or right-click -> **Run as administrator** for live packet capture). It starts both `backend/start_windows.bat` (`127.0.0.1:8000`) and `npm run dev` (`localhost:3000`).

---

## 5. Verification Steps (Once Running on Windows)

### Step 1: Run Automated Test Suites
```cmd
:: Python backend unit tests (includes Scapy inspect_packet test once scapy is installed)
cd backend
.venv\Scripts\activate
python -m unittest discover -s tests -v
cd ..

:: Frontend detection engine & dual-mode reducer tests
npx tsx --test src/engine/engine.test.ts
npx tsx --test src/state/strafficReducer.test.ts

:: TypeScript check & Vite production bundle
npm run lint
npm run build
```

### Step 2: Verify FastAPI & Swagger API
1. Open `http://127.0.0.1:8000/api/v1/health` — confirm `"sqlite_ready": true`, `"scapy_available": true`, and `"auto_block_enabled": false`.
2. Open `http://127.0.0.1:8000/api/v1/interfaces` — confirm your Windows network adapters (`Ethernet`, `Wi-Fi`, etc.) appear.
3. Interactive API docs are available at `http://127.0.0.1:8000/docs`.

### Step 3: Verify Dashboard & Dual-Mode Isolation
1. Open `http://localhost:3000`.
2. **DEMO MODE** (default): Confirm simulated alerts are tagged `SIMULATED`, `Run Threat Test` injects a scenario, and `Active Defence` creates `SIMULATED_POLICY` (`SIMULATED_ONLY`) previews without touching Windows Defender Firewall.
3. **System Configuration**: Verify `FASTAPI CONNECTED` and inspect the **Discovered Host Network Adapters** table; select your active Windows adapter.
4. **REAL MODE**: Click `REAL MODE` in the top bar:
   - Confirm simulated alerts clear (`0` simulated items).
   - Confirm TopBar displays `Source: FastAPI + WS Live` and Sidebar displays `REAL · WS LIVE`.
   - Click **Start Live Capture**, open **Live Network Monitor**, and verify real packets (`LIVE BACKEND`) and **5-Tuple Connection Tracking** rows stream in.
5. **Disconnection Test**: Stop the Python backend (`Ctrl+C` in Terminal 1) and confirm the UI automatically transitions to `Source: Backend Offline` / `REAL · OFFLINE`.

---

## 6. Troubleshooting

| Symptom | Likely Cause | Resolution |
|---|---|---|
| `scapy_available: false` or `No module named ...` | Virtual environment not activated or dependencies not installed | Run `.venv\Scripts\activate` inside `backend\` and `pip install -r requirements.txt` |
| `503` on `/api/v1/capture/start` or `Failed to open Scapy capture` | Npcap missing, WinPcap compatibility disabled, or terminal not elevated | Install Npcap with **WinPcap API-compatible Mode** and run backend terminal **As Administrator** |
| `npm start` fails with `Unknown file extension ".ts"` | `package.json` `"start"` invokes `node server.ts` directly | Use `npm run dev` (`tsx server.ts`) until `package.json` `"start"` is updated |
| `FASTAPI CONNECTED` fails on port `8000` | Another local service uses port `8000` | Launch uvicorn on `--port 8001` and update **Loopback FastAPI Base URL** in **System Configuration** to `http://127.0.0.1:8001` |
| Windows Defender Firewall popup on `npm run dev` | `server.ts` binds `0.0.0.0:3000` | Allow Node.js on Private networks, or change `server.ts` listen host to `127.0.0.1` for local-only access |
| Empty adapter IPv4 or virtual adapter capture produces 0 packets | Selected virtual/disconnected adapter (`WAN Miniport`, Bluetooth, etc.) | Select your active `Ethernet` or `Wi-Fi` interface with a valid IPv4 in **System Configuration** |
| SQLite `straffic.db` created in wrong folder | `uvicorn` launched from root vs `backend\` with relative `"straffic.db"` | Launch from `backend\` or set an explicit `STRAFFIC_DB_PATH` environment variable |
