# Running & Testing STRAFFIC Locally on Windows 10 / 11

## Prerequisites

1. **Node.js 20+** (for the React + Chart.js SOC dashboard and Express bridge)
2. **Python 3.11+** (for the FastAPI security engine, Scapy sensor, & SQLite persistence)
3. **Npcap** (https://npcap.com — install with **"Install Npcap in WinPcap API-compatible Mode"** enabled; required for live Scapy packet capture on Windows)

## Quick Start

### Option A: One-Click Windows Launcher
Double-click `start_windows.bat` in the project root. It launches:
- **Python FastAPI Engine** on `http://127.0.0.1:8000` (Swagger docs at `http://127.0.0.1:8000/docs`, WebSocket at `ws://127.0.0.1:8000/ws/telemetry`)
- **React + Chart.js SOC Frontend** on `http://localhost:3000`

### Option B: Manual Terminals
1. Start the Python backend (run terminal as **Administrator** if capturing live packets with Npcap):
   ```cmd
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. Start the frontend in a second terminal:
   ```cmd
   npm install
   npm run dev
   ```
3. Open `http://localhost:3000`:
   - **DEMO MODE** (default): Evaluates simulated scenarios (`ORIGIN=SIMULATED`) and local `.pcap` uploads without touching your host network or firewall.
   - **REAL MODE**: Switch using the `REAL MODE` toggle in the top bar. Verify discovered network adapters in **System Configuration**, then click **Start Live Capture** in **Live Network Monitor** to stream real TCP/UDP/ICMP/ARP/DNS packet metadata and Python detections over WebSockets (`ORIGIN=LIVE_BACKEND`).

## Running Automated Tests on Windows

1. **Python Backend Tests** (TrafficTracker, stateful detection pipeline, Windows Defender safeguards, and Scapy packet inspection):
   ```cmd
   cd backend
   .venv\Scripts\activate
   python -m unittest discover -s tests -v
   ```
2. **Frontend Engine & Dual-Mode Reducer Tests**:
   ```cmd
   npx --yes tsx --test src/engine/engine.test.ts
   npx --yes tsx --test src/state/strafficReducer.test.ts
   ```
3. **TypeScript & Build Check**:
   ```cmd
   npm run lint
   npm run build
   ```
