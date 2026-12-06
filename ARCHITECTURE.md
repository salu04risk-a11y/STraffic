# STRAFFIC — Proposed Architecture & Project Structure

## 1. System Overview

**STRAFFIC** is a modular Network Threat Detection, Intrusion Prevention, and Automated Defence Platform designed for Windows endpoints and enterprise SOC visibility.

```
+-----------------------------------------------------------------------------+
|                    REACT + CHART.JS SOC FRONTEND (:3000)                    |
|  Overview · Live Monitor · Threat Detection · IPS · Active Defence · Intel  |
|  Incident Management · Security Analytics · Detection Rules · Configuration |
+--------------------------------------+--------------------------------------+
                                       | REST (/api/v1/*) + WebSocket (/ws/telemetry)
                                       v
+-----------------------------------------------------------------------------+
|                   NODE BRIDGE / VITE RUNTIME (:3000)                        |
|  Serves React SPA + forwards loopback /api/v1/* requests to FastAPI (:8000) |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                PYTHON FASTAPI SECURITY ENGINE (:8000)                       |
|                                                                             |
|  [Module A] Scapy Capture & Metadata Extractor (Npcap on Windows)           |
|  [Module B] Rolling Window Traffic Analyzer & Statistical Baselines         |
|  [Module C] Custom Multi-Algorithm Detection Engine (10 Independent Rules)  |
|  [Module D] Threat Intelligence & IOC Correlation Store                     |
|  [Module E] 7-Factor Weighted Risk Scoring & Classification                 |
|  [Module F] SQLite Persistent Event, Incident & Audit Store (straffic.db)   |
|  [Module G] Safeguard Validator & IPS Decision Policy Engine                |
|  [Module H] Windows Defender Firewall Adapter (New-NetFirewallRule)         |
+-----------------------------------------------------------------------------+
```

## 2. Core Architectural Guarantees

1. **Zero Existing IDS/IPS Core Dependencies**: All 10 detection algorithms (port scan, SYN flood, statistical connection spike, brute force, ARP spoofing, DNS tunnelling/NXDOMAIN, ICMP anomaly, outbound beaconing, IOC correlation, suspicious port targeting) are custom-written.
2. **Strict Data-Origin Separation**: Every packet, alert, incident, and firewall block carries an explicit `origin` (`SIMULATED`, `PCAP_FILE`, or `LIVE_BACKEND`). Simulated lab scenarios and browser-parsed `.pcap` files are never disguised as live Windows Defender or Scapy output.
3. **No Pretended Defensive Actions**: In Phase 1, when the Python FastAPI backend or Windows elevated firewall enforcement is unavailable, rules are explicitly tagged `WIN_DEFENDER_SIM_POLICY` (policy preview) and API endpoints return explicit status/errors (`501`/`503`) rather than faking OS firewall success.
4. **Loopback & Infrastructure Safeguards**: Loopback (`127.0.0.0/8`), multicast/reserved, host IP, default gateway, protected infrastructure IPs, and allowlisted peers are strictly protected from automated or manual self-lockout.

## 3. Complete File Structure

```
straffic/
├── ARCHITECTURE.md
├── package.json
├── server.ts                          # Express + Vite runtime & loopback FastAPI proxy
├── start_windows.bat                  # One-click local Windows launcher (UI + FastAPI)
├── index.html                         # Plus Jakarta Sans, DM Sans, JetBrains Mono
├── src/
│   ├── App.tsx                        # Main SOC workspace shell & section router
│   ├── main.tsx
│   ├── index.css                      # Tailwind v4 + dark navy SOC theme tokens
│   ├── types/
│   │   └── straffic.ts                # Shared domain contracts (Packets, Alerts, Incidents, IPS)
│   ├── engine/                        # Modular TypeScript reference engine & PCAP parser
│   │   ├── packetEngine.ts            # Binary libpcap (.pcap) parser & scenario generator
│   │   ├── trafficAnalyzer.ts         # Rolling window metrics & z-score baseline
│   │   ├── detectionEngine.ts         # 10 custom threat detection algorithms
│   │   ├── riskScoring.ts             # 7-factor weighted threat risk scorer
│   │   ├── threatIntel.ts             # IOC lookup & JSON/CSV feed parser
│   │   ├── ipsDefenceEngine.ts        # Safeguards, Defender command preview & IPS policy
│   │   ├── validationSuite.ts         # Controlled Precision / Recall / F1 validation suite
│   │   └── engine.test.ts             # Node unit tests for all engine modules
│   ├── services/
│   │   └── apiClient.ts               # Typed FastAPI REST + WebSocket integration client
│   ├── state/
│   │   ├── strafficReducer.ts         # Pure state reducer for SOC workflows & mode guards
│   │   ├── strafficReducer.test.ts    # Unit tests for UI state transitions & safeguards
│   │   └── useStrafficStore.ts        # React store hook + live simulation ticker
│   └── components/
│       ├── charts/
│       │   └── ChartJsCanvas.tsx      # Reusable Chart.js 4 canvas wrapper
│       ├── common/
│       │   ├── EmptyState.tsx
│       │   ├── OriginTag.tsx          # Explicit SIMULATED / PCAP_FILE / LIVE_BACKEND badge
│       │   ├── SeverityTag.tsx
│       │   └── StatTile.tsx
│       ├── layout/
│       │   ├── Sidebar.tsx            # 10-section enterprise SOC navigation
│       │   └── TopBar.tsx             # 3-zone top bar with mode & data-origin indicators
│       └── views/
│           ├── OverviewView.tsx
│           ├── LiveMonitorView.tsx
│           ├── ThreatDetectionView.tsx
│           ├── IntrusionPreventionView.tsx
│           ├── ActiveDefenceView.tsx
│           ├── ThreatIntelView.tsx
│           ├── IncidentManagementView.tsx
│           ├── SecurityAnalyticsView.tsx
│           ├── DetectionRulesView.tsx
│           └── SystemConfigView.tsx
└── backend/                           # Exportable Python FastAPI + Scapy + SQLite scaffold
    ├── requirements.txt
    ├── start_windows.bat
    ├── README_WINDOWS.md
    └── app/
        ├── __init__.py
        ├── main.py                    # FastAPI REST endpoints & WebSocket telemetry channel
        ├── database.py                # SQLite schema & async persistence (straffic.db)
        ├── models.py                  # Pydantic v2 models matching TypeScript contracts
        └── services/
            ├── __init__.py
            ├── scapy_sensor.py        # Phase 2 Scapy + Npcap capture interface
            ├── detection_pipeline.py  # Phase 2 Python custom detection & scoring interface
            └── windows_firewall.py    # Phase 2 Windows Defender Firewall adapter
```
