import json
import time
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import aiosqlite

from .database import DB_PATH, get_db_counts, init_db
from .models import BlockRequest, HealthResponse, IncidentCreateRequest, IncidentStatusUpdate, ModeUpdateRequest
from .services.detection_pipeline import get_pipeline_capabilities
from .services.scapy_sensor import SCAPY_INSTALLED, list_capture_interfaces, start_live_capture
from .services.windows_firewall import apply_defender_block


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="STRAFFIC Cybersecurity Engine API",
    description="Custom Network Threat Detection, Intrusion Prevention & Automated Defence Platform",
    version="0.1.0-phase1",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/v1/health", response_model=HealthResponse)
async def health():
    counts = await get_db_counts()
    return HealthResponse(
        scapy_available=SCAPY_INSTALLED,
        scapy_capture_implemented=False,
        windows_firewall_implemented=False,
        sqlite_ready=True,
        sqlite_counts=counts,
    )


@app.get("/api/v1/interfaces")
async def get_interfaces():
    return {
        "scapy_available": SCAPY_INSTALLED,
        "interfaces": list_capture_interfaces(),
        "live_capture_enabled": False,
    }


@app.post("/api/v1/capture/start")
async def start_capture(interface_name: str = "Ethernet"):
    try:
        start_live_capture(interface_name)
    except NotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc))


@app.get("/api/v1/pipeline/capabilities")
async def pipeline_capabilities():
    return get_pipeline_capabilities()


@app.get("/api/v1/alerts")
async def list_alerts(limit: int = 100):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM security_alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        ) as cursor:
            rows = await cursor.fetchall()
            return {"origin": "LIVE_BACKEND", "alerts": [dict(r) for r in rows]}


@app.get("/api/v1/incidents")
async def list_incidents():
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM security_incidents ORDER BY updated_at DESC"
        ) as cursor:
            rows = await cursor.fetchall()
            return {"origin": "LIVE_BACKEND", "incidents": [dict(r) for r in rows]}


@app.post("/api/v1/incidents")
async def create_incident(payload: IncidentCreateRequest):
    now_ms = int(time.time() * 1000)
    inc_id = f"inc-{now_ms}-{uuid.uuid4().hex[:6]}"
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT INTO security_incidents
            (id, title, category, src_ip, target_ip, severity, max_risk_score, status, alert_ids_json, summary, created_at, updated_at, origin)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, 'LIVE_BACKEND')
            """,
            (
                inc_id,
                payload.title,
                payload.category,
                payload.src_ip,
                payload.target_ip,
                payload.severity,
                payload.max_risk_score,
                json.dumps(payload.alert_ids),
                payload.summary,
                now_ms,
                now_ms,
            ),
        )
        await db.commit()
    return {"id": inc_id, "status": "OPEN", "persisted": True}


@app.patch("/api/v1/incidents/{incident_id}")
async def update_incident_status(incident_id: str, payload: IncidentStatusUpdate):
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute(
            "UPDATE security_incidents SET status = ?, updated_at = ? WHERE id = ?",
            (payload.status, now_ms, incident_id),
        )
        await db.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Incident not found.")
    return {"id": incident_id, "status": payload.status}


@app.get("/api/v1/firewall/blocks")
async def list_firewall_blocks():
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM firewall_blocks ORDER BY created_at DESC"
        ) as cursor:
            rows = await cursor.fetchall()
            return {"origin": "LIVE_BACKEND", "blocks": [dict(r) for r in rows]}


@app.post("/api/v1/firewall/blocks")
async def request_firewall_block(payload: BlockRequest):
    rule_id = f"blk-{int(time.time() * 1000)}-{uuid.uuid4().hex[:4]}"
    try:
        result = apply_defender_block(payload.ip, rule_id, dry_run=payload.dry_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except NotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc))

    return {
        "rule_id": rule_id,
        "executed": result.executed,
        "verified": result.verified,
        "command_preview": result.command_preview,
        "detail": result.detail,
    }


@app.post("/api/v1/config/mode")
async def update_mode(payload: ModeUpdateRequest):
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT INTO system_config (key, value_json, updated_at)
            VALUES ('operational_mode', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (json.dumps({"mode": payload.mode}), now_ms),
        )
        await db.commit()
    return {"mode": payload.mode, "persisted": True}


@app.websocket("/ws/telemetry")
async def telemetry_socket(websocket: WebSocket):
    await websocket.accept()
    try:
        await websocket.send_json(
            {
                "type": "ENGINE_STATUS",
                "origin": "LIVE_BACKEND",
                "scapy_capture_implemented": False,
                "message": "FastAPI WebSocket telemetry channel connected (Phase 1 scaffold).",
            }
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        return
