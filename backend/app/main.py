import asyncio
import json
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from typing import Any, Deque, Dict, List, Set

import aiosqlite
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .database import (
    DB_PATH,
    get_db_counts,
    init_db,
    load_intel,
    load_rules,
    persist_alert,
    persist_defensive_log,
)
from .models import (
    BlockRequest,
    CaptureStartRequest,
    FalsePositiveRequest,
    HealthResponse,
    IncidentCreateRequest,
    IncidentStatusUpdate,
    IntelRecordInput,
    ModeUpdateRequest,
    RuleUpdateRequest,
)
from .services.detection_pipeline import PythonDetectionEngine, get_pipeline_capabilities
from .services.scapy_sensor import SCAPY_INSTALLED, ScapyCaptureSensor, list_capture_interfaces
from .services.traffic_tracker import TrafficTracker
from .services.windows_firewall import apply_defender_block


class TelemetryHub:
    """Manages active WebSocket clients and broadcasts live sensor/detection frames."""

    def __init__(self) -> None:
        self._clients: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def broadcast(self, frame: Dict[str, Any]) -> None:
        if not self._clients:
            return
        stale: List[WebSocket] = []
        for ws in list(self._clients):
            try:
                await ws.send_json(frame)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._clients.discard(ws)


sensor = ScapyCaptureSensor()
tracker = TrafficTracker()
detector = PythonDetectionEngine()
telemetry_hub = TelemetryHub()
packet_buffer: Deque[Dict[str, Any]] = deque(maxlen=400)
_pending_ws_packets: List[Dict[str, Any]] = []
_pipeline_task: asyncio.Task[None] | None = None
_event_loop: asyncio.AbstractEventLoop | None = None


def _on_scapy_packet(meta: Dict[str, Any]) -> None:
    """Callback scheduled onto asyncio event loop for every Scapy packet."""
    packet_buffer.appendleft(meta)
    tracker.ingest_packet(meta)
    _pending_ws_packets.append(meta)

    metrics = tracker.compute_window_metrics()
    alerts = detector.process_packet(meta, window_metrics=metrics, baseline=tracker.baseline)
    if alerts and _event_loop is not None:
        for alert in alerts:
            _event_loop.create_task(_handle_new_alert(alert))


async def _handle_new_alert(alert: Dict[str, Any]) -> None:
    await persist_alert(alert)
    await telemetry_hub.broadcast(
        {
            "type": "SECURITY_ALERT",
            "origin": "LIVE_BACKEND",
            "alerts": [alert],
        }
    )


async def _telemetry_flush_loop() -> None:
    """Periodically flushes captured packet batches & window stats over WebSocket."""
    while True:
        await asyncio.sleep(1.0)
        if _pending_ws_packets:
            batch = list(_pending_ws_packets)
            _pending_ws_packets.clear()
            await telemetry_hub.broadcast(
                {
                    "type": "PACKET_BATCH",
                    "origin": "LIVE_BACKEND",
                    "packets": batch[-60:],
                }
            )

        if sensor.running:
            metrics = tracker.compute_window_metrics()
            baseline = tracker.update_baseline(metrics)
            connections = tracker.get_active_connections(limit=60)
            await telemetry_hub.broadcast(
                {
                    "type": "TRAFFIC_STATS",
                    "origin": "LIVE_BACKEND",
                    "metrics": metrics,
                    "baseline": baseline,
                    "connections": connections,
                }
            )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _pipeline_task, _event_loop
    await init_db()
    detector.set_rules(await load_rules())
    detector.set_intel(await load_intel())
    _event_loop = asyncio.get_running_loop()
    _pipeline_task = asyncio.create_task(_telemetry_flush_loop())
    yield
    sensor.stop()
    if _pipeline_task:
        _pipeline_task.cancel()


app = FastAPI(
    title="STRAFFIC Cybersecurity Engine API",
    description="Custom Network Threat Detection, Intrusion Prevention & Automated Defence Platform",
    version="0.2.0-phase2",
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
        scapy_capture_implemented=True,
        capture_running=sensor.running,
        active_interface=sensor.active_interface,
        windows_firewall_implemented=False,
        auto_block_enabled=False,
        sqlite_ready=True,
        sqlite_counts=counts,
    )


@app.get("/api/v1/interfaces")
async def get_interfaces():
    return {
        "scapy_available": SCAPY_INSTALLED,
        "interfaces": list_capture_interfaces(),
        "capture_running": sensor.running,
        "active_interface": sensor.active_interface,
    }


@app.post("/api/v1/capture/start")
async def start_capture(payload: CaptureStartRequest):
    loop = asyncio.get_running_loop()
    try:
        sensor.start(payload.interface_name, loop, _on_scapy_packet)
    except RuntimeError as exc:
        await persist_defensive_log(
            {
                "id": f"act-cap-{int(time.time() * 1000)}",
                "timestamp": int(time.time() * 1000),
                "actionType": "CAPTURE_CONTROL",
                "targetIp": "127.0.0.1",
                "reason": f"Capture start failed on {payload.interface_name}: {exc}",
                "source": "Scapy Sensor",
                "outcome": "FAILED",
            }
        )
        raise HTTPException(status_code=503, detail=str(exc))

    await persist_defensive_log(
        {
            "id": f"act-cap-{int(time.time() * 1000)}",
            "timestamp": int(time.time() * 1000),
            "actionType": "CAPTURE_CONTROL",
            "targetIp": "127.0.0.1",
            "reason": f"Started Scapy packet metadata capture on {payload.interface_name}.",
            "source": "Scapy Sensor",
            "outcome": "SUCCESS",
        }
    )
    await telemetry_hub.broadcast(
        {
            "type": "CAPTURE_STATUS",
            "origin": "LIVE_BACKEND",
            "captureRunning": True,
            "interfaceName": payload.interface_name,
        }
    )
    return {"capture_running": True, "interface_name": payload.interface_name}


@app.post("/api/v1/capture/stop")
async def stop_capture():
    prev_iface = sensor.active_interface
    sensor.stop()
    await telemetry_hub.broadcast(
        {
            "type": "CAPTURE_STATUS",
            "origin": "LIVE_BACKEND",
            "captureRunning": False,
            "interfaceName": prev_iface,
        }
    )
    return {"capture_running": False, "interface_name": prev_iface}


@app.get("/api/v1/packets")
async def get_packets(limit: int = 150):
    return {
        "origin": "LIVE_BACKEND",
        "capture_running": sensor.running,
        "packets": list(packet_buffer)[:limit],
    }


@app.get("/api/v1/connections")
async def get_connections(limit: int = 100):
    return {
        "origin": "LIVE_BACKEND",
        "connections": tracker.get_active_connections(limit=limit),
    }


@app.get("/api/v1/stats")
async def get_stats():
    return {
        "origin": "LIVE_BACKEND",
        "metrics": tracker.compute_window_metrics(),
        "baseline": tracker.baseline,
        "totalPacketsSeen": tracker.total_packets_seen,
    }


@app.get("/api/v1/pipeline/capabilities")
async def pipeline_capabilities():
    return get_pipeline_capabilities()


@app.get("/api/v1/alerts")
async def list_alerts(limit: int = 150):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM security_alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        ) as cursor:
            rows = await cursor.fetchall()
            alerts = []
            for r in rows:
                alerts.append(
                    {
                        "id": r["id"],
                        "timestamp": r["timestamp"],
                        "category": r["category"],
                        "ruleId": r["rule_id"],
                        "srcIp": r["src_ip"],
                        "dstIp": r["dst_ip"],
                        "dstPort": r["dst_port"],
                        "protocol": r["protocol"],
                        "severity": r["severity"],
                        "riskScore": r["risk_score"],
                        "confidence": r["confidence"],
                        "reason": r["reason"],
                        "evidence": json.loads(r["evidence_json"]),
                        "falsePositive": bool(r["false_positive"]),
                        "incidentId": r["incident_id"],
                        "correlatedCount": r["correlated_count"],
                        "origin": r["origin"],
                    }
                )
            return {"origin": "LIVE_BACKEND", "alerts": alerts}


@app.post("/api/v1/alerts/{alert_id}/false-positive")
async def mark_alert_false_positive(alert_id: str, payload: FalsePositiveRequest):
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute(
            "UPDATE security_alerts SET false_positive = ? WHERE id = ?",
            (1 if payload.false_positive else 0, alert_id),
        )
        await db.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found.")
    return {"id": alert_id, "falsePositive": payload.false_positive}


@app.get("/api/v1/incidents")
async def list_incidents():
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM security_incidents ORDER BY updated_at DESC"
        ) as cursor:
            rows = await cursor.fetchall()
            incidents = [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "category": r["category"],
                    "srcIp": r["src_ip"],
                    "targetIp": r["target_ip"],
                    "severity": r["severity"],
                    "maxRiskScore": r["max_risk_score"],
                    "status": r["status"],
                    "alertIds": json.loads(r["alert_ids_json"]),
                    "summary": r["summary"],
                    "createdAt": r["created_at"],
                    "updatedAt": r["updated_at"],
                    "origin": r["origin"],
                }
                for r in rows
            ]
            return {"origin": "LIVE_BACKEND", "incidents": incidents}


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


@app.get("/api/v1/rules")
async def get_rules():
    return {"origin": "LIVE_BACKEND", "rules": await load_rules()}


@app.patch("/api/v1/rules/{rule_id}")
async def update_rule(rule_id: str, payload: RuleUpdateRequest):
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM detection_rules WHERE id = ?", (rule_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Rule not found.")

        enabled = payload.enabled if payload.enabled is not None else bool(row["enabled"])
        threshold = payload.threshold if payload.threshold is not None else float(row["threshold"])
        window_sec = payload.windowSeconds if payload.windowSeconds is not None else int(row["window_seconds"])

        await db.execute(
            "UPDATE detection_rules SET enabled = ?, threshold = ?, window_seconds = ?, updated_at = ? WHERE id = ?",
            (1 if enabled else 0, threshold, window_sec, now_ms, rule_id),
        )
        await db.commit()

    detector.set_rules(await load_rules())
    return {"id": rule_id, "enabled": enabled, "threshold": threshold, "windowSeconds": window_sec}


@app.get("/api/v1/intel")
async def get_intel():
    return {"origin": "LIVE_BACKEND", "records": await load_intel()}


@app.post("/api/v1/intel")
async def add_intel(records: List[IntelRecordInput]):
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(DB_PATH) as db:
        for rec in records:
            await db.execute(
                """
                INSERT OR REPLACE INTO threat_intel
                (ip, reputation_score, list_type, category, source, reasons_json, sightings, last_seen, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    rec.ip.strip(),
                    rec.reputationScore,
                    rec.listType,
                    rec.category,
                    rec.source,
                    json.dumps(rec.reasons),
                    now_ms,
                    now_ms,
                ),
            )
        await db.commit()
    loaded = await load_intel()
    detector.set_intel(loaded)
    return {"imported": len(records), "total": len(loaded)}


@app.get("/api/v1/firewall/blocks")
async def list_firewall_blocks():
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM firewall_blocks ORDER BY created_at DESC"
        ) as cursor:
            rows = await cursor.fetchall()
            blocks = [
                {
                    "id": r["id"],
                    "ip": r["ip"],
                    "reason": r["reason"],
                    "status": r["status"],
                    "backend": r["backend"],
                    "durationMinutes": r["duration_minutes"],
                    "createdAt": r["created_at"],
                    "expiresAt": r["expires_at"],
                    "verifiedAt": r["verified_at"],
                    "alertId": r["alert_id"],
                    "incidentId": r["incident_id"],
                    "createdBy": r["created_by"],
                    "commandPreview": r["command_preview"],
                    "origin": r["origin"],
                }
                for r in rows
            ]
            return {"origin": "LIVE_BACKEND", "blocks": blocks}


@app.get("/api/v1/firewall/logs")
async def list_firewall_logs(limit: int = 100):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM defensive_action_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
        ) as cursor:
            rows = await cursor.fetchall()
            logs = [
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "actionType": r["action_type"],
                    "targetIp": r["target_ip"],
                    "reason": r["reason"],
                    "source": r["source"],
                    "outcome": r["outcome"],
                    "alertId": r["alert_id"],
                    "firewallRuleId": r["firewall_rule_id"],
                }
                for r in rows
            ]
            return {"origin": "LIVE_BACKEND", "logs": logs}


@app.post("/api/v1/firewall/blocks")
async def request_firewall_block(payload: BlockRequest):
    rule_id = f"blk-{int(time.time() * 1000)}-{uuid.uuid4().hex[:4]}"
    now_ms = int(time.time() * 1000)

    try:
        result = apply_defender_block(payload.ip, rule_id, dry_run=payload.dry_run)
    except ValueError as exc:
        await persist_defensive_log(
            {
                "id": f"act-safe-{now_ms}",
                "timestamp": now_ms,
                "actionType": "SAFEGUARD_PREVENTED",
                "targetIp": payload.ip,
                "reason": str(exc),
                "source": "FastAPI Firewall Safeguard",
                "outcome": "BLOCKED_BY_SAFEGUARD",
            }
        )
        raise HTTPException(status_code=400, detail=str(exc))
    except NotImplementedError as exc:
        await persist_defensive_log(
            {
                "id": f"act-unver-{now_ms}",
                "timestamp": now_ms,
                "actionType": "MANUAL_BLOCK",
                "targetIp": payload.ip,
                "reason": f"Host enforcement not executed: {exc}",
                "source": "FastAPI Firewall Adapter",
                "outcome": "UNVERIFIED",
            }
        )
        raise HTTPException(status_code=501, detail=str(exc))

    # Dry-run never claims the block is active or verified in Windows Defender
    expires_ms = now_ms + max(1, payload.duration_minutes) * 60_000
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT INTO firewall_blocks
            (id, ip, reason, status, backend, duration_minutes, created_at, expires_at, verified_at, alert_id, incident_id, created_by, command_preview, origin)
            VALUES (?, ?, ?, 'UNVERIFIED', 'WIN_DEFENDER_DRY_RUN', ?, ?, ?, NULL, NULL, NULL, 'FastAPI Dry-Run Validator', ?, 'LIVE_BACKEND')
            """,
            (
                rule_id,
                payload.ip.strip(),
                payload.reason,
                payload.duration_minutes,
                now_ms,
                expires_ms,
                result.command_preview,
            ),
        )
        await db.commit()

    await persist_defensive_log(
        {
            "id": f"act-dry-{now_ms}",
            "timestamp": now_ms,
            "actionType": "MANUAL_BLOCK",
            "targetIp": payload.ip,
            "reason": f"Dry-run command validated (not enforced on host): {payload.reason}",
            "source": "FastAPI Firewall Adapter",
            "outcome": "UNVERIFIED",
            "firewallRuleId": rule_id,
        }
    )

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
    await telemetry_hub.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "ENGINE_STATUS",
                "origin": "LIVE_BACKEND",
                "captureRunning": sensor.running,
                "activeInterface": sensor.active_interface,
                "scapyAvailable": SCAPY_INSTALLED,
                "message": "FastAPI WebSocket telemetry channel connected.",
            }
        )
        while True:
            await websocket.receive_text()
    except (WebSocketDisconnect, ConnectionResetError, BrokenPipeError, RuntimeError):
        pass
    except Exception:
        pass
    finally:
        telemetry_hub.disconnect(websocket)
