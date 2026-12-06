import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List
import aiosqlite

from .services.detection_pipeline import DEFAULT_PYTHON_RULES

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent


def resolve_db_path(env_value: str | None = None) -> Path:
    raw = (os.environ.get("STRAFFIC_DB_PATH", "") if env_value is None else env_value).strip()
    if not raw:
        return (BACKEND_DIR / "straffic.db").resolve()
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    return (PROJECT_ROOT / candidate).resolve()


DB_PATH = resolve_db_path()


async def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.executescript(
            """
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS security_alerts (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                category TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER,
                protocol TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence REAL NOT NULL,
                reason TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                false_positive INTEGER NOT NULL DEFAULT 0,
                incident_id TEXT,
                correlated_count INTEGER NOT NULL DEFAULT 1,
                origin TEXT NOT NULL DEFAULT 'LIVE_BACKEND'
            );

            CREATE TABLE IF NOT EXISTS security_incidents (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                severity TEXT NOT NULL,
                max_risk_score INTEGER NOT NULL,
                status TEXT NOT NULL,
                alert_ids_json TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                origin TEXT NOT NULL DEFAULT 'LIVE_BACKEND'
            );

            CREATE TABLE IF NOT EXISTS firewall_blocks (
                id TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                backend TEXT NOT NULL,
                duration_minutes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER,
                verified_at INTEGER,
                alert_id TEXT,
                incident_id TEXT,
                created_by TEXT NOT NULL,
                command_preview TEXT NOT NULL,
                origin TEXT NOT NULL DEFAULT 'LIVE_BACKEND'
            );

            CREATE TABLE IF NOT EXISTS defensive_action_logs (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                action_type TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                reason TEXT NOT NULL,
                source TEXT NOT NULL,
                outcome TEXT NOT NULL,
                alert_id TEXT,
                firewall_rule_id TEXT
            );

            CREATE TABLE IF NOT EXISTS detection_rules (
                id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                threshold REAL NOT NULL,
                window_seconds INTEGER NOT NULL,
                base_weight REAL NOT NULL,
                auto_block_eligible INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_intel (
                ip TEXT PRIMARY KEY,
                reputation_score INTEGER NOT NULL,
                list_type TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                sightings INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """
        )

        # Seed default detection rules if empty (real rule configuration, not fake alerts)
        async with db.execute("SELECT COUNT(*) FROM detection_rules") as cursor:
            row = await cursor.fetchone()
            if row and int(row[0]) == 0:
                now_ms = int(time.time() * 1000)
                for rule in DEFAULT_PYTHON_RULES:
                    await db.execute(
                        """
                        INSERT INTO detection_rules
                        (id, category, name, description, enabled, threshold, window_seconds, base_weight, auto_block_eligible, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rule["id"],
                            rule["category"],
                            rule["name"],
                            rule["description"],
                            1 if rule["enabled"] else 0,
                            float(rule["threshold"]),
                            int(rule["windowSeconds"]),
                            float(rule["baseWeight"]),
                            0,
                            now_ms,
                        ),
                    )
        await db.commit()


async def get_db_counts() -> Dict[str, int]:
    async with aiosqlite.connect(DB_PATH) as db:
        counts: Dict[str, int] = {}
        for table in (
            "security_alerts",
            "security_incidents",
            "firewall_blocks",
            "defensive_action_logs",
            "detection_rules",
            "threat_intel",
        ):
            async with db.execute(f"SELECT COUNT(*) FROM {table}") as cursor:
                row = await cursor.fetchone()
                counts[table] = int(row[0]) if row else 0
        return counts


async def persist_alert(alert: Dict[str, Any]) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT OR REPLACE INTO security_alerts
            (id, timestamp, category, rule_id, src_ip, dst_ip, dst_port, protocol, severity, risk_score,
             confidence, reason, evidence_json, false_positive, incident_id, correlated_count, origin)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert["id"],
                alert["timestamp"],
                alert["category"],
                alert["ruleId"],
                alert["srcIp"],
                alert["dstIp"],
                alert.get("dstPort"),
                alert["protocol"],
                alert["severity"],
                alert["riskScore"],
                alert["confidence"],
                alert["reason"],
                json.dumps(alert["evidence"]),
                1 if alert.get("falsePositive") else 0,
                alert.get("incidentId"),
                alert.get("correlatedCount", 1),
                alert.get("origin", "LIVE_BACKEND"),
            ),
        )
        await db.commit()


async def persist_defensive_log(log: Dict[str, Any]) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT INTO defensive_action_logs
            (id, timestamp, action_type, target_ip, reason, source, outcome, alert_id, firewall_rule_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log["id"],
                log["timestamp"],
                log["actionType"],
                log["targetIp"],
                log["reason"],
                log["source"],
                log["outcome"],
                log.get("alertId"),
                log.get("firewallRuleId"),
            ),
        )
        await db.commit()


async def load_rules() -> List[Dict[str, Any]]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM detection_rules") as cursor:
            rows = await cursor.fetchall()
            return [
                {
                    "id": r["id"],
                    "category": r["category"],
                    "name": r["name"],
                    "description": r["description"],
                    "enabled": bool(r["enabled"]),
                    "threshold": float(r["threshold"]),
                    "windowSeconds": int(r["window_seconds"]),
                    "baseWeight": float(r["base_weight"]),
                    "autoBlockEligible": bool(r["auto_block_eligible"]),
                    "updatedAt": int(r["updated_at"]),
                }
                for r in rows
            ]


async def load_intel() -> List[Dict[str, Any]]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM threat_intel ORDER BY reputation_score DESC") as cursor:
            rows = await cursor.fetchall()
            return [
                {
                    "ip": r["ip"],
                    "reputationScore": int(r["reputation_score"]),
                    "listType": r["list_type"],
                    "category": r["category"],
                    "source": r["source"],
                    "reasons": json.loads(r["reasons_json"]),
                    "sightings": int(r["sightings"]),
                    "lastSeen": int(r["last_seen"]),
                    "createdAt": int(r["created_at"]),
                }
                for r in rows
            ]
