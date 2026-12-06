import os
import aiosqlite
from pathlib import Path

DB_PATH = Path(os.environ.get("STRAFFIC_DB_PATH", "straffic.db"))


async def init_db() -> None:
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
        await db.commit()


async def get_db_counts() -> dict[str, int]:
    async with aiosqlite.connect(DB_PATH) as db:
        counts: dict[str, int] = {}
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
