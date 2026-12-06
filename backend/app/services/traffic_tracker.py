"""
Module B (Phase 2): Real-Time Traffic Statistics & 5-Tuple Connection Tracker.
Maintains sliding time-window metrics, source IP fan-out statistics, rolling
statistical baselines, and active connection state tracking.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Set


@dataclass
class TrackedConnection:
    key: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    state: str  # SYN_SENT | ESTABLISHED | FIN_WAIT | RESET | STATELESS
    packet_count: int
    byte_count: int
    first_seen: int
    last_seen: int
    direction: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "srcIp": self.src_ip,
            "dstIp": self.dst_ip,
            "srcPort": self.src_port,
            "dstPort": self.dst_port,
            "protocol": self.protocol,
            "state": self.state,
            "packetCount": self.packet_count,
            "byteCount": self.byte_count,
            "firstSeen": self.first_seen,
            "lastSeen": self.last_seen,
            "direction": self.direction,
        }


class TrafficTracker:
    """Tracks live packet rates, connection states, and statistical baselines."""

    def __init__(self, window_ms: int = 10_000, connection_ttl_ms: int = 120_000) -> None:
        self.window_ms = window_ms
        self.connection_ttl_ms = connection_ttl_ms
        self._recent_packets: Deque[Dict[str, Any]] = deque(maxlen=4000)
        self._connections: Dict[str, TrackedConnection] = {}
        self.total_packets_seen = 0

        self.baseline: Dict[str, Any] = {
            "sampleWindows": 0,
            "meanPacketsPerSec": 0.0,
            "stdPacketsPerSec": 2.5,
            "meanBytesPerSec": 0.0,
            "meanConnectionsPerMin": 0.0,
            "stdConnectionsPerMin": 4.0,
            "lastUpdated": int(time.time() * 1000),
        }

    def ingest_packet(self, pkt: Dict[str, Any]) -> None:
        self.total_packets_seen += 1
        self._recent_packets.append(pkt)
        self._update_connection(pkt)

    def _update_connection(self, pkt: Dict[str, Any]) -> None:
        src_ip = pkt["srcIp"]
        dst_ip = pkt["dstIp"]
        src_port = pkt.get("srcPort")
        dst_port = pkt.get("dstPort")
        proto = pkt["protocol"]
        ts = int(pkt["timestamp"])
        flags = set(pkt.get("tcpFlags") or [])

        key = f"{src_ip}:{src_port or 0}->{dst_ip}:{dst_port or 0}/{proto}"
        existing = self._connections.get(key)

        if proto == "TCP":
            if "RST" in flags:
                next_state = "RESET"
            elif "FIN" in flags:
                next_state = "FIN_WAIT"
            elif "SYN" in flags and "ACK" not in flags:
                next_state = existing.state if existing and existing.state == "ESTABLISHED" else "SYN_SENT"
            elif "ACK" in flags:
                next_state = "ESTABLISHED"
            else:
                next_state = existing.state if existing else "ESTABLISHED"
        else:
            next_state = "STATELESS"

        if existing is None:
            if len(self._connections) > 2000:
                self._prune_connections(ts)
            self._connections[key] = TrackedConnection(
                key=key,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
                state=next_state,
                packet_count=1,
                byte_count=int(pkt.get("bytes", 0)),
                first_seen=ts,
                last_seen=ts,
                direction=pkt.get("direction", "INBOUND"),
            )
        else:
            existing.packet_count += 1
            existing.byte_count += int(pkt.get("bytes", 0))
            existing.last_seen = ts
            existing.state = next_state

    def _prune_connections(self, now_ms: int) -> None:
        cutoff = now_ms - self.connection_ttl_ms
        expired = [k for k, conn in self._connections.items() if conn.last_seen < cutoff]
        for k in expired:
            del self._connections[k]

    def get_active_connections(self, now_ms: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
        now = now_ms or int(time.time() * 1000)
        self._prune_connections(now)
        ordered = sorted(
            self._connections.values(),
            key=lambda c: c.last_seen,
            reverse=True,
        )
        return [c.to_dict() for c in ordered[:limit]]

    def compute_window_metrics(self, now_ms: Optional[int] = None) -> Dict[str, Any]:
        now = now_ms or int(time.time() * 1000)
        window_start = now - self.window_ms
        window_pkts = [p for p in self._recent_packets if p["timestamp"] >= window_start]

        proto_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "DNS": 0, "AUTH": 0}
        inbound = 0
        outbound = 0
        total_bytes = 0
        conn_keys: Set[str] = set()
        src_stats: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {
                "packetCount": 0,
                "byteCount": 0,
                "ports": set(),
                "synCount": 0,
                "ackCount": 0,
            }
        )

        for pkt in window_pkts:
            proto = pkt["protocol"]
            proto_counts[proto] = proto_counts.get(proto, 0) + 1
            b = int(pkt.get("bytes", 0))
            total_bytes += b
            if pkt.get("direction") == "INBOUND":
                inbound += 1
            elif pkt.get("direction") == "OUTBOUND":
                outbound += 1

            conn_keys.add(f"{pkt['srcIp']}->{pkt['dstIp']}:{pkt.get('dstPort') or 0}:{proto}")
            s = src_stats[pkt["srcIp"]]
            s["packetCount"] += 1
            s["byteCount"] += b
            if pkt.get("dstPort") is not None:
                s["ports"].add(pkt["dstPort"])
            flags = pkt.get("tcpFlags") or []
            if "SYN" in flags and "ACK" not in flags:
                s["synCount"] += 1
            if "ACK" in flags:
                s["ackCount"] += 1

        duration_sec = max(self.window_ms / 1000.0, 1.0)
        top_sources = sorted(
            (
                {
                    "ip": ip,
                    "packetCount": st["packetCount"],
                    "byteCount": st["byteCount"],
                    "uniqueDstPorts": len(st["ports"]),
                    "synCount": st["synCount"],
                    "ackCount": st["ackCount"],
                }
                for ip, st in src_stats.items()
            ),
            key=lambda x: x["packetCount"],
            reverse=True,
        )[:10]

        self._prune_connections(now)

        return {
            "windowStart": window_start,
            "windowEnd": now,
            "packetsPerSec": round(len(window_pkts) / duration_sec, 2),
            "bytesPerSec": round(total_bytes / duration_sec, 2),
            "inboundPackets": inbound,
            "outboundPackets": outbound,
            "activeConnections": len(self._connections),
            "protocolCounts": proto_counts,
            "topSources": top_sources,
        }

    def update_baseline(self, metrics: Dict[str, Any]) -> Dict[str, Any]:
        n = int(self.baseline["sampleWindows"]) + 1
        alpha = min(0.25, 2.0 / (n + 1.0))

        mean_pps = self.baseline["meanPacketsPerSec"] * (1 - alpha) + metrics["packetsPerSec"] * alpha
        std_pps = max(
            1.5,
            self.baseline["stdPacketsPerSec"] * (1 - alpha) + abs(metrics["packetsPerSec"] - mean_pps) * alpha,
        )
        mean_bps = self.baseline["meanBytesPerSec"] * (1 - alpha) + metrics["bytesPerSec"] * alpha
        est_conn_min = metrics["activeConnections"] * 6.0
        mean_conn = self.baseline["meanConnectionsPerMin"] * (1 - alpha) + est_conn_min * alpha
        std_conn = max(
            3.0,
            self.baseline["stdConnectionsPerMin"] * (1 - alpha) + abs(est_conn_min - mean_conn) * alpha,
        )

        self.baseline = {
            "sampleWindows": n,
            "meanPacketsPerSec": round(mean_pps, 2),
            "stdPacketsPerSec": round(std_pps, 2),
            "meanBytesPerSec": round(mean_bps, 2),
            "meanConnectionsPerMin": round(mean_conn, 2),
            "stdConnectionsPerMin": round(std_conn, 2),
            "lastUpdated": int(time.time() * 1000),
        }
        return self.baseline
