"""
Modules C, D & E (Phase 3): Authoritative Custom Python Detection & Scoring Pipeline.

Architecture Note:
Unlike the frontend's stateless TypeScript batch demonstration engine, the Python
detection engine maintains stateful per-source sliding deques, ARP binding maps,
connection-table correlation, and alert cooldown windows so live Scapy packets
are inspected continuously in real time without third-party IDS/IPS dependencies.

Automatic firewall blocking remains DISABLED in this phase.
"""

from __future__ import annotations

import math
import time
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple


DEFAULT_PYTHON_RULES: List[Dict[str, Any]] = [
    {
        "id": "rule-port-scan",
        "category": "PORT_SCAN",
        "name": "Multi-Port Reconnaissance Scan",
        "description": "Stateful detector tracking distinct destination ports probed per source IP within sliding window.",
        "enabled": True,
        "threshold": 10,
        "windowSeconds": 30,
        "baseWeight": 0.85,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-syn-flood",
        "category": "SYN_FLOOD",
        "name": "TCP SYN Flood Indicator",
        "description": "Detects sustained half-open TCP SYN bursts with low ACK completion ratio.",
        "enabled": True,
        "threshold": 25,
        "windowSeconds": 15,
        "baseWeight": 0.92,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-connection-spike",
        "category": "CONNECTION_SPIKE",
        "name": "Statistical Traffic Rate Anomaly",
        "description": "Compares real-time PPS against rolling baseline using z-score threshold.",
        "enabled": True,
        "threshold": 3.0,
        "windowSeconds": 30,
        "baseWeight": 0.78,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-arp-spoof",
        "category": "ARP_SPOOFING",
        "name": "ARP Binding Conflict / Spoofing",
        "description": "Maintains live IPv4-to-MAC binding cache and alerts on conflicting MAC advertisements.",
        "enabled": True,
        "threshold": 2,
        "windowSeconds": 60,
        "baseWeight": 0.90,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-dns-anomaly",
        "category": "DNS_ANOMALY",
        "name": "DNS Tunnelling & NXDOMAIN Surge",
        "description": "Computes subdomain Shannon entropy and tracks NXDOMAIN failure bursts.",
        "enabled": True,
        "threshold": 4,
        "windowSeconds": 30,
        "baseWeight": 0.82,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-icmp-anomaly",
        "category": "ICMP_ANOMALY",
        "name": "Suspicious ICMP Echo / Oversized Payload",
        "description": "Flags ICMP packet floods and oversized ICMP frames (>= 1000 bytes).",
        "enabled": True,
        "threshold": 15,
        "windowSeconds": 20,
        "baseWeight": 0.76,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-outbound-anomaly",
        "category": "OUTBOUND_ANOMALY",
        "name": "Unusual Outbound Beaconing / Egress",
        "description": "Tracks repetitive outbound flows to non-standard external ports.",
        "enabled": True,
        "threshold": 8,
        "windowSeconds": 60,
        "baseWeight": 0.80,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-malicious-ip",
        "category": "MALICIOUS_IP",
        "name": "Threat Intelligence IOC Match",
        "description": "Correlates observed packet peers against SQLite Threat Intelligence records.",
        "enabled": True,
        "threshold": 1,
        "windowSeconds": 60,
        "baseWeight": 0.72,
        "autoBlockEligible": False,
    },
    {
        "id": "rule-suspicious-port",
        "category": "SUSPICIOUS_PORT",
        "name": "High-Risk / Backdoor Port Activity",
        "description": "Flags repeated traffic targeting monitored administrative or backdoor ports.",
        "enabled": True,
        "threshold": 4,
        "windowSeconds": 45,
        "baseWeight": 0.84,
        "autoBlockEligible": False,
    },
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def classify_severity(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "INFORMATIONAL"


@dataclass
class PythonDetectionEngine:
    """
    Stateful streaming detection engine for live Scapy telemetry.
    Produces origin='LIVE_BACKEND' alerts with multi-factor risk scoring and
    cooldown deduplication.
    """

    rules: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    suspicious_ports: Set[int] = field(default_factory=lambda: {23, 1337, 4444, 5555, 6667, 31337})
    common_outbound_ports: Set[int] = field(default_factory=lambda: {53, 80, 443, 123, 587, 993})
    intel_by_ip: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    auto_block_enabled: bool = False  # Strictly disabled until Phase 4

    def __post_init__(self) -> None:
        if not self.rules:
            self.rules = {r["category"]: dict(r) for r in DEFAULT_PYTHON_RULES}
        self._port_events: Dict[str, Deque[Tuple[int, int, str, str]]] = defaultdict(deque)
        self._tcp_flags_window: Dict[str, Deque[Tuple[int, bool, bool, str, Optional[int], str]]] = defaultdict(deque)
        self._arp_bindings: Dict[str, Set[str]] = defaultdict(set)
        self._dns_events: Dict[str, Deque[Tuple[int, str, bool, float, str]]] = defaultdict(deque)
        self._icmp_events: Dict[str, Deque[Tuple[int, int, str, str]]] = defaultdict(deque)
        self._outbound_events: Dict[str, Deque[Tuple[int, int, str]]] = defaultdict(deque)
        self._suspicious_port_events: Dict[str, Deque[Tuple[int, int, str, str]]] = defaultdict(deque)
        self._alert_cooldowns: Dict[str, int] = {}
        self._prior_alerts_by_ip: Dict[str, int] = defaultdict(int)

    def set_rules(self, rule_list: List[Dict[str, Any]]) -> None:
        self.rules = {r["category"]: dict(r) for r in rule_list}

    def set_intel(self, intel_records: List[Dict[str, Any]]) -> None:
        self.intel_by_ip = {r["ip"]: r for r in intel_records}

    def _in_cooldown(self, dedup_key: str, now_ms: int, cooldown_ms: int = 15_000) -> bool:
        last = self._alert_cooldowns.get(dedup_key)
        if last is not None and (now_ms - last) < cooldown_ms:
            return True
        self._alert_cooldowns[dedup_key] = now_ms
        return False

    def _build_alert(
        self,
        *,
        category: str,
        src_ip: str,
        dst_ip: str,
        dst_port: Optional[int],
        protocol: str,
        frequency_ratio: float,
        packet_anomaly_ratio: float,
        behavior_deviation: float,
        confidence: float,
        target_criticality: float,
        summary_context: str,
        packet_count: int,
        indicators: List[str],
        sample_packet_ids: List[str],
        now_ms: int,
        unique_ports: Optional[int] = None,
        syn_ratio: Optional[float] = None,
        z_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        rule = self.rules[category]
        intel = self.intel_by_ip.get(src_ip) or self.intel_by_ip.get(dst_ip)
        intel_rep = int(intel.get("reputationScore", 0)) if intel else 0
        prior = self._prior_alerts_by_ip[src_ip]

        freq_score = min(20, round(max(0.2, frequency_ratio) * 10))
        pkt_score = min(15, round(max(0.0, min(1.0, packet_anomaly_ratio)) * 15))
        beh_score = min(20, round(max(0.0, min(1.0, behavior_deviation)) * 20))
        conf_score = min(15, round(max(0.0, min(1.0, confidence)) * 15))
        intel_score = min(12, round((max(0, min(100, intel_rep)) / 100.0) * 12))
        hist_score = min(10, prior * 3)
        impact_score = min(8, round(max(0.0, min(1.0, target_criticality)) * 8))

        risk_score = max(
            0,
            min(
                100,
                freq_score + pkt_score + beh_score + conf_score + intel_score + hist_score + impact_score,
            ),
        )
        severity = classify_severity(risk_score)
        self._prior_alerts_by_ip[src_ip] += 1

        evidence: Dict[str, Any] = {
            "packetCount": packet_count,
            "samplePacketIds": sample_packet_ids[:5],
            "indicators": indicators,
        }
        if unique_ports is not None:
            evidence["uniquePorts"] = unique_ports
        if syn_ratio is not None:
            evidence["synRatio"] = round(syn_ratio, 2)
        if z_score is not None:
            evidence["zScore"] = round(z_score, 2)

        return {
            "id": f"alt-py-{category.lower()}-{now_ms}-{uuid.uuid4().hex[:5]}",
            "timestamp": now_ms,
            "category": category,
            "ruleId": rule["id"],
            "srcIp": src_ip,
            "dstIp": dst_ip,
            "dstPort": dst_port,
            "protocol": protocol,
            "severity": severity,
            "riskScore": risk_score,
            "confidence": round(confidence, 2),
            "reason": f"{summary_context} Classified as {severity} (Risk {risk_score}/100, confidence {round(confidence * 100)}%).",
            "evidence": evidence,
            "falsePositive": False,
            "incidentId": None,
            "correlatedCount": 1,
            "origin": "LIVE_BACKEND",
        }

    def process_packet(
        self,
        pkt: Dict[str, Any],
        window_metrics: Optional[Dict[str, Any]] = None,
        baseline: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Evaluate one live captured packet metadata record against stateful detectors."""
        alerts: List[Dict[str, Any]] = []
        now_ms = int(pkt["timestamp"])
        src_ip = pkt["srcIp"]
        dst_ip = pkt["dstIp"]
        dst_port = pkt.get("dstPort")
        proto = pkt["protocol"]
        pkt_id = pkt["id"]

        # Skip benign allowlisted peers for noisy heuristics except ARP spoofing
        src_intel = self.intel_by_ip.get(src_ip)
        is_allowlisted = bool(src_intel and src_intel.get("listType") == "ALLOWLIST")

        # 1. ARP Spoofing Conflict Detector
        arp_rule = self.rules.get("ARP_SPOOFING")
        if arp_rule and arp_rule["enabled"] and proto == "ARP" and pkt.get("srcMac"):
            macs = self._arp_bindings[src_ip]
            macs.add(pkt["srcMac"])
            if len(macs) >= int(arp_rule["threshold"]) and not self._in_cooldown(f"ARP:{src_ip}", now_ms):
                alerts.append(
                    self._build_alert(
                        category="ARP_SPOOFING",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=None,
                        protocol="ARP",
                        frequency_ratio=len(macs) / max(1, int(arp_rule["threshold"])),
                        packet_anomaly_ratio=0.95,
                        behavior_deviation=0.90,
                        confidence=0.93,
                        target_criticality=0.90,
                        summary_context=f"ARP conflict for {src_ip}: {len(macs)} MACs ({', '.join(sorted(macs))}).",
                        packet_count=len(macs),
                        indicators=[f"Conflicting MACs: {', '.join(sorted(macs))}"],
                        sample_packet_ids=[pkt_id],
                        now_ms=now_ms,
                    )
                )

        if is_allowlisted:
            return alerts

        # 2. Port Scan & 3. SYN Flood (TCP)
        if proto == "TCP" and dst_port is not None:
            ps_rule = self.rules.get("PORT_SCAN")
            if ps_rule and ps_rule["enabled"]:
                win_ms = int(ps_rule["windowSeconds"]) * 1000
                dq = self._port_events[src_ip]
                dq.append((now_ms, int(dst_port), dst_ip, pkt_id))
                while dq and dq[0][0] < now_ms - win_ms:
                    dq.popleft()
                unique_ports = {item[1] for item in dq}
                if len(unique_ports) >= int(ps_rule["threshold"]) and not self._in_cooldown(f"PS:{src_ip}", now_ms):
                    alerts.append(
                        self._build_alert(
                            category="PORT_SCAN",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=None,
                            protocol="TCP",
                            frequency_ratio=len(unique_ports) / max(1, int(ps_rule["threshold"])),
                            packet_anomaly_ratio=0.80,
                            behavior_deviation=min(1.0, len(unique_ports) / (int(ps_rule["threshold"]) * 2.0)),
                            confidence=min(0.96, 0.72 + len(unique_ports) * 0.01),
                            target_criticality=0.70,
                            summary_context=f"Source {src_ip} probed {len(unique_ports)} distinct ports on {dst_ip}.",
                            packet_count=len(dq),
                            indicators=[f"{len(unique_ports)} unique destination ports in {ps_rule['windowSeconds']}s"],
                            sample_packet_ids=[x[3] for x in list(dq)[-5:]],
                            now_ms=now_ms,
                            unique_ports=len(unique_ports),
                        )
                    )

            syn_rule = self.rules.get("SYN_FLOOD")
            if syn_rule and syn_rule["enabled"]:
                flags = set(pkt.get("tcpFlags") or [])
                is_syn_only = "SYN" in flags and "ACK" not in flags
                is_ack = "ACK" in flags
                win_ms = int(syn_rule["windowSeconds"]) * 1000
                sdq = self._tcp_flags_window[src_ip]
                sdq.append((now_ms, is_syn_only, is_ack, dst_ip, int(dst_port), pkt_id))
                while sdq and sdq[0][0] < now_ms - win_ms:
                    sdq.popleft()
                syn_count = sum(1 for x in sdq if x[1])
                ack_count = sum(1 for x in sdq if x[2])
                syn_ratio = syn_count / max(1, syn_count + ack_count)
                if syn_count >= int(syn_rule["threshold"]) and syn_ratio >= 0.75 and not self._in_cooldown(f"SYN:{src_ip}", now_ms):
                    alerts.append(
                        self._build_alert(
                            category="SYN_FLOOD",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=int(dst_port),
                            protocol="TCP",
                            frequency_ratio=syn_count / max(1, int(syn_rule["threshold"])),
                            packet_anomaly_ratio=syn_ratio,
                            behavior_deviation=min(1.0, syn_count / (int(syn_rule["threshold"]) * 1.5)),
                            confidence=min(0.98, 0.80 + syn_ratio * 0.16),
                            target_criticality=0.90,
                            summary_context=f"TCP SYN flood from {src_ip} toward {dst_ip}:{dst_port} ({syn_count} SYN-only frames).",
                            packet_count=syn_count,
                            indicators=[
                                f"{syn_count} SYN-only frames in {syn_rule['windowSeconds']}s",
                                f"SYN/ACK ratio: {round(syn_ratio * 100)}%",
                            ],
                            sample_packet_ids=[x[5] for x in list(sdq)[-5:]],
                            now_ms=now_ms,
                            syn_ratio=syn_ratio,
                        )
                    )

        # 4. Suspicious Port Activity
        sp_rule = self.rules.get("SUSPICIOUS_PORT")
        if sp_rule and sp_rule["enabled"] and dst_port is not None and int(dst_port) in self.suspicious_ports:
            win_ms = int(sp_rule["windowSeconds"]) * 1000
            sp_dq = self._suspicious_port_events[f"{src_ip}:{dst_port}"]
            sp_dq.append((now_ms, int(dst_port), dst_ip, pkt_id))
            while sp_dq and sp_dq[0][0] < now_ms - win_ms:
                sp_dq.popleft()
            if len(sp_dq) >= int(sp_rule["threshold"]) and not self._in_cooldown(f"SP:{src_ip}:{dst_port}", now_ms):
                alerts.append(
                    self._build_alert(
                        category="SUSPICIOUS_PORT",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=int(dst_port),
                        protocol=proto,
                        frequency_ratio=len(sp_dq) / max(1, int(sp_rule["threshold"])),
                        packet_anomaly_ratio=0.75,
                        behavior_deviation=0.72,
                        confidence=0.86,
                        target_criticality=0.85,
                        summary_context=f"Repeated connections ({len(sp_dq)}) from {src_ip} to monitored high-risk port {dst_port}.",
                        packet_count=len(sp_dq),
                        indicators=[f"Monitored port {dst_port} targeted {len(sp_dq)} times"],
                        sample_packet_ids=[x[3] for x in list(sp_dq)[-5:]],
                        now_ms=now_ms,
                    )
                )

        # 5. DNS Tunnelling / NXDOMAIN Anomaly
        dns_rule = self.rules.get("DNS_ANOMALY")
        if dns_rule and dns_rule["enabled"] and proto == "DNS":
            qname = pkt.get("dnsQuery") or ""
            first_label = qname.split(".")[0] if qname else ""
            entropy = shannon_entropy(first_label)
            is_nx = pkt.get("dnsResponseCode") == "NXDOMAIN"
            is_tunnel_like = len(first_label) >= 24 or entropy >= 3.7
            if is_nx or is_tunnel_like:
                win_ms = int(dns_rule["windowSeconds"]) * 1000
                ddq = self._dns_events[src_ip]
                ddq.append((now_ms, qname, is_nx, entropy, pkt_id))
                while ddq and ddq[0][0] < now_ms - win_ms:
                    ddq.popleft()
                if len(ddq) >= int(dns_rule["threshold"]) and not self._in_cooldown(f"DNS:{src_ip}", now_ms):
                    max_ent = max(x[3] for x in ddq)
                    nx_cnt = sum(1 for x in ddq if x[2])
                    alerts.append(
                        self._build_alert(
                            category="DNS_ANOMALY",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=53,
                            protocol="DNS",
                            frequency_ratio=len(ddq) / max(1, int(dns_rule["threshold"])),
                            packet_anomaly_ratio=min(1.0, max_ent / 4.5),
                            behavior_deviation=0.78,
                            confidence=0.87,
                            target_criticality=0.70,
                            summary_context=f"Anomalous DNS queries from {src_ip} ({len(ddq)} suspicious queries, max entropy {max_ent:.2f}).",
                            packet_count=len(ddq),
                            indicators=[
                                f"Max label entropy: {max_ent:.2f}",
                                f"NXDOMAIN responses: {nx_cnt}",
                                f"Sample query: {qname or 'N/A'}",
                            ],
                            sample_packet_ids=[x[4] for x in list(ddq)[-5:]],
                            now_ms=now_ms,
                        )
                    )

        # 6. ICMP Anomaly
        icmp_rule = self.rules.get("ICMP_ANOMALY")
        if icmp_rule and icmp_rule["enabled"] and proto == "ICMP":
            win_ms = int(icmp_rule["windowSeconds"]) * 1000
            idq = self._icmp_events[src_ip]
            idq.append((now_ms, int(pkt.get("bytes", 0)), dst_ip, pkt_id))
            while idq and idq[0][0] < now_ms - win_ms:
                idq.popleft()
            oversized = sum(1 for x in idq if x[1] >= 1000)
            if (len(idq) >= int(icmp_rule["threshold"]) or oversized >= 6) and not self._in_cooldown(f"ICMP:{src_ip}", now_ms):
                alerts.append(
                    self._build_alert(
                        category="ICMP_ANOMALY",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=None,
                        protocol="ICMP",
                        frequency_ratio=max(len(idq) / max(1, int(icmp_rule["threshold"])), oversized / 6.0),
                        packet_anomaly_ratio=0.85 if oversized > 0 else 0.65,
                        behavior_deviation=0.75,
                        confidence=0.85,
                        target_criticality=0.60,
                        summary_context=f"Abnormal ICMP activity from {src_ip} ({len(idq)} frames, {oversized} oversized >= 1000B).",
                        packet_count=len(idq),
                        indicators=[f"{len(idq)} ICMP packets", f"{oversized} oversized payloads"],
                        sample_packet_ids=[x[3] for x in list(idq)[-5:]],
                        now_ms=now_ms,
                    )
                )

        # 7. Unusual Outbound Traffic
        out_rule = self.rules.get("OUTBOUND_ANOMALY")
        if (
            out_rule
            and out_rule["enabled"]
            and pkt.get("direction") == "OUTBOUND"
            and dst_port is not None
            and int(dst_port) not in self.common_outbound_ports
        ):
            win_ms = int(out_rule["windowSeconds"]) * 1000
            pair_key = f"{src_ip}->{dst_ip}:{dst_port}"
            odq = self._outbound_events[pair_key]
            odq.append((now_ms, int(pkt.get("bytes", 0)), pkt_id))
            while odq and odq[0][0] < now_ms - win_ms:
                odq.popleft()
            if len(odq) >= int(out_rule["threshold"]) and not self._in_cooldown(f"OUT:{pair_key}", now_ms):
                total_b = sum(x[1] for x in odq)
                alerts.append(
                    self._build_alert(
                        category="OUTBOUND_ANOMALY",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=int(dst_port),
                        protocol=proto,
                        frequency_ratio=len(odq) / max(1, int(out_rule["threshold"])),
                        packet_anomaly_ratio=0.80 if total_b > 10_000 else 0.60,
                        behavior_deviation=0.78,
                        confidence=0.83,
                        target_criticality=0.75,
                        summary_context=f"Unusual outbound flow from {src_ip} to {dst_ip}:{dst_port} ({len(odq)} frames, {total_b} bytes).",
                        packet_count=len(odq),
                        indicators=[f"Non-standard egress port {dst_port}", f"{total_b} bytes sent"],
                        sample_packet_ids=[x[2] for x in list(odq)[-5:]],
                        now_ms=now_ms,
                    )
                )

        # 8. Threat Intelligence IOC Correlation
        ioc_rule = self.rules.get("MALICIOUS_IP")
        if ioc_rule and ioc_rule["enabled"]:
            for candidate_ip in (src_ip, dst_ip):
                rec = self.intel_by_ip.get(candidate_ip)
                if rec and (rec.get("listType") == "BLOCKLIST" or int(rec.get("reputationScore", 0)) >= 75):
                    if not self._in_cooldown(f"IOC:{candidate_ip}", now_ms, cooldown_ms=30_000):
                        peer = dst_ip if candidate_ip == src_ip else src_ip
                        alerts.append(
                            self._build_alert(
                                category="MALICIOUS_IP",
                                src_ip=candidate_ip,
                                dst_ip=peer,
                                dst_port=int(dst_port) if dst_port is not None else None,
                                protocol=proto,
                                frequency_ratio=0.7,
                                packet_anomaly_ratio=0.45,
                                behavior_deviation=0.40,
                                confidence=0.65,
                                target_criticality=0.60,
                                summary_context=f"Live traffic involving flagged IOC IP {candidate_ip} ({rec.get('category', 'IOC')}).",
                                packet_count=1,
                                indicators=[
                                    f"Intel reputation: {rec.get('reputationScore', 0)}/100",
                                    f"List: {rec.get('listType')}",
                                ],
                                sample_packet_ids=[pkt_id],
                                now_ms=now_ms,
                            )
                        )
                    break

        # 9. Statistical Rate Spike (using rolling baseline when calibrated)
        spike_rule = self.rules.get("CONNECTION_SPIKE")
        if (
            spike_rule
            and spike_rule["enabled"]
            and window_metrics
            and baseline
            and int(baseline.get("sampleWindows", 0)) >= 5
        ):
            pps = float(window_metrics.get("packetsPerSec", 0.0))
            mean_pps = float(baseline.get("meanPacketsPerSec", 0.0))
            std_pps = max(1.0, float(baseline.get("stdPacketsPerSec", 2.0)))
            z = (pps - mean_pps) / std_pps
            if z >= float(spike_rule["threshold"]) and pps >= 10.0 and not self._in_cooldown("SPIKE", now_ms):
                alerts.append(
                    self._build_alert(
                        category="CONNECTION_SPIKE",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=int(dst_port) if dst_port is not None else None,
                        protocol=proto,
                        frequency_ratio=z / max(1.0, float(spike_rule["threshold"])),
                        packet_anomaly_ratio=min(1.0, z / 8.0),
                        behavior_deviation=min(1.0, z / 6.0),
                        confidence=min(0.92, 0.68 + z * 0.04),
                        target_criticality=0.75,
                        summary_context=f"Traffic rate anomaly detected (z-score {z:.2f}, {pps} pkt/s vs baseline {mean_pps} pkt/s).",
                        packet_count=int(pps),
                        indicators=[f"Statistical z-score {z:.2f}", f"Current rate: {pps} pkt/s"],
                        sample_packet_ids=[pkt_id],
                        now_ms=now_ms,
                        z_score=z,
                    )
                )

        return alerts


def get_pipeline_capabilities() -> Dict[str, Any]:
    return {
        "engine_type": "CUSTOM_PROPRIETARY_PYTHON_STREAMING",
        "external_ids_dependencies": [],
        "auto_block_enabled": False,
        "algorithms": [r["category"] for r in DEFAULT_PYTHON_RULES],
        "phase_status": "PHASE_2_SENSOR_AND_PHASE_3_PIPELINE_READY",
    }
