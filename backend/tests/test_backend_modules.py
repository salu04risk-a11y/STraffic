import sys
import unittest
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.detection_pipeline import PythonDetectionEngine, shannon_entropy
from app.services.scapy_sensor import SCAPY_INSTALLED, inspect_packet
from app.services.traffic_tracker import TrafficTracker
from app.services.windows_firewall import (
    apply_defender_block,
    build_defender_block_command,
    validate_ipv4_literal,
)


class TrafficTrackerTests(unittest.TestCase):
    def test_tracks_tcp_5tuple_lifecycle_and_metrics(self) -> None:
        tracker = TrafficTracker(window_ms=10_000)
        now = 1733500000000

        tracker.ingest_packet(
            {
                "id": "p1",
                "timestamp": now,
                "srcIp": "203.0.113.5",
                "dstIp": "192.168.1.10",
                "srcPort": 51000,
                "dstPort": 443,
                "protocol": "TCP",
                "tcpFlags": ["SYN"],
                "bytes": 64,
                "direction": "INBOUND",
            }
        )
        conns = tracker.get_active_connections(now_ms=now)
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0]["state"], "SYN_SENT")

        tracker.ingest_packet(
            {
                "id": "p2",
                "timestamp": now + 100,
                "srcIp": "203.0.113.5",
                "dstIp": "192.168.1.10",
                "srcPort": 51000,
                "dstPort": 443,
                "protocol": "TCP",
                "tcpFlags": ["ACK"],
                "bytes": 512,
                "direction": "INBOUND",
            }
        )
        conns = tracker.get_active_connections(now_ms=now + 100)
        self.assertEqual(conns[0]["state"], "ESTABLISHED")
        self.assertEqual(conns[0]["packetCount"], 2)
        self.assertEqual(conns[0]["byteCount"], 576)

        metrics = tracker.compute_window_metrics(now_ms=now + 100)
        self.assertEqual(metrics["activeConnections"], 1)
        self.assertEqual(metrics["inboundPackets"], 2)
        self.assertEqual(metrics["protocolCounts"]["TCP"], 2)


class PythonDetectionEngineTests(unittest.TestCase):
    def test_auto_block_disabled_by_default(self) -> None:
        engine = PythonDetectionEngine()
        self.assertFalse(engine.auto_block_enabled)

    def test_stateful_port_scan_detection(self) -> None:
        engine = PythonDetectionEngine()
        now = 1733500000000
        triggered = []
        for idx, port in enumerate(range(20, 32)):
            alerts = engine.process_packet(
                {
                    "id": f"ps-{idx}",
                    "timestamp": now + idx * 50,
                    "srcIp": "198.51.100.77",
                    "dstIp": "192.168.1.10",
                    "srcPort": 40000 + idx,
                    "dstPort": port,
                    "protocol": "TCP",
                    "tcpFlags": ["SYN"],
                    "bytes": 60,
                    "direction": "INBOUND",
                }
            )
            triggered.extend(alerts)

        self.assertTrue(any(a["category"] == "PORT_SCAN" for a in triggered))
        self.assertTrue(all(a["origin"] == "LIVE_BACKEND" for a in triggered))

    def test_arp_spoofing_binding_conflict_detection(self) -> None:
        engine = PythonDetectionEngine()
        now = 1733500000000
        a1 = engine.process_packet(
            {
                "id": "arp-1",
                "timestamp": now,
                "srcIp": "192.168.1.1",
                "dstIp": "192.168.1.10",
                "srcPort": None,
                "dstPort": None,
                "protocol": "ARP",
                "tcpFlags": [],
                "bytes": 42,
                "direction": "INTERNAL",
                "srcMac": "00:11:22:33:44:55",
            }
        )
        self.assertEqual(a1, [])
        a2 = engine.process_packet(
            {
                "id": "arp-2",
                "timestamp": now + 200,
                "srcIp": "192.168.1.1",
                "dstIp": "192.168.1.10",
                "srcPort": None,
                "dstPort": None,
                "protocol": "ARP",
                "tcpFlags": [],
                "bytes": 42,
                "direction": "INTERNAL",
                "srcMac": "de:ad:be:ef:00:01",
            }
        )
        self.assertEqual(len(a2), 1)
        self.assertEqual(a2[0]["category"], "ARP_SPOOFING")

    def test_dns_entropy_and_tunnel_detection(self) -> None:
        self.assertGreater(shannon_entropy("a9f8b2c7d6e5f4a3b2c1d0e9f8a7"), 3.5)
        engine = PythonDetectionEngine()
        now = 1733500000000
        alerts = []
        for idx in range(5):
            alerts.extend(
                engine.process_packet(
                    {
                        "id": f"dns-{idx}",
                        "timestamp": now + idx * 100,
                        "srcIp": "192.168.1.44",
                        "dstIp": "8.8.8.8",
                        "srcPort": 53000 + idx,
                        "dstPort": 53,
                        "protocol": "DNS",
                        "tcpFlags": [],
                        "bytes": 128,
                        "direction": "OUTBOUND",
                        "dnsQuery": f"a9f8b2c7d6e5f4a3b2c1d0e9{idx}.exfil.example",
                        "dnsResponseCode": "NXDOMAIN",
                    }
                )
            )
        self.assertTrue(any(a["category"] == "DNS_ANOMALY" for a in alerts))


class WindowsFirewallSafeguardTests(unittest.TestCase):
    def test_rejects_loopback_and_reserved_ips(self) -> None:
        with self.assertRaises(ValueError):
            validate_ipv4_literal("127.0.0.1")
        with self.assertRaises(ValueError):
            validate_ipv4_literal("224.0.0.1")

    def test_dry_run_never_reports_verified(self) -> None:
        cmd = build_defender_block_command("203.0.113.55", "blk-100")
        self.assertIn("203.0.113.55", cmd)
        res = apply_defender_block("203.0.113.55", "blk-100", dry_run=True)
        self.assertFalse(res.executed)
        self.assertFalse(res.verified)

    def test_live_enforcement_raises_not_implemented_instead_of_faking(self) -> None:
        with self.assertRaises(NotImplementedError):
            apply_defender_block("203.0.113.55", "blk-100", dry_run=False)


class WindowsAdapterNormalizationTests(unittest.TestCase):
    def test_ipv4_validation_rejects_invalid_and_unspecified(self) -> None:
        from app.services.scapy_sensor import extract_valid_ipv4s, parse_valid_ipv4

        self.assertEqual(parse_valid_ipv4("192.168.1.25"), "192.168.1.25")
        self.assertIsNone(parse_valid_ipv4("0.0.0.0"))
        self.assertIsNone(parse_valid_ipv4("fe80::1"))
        self.assertIsNone(parse_valid_ipv4("999.1.2.3"))
        self.assertIsNone(parse_valid_ipv4("not.an.ip.v4"))

        # Prefers routable/LAN IPv4 over APIPA 169.254.x.x
        ips = extract_valid_ipv4s(["fe80::1", "169.254.10.20", "0.0.0.0", "10.0.0.12"])
        self.assertEqual(ips, ["10.0.0.12", "169.254.10.20"])

    def test_normalizes_virtual_disconnected_and_active_windows_adapters(self) -> None:
        from app.services.scapy_sensor import normalize_windows_if_list

        adapters = normalize_windows_if_list(
            [
                {
                    "name": "Npcap Loopback Adapter",
                    "description": "Npcap Loopback Adapter",
                    "ips": ["127.0.0.1", "::1"],
                    "mac": "02:00:4c:4f:4f:50",
                },
                {
                    "name": "WAN Miniport (IP)",
                    "description": "WAN Miniport (IP)",
                    "ips": [],
                    "mac": "",
                },
                {
                    "name": "Ethernet 2",
                    "description": "Disconnected Link",
                    "ips": ["169.254.88.14"],
                    "mac": "00:11:22:33:44:66",
                },
                {
                    "name": "Wi-Fi",
                    "description": "Intel(R) Wi-Fi 6E AX211",
                    "ips": ["fe80::abcd", "192.168.1.42"],
                    "mac": "aa:bb:cc:dd:ee:ff",
                },
            ]
        )

        # Active physical Wi-Fi adapter should sort first ahead of disconnected/virtual/loopback
        self.assertEqual(adapters[0]["name"], "Wi-Fi")
        self.assertEqual(adapters[0]["ipv4"], "192.168.1.42")
        self.assertTrue(adapters[0]["connected"])
        self.assertFalse(adapters[0]["isVirtual"])

        eth2 = next(a for a in adapters if a["name"] == "Ethernet 2")
        self.assertFalse(eth2["connected"])  # APIPA only -> treated as disconnected

        wan = next(a for a in adapters if a["name"] == "WAN Miniport (IP)")
        self.assertTrue(wan["isVirtual"])
        self.assertFalse(wan["connected"])
        self.assertIsNone(wan["ipv4"])

        lo = next(a for a in adapters if a["name"] == "Npcap Loopback Adapter")
        self.assertTrue(lo["isLoopback"])


class OptionalScapyInspectionTests(unittest.TestCase):
    @unittest.skipUnless(SCAPY_INSTALLED, "scapy package is not installed in this container")
    def test_inspect_tcp_packet_without_payload(self) -> None:
        from scapy.all import IP, Raw, TCP  # type: ignore

        pkt = IP(src="203.0.113.9", dst="192.168.1.10") / TCP(sport=50000, dport=22, flags="S") / Raw(b"SECRET")
        meta = inspect_packet(pkt, "Ethernet0", local_ips={"192.168.1.10"})
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["protocol"], "TCP")
        self.assertEqual(meta["dstPort"], 22)
        self.assertIn("SYN", meta["tcpFlags"])
        self.assertNotIn("SECRET", str(meta))


if __name__ == "__main__":
    unittest.main()
