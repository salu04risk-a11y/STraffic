"""
Module A (Phase 2): Real Scapy Network Sensor & Packet Metadata Inspector.
Supports Windows Npcap and POSIX libpcap interface discovery, background packet
capture via AsyncSniffer, and metadata extraction for TCP, UDP, ICMP, ARP, and DNS
without storing sensitive application payloads.
"""

from __future__ import annotations

import asyncio
import ipaddress
import platform
import socket
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set

try:
    from scapy.all import (  # type: ignore
        ARP,
        DNS,
        DNSQR,
        ICMP,
        IP,
        TCP,
        UDP,
        AsyncSniffer,
        conf,
        get_if_list,
    )

    SCAPY_INSTALLED = True
except Exception:
    ARP = DNS = DNSQR = ICMP = IP = TCP = UDP = AsyncSniffer = conf = None  # type: ignore
    get_if_list = None  # type: ignore
    SCAPY_INSTALLED = False


def is_private_or_internal_ip(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def get_local_host_ipv4s() -> Set[str]:
    ips: Set[str] = {"127.0.0.1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    for iface in list_capture_interfaces():
        if iface.get("ipv4"):
            ips.add(str(iface["ipv4"]))
    return ips


_VIRTUAL_ADAPTER_TOKENS = (
    "wan miniport",
    "kernel debug",
    "bluetooth",
    "ras async",
    "teredo",
    "6to4",
    "ip-https",
    "km-test",
    "virtualbox",
    "vmware",
    "hyper-v",
    "vethernet",
    "tap-windows",
    "wintun",
    "loopback",
)


def parse_valid_ipv4(value: Any) -> Optional[str]:
    """Return canonical IPv4 string if valid and non-unspecified (excludes 0.0.0.0 and IPv6)."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    if addr.is_unspecified:
        return None
    return str(addr)


def extract_valid_ipv4s(raw_ips: Any) -> List[str]:
    """Extract valid IPv4 addresses, preferring routable/LAN addresses over APIPA (169.254.x.x)."""
    if not raw_ips:
        return []
    candidates = raw_ips if isinstance(raw_ips, (list, tuple, set)) else [raw_ips]
    valid: List[str] = []
    for item in candidates:
        parsed = parse_valid_ipv4(item)
        if parsed and parsed not in valid:
            valid.append(parsed)
    valid.sort(key=lambda ip: (ipaddress.IPv4Address(ip).is_link_local, ipaddress.IPv4Address(ip).is_loopback))
    return valid


def _is_virtual_adapter(name: str, description: str) -> bool:
    combined = f"{name} {description}".lower()
    return any(token in combined for token in _VIRTUAL_ADAPTER_TOKENS)


def normalize_windows_if_list(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize scapy.arch.windows.get_windows_if_list() output safely across virtual/disconnected NICs."""
    results: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for item in items:
        name = str(item.get("name") or item.get("guid") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)

        description = str(item.get("description") or name).strip()
        ips = extract_valid_ipv4s(item.get("ips"))
        ipv4 = ips[0] if ips else None
        is_loopback = (
            "loopback" in name.lower()
            or "loopback" in description.lower()
            or ipv4 == "127.0.0.1"
        )
        is_virtual = _is_virtual_adapter(name, description)
        connected = bool(ipv4) and not ipaddress.IPv4Address(ipv4).is_link_local

        results.append(
            {
                "name": name,
                "description": description,
                "ipv4": ipv4,
                "mac": str(item.get("mac")).strip() if item.get("mac") else None,
                "isLoopback": is_loopback,
                "isVirtual": is_virtual,
                "connected": connected,
                "provider": "scapy/npcap-windows",
            }
        )

    results.sort(key=lambda iface: (iface["isLoopback"], iface["isVirtual"], not iface["connected"], iface["name"].lower()))
    return results


def list_capture_interfaces() -> List[Dict[str, Any]]:
    """Discover real host network interfaces using Scapy/Npcap on Windows or POSIX."""
    if not SCAPY_INSTALLED:
        return []

    results: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    # Windows Npcap rich adapter metadata
    if platform.system().lower() == "windows":
        try:
            from scapy.arch.windows import get_windows_if_list  # type: ignore

            results = normalize_windows_if_list(list(get_windows_if_list()))
        except Exception:
            results = []

    # Cross-platform Scapy conf.ifaces / get_if_list fallback (Linux & fallback)
    if not results and conf is not None:
        try:
            for iface_obj in conf.ifaces.values():
                name = str(getattr(iface_obj, "name", "") or "").strip()
                if not name or name in seen:
                    continue
                seen.add(name)
                ipv4 = parse_valid_ipv4(getattr(iface_obj, "ip", None))
                mac = getattr(iface_obj, "mac", None)
                desc = str(getattr(iface_obj, "description", "") or name).strip()
                is_loopback = name.lower().startswith("lo") or "loopback" in desc.lower() or ipv4 == "127.0.0.1"
                results.append(
                    {
                        "name": name,
                        "description": desc,
                        "ipv4": ipv4,
                        "mac": str(mac) if mac else None,
                        "isLoopback": is_loopback,
                        "isVirtual": _is_virtual_adapter(name, desc),
                        "connected": bool(ipv4) and not ipaddress.IPv4Address(ipv4).is_link_local,
                        "provider": "scapy/libpcap",
                    }
                )
        except Exception:
            pass

    if not results and get_if_list is not None:
        try:
            for name in get_if_list():
                clean_name = str(name).strip()
                if not clean_name or clean_name in seen:
                    continue
                seen.add(clean_name)
                results.append(
                    {
                        "name": clean_name,
                        "description": clean_name,
                        "ipv4": None,
                        "mac": None,
                        "isLoopback": clean_name.lower().startswith("lo"),
                        "isVirtual": _is_virtual_adapter(clean_name, clean_name),
                        "connected": False,
                        "provider": "scapy/if_list",
                    }
                )
        except Exception:
            pass

    return results


def _decode_tcp_flags(tcp_layer: Any) -> List[str]:
    flags_val = int(tcp_layer.flags)
    mapping = [
        (0x01, "FIN"),
        (0x02, "SYN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
    ]
    return [label for bit, label in mapping if flags_val & bit]


def _decode_dns_rcode(rcode_val: int) -> str:
    codes = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
    return codes.get(int(rcode_val), f"RCODE_{rcode_val}")


def inspect_packet(
    pkt: Any,
    interface_name: str,
    local_ips: Optional[Set[str]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Extract sanitized L2-L4 + DNS header metadata from a Scapy packet.
    Returns None for unsupported non-IP/non-ARP frames. Never stores raw payloads.
    """
    if pkt is None:
        return None

    now_ms = int(getattr(pkt, "time", time.time()) * 1000)
    pkt_bytes = len(pkt)
    pkt_id = f"live-{now_ms}-{uuid.uuid4().hex[:6]}"
    local_set = local_ips or set()

    # 1. ARP inspection
    if ARP is not None and pkt.haslayer(ARP):
        arp = pkt[ARP]
        src_ip = str(arp.psrc)
        dst_ip = str(arp.pdst)
        src_mac = str(arp.hwsrc) if getattr(arp, "hwsrc", None) else None
        return {
            "id": pkt_id,
            "timestamp": now_ms,
            "srcIp": src_ip,
            "dstIp": dst_ip,
            "srcPort": None,
            "dstPort": None,
            "protocol": "ARP",
            "tcpFlags": [],
            "bytes": pkt_bytes,
            "direction": "INTERNAL",
            "srcMac": src_mac,
            "interfaceName": interface_name,
            "origin": "LIVE_BACKEND",
        }

    # 2. IPv4 + TCP / UDP / DNS / ICMP inspection
    if IP is None or not pkt.haslayer(IP):
        return None

    ip_layer = pkt[IP]
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: List[str] = []
    protocol: Optional[str] = None
    dns_query: Optional[str] = None
    dns_rcode: Optional[str] = None
    icmp_type: Optional[int] = None

    if TCP is not None and pkt.haslayer(TCP):
        tcp = pkt[TCP]
        protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = _decode_tcp_flags(tcp)
    elif UDP is not None and pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        if (DNS is not None and pkt.haslayer(DNS)) or src_port == 53 or dst_port == 53:
            protocol = "DNS"
            if DNS is not None and pkt.haslayer(DNS):
                dns = pkt[DNS]
                dns_rcode = _decode_dns_rcode(getattr(dns, "rcode", 0))
                if DNSQR is not None and pkt.haslayer(DNSQR):
                    qname = pkt[DNSQR].qname
                    if isinstance(qname, bytes):
                        dns_query = qname.decode("utf-8", errors="ignore").rstrip(".")
                    else:
                        dns_query = str(qname).rstrip(".")
        else:
            protocol = "UDP"
    elif ICMP is not None and pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        protocol = "ICMP"
        icmp_type = int(icmp.type)

    if protocol is None:
        return None

    src_internal = src_ip in local_set or is_private_or_internal_ip(src_ip)
    dst_internal = dst_ip in local_set or is_private_or_internal_ip(dst_ip)
    if src_ip in local_set or (src_internal and not dst_internal):
        direction = "OUTBOUND"
    elif src_internal and dst_internal:
        direction = "INTERNAL"
    else:
        direction = "INBOUND"

    meta: Dict[str, Any] = {
        "id": pkt_id,
        "timestamp": now_ms,
        "srcIp": src_ip,
        "dstIp": dst_ip,
        "srcPort": src_port,
        "dstPort": dst_port,
        "protocol": protocol,
        "tcpFlags": tcp_flags,
        "bytes": pkt_bytes,
        "direction": direction,
        "interfaceName": interface_name,
        "origin": "LIVE_BACKEND",
    }
    if dns_query:
        meta["dnsQuery"] = dns_query
    if dns_rcode:
        meta["dnsResponseCode"] = dns_rcode
    if icmp_type is not None:
        meta["icmpType"] = icmp_type
    return meta


class ScapyCaptureSensor:
    """Manages an asynchronous Scapy sniffer feeding extracted metadata to asyncio."""

    def __init__(self) -> None:
        self._sniffer: Any = None
        self._lock = threading.Lock()
        self.running = False
        self.active_interface: Optional[str] = None
        self.last_error: Optional[str] = None
        self._local_ips: Set[str] = set()

    def start(
        self,
        interface_name: str,
        loop: asyncio.AbstractEventLoop,
        on_packet: Callable[[Dict[str, Any]], None],
    ) -> None:
        if not SCAPY_INSTALLED or AsyncSniffer is None:
            raise RuntimeError(
                "Scapy is not installed in this Python environment. Run `pip install scapy` and install Npcap on Windows."
            )

        with self._lock:
            if self.running:
                return

            self._local_ips = get_local_host_ipv4s()
            self.last_error = None

            def _handle(pkt: Any) -> None:
                try:
                    meta = inspect_packet(pkt, interface_name, self._local_ips)
                    if meta is not None:
                        loop.call_soon_threadsafe(on_packet, meta)
                except Exception:
                    pass

            try:
                sniffer = AsyncSniffer(
                    iface=interface_name,
                    prn=_handle,
                    store=False,
                    filter="ip or arp",
                )
                sniffer.start()
                self._sniffer = sniffer
                self.running = True
                self.active_interface = interface_name
            except Exception as exc:
                self._sniffer = None
                self.running = False
                self.active_interface = None
                self.last_error = str(exc)
                raise RuntimeError(
                    f"Failed to open Scapy capture on '{interface_name}': {exc}"
                ) from exc

    def stop(self) -> None:
        with self._lock:
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
            self.running = False
            self.active_interface = None
