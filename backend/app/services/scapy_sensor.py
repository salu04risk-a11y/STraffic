"""
Module A (Phase 2 Interface): Scapy Packet Capture & Network Inspection.
Phase 1 provides interface discovery and contract stubs without running live promiscuous sniffing yet.
"""

from typing import List, Dict, Any

try:
    from scapy.all import get_if_list  # type: ignore
    SCAPY_INSTALLED = True
except Exception:
    SCAPY_INSTALLED = False


def list_capture_interfaces() -> List[Dict[str, Any]]:
    if not SCAPY_INSTALLED:
        return []
    try:
        return [{"name": iface, "provider": "scapy/npcap"} for iface in get_if_list()]
    except Exception:
        return []


class ScapySensorNotImplementedError(NotImplementedError):
    """Raised when live Phase 2 packet capture is requested before engine activation."""


def start_live_capture(interface_name: str) -> None:
    raise ScapySensorNotImplementedError(
        f"Live Scapy capture on '{interface_name}' is scheduled for Phase 2 implementation."
    )
