"""
Module H (Phase 2 Interface): Windows Defender Firewall Integration.
Validates IPv4 literals strictly and builds PowerShell NetSecurity commands.
Does NOT pretend firewall enforcement succeeded when not executed with Administrator privileges.
"""

import ipaddress
import re
from dataclasses import dataclass


@dataclass
class FirewallExecutionResult:
    executed: bool
    verified: bool
    command_preview: str
    detail: str


def validate_ipv4_literal(ip: str) -> str:
    addr = ipaddress.IPv4Address(ip.strip())
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        raise ValueError(f"Safeguard rejected protected or reserved IPv4 address: {ip}")
    return str(addr)


def build_defender_block_command(ip: str, rule_id: str) -> str:
    validated_ip = validate_ipv4_literal(ip)
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", rule_id)
    return (
        f'New-NetFirewallRule -DisplayName "STRAFFIC_BLOCK_{safe_id}" '
        f"-Direction Inbound -RemoteAddress {validated_ip} -Action Block"
    )


def apply_defender_block(ip: str, rule_id: str, dry_run: bool = True) -> FirewallExecutionResult:
    cmd = build_defender_block_command(ip, rule_id)
    if dry_run:
        return FirewallExecutionResult(
            executed=False,
            verified=False,
            command_preview=cmd,
            detail="Dry-run preview only. Live Windows Defender Firewall enforcement is scheduled for Phase 2.",
        )
    raise NotImplementedError(
        "Live Windows Defender Firewall execution requires Phase 2 engine activation and Administrator elevation."
    )
