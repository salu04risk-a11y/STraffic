from typing import List, Literal, Optional
from pydantic import BaseModel, Field

OperationalMode = Literal["DETECTION", "PREVENTION", "LEARNING"]
ThreatSeverity = Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
DataOrigin = Literal["SIMULATED", "PCAP_FILE", "LIVE_BACKEND"]


class HealthResponse(BaseModel):
    service: str = "STRAFFIC FastAPI Security Engine"
    phase: str = "Phase 1 API & Persistence Scaffold"
    scapy_available: bool
    scapy_capture_implemented: bool = False
    windows_firewall_implemented: bool = False
    sqlite_ready: bool
    sqlite_counts: dict[str, int]


class BlockRequest(BaseModel):
    ip: str = Field(..., description="Validated IPv4 literal")
    reason: str = Field(..., min_length=3, max_length=280)
    duration_minutes: int = Field(default=30, ge=1, le=10080)
    dry_run: bool = Field(default=True)


class ModeUpdateRequest(BaseModel):
    mode: OperationalMode


class IncidentCreateRequest(BaseModel):
    title: str
    category: str
    src_ip: str
    target_ip: str
    severity: ThreatSeverity
    max_risk_score: int = Field(ge=0, le=100)
    alert_ids: List[str] = Field(default_factory=list)
    summary: str


class IncidentStatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"]
