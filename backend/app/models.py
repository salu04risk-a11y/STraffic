from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field

OperationalMode = Literal["DETECTION", "PREVENTION", "LEARNING"]
ThreatSeverity = Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
DataOrigin = Literal["SIMULATED", "PCAP_FILE", "LIVE_BACKEND"]


class HealthResponse(BaseModel):
    service: str = "STRAFFIC FastAPI Security Engine"
    phase: str = "Phase 2/3 Real Sensor & Streaming Detection Architecture"
    scapy_available: bool
    scapy_capture_implemented: bool = True
    capture_running: bool = False
    active_interface: Optional[str] = None
    windows_firewall_implemented: bool = False
    auto_block_enabled: bool = False
    detection_engine: str = "CUSTOM_PROPRIETARY_PYTHON_STREAMING"
    sqlite_ready: bool
    sqlite_counts: Dict[str, int]


class CaptureStartRequest(BaseModel):
    interface_name: str = Field(..., min_length=1, max_length=256)


class BlockRequest(BaseModel):
    ip: str = Field(..., description="Validated IPv4 literal")
    reason: str = Field(..., min_length=3, max_length=280)
    duration_minutes: int = Field(default=30, ge=1, le=10080)
    dry_run: bool = Field(default=True)


class ModeUpdateRequest(BaseModel):
    mode: OperationalMode


class RuleUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[float] = Field(default=None, ge=1)
    windowSeconds: Optional[int] = Field(default=None, ge=5, le=3600)


class FalsePositiveRequest(BaseModel):
    false_positive: bool


class IntelRecordInput(BaseModel):
    ip: str
    reputationScore: int = Field(default=75, ge=0, le=100)
    listType: Literal["ALLOWLIST", "BLOCKLIST", "WATCHLIST", "NEUTRAL"] = "WATCHLIST"
    category: str = "Imported IOC"
    source: str = "SOC Console"
    reasons: List[str] = Field(default_factory=list)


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
