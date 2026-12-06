export type OperationalMode = 'DETECTION' | 'PREVENTION' | 'LEARNING';

export type ThreatSeverity = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ProtocolType = 'TCP' | 'UDP' | 'ICMP' | 'ARP' | 'DNS' | 'AUTH';

export type AttackCategory =
  | 'PORT_SCAN'
  | 'SYN_FLOOD'
  | 'CONNECTION_SPIKE'
  | 'BRUTE_FORCE'
  | 'ARP_SPOOFING'
  | 'DNS_ANOMALY'
  | 'ICMP_ANOMALY'
  | 'OUTBOUND_ANOMALY'
  | 'MALICIOUS_IP'
  | 'SUSPICIOUS_PORT';

export type IncidentStatus =
  | 'OPEN'
  | 'INVESTIGATING'
  | 'CONTAINED'
  | 'RESOLVED'
  | 'FALSE_POSITIVE';

export type BlockRuleStatus =
  | 'VERIFIED_ACTIVE'
  | 'SIMULATED_POLICY'
  | 'UNVERIFIED'
  | 'PENDING_APPROVAL'
  | 'EXPIRED'
  | 'ROLLED_BACK'
  | 'SAFELIST_PROTECTED';

export interface PacketMetadata {
  id: string;
  timestamp: number;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: ProtocolType;
  tcpFlags: string[];
  bytes: number;
  direction: 'INBOUND' | 'OUTBOUND' | 'INTERNAL';
  srcMac?: string;
  dnsQuery?: string;
  dnsResponseCode?: string;
  icmpType?: number;
  authSuccess?: boolean;
  authUser?: string;
  interfaceName: string;
}

export interface TrafficBaseline {
  sampleWindows: number;
  meanPacketsPerSec: number;
  stdPacketsPerSec: number;
  meanBytesPerSec: number;
  meanConnectionsPerMin: number;
  stdConnectionsPerMin: number;
  lastUpdated: number;
}

export interface WindowMetrics {
  windowStart: number;
  windowEnd: number;
  packetsPerSec: number;
  bytesPerSec: number;
  inboundPackets: number;
  outboundPackets: number;
  activeConnections: number;
  protocolCounts: Record<ProtocolType, number>;
  topSources: Array<{
    ip: string;
    packetCount: number;
    byteCount: number;
    uniqueDstPorts: number;
    synCount: number;
    ackCount: number;
  }>;
}

export interface DetectionRule {
  id: string;
  category: AttackCategory;
  name: string;
  description: string;
  enabled: boolean;
  threshold: number;
  windowSeconds: number;
  baseWeight: number;
  autoBlockEligible: boolean;
  updatedAt: number;
}

export interface ThreatIntelRecord {
  ip: string;
  reputationScore: number; // 0 (trusted) to 100 (high-risk)
  listType: 'ALLOWLIST' | 'BLOCKLIST' | 'WATCHLIST' | 'NEUTRAL';
  category: string;
  source: string;
  reasons: string[];
  sightings: number;
  lastSeen: number;
  createdAt: number;
}

export interface RiskEvaluation {
  score: number; // 0..100
  severity: ThreatSeverity;
  confidence: number; // 0..1
  factors: {
    frequencyScore: number;
    packetCharScore: number;
    behaviorScore: number;
    confidenceScore: number;
    intelScore: number;
    historyScore: number;
    impactScore: number;
  };
  explanation: string;
}

export interface SecurityAlert {
  id: string;
  timestamp: number;
  category: AttackCategory;
  ruleId: string;
  srcIp: string;
  dstIp: string;
  dstPort: number | null;
  protocol: ProtocolType;
  severity: ThreatSeverity;
  riskScore: number;
  confidence: number;
  reason: string;
  evidence: {
    packetCount: number;
    uniquePorts?: number;
    synRatio?: number;
    zScore?: number;
    samplePacketIds: string[];
    indicators: string[];
  };
  falsePositive: boolean;
  incidentId: string | null;
  correlatedCount: number;
}

export interface SecurityIncident {
  id: string;
  title: string;
  category: AttackCategory;
  srcIp: string;
  targetIp: string;
  severity: ThreatSeverity;
  maxRiskScore: number;
  status: IncidentStatus;
  alertIds: string[];
  summary: string;
  createdAt: number;
  updatedAt: number;
}

export interface FirewallBlock {
  id: string;
  ip: string;
  reason: string;
  status: BlockRuleStatus;
  backend: 'WIN_DEFENDER_SIM_POLICY' | 'WIN_DEFENDER_DRY_RUN' | 'WIN_DEFENDER_LIVE' | 'LINUX_NFT_POLICY';
  durationMinutes: number;
  createdAt: number;
  expiresAt: number | null;
  verifiedAt: number | null;
  alertId: string | null;
  incidentId: string | null;
  createdBy: string;
  commandPreview: string;
}

export interface DefensiveActionLog {
  id: string;
  timestamp: number;
  actionType:
    | 'AUTO_BLOCK'
    | 'MANUAL_BLOCK'
    | 'UNBLOCK'
    | 'ROLLBACK'
    | 'EXPIRY_SWEEP'
    | 'APPROVAL_QUEUED'
    | 'APPROVAL_GRANTED'
    | 'SAFEGUARD_PREVENTED'
    | 'MODE_CHANGE'
    | 'CAPTURE_CONTROL';
  targetIp: string;
  reason: string;
  source: string;
  outcome: 'SUCCESS' | 'SIMULATED_ONLY' | 'UNVERIFIED' | 'BLOCKED_BY_SAFEGUARD' | 'PENDING' | 'FAILED';
  alertId: string | null;
  firewallRuleId: string | null;
}

export interface SystemConfig {
  mode: OperationalMode;
  interfaceName: string;
  availableInterfaces: string[];
  autoBlockMinScore: number;
  autoBlockMinConfidence: number;
  defaultBlockDurationMin: number;
  analystApprovalRequired: boolean;
  protectedIps: string[];
  suspiciousPorts: number[];
  captureActive: boolean;
  hostIp: string;
  gatewayIp: string;
}

export interface ScenarioValidationResult {
  scenarioId: string;
  name: string;
  expectedAttack: boolean;
  expectedCategory: AttackCategory | null;
  detected: boolean;
  detectedCategories: AttackCategory[];
  alertsGenerated: number;
  maxRiskScore: number;
  maxSeverity: ThreatSeverity | null;
  detectionLatencyMs: number;
  preventionAction: string;
  truePositive: number;
  falsePositive: number;
  falseNegative: number;
}

export interface ValidationSuiteReport {
  runAt: number;
  modeUsed: OperationalMode;
  totalScenarios: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  detectionRate: number; // Recall 0..100
  precision: number; // 0..100
  f1Score: number; // 0..100
  avgLatencyMs: number;
  preventionSuccessRate: number;
  scenarios: ScenarioValidationResult[];
}

export interface AnalyticsSummary {
  totalPackets: number;
  totalAlerts: number;
  activeAlerts: number;
  falsePositives: number;
  falsePositiveRate: number;
  detectionAccuracy: number;
  preventionSuccessRate: number;
  severityCounts: Record<ThreatSeverity, number>;
  categoryCounts: Record<AttackCategory, number>;
  trafficTimeline: Array<{
    label: string;
    inboundPackets: number;
    outboundPackets: number;
    alerts: number;
  }>;
  protocolDistribution: Record<ProtocolType, number>;
}

export type DataOrigin = 'SIMULATED' | 'PCAP_FILE' | 'LIVE_BACKEND';

export type NavSection =
  | 'overview'
  | 'live-monitor'
  | 'threat-detection'
  | 'intrusion-prevention'
  | 'active-defence'
  | 'threat-intel'
  | 'incident-management'
  | 'security-analytics'
  | 'detection-rules'
  | 'system-config';

export interface OriginTaggedPacket extends PacketMetadata {
  origin?: DataOrigin;
}

export interface OriginTaggedAlert extends SecurityAlert {
  origin?: DataOrigin;
}

export interface OriginTaggedIncident extends SecurityIncident {
  origin?: DataOrigin;
  analystNotes?: string[];
}

export interface OriginTaggedBlock extends FirewallBlock {
  origin?: DataOrigin;
}

export type AppRunMode = 'DEMO' | 'REAL';

export interface NetworkInterfaceInfo {
  name: string;
  description: string;
  ipv4: string | null;
  mac: string | null;
  isLoopback: boolean;
  provider: string;
}

export interface TrackedConnection {
  key: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: ProtocolType;
  state: 'SYN_SENT' | 'ESTABLISHED' | 'FIN_WAIT' | 'RESET' | 'STATELESS';
  packetCount: number;
  byteCount: number;
  firstSeen: number;
  lastSeen: number;
  direction: 'INBOUND' | 'OUTBOUND' | 'INTERNAL';
}

export interface BackendHealthInfo {
  service: string;
  phase: string;
  scapy_available: boolean;
  scapy_capture_implemented: boolean;
  capture_running?: boolean;
  active_interface?: string | null;
  windows_firewall_implemented: boolean;
  auto_block_enabled?: boolean;
  detection_engine?: string;
  sqlite_ready: boolean;
  sqlite_counts: Record<string, number>;
}

export interface BackendConnectionState {
  apiUrl: string;
  connected: boolean;
  wsConnected: boolean;
  checking: boolean;
  captureRunning: boolean;
  activeInterface: string | null;
  interfaces: NetworkInterfaceInfo[];
  lastCheckedAt: number | null;
  statusMessage: string;
  backendInfo: BackendHealthInfo | null;
}

export type WebSocketTelemetryFrame =
  | {
      type: 'ENGINE_STATUS';
      origin: 'LIVE_BACKEND';
      captureRunning: boolean;
      activeInterface: string | null;
      scapyAvailable: boolean;
      message: string;
    }
  | {
      type: 'PACKET_BATCH';
      origin: 'LIVE_BACKEND';
      packets: OriginTaggedPacket[];
    }
  | {
      type: 'TRAFFIC_STATS';
      origin: 'LIVE_BACKEND';
      metrics: WindowMetrics;
      baseline: TrafficBaseline;
      connections: TrackedConnection[];
    }
  | {
      type: 'SECURITY_ALERT';
      origin: 'LIVE_BACKEND';
      alerts: OriginTaggedAlert[];
      incidents?: OriginTaggedIncident[];
    }
  | {
      type: 'CAPTURE_STATUS';
      origin: 'LIVE_BACKEND';
      captureRunning: boolean;
      interfaceName: string | null;
      error?: string | null;
    };


