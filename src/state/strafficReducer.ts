import {
  DEFAULT_DETECTION_RULES,
  detectThreats,
} from '../engine/detectionEngine';
import {
  buildFirewallCommandPreview,
  evaluateAutomatedDefence,
  validateBlockSafeguard,
} from '../engine/ipsDefenceEngine';
import {
  generateScenarioPackets,
  type ScenarioId,
} from '../engine/packetEngine';
import { DEFAULT_THREAT_INTEL } from '../engine/threatIntel';
import {
  analyzeTrafficWindow,
  createInitialBaseline,
  updateBaseline,
} from '../engine/trafficAnalyzer';
import { runControlledValidationSuite } from '../engine/validationSuite';
import type {
  AttackCategory,
  DataOrigin,
  DefensiveActionLog,
  DetectionRule,
  IncidentStatus,
  OperationalMode,
  OriginTaggedAlert,
  OriginTaggedBlock,
  OriginTaggedIncident,
  OriginTaggedPacket,
  ProtocolType,
  SystemConfig,
  ThreatIntelRecord,
  TrafficBaseline,
  ValidationSuiteReport,
  WindowMetrics,
} from '../types/straffic';

export interface TimelineBucket {
  label: string;
  inboundPackets: number;
  outboundPackets: number;
  alerts: number;
  bytes: number;
}

export interface StrafficState {
  config: SystemConfig;
  baseline: TrafficBaseline;
  windowMetrics: WindowMetrics;
  packets: OriginTaggedPacket[];
  alerts: OriginTaggedAlert[];
  incidents: OriginTaggedIncident[];
  firewallBlocks: OriginTaggedBlock[];
  defensiveLogs: DefensiveActionLog[];
  rules: DetectionRule[];
  intelRecords: ThreatIntelRecord[];
  timeline: TimelineBucket[];
  validationReport: ValidationSuiteReport | null;
  streamActive: boolean;
  lastFeedback: { kind: 'info' | 'warning' | 'error' | 'success'; text: string } | null;
}

export type StrafficAction =
  | { type: 'INJECT_PACKETS'; packets: OriginTaggedPacket[]; origin: DataOrigin; now?: number; label?: string }
  | { type: 'CHANGE_MODE'; mode: OperationalMode; now?: number }
  | { type: 'TOGGLE_STREAM'; active?: boolean }
  | { type: 'MANUAL_BLOCK'; ip: string; reason: string; durationMinutes: number; now?: number }
  | { type: 'APPROVE_BLOCK'; blockId: string; now?: number }
  | { type: 'REJECT_BLOCK'; blockId: string; now?: number }
  | { type: 'ROLLBACK_BLOCK'; blockId: string; now?: number }
  | { type: 'MARK_FALSE_POSITIVE'; alertId: string; value: boolean }
  | { type: 'ESCALATE_ALERT'; alertId: string; now?: number }
  | { type: 'UPDATE_INCIDENT_STATUS'; incidentId: string; status: IncidentStatus; note?: string; now?: number }
  | { type: 'TOGGLE_RULE'; ruleId: string }
  | { type: 'UPDATE_RULE'; ruleId: string; patch: Partial<Pick<DetectionRule, 'threshold' | 'windowSeconds' | 'autoBlockEligible' | 'enabled'>> }
  | { type: 'ADD_INTEL_RECORDS'; records: ThreatIntelRecord[] }
  | { type: 'UPDATE_INTEL_LIST_TYPE'; ip: string; listType: ThreatIntelRecord['listType'] }
  | { type: 'UPDATE_CONFIG'; patch: Partial<SystemConfig> }
  | { type: 'RUN_VALIDATION_SUITE' }
  | { type: 'CLEAR_FEEDBACK' };

export const INITIAL_SYSTEM_CONFIG: SystemConfig = {
  mode: 'PREVENTION',
  interfaceName: 'Ethernet0 (Lab Sensor)',
  availableInterfaces: [
    'Ethernet0 (Lab Sensor)',
    'Wi-Fi (802.11ac Endpoint)',
    'vEthernet (Hyper-V Switch)',
    'Loopback Pseudo-Interface 1',
  ],
  autoBlockMinScore: 70,
  autoBlockMinConfidence: 0.78,
  defaultBlockDurationMin: 30,
  analystApprovalRequired: true,
  protectedIps: ['192.168.1.1', '192.168.1.10', '10.0.0.1', '8.8.8.8'],
  suspiciousPorts: [23, 1337, 4444, 5555, 6667, 31337],
  captureActive: true,
  hostIp: '192.168.1.10',
  gatewayIp: '192.168.1.1',
};

function formatTimeLabel(ts: number): string {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function appendTimelinePoint(
  timeline: TimelineBucket[],
  packets: OriginTaggedPacket[],
  alertCount: number,
  now: number
): TimelineBucket[] {
  const inbound = packets.filter((p) => p.direction === 'INBOUND').length;
  const outbound = packets.filter((p) => p.direction === 'OUTBOUND' || p.direction === 'INTERNAL').length;
  const bytes = packets.reduce((sum, p) => sum + p.bytes, 0);
  const next: TimelineBucket = {
    label: formatTimeLabel(now),
    inboundPackets: inbound,
    outboundPackets: outbound,
    alerts: alertCount,
    bytes,
  };
  return [...timeline.slice(-15), next];
}

function correlateAlertToIncidents(
  incidents: OriginTaggedIncident[],
  alert: OriginTaggedAlert,
  origin: DataOrigin,
  now: number
): { incidents: OriginTaggedIncident[]; incidentId: string } {
  const existingIdx = incidents.findIndex(
    (inc) =>
      inc.srcIp === alert.srcIp &&
      inc.status !== 'RESOLVED' &&
      inc.status !== 'FALSE_POSITIVE'
  );

  if (existingIdx >= 0) {
    const current = incidents[existingIdx];
    const updated: OriginTaggedIncident = {
      ...current,
      maxRiskScore: Math.max(current.maxRiskScore, alert.riskScore),
      severity:
        alert.riskScore >= current.maxRiskScore ? alert.severity : current.severity,
      alertIds: current.alertIds.includes(alert.id)
        ? current.alertIds
        : [...current.alertIds, alert.id],
      updatedAt: now,
    };
    const copy = [...incidents];
    copy[existingIdx] = updated;
    return { incidents: copy, incidentId: updated.id };
  }

  const newId = `inc-${now}-${incidents.length + 1}`;
  const created: OriginTaggedIncident = {
    id: newId,
    title: `${alert.category.replace(/_/g, ' ')} from ${alert.srcIp}`,
    category: alert.category,
    srcIp: alert.srcIp,
    targetIp: alert.dstIp,
    severity: alert.severity,
    maxRiskScore: alert.riskScore,
    status: 'OPEN',
    alertIds: [alert.id],
    summary: alert.reason,
    createdAt: now,
    updatedAt: now,
    origin,
    analystNotes: [],
  };
  return { incidents: [created, ...incidents], incidentId: newId };
}

function processPacketBatch(
  state: StrafficState,
  incoming: OriginTaggedPacket[],
  origin: DataOrigin,
  now: number,
  label?: string
): StrafficState {
  const taggedPackets: OriginTaggedPacket[] = incoming.map((p) => ({
    ...p,
    origin,
  }));

  const combinedPackets = [...taggedPackets, ...state.packets].slice(0, 450);
  const windowMetrics = analyzeTrafficWindow(combinedPackets, 10_000, now);

  const priorAlertsByIp = new Map<string, number>();
  for (const a of state.alerts) {
    if (!a.falsePositive) {
      priorAlertsByIp.set(a.srcIp, (priorAlertsByIp.get(a.srcIp) ?? 0) + 1);
    }
  }

  const detected = detectThreats(taggedPackets, {
    rules: state.rules,
    baseline: state.baseline,
    intelRecords: state.intelRecords,
    config: state.config,
    priorAlertsByIp,
    now,
  });

  const nextBaseline =
    state.config.mode === 'LEARNING' || detected.length === 0
      ? updateBaseline(state.baseline, windowMetrics)
      : state.baseline;

  let nextIncidents = [...state.incidents];
  let nextBlocks = [...state.firewallBlocks];
  let nextLogs = [...state.defensiveLogs];

  const taggedAlerts: OriginTaggedAlert[] = detected.map((alert) => {
    let linkedIncidentId: string | null = alert.incidentId;

    if (alert.riskScore >= 65) {
      const corr = correlateAlertToIncidents(
        nextIncidents,
        { ...alert, origin },
        origin,
        now
      );
      nextIncidents = corr.incidents;
      linkedIncidentId = corr.incidentId;
    }

    const enrichedAlert: OriginTaggedAlert = {
      ...alert,
      incidentId: linkedIncidentId,
      origin,
    };

    const decision = evaluateAutomatedDefence(
      enrichedAlert,
      state.rules,
      state.config,
      nextBlocks,
      state.intelRecords,
      now
    );

    if (decision.block) {
      nextBlocks = [{ ...decision.block, origin }, ...nextBlocks];
    }
    if (decision.auditLog) {
      nextLogs = [decision.auditLog, ...nextLogs];
    }

    return enrichedAlert;
  });

  const nextAlerts = [...taggedAlerts, ...state.alerts].slice(0, 200);
  const nextTimeline = appendTimelinePoint(state.timeline, taggedPackets, taggedAlerts.length, now);

  const feedbackText = label
    ? `${label}: ${taggedPackets.length} packets inspected (${origin}); ${taggedAlerts.length} alert(s) triggered.`
    : null;

  return {
    ...state,
    baseline: nextBaseline,
    windowMetrics,
    packets: combinedPackets,
    alerts: nextAlerts,
    incidents: nextIncidents,
    firewallBlocks: nextBlocks,
    defensiveLogs: nextLogs.slice(0, 250),
    timeline: nextTimeline,
    lastFeedback: feedbackText
      ? {
          kind: taggedAlerts.length > 0 ? 'warning' : 'info',
          text: feedbackText,
        }
      : state.lastFeedback,
  };
}

export function createInitialStrafficState(now = Date.now()): StrafficState {
  const baseline = createInitialBaseline();
  const rules = DEFAULT_DETECTION_RULES.map((r) => ({ ...r, updatedAt: now - 3600_000 }));
  const intelRecords = DEFAULT_THREAT_INTEL.map((r) => ({ ...r }));

  // Build deterministic initial lab timeline (last 8 intervals)
  const timeline: TimelineBucket[] = [];
  let packets: OriginTaggedPacket[] = [];

  const baselineSeed: Array<{ offsetSec: number; scenario: ScenarioId }> = [
    { offsetSec: 180, scenario: 'NORMAL_BASELINE' },
    { offsetSec: 150, scenario: 'NORMAL_BASELINE' },
    { offsetSec: 120, scenario: 'PORT_SCAN' },
    { offsetSec: 90, scenario: 'NORMAL_BASELINE' },
    { offsetSec: 60, scenario: 'BRUTE_FORCE' },
    { offsetSec: 40, scenario: 'DNS_ANOMALY' },
    { offsetSec: 20, scenario: 'NORMAL_BASELINE' },
    { offsetSec: 5, scenario: 'MALICIOUS_IP' },
  ];

  let state: StrafficState = {
    config: { ...INITIAL_SYSTEM_CONFIG },
    baseline,
    windowMetrics: analyzeTrafficWindow([], 10_000, now),
    packets,
    alerts: [],
    incidents: [],
    firewallBlocks: [],
    defensiveLogs: [],
    rules,
    intelRecords,
    timeline,
    validationReport: null,
    streamActive: false,
    lastFeedback: null,
  };

  for (const step of baselineSeed) {
    const t = now - step.offsetSec * 1000;
    const batch = generateScenarioPackets(step.scenario, {
      baseTime: t,
      interfaceName: INITIAL_SYSTEM_CONFIG.interfaceName,
      hostIp: INITIAL_SYSTEM_CONFIG.hostIp,
    });
    state = processPacketBatch(state, batch, 'SIMULATED', t);
  }

  state.validationReport = runControlledValidationSuite(
    state.rules,
    state.config,
    state.intelRecords
  );
  state.lastFeedback = null;
  return state;
}

export function strafficReducer(state: StrafficState, action: StrafficAction): StrafficState {
  const now = 'now' in action && action.now ? action.now : Date.now();

  switch (action.type) {
    case 'INJECT_PACKETS':
      return processPacketBatch(state, action.packets, action.origin, now, action.label);

    case 'CHANGE_MODE': {
      if (state.config.mode === action.mode) return state;
      const log: DefensiveActionLog = {
        id: `act-mode-${now}`,
        timestamp: now,
        actionType: 'MODE_CHANGE',
        targetIp: state.config.hostIp,
        reason: `Operational mode transitioned from ${state.config.mode} to ${action.mode}.`,
        source: 'SOC Analyst Console',
        outcome: 'SUCCESS',
        alertId: null,
        firewallRuleId: null,
      };
      return {
        ...state,
        config: { ...state.config, mode: action.mode },
        defensiveLogs: [log, ...state.defensiveLogs],
        lastFeedback: {
          kind: 'info',
          text:
            action.mode === 'PREVENTION'
              ? 'Operational mode set to PREVENTION (automated policy queuing/enforcement active).'
              : action.mode === 'LEARNING'
                ? 'Operational mode set to LEARNING (baseline calibration only; firewall changes disabled).'
                : 'Operational mode set to DETECTION (alert-only passive monitoring).',
        },
      };
    }

    case 'TOGGLE_STREAM': {
      const nextActive = action.active ?? !state.streamActive;
      return {
        ...state,
        streamActive: nextActive,
        lastFeedback: {
          kind: 'info',
          text: nextActive
            ? 'Simulated lab packet stream started (marked SIMULATED).'
            : 'Simulated lab packet stream paused.',
        },
      };
    }

    case 'MANUAL_BLOCK': {
      const cleanIp = action.ip.trim();
      const safeguard = validateBlockSafeguard(cleanIp, state.config, state.intelRecords);
      if (!safeguard.allowed) {
        const log: DefensiveActionLog = {
          id: `act-safe-${now}`,
          timestamp: now,
          actionType: 'SAFEGUARD_PREVENTED',
          targetIp: cleanIp || 'invalid',
          reason: safeguard.reason,
          source: 'Manual Analyst Block',
          outcome: 'BLOCKED_BY_SAFEGUARD',
          alertId: null,
          firewallRuleId: null,
        };
        return {
          ...state,
          defensiveLogs: [log, ...state.defensiveLogs],
          lastFeedback: { kind: 'error', text: safeguard.reason },
        };
      }

      const duplicate = state.firewallBlocks.find(
        (b) => b.ip === cleanIp && (b.status === 'VERIFIED_ACTIVE' || b.status === 'PENDING_APPROVAL')
      );
      if (duplicate) {
        return {
          ...state,
          lastFeedback: {
            kind: 'warning',
            text: `An active or pending policy rule already exists for ${cleanIp}.`,
          },
        };
      }

      const ruleId = `blk-man-${now}`;
      const commandPreview = buildFirewallCommandPreview(cleanIp, ruleId);
      const duration = Math.max(1, action.durationMinutes || state.config.defaultBlockDurationMin);
      const block: OriginTaggedBlock = {
        id: ruleId,
        ip: cleanIp,
        reason: action.reason.trim() || 'Manual SOC analyst containment policy',
        status: 'VERIFIED_ACTIVE',
        backend: 'WIN_DEFENDER_SIM_POLICY',
        durationMinutes: duration,
        createdAt: now,
        expiresAt: now + duration * 60_000,
        verifiedAt: now,
        alertId: null,
        incidentId: null,
        createdBy: 'SOC Analyst (Simulated Policy)',
        commandPreview,
        origin: 'SIMULATED',
      };
      const log: DefensiveActionLog = {
        id: `act-man-${now}`,
        timestamp: now,
        actionType: 'MANUAL_BLOCK',
        targetIp: cleanIp,
        reason: `Created simulated Defender Firewall policy (${duration}m): ${block.reason}`,
        source: 'Manual Analyst Block',
        outcome: 'SUCCESS',
        alertId: null,
        firewallRuleId: ruleId,
      };
      return {
        ...state,
        firewallBlocks: [block, ...state.firewallBlocks],
        defensiveLogs: [log, ...state.defensiveLogs],
        lastFeedback: {
          kind: 'success',
          text: `Policy rule staged for ${cleanIp} (WIN_DEFENDER_SIM_POLICY — live OS execution requires Windows FastAPI Phase 2).`,
        },
      };
    }

    case 'APPROVE_BLOCK': {
      const target = state.firewallBlocks.find((b) => b.id === action.blockId);
      if (!target || target.status !== 'PENDING_APPROVAL') return state;
      const safeguard = validateBlockSafeguard(target.ip, state.config, state.intelRecords);
      if (!safeguard.allowed) {
        return {
          ...state,
          lastFeedback: { kind: 'error', text: safeguard.reason },
        };
      }
      const nextBlocks = state.firewallBlocks.map((b) =>
        b.id === action.blockId
          ? {
              ...b,
              status: 'VERIFIED_ACTIVE' as const,
              verifiedAt: now,
              createdBy: `${b.createdBy} · Approved`,
            }
          : b
      );
      const log: DefensiveActionLog = {
        id: `act-app-${now}`,
        timestamp: now,
        actionType: 'APPROVAL_GRANTED',
        targetIp: target.ip,
        reason: `Analyst approved queued containment rule ${target.id}.`,
        source: 'IPS Approval Queue',
        outcome: 'SUCCESS',
        alertId: target.alertId,
        firewallRuleId: target.id,
      };
      return {
        ...state,
        firewallBlocks: nextBlocks,
        defensiveLogs: [log, ...state.defensiveLogs],
        lastFeedback: {
          kind: 'success',
          text: `Approved policy rule for ${target.ip}.`,
        },
      };
    }

    case 'REJECT_BLOCK':
    case 'ROLLBACK_BLOCK': {
      const target = state.firewallBlocks.find((b) => b.id === action.blockId);
      if (!target) return state;
      const isRollback = action.type === 'ROLLBACK_BLOCK';
      const nextBlocks = state.firewallBlocks.map((b) =>
        b.id === action.blockId ? { ...b, status: 'ROLLED_BACK' as const } : b
      );
      const log: DefensiveActionLog = {
        id: `act-rb-${now}`,
        timestamp: now,
        actionType: isRollback ? 'ROLLBACK' : 'UNBLOCK',
        targetIp: target.ip,
        reason: isRollback
          ? `Rolled back policy rule ${target.id} for ${target.ip}.`
          : `Analyst rejected queued block proposal for ${target.ip}.`,
        source: 'Active Defence Console',
        outcome: 'SUCCESS',
        alertId: target.alertId,
        firewallRuleId: target.id,
      };
      return {
        ...state,
        firewallBlocks: nextBlocks,
        defensiveLogs: [log, ...state.defensiveLogs],
        lastFeedback: {
          kind: 'info',
          text: isRollback
            ? `Rolled back rule for ${target.ip}.`
            : `Dismissed pending block proposal for ${target.ip}.`,
        },
      };
    }

    case 'MARK_FALSE_POSITIVE': {
      return {
        ...state,
        alerts: state.alerts.map((a) =>
          a.id === action.alertId ? { ...a, falsePositive: action.value } : a
        ),
        lastFeedback: {
          kind: 'info',
          text: action.value
            ? 'Alert marked as False Positive for precision tracking.'
            : 'Alert restored to active triage.',
        },
      };
    }

    case 'ESCALATE_ALERT': {
      const alert = state.alerts.find((a) => a.id === action.alertId);
      if (!alert) return state;
      const corr = correlateAlertToIncidents(
        state.incidents,
        alert,
        alert.origin ?? 'SIMULATED',
        now
      );
      return {
        ...state,
        incidents: corr.incidents,
        alerts: state.alerts.map((a) =>
          a.id === alert.id ? { ...a, incidentId: corr.incidentId } : a
        ),
        lastFeedback: {
          kind: 'success',
          text: `Alert linked to incident ${corr.incidentId}.`,
        },
      };
    }

    case 'UPDATE_INCIDENT_STATUS': {
      return {
        ...state,
        incidents: state.incidents.map((inc) =>
          inc.id === action.incidentId
            ? {
                ...inc,
                status: action.status,
                updatedAt: now,
                analystNotes: action.note?.trim()
                  ? [...(inc.analystNotes ?? []), `${formatTimeLabel(now)} — ${action.note.trim()}`]
                  : inc.analystNotes,
              }
            : inc
        ),
        lastFeedback: {
          kind: 'info',
          text: `Incident ${action.incidentId} updated to ${action.status}.`,
        },
      };
    }

    case 'TOGGLE_RULE': {
      return {
        ...state,
        rules: state.rules.map((r) =>
          r.id === action.ruleId ? { ...r, enabled: !r.enabled, updatedAt: now } : r
        ),
      };
    }

    case 'UPDATE_RULE': {
      return {
        ...state,
        rules: state.rules.map((r) =>
          r.id === action.ruleId ? { ...r, ...action.patch, updatedAt: now } : r
        ),
      };
    }

    case 'ADD_INTEL_RECORDS': {
      const merged = new Map<string, ThreatIntelRecord>();
      for (const r of state.intelRecords) merged.set(r.ip, r);
      for (const r of action.records) merged.set(r.ip, r);
      return {
        ...state,
        intelRecords: Array.from(merged.values()).sort((a, b) => b.reputationScore - a.reputationScore),
        lastFeedback: {
          kind: 'success',
          text: `Imported ${action.records.length} validated IPv4 intelligence record(s).`,
        },
      };
    }

    case 'UPDATE_INTEL_LIST_TYPE': {
      return {
        ...state,
        intelRecords: state.intelRecords.map((r) =>
          r.ip === action.ip ? { ...r, listType: action.listType, lastSeen: now } : r
        ),
      };
    }

    case 'UPDATE_CONFIG': {
      return {
        ...state,
        config: { ...state.config, ...action.patch },
        lastFeedback: { kind: 'info', text: 'System configuration updated.' },
      };
    }

    case 'RUN_VALIDATION_SUITE': {
      const report = runControlledValidationSuite(
        state.rules,
        state.config,
        state.intelRecords
      );
      return {
        ...state,
        validationReport: report,
        lastFeedback: {
          kind: 'success',
          text: `Validation suite completed: ${report.detectionRate}% Recall, ${report.precision}% Precision, F1 ${report.f1Score}%.`,
        },
      };
    }

    case 'CLEAR_FEEDBACK':
      return { ...state, lastFeedback: null };

    default:
      return state;
  }
}

export function computeSeverityCounts(alerts: OriginTaggedAlert[]) {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };
  for (const a of alerts) {
    if (!a.falsePositive) counts[a.severity]++;
  }
  return counts;
}

export function computeCategoryCounts(alerts: OriginTaggedAlert[]): Record<AttackCategory, number> {
  const counts: Record<AttackCategory, number> = {
    PORT_SCAN: 0,
    SYN_FLOOD: 0,
    CONNECTION_SPIKE: 0,
    BRUTE_FORCE: 0,
    ARP_SPOOFING: 0,
    DNS_ANOMALY: 0,
    ICMP_ANOMALY: 0,
    OUTBOUND_ANOMALY: 0,
    MALICIOUS_IP: 0,
    SUSPICIOUS_PORT: 0,
  };
  for (const a of alerts) {
    if (!a.falsePositive) counts[a.category]++;
  }
  return counts;
}

export function computeProtocolDistribution(packets: OriginTaggedPacket[]): Record<ProtocolType, number> {
  const dist: Record<ProtocolType, number> = {
    TCP: 0,
    UDP: 0,
    ICMP: 0,
    ARP: 0,
    DNS: 0,
    AUTH: 0,
  };
  for (const p of packets) {
    dist[p.protocol] = (dist[p.protocol] ?? 0) + 1;
  }
  return dist;
}
