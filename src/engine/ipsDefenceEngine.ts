import type {
  DefensiveActionLog,
  DetectionRule,
  FirewallBlock,
  SecurityAlert,
  SystemConfig,
  ThreatIntelRecord,
} from '../types/straffic.ts';
import { isValidIpv4 } from './packetEngine.ts';
import { lookupIpIntelligence } from './threatIntel.ts';

export interface SafeguardCheck {
  allowed: boolean;
  reason: string;
}

/**
 * Generates sanitized, OS-ready firewall enforcement commands using strictly validated IPv4 literals.
 * Never performs raw shell interpolation.
 */
export function buildFirewallCommandPreview(ip: string, ruleNameId: string): string {
  if (!isValidIpv4(ip)) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  const safeId = ruleNameId.replace(/[^a-zA-Z0-9_-]/g, '');
  return `New-NetFirewallRule -DisplayName "STRAFFIC_BLOCK_${safeId}" -Direction Inbound -RemoteAddress ${ip} -Action Block`;
}

/**
 * Module G Safeguard Engine:
 * Prevents self-blocking of loopback, host, gateway, essential infrastructure,
 * and allowlisted addresses.
 */
export function validateBlockSafeguard(
  ip: string,
  config: SystemConfig,
  intelRecords: ThreatIntelRecord[]
): SafeguardCheck {
  if (!isValidIpv4(ip)) {
    return { allowed: false, reason: `Rejected malformed IPv4 address "${ip}".` };
  }

  const octets = ip.split('.').map(Number);
  if (octets[0] === 127) {
    return { allowed: false, reason: `Safeguard protected loopback address ${ip} (127.0.0.0/8).` };
  }
  if (ip === '0.0.0.0' || ip === '255.255.255.255' || octets[0] >= 224) {
    return { allowed: false, reason: `Safeguard protected reserved/multicast address ${ip}.` };
  }
  if (ip === config.hostIp) {
    return { allowed: false, reason: `Safeguard prevented blocking the STRAFFIC host machine (${ip}).` };
  }
  if (ip === config.gatewayIp) {
    return { allowed: false, reason: `Safeguard prevented blocking the default gateway (${ip}).` };
  }
  if (config.protectedIps.includes(ip)) {
    return { allowed: false, reason: `Safeguard protected management/infrastructure IP ${ip}.` };
  }

  const intel = lookupIpIntelligence(ip, intelRecords);
  if (intel.isAllowlisted) {
    return { allowed: false, reason: `Safeguard protected allowlisted IP ${ip} (${intel.summaryReason}).` };
  }

  return { allowed: true, reason: 'Passed all safeguard and allowlist checks.' };
}

export interface DefenceDecision {
  outcome: 'NO_ACTION_MODE' | 'BELOW_THRESHOLD' | 'DUPLICATE_SKIPPED' | 'SAFEGUARD_PREVENTED' | 'QUEUED_FOR_APPROVAL' | 'BLOCK_VERIFIED';
  block: FirewallBlock | null;
  auditLog: DefensiveActionLog | null;
}

/**
 * Module G & H: Intrusion Prevention System & Automated Defence Engine.
 * Evaluates whether an alert warrants automated enforcement based on operational mode,
 * confidence & risk thresholds, rule eligibility, safeguards, and duplicate prevention.
 */
export function evaluateAutomatedDefence(
  alert: SecurityAlert,
  rules: DetectionRule[],
  config: SystemConfig,
  existingBlocks: FirewallBlock[],
  intelRecords: ThreatIntelRecord[],
  now = Date.now()
): DefenceDecision {
  // Operational mode check: DETECTION and LEARNING never modify firewall state
  if (config.mode !== 'PREVENTION') {
    return { outcome: 'NO_ACTION_MODE', block: null, auditLog: null };
  }

  const rule = rules.find((r) => r.id === alert.ruleId);

  // Never automatically block traffic on a single weak indicator
  if (
    !rule?.autoBlockEligible ||
    alert.riskScore < config.autoBlockMinScore ||
    alert.confidence < config.autoBlockMinConfidence
  ) {
    return { outcome: 'BELOW_THRESHOLD', block: null, auditLog: null };
  }

  // Safeguard validation
  const safeguard = validateBlockSafeguard(alert.srcIp, config, intelRecords);
  if (!safeguard.allowed) {
    return {
      outcome: 'SAFEGUARD_PREVENTED',
      block: null,
      auditLog: {
        id: `act-safe-${now}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: now,
        actionType: 'SAFEGUARD_PREVENTED',
        targetIp: alert.srcIp,
        reason: safeguard.reason,
        source: 'Automated Defence Safeguard',
        outcome: 'BLOCKED_BY_SAFEGUARD',
        alertId: alert.id,
        firewallRuleId: null,
      },
    };
  }

  // Duplicate-rule prevention
  const duplicate = existingBlocks.find(
    (b) =>
      b.ip === alert.srcIp &&
      (b.status === 'VERIFIED_ACTIVE' || b.status === 'PENDING_APPROVAL')
  );
  if (duplicate) {
    return { outcome: 'DUPLICATE_SKIPPED', block: null, auditLog: null };
  }

  const ruleId = `blk-${now}-${Math.random().toString(36).slice(2, 6)}`;
  const commandPreview = buildFirewallCommandPreview(alert.srcIp, ruleId);
  const expiresAt = now + config.defaultBlockDurationMin * 60_000;

  if (config.analystApprovalRequired) {
    const pendingBlock: FirewallBlock = {
      id: ruleId,
      ip: alert.srcIp,
      reason: `${alert.category}: ${alert.reason}`,
      status: 'PENDING_APPROVAL',
      backend: 'WIN_DEFENDER_SIM_POLICY',
      durationMinutes: config.defaultBlockDurationMin,
      createdAt: now,
      expiresAt,
      verifiedAt: null,
      alertId: alert.id,
      incidentId: alert.incidentId,
      createdBy: 'Automated Defence Policy (Awaiting Analyst)',
      commandPreview,
    };
    return {
      outcome: 'QUEUED_FOR_APPROVAL',
      block: pendingBlock,
      auditLog: {
        id: `act-queue-${now}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: now,
        actionType: 'APPROVAL_QUEUED',
        targetIp: alert.srcIp,
        reason: `Queued ${alert.category} block for analyst approval (Risk ${alert.riskScore}/100).`,
        source: 'Automated Defence Engine',
        outcome: 'PENDING',
        alertId: alert.id,
        firewallRuleId: ruleId,
      },
    };
  }

  const activeBlock: FirewallBlock = {
    id: ruleId,
    ip: alert.srcIp,
    reason: `${alert.category}: ${alert.reason}`,
    status: 'VERIFIED_ACTIVE',
    backend: 'WIN_DEFENDER_SIM_POLICY',
    durationMinutes: config.defaultBlockDurationMin,
    createdAt: now,
    expiresAt,
    verifiedAt: now,
    alertId: alert.id,
    incidentId: alert.incidentId,
    createdBy: 'Automated Defence Engine',
    commandPreview,
  };

  return {
    outcome: 'BLOCK_VERIFIED',
    block: activeBlock,
    auditLog: {
      id: `act-blk-${now}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: now,
      actionType: 'AUTO_BLOCK',
      targetIp: alert.srcIp,
      reason: `Automated temporary block (${config.defaultBlockDurationMin}m) verified in enforcement policy for ${alert.category} (Risk ${alert.riskScore}/100).`,
      source: 'Automated Defence Engine',
      outcome: 'SUCCESS',
      alertId: alert.id,
      firewallRuleId: ruleId,
    },
  };
}
