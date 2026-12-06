import type {
  AttackCategory,
  DetectionRule,
  FirewallBlock,
  ScenarioValidationResult,
  SystemConfig,
  ThreatIntelRecord,
  ValidationSuiteReport,
} from '../types/straffic.ts';
import { detectThreats } from './detectionEngine.ts';
import { evaluateAutomatedDefence } from './ipsDefenceEngine.ts';
import { generateScenarioPackets, type ScenarioId } from './packetEngine.ts';
import { createInitialBaseline } from './trafficAnalyzer.ts';

interface ScenarioSpec {
  id: ScenarioId;
  name: string;
  expectedAttack: boolean;
  expectedCategory: AttackCategory | null;
}

export const VALIDATION_SCENARIOS: ScenarioSpec[] = [
  { id: 'NORMAL_BASELINE', name: 'Normal HTTPS/DNS Baseline Traffic', expectedAttack: false, expectedCategory: null },
  { id: 'PORT_SCAN', name: 'Multi-Port TCP SYN Scan', expectedAttack: true, expectedCategory: 'PORT_SCAN' },
  { id: 'SYN_FLOOD', name: 'TCP SYN Flood Burst', expectedAttack: true, expectedCategory: 'SYN_FLOOD' },
  { id: 'CONNECTION_SPIKE', name: 'Abnormal Connection Rate Spike', expectedAttack: true, expectedCategory: 'CONNECTION_SPIKE' },
  { id: 'BRUTE_FORCE', name: 'SSH Brute-Force Failed Logins', expectedAttack: true, expectedCategory: 'BRUTE_FORCE' },
  { id: 'ARP_SPOOFING', name: 'ARP IP-MAC Conflict Spoofing', expectedAttack: true, expectedCategory: 'ARP_SPOOFING' },
  { id: 'DNS_ANOMALY', name: 'High-Entropy DNS Tunnelling & NXDOMAIN', expectedAttack: true, expectedCategory: 'DNS_ANOMALY' },
  { id: 'ICMP_ANOMALY', name: 'Oversized ICMP Echo Flood', expectedAttack: true, expectedCategory: 'ICMP_ANOMALY' },
  { id: 'OUTBOUND_ANOMALY', name: 'Suspicious Outbound C2 Beaconing', expectedAttack: true, expectedCategory: 'OUTBOUND_ANOMALY' },
  { id: 'MALICIOUS_IP', name: 'Known Malicious IOC & Suspicious Port', expectedAttack: true, expectedCategory: 'MALICIOUS_IP' },
];

/**
 * Controlled Testing & Validation Framework (Section 8).
 * Runs labeled ground-truth scenarios through the real detection & IPS engines
 * and computes Precision, Recall (Detection Rate), F1 Score, and Latency.
 */
export function runControlledValidationSuite(
  rules: DetectionRule[],
  config: SystemConfig,
  intelRecords: ThreatIntelRecord[]
): ValidationSuiteReport {
  const baseline = createInitialBaseline();
  const results: ScenarioValidationResult[] = [];
  let truePositives = 0;
  let falsePositives = 0;
  let falseNegatives = 0;
  let totalLatency = 0;
  let preventionTriggered = 0;
  let preventionExpected = 0;

  // Test prevention logic under PREVENTION mode copy if running validation
  const simConfig: SystemConfig = {
    ...config,
    analystApprovalRequired: false,
  };

  for (const spec of VALIDATION_SCENARIOS) {
    const packets = generateScenarioPackets(spec.id, {
      interfaceName: config.interfaceName,
      hostIp: config.hostIp,
    });

    const t0 = performance.now();
    const alerts = detectThreats(packets, {
      rules,
      baseline,
      intelRecords,
      config: simConfig,
    });
    const latency = Math.max(0.1, Number((performance.now() - t0).toFixed(2)));
    totalLatency += latency;

    const detectedCats = Array.from(new Set(alerts.map((a) => a.category)));
    const expectedMatched = spec.expectedCategory
      ? detectedCats.includes(spec.expectedCategory)
      : false;

    let tp = 0;
    let fp = 0;
    let fn = 0;

    if (spec.expectedAttack) {
      if (expectedMatched) {
        tp = 1;
        truePositives++;
      } else {
        fn = 1;
        falseNegatives++;
      }
    } else {
      if (alerts.length > 0) {
        fp = alerts.length;
        falsePositives += alerts.length;
      }
    }

    let preventionAction = 'None (Benign / Monitor Only)';
    if (alerts.length > 0 && spec.expectedAttack) {
      const topAlert = alerts[0];
      const rule = rules.find((r) => r.id === topAlert.ruleId);
      if (simConfig.mode === 'PREVENTION' && rule?.autoBlockEligible && topAlert.riskScore >= simConfig.autoBlockMinScore) {
        preventionExpected++;
        const blocks: FirewallBlock[] = [];
        const decision = evaluateAutomatedDefence(topAlert, rules, simConfig, blocks, intelRecords);
        preventionAction = decision.outcome;
        if (decision.outcome === 'BLOCK_VERIFIED') {
          preventionTriggered++;
        }
      } else {
        preventionAction = `Mode=${simConfig.mode} (Alert Only)`;
      }
    }

    results.push({
      scenarioId: spec.id,
      name: spec.name,
      expectedAttack: spec.expectedAttack,
      expectedCategory: spec.expectedCategory,
      detected: spec.expectedAttack ? expectedMatched : alerts.length > 0,
      detectedCategories: detectedCats,
      alertsGenerated: alerts.length,
      maxRiskScore: alerts[0]?.riskScore ?? 0,
      maxSeverity: alerts[0]?.severity ?? null,
      detectionLatencyMs: latency,
      preventionAction,
      truePositive: tp,
      falsePositive: fp,
      falseNegative: fn,
    });
  }

  const recall =
    truePositives + falseNegatives > 0
      ? Number(((truePositives / (truePositives + falseNegatives)) * 100).toFixed(1))
      : 100;
  const precision =
    truePositives + falsePositives > 0
      ? Number(((truePositives / (truePositives + falsePositives)) * 100).toFixed(1))
      : 100;
  const f1Score =
    precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(1))
      : 0;

  return {
    runAt: Date.now(),
    modeUsed: simConfig.mode,
    totalScenarios: VALIDATION_SCENARIOS.length,
    truePositives,
    falsePositives,
    falseNegatives,
    detectionRate: recall,
    precision,
    f1Score,
    avgLatencyMs: Number((totalLatency / VALIDATION_SCENARIOS.length).toFixed(2)),
    preventionSuccessRate:
      preventionExpected > 0
        ? Number(((preventionTriggered / preventionExpected) * 100).toFixed(1))
        : 100,
    scenarios: results,
  };
}
