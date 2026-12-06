import type { AttackCategory, RiskEvaluation, ThreatSeverity } from '../types/straffic.ts';

export interface RiskInput {
  category: AttackCategory;
  frequencyRatio: number; // observed / threshold (>= 1.0 when triggered)
  packetAnomalyRatio: number; // 0..1 (e.g., SYN imbalance, payload size, entropy)
  behaviorDeviation: number; // 0..1 (e.g., unique ports / z-score intensity)
  confidence: number; // 0..1
  intelReputation: number; // 0..100
  priorSuspiciousEvents: number; // count of earlier alerts from source IP
  targetCriticality: number; // 0..1 (e.g., auth/gateway/database port vs generic)
  summaryContext: string;
}

export function classifySeverity(score: number): ThreatSeverity {
  if (score >= 85) return 'CRITICAL';
  if (score >= 65) return 'HIGH';
  if (score >= 40) return 'MEDIUM';
  if (score >= 20) return 'LOW';
  return 'INFORMATIONAL';
}

/**
 * Module E: Threat Scoring and Classification Engine.
 * Combines 7 weighted evidence dimensions to avoid relying on single fixed thresholds.
 */
export function calculateRiskScore(input: RiskInput): RiskEvaluation {
  const frequencyScore = Math.min(20, Math.round(Math.max(0.2, input.frequencyRatio) * 10));
  const packetCharScore = Math.min(15, Math.round(Math.max(0, Math.min(1, input.packetAnomalyRatio)) * 15));
  const behaviorScore = Math.min(20, Math.round(Math.max(0, Math.min(1, input.behaviorDeviation)) * 20));
  const confidenceScore = Math.min(15, Math.round(Math.max(0, Math.min(1, input.confidence)) * 15));
  // Reputation contributes up to 12 points so it cannot trigger a CRITICAL block on its own
  const intelScore = Math.min(12, Math.round((Math.max(0, Math.min(100, input.intelReputation)) / 100) * 12));
  const historyScore = Math.min(10, input.priorSuspiciousEvents * 3);
  const impactScore = Math.min(8, Math.round(Math.max(0, Math.min(1, input.targetCriticality)) * 8));

  const rawScore =
    frequencyScore +
    packetCharScore +
    behaviorScore +
    confidenceScore +
    intelScore +
    historyScore +
    impactScore;

  const score = Math.max(0, Math.min(100, rawScore));
  const severity = classifySeverity(score);

  const factorNotes: string[] = [];
  if (frequencyScore >= 12) factorNotes.push('elevated event frequency');
  if (behaviorScore >= 12) factorNotes.push('abnormal connection behaviour');
  if (packetCharScore >= 10) factorNotes.push('suspicious packet characteristics');
  if (intelScore >= 7) factorNotes.push('corroborated threat intelligence reputation');
  if (historyScore >= 3) factorNotes.push(`${input.priorSuspiciousEvents} prior suspicious event(s)`);

  const explanation =
    `${input.summaryContext} Classified as ${severity} (Risk ${score}/100, confidence ${Math.round(
      input.confidence * 100
    )}%)` +
    (factorNotes.length > 0 ? ` due to ${factorNotes.join(', ')}.` : '.');

  return {
    score,
    severity,
    confidence: Number(input.confidence.toFixed(2)),
    factors: {
      frequencyScore,
      packetCharScore,
      behaviorScore,
      confidenceScore,
      intelScore,
      historyScore,
      impactScore,
    },
    explanation,
  };
}
