import type { ThreatIntelRecord } from '../types/straffic.ts';
import { isValidIpv4 } from './packetEngine.ts';

export const DEFAULT_THREAT_INTEL: ThreatIntelRecord[] = [
  {
    ip: '185.220.101.42',
    reputationScore: 92,
    listType: 'BLOCKLIST',
    category: 'Known C2 / Tor Exit Abuse',
    source: 'STRAFFIC Internal Feed',
    reasons: [
      'Repeated external scans targeting administrative ports',
      'Matched historical malware command-and-control indicator feed',
    ],
    sightings: 14,
    lastSeen: Date.now() - 3600_000,
    createdAt: Date.now() - 86400_000 * 5,
  },
  {
    ip: '45.155.205.91',
    reputationScore: 84,
    listType: 'WATCHLIST',
    category: 'Suspicious Egress Endpoint',
    source: 'Community IOC Import',
    reasons: [
      'Observed in periodic beaconing telemetry reports',
      'Elevated risk score; requires behavioural correlation before blocking',
    ],
    sightings: 6,
    lastSeen: Date.now() - 7200_000,
    createdAt: Date.now() - 86400_000 * 3,
  },
  {
    ip: '198.51.100.44',
    reputationScore: 76,
    listType: 'WATCHLIST',
    category: 'Reconnaissance Scanner',
    source: 'Local Honeypot Telemetry',
    reasons: ['Previous multi-port SYN probing activity observed'],
    sightings: 3,
    lastSeen: Date.now() - 14400_000,
    createdAt: Date.now() - 86400_000 * 2,
  },
  {
    ip: '1.1.1.1',
    reputationScore: 2,
    listType: 'ALLOWLIST',
    category: 'Trusted DNS Resolver',
    source: 'System Baseline Allowlist',
    reasons: ['Primary authoritative recursive DNS resolver'],
    sightings: 420,
    lastSeen: Date.now() - 60_000,
    createdAt: Date.now() - 86400_000 * 30,
  },
  {
    ip: '192.168.1.1',
    reputationScore: 0,
    listType: 'ALLOWLIST',
    category: 'Default Gateway',
    source: 'Protected Infrastructure',
    reasons: ['Core local network gateway protected against automated isolation'],
    sightings: 900,
    lastSeen: Date.now() - 30_000,
    createdAt: Date.now() - 86400_000 * 30,
  },
];

export interface IntelLookupResult {
  record: ThreatIntelRecord | null;
  isAllowlisted: boolean;
  isBlocklisted: boolean;
  reputationScore: number;
  summaryReason: string;
}

/**
 * Module D: Threat Intelligence Engine.
 * Reputation data informs risk scoring and analyst context,
 * but never acts as sole proof for automated blocking.
 */
export function lookupIpIntelligence(
  ip: string,
  intelRecords: ThreatIntelRecord[]
): IntelLookupResult {
  const match = intelRecords.find((r) => r.ip === ip) ?? null;
  if (!match) {
    return {
      record: null,
      isAllowlisted: false,
      isBlocklisted: false,
      reputationScore: 0,
      summaryReason: 'No prior threat intelligence records found for this IP.',
    };
  }

  return {
    record: match,
    isAllowlisted: match.listType === 'ALLOWLIST',
    isBlocklisted: match.listType === 'BLOCKLIST',
    reputationScore: match.reputationScore,
    summaryReason:
      match.reasons.length > 0
        ? match.reasons.join('; ')
        : `${match.category} (${match.source})`,
  };
}

/**
 * Parses manually imported IOC intelligence feeds (JSON array or CSV/text lines).
 * Validates every IPv4 strictly and rejects invalid rows safely.
 */
export function parseIntelFeedInput(
  rawText: string,
  sourceName = 'Manual Feed Import'
): { imported: ThreatIntelRecord[]; rejectedCount: number } {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { imported: [], rejectedCount: 0 };
  }

  const now = Date.now();
  const imported: ThreatIntelRecord[] = [];
  let rejectedCount = 0;

  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (!item || typeof item.ip !== 'string' || !isValidIpv4(item.ip)) {
            rejectedCount++;
            continue;
          }
          const score = Math.max(0, Math.min(100, Number(item.reputationScore ?? 70)));
          const listType =
            item.listType === 'ALLOWLIST' ||
            item.listType === 'BLOCKLIST' ||
            item.listType === 'WATCHLIST' ||
            item.listType === 'NEUTRAL'
              ? item.listType
              : score >= 80
                ? 'BLOCKLIST'
                : 'WATCHLIST';
          imported.push({
            ip: item.ip.trim(),
            reputationScore: Number.isFinite(score) ? score : 70,
            listType,
            category: typeof item.category === 'string' && item.category.trim() ? item.category.trim() : 'Imported IOC',
            source: sourceName,
            reasons: Array.isArray(item.reasons)
              ? item.reasons.filter((r: unknown): r is string => typeof r === 'string' && r.trim().length > 0)
              : [typeof item.reason === 'string' && item.reason.trim() ? item.reason.trim() : 'Imported via threat feed'],
            sightings: 1,
            lastSeen: now,
            createdAt: now,
          });
        }
        return { imported, rejectedCount };
      }
    } catch {
      // Fall through to line-based parsing
    }
  }

  const lines = trimmed.split(/\r?\n/);
  for (const line of lines) {
    const clean = line.trim();
    if (!clean || clean.startsWith('#')) continue;

    // Supports: "ip" OR "ip,score,category,reason"
    const parts = clean.split(',').map((s) => s.trim());
    const ip = parts[0];
    if (!isValidIpv4(ip)) {
      rejectedCount++;
      continue;
    }

    const parsedScore = parts[1] !== undefined ? Number(parts[1]) : 75;
    const score = Number.isFinite(parsedScore) ? Math.max(0, Math.min(100, parsedScore)) : 75;
    const category = parts[2] || 'Imported Indicator';
    const reason = parts[3] || `Imported from ${sourceName}`;

    imported.push({
      ip,
      reputationScore: score,
      listType: score >= 80 ? 'BLOCKLIST' : 'WATCHLIST',
      category,
      source: sourceName,
      reasons: [reason],
      sightings: 1,
      lastSeen: now,
      createdAt: now,
    });
  }

  return { imported, rejectedCount };
}
