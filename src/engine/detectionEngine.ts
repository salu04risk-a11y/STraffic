import type {
  AttackCategory,
  DetectionRule,
  PacketMetadata,
  SecurityAlert,
  SystemConfig,
  ThreatIntelRecord,
  TrafficBaseline,
} from '../types/straffic.ts';
import { calculateRiskScore } from './riskScoring.ts';
import { lookupIpIntelligence } from './threatIntel.ts';
import { analyzeTrafficWindow, computeZScore } from './trafficAnalyzer.ts';

export const DEFAULT_DETECTION_RULES: DetectionRule[] = [
  {
    id: 'rule-port-scan',
    category: 'PORT_SCAN',
    name: 'Multi-Port Reconnaissance Scan',
    description: 'Detects a source IP probing an unusual number of unique destination ports within the analysis window.',
    enabled: true,
    threshold: 10,
    windowSeconds: 30,
    baseWeight: 0.85,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-syn-flood',
    category: 'SYN_FLOOD',
    name: 'TCP SYN Flood Indicator',
    description: 'Detects sustained half-open TCP SYN bursts with low ACK completion ratios.',
    enabled: true,
    threshold: 25,
    windowSeconds: 15,
    baseWeight: 0.92,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-conn-spike',
    category: 'CONNECTION_SPIKE',
    name: 'Statistical Connection Rate Anomaly',
    description: 'Uses rolling baseline mean and standard deviation to identify abnormal traffic spikes (z-score >= threshold).',
    enabled: true,
    threshold: 3,
    windowSeconds: 30,
    baseWeight: 0.78,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-brute-force',
    category: 'BRUTE_FORCE',
    name: 'Authentication Brute-Force Attempt',
    description: 'Detects repeated failed login attempts from authorised authentication log sources.',
    enabled: true,
    threshold: 5,
    windowSeconds: 60,
    baseWeight: 0.88,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-arp-spoof',
    category: 'ARP_SPOOFING',
    name: 'ARP Binding Conflict / Spoofing',
    description: 'Detects multiple distinct MAC addresses claiming ownership of the same IPv4 address.',
    enabled: true,
    threshold: 2,
    windowSeconds: 60,
    baseWeight: 0.9,
    autoBlockEligible: false,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-dns-anomaly',
    category: 'DNS_ANOMALY',
    name: 'DNS Tunnelling & NXDOMAIN Surge',
    description: 'Identifies high-entropy/oversized DNS query labels or elevated NXDOMAIN failure bursts.',
    enabled: true,
    threshold: 4,
    windowSeconds: 30,
    baseWeight: 0.82,
    autoBlockEligible: false,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-icmp-anomaly',
    category: 'ICMP_ANOMALY',
    name: 'Suspicious ICMP Echo / Payload Activity',
    description: 'Flags high-rate ICMP echo floods or abnormally large ICMP payloads.',
    enabled: true,
    threshold: 15,
    windowSeconds: 20,
    baseWeight: 0.76,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-outbound-anomaly',
    category: 'OUTBOUND_ANOMALY',
    name: 'Unusual Outbound Beaconing / Exfiltration',
    description: 'Detects repetitive outbound flows or high-volume egress to non-standard external ports.',
    enabled: true,
    threshold: 8,
    windowSeconds: 60,
    baseWeight: 0.8,
    autoBlockEligible: false,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-malicious-ip',
    category: 'MALICIOUS_IP',
    name: 'Known Threat Intelligence IOC Match',
    description: 'Correlates active network peers against internal blocklists/watchlists without sole-proof auto-blocking.',
    enabled: true,
    threshold: 1,
    windowSeconds: 60,
    baseWeight: 0.72,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
  {
    id: 'rule-suspicious-port',
    category: 'SUSPICIOUS_PORT',
    name: 'Repeated Connections to Suspicious Ports',
    description: 'Flags repeated connection attempts targeting high-risk or backdoor ports (e.g. 4444, 1337, 31337, 23).',
    enabled: true,
    threshold: 4,
    windowSeconds: 45,
    baseWeight: 0.84,
    autoBlockEligible: true,
    updatedAt: Date.now(),
  },
];

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export interface DetectionContext {
  rules: DetectionRule[];
  baseline: TrafficBaseline;
  intelRecords: ThreatIntelRecord[];
  config: SystemConfig;
  priorAlertsByIp?: Map<string, number>;
  now?: number;
}

/**
 * Module C: Custom Threat Detection Engine.
 * Executes all 10 independent detection algorithms (signature, behavioural, threshold,
 * statistical baseline anomaly, and correlation) against captured packet metadata.
 */
export function detectThreats(
  packets: PacketMetadata[],
  ctx: DetectionContext
): SecurityAlert[] {
  if (packets.length === 0) return [];

  const now = ctx.now ?? Date.now();
  const ruleByCategory = new Map<AttackCategory, DetectionRule>();
  for (const rule of ctx.rules) {
    ruleByCategory.set(rule.category, rule);
  }

  const alerts: SecurityAlert[] = [];
  const priorCounts = new Map<string, number>(ctx.priorAlertsByIp ?? []);

  const addAlert = (
    category: AttackCategory,
    srcIp: string,
    dstIp: string,
    dstPort: number | null,
    protocol: PacketMetadata['protocol'],
    riskInput: Parameters<typeof calculateRiskScore>[0],
    evidence: SecurityAlert['evidence']
  ) => {
    const rule = ruleByCategory.get(category);
    if (!rule || !rule.enabled) return;

    const intel = lookupIpIntelligence(srcIp, ctx.intelRecords);
    const dstIntel = lookupIpIntelligence(dstIp, ctx.intelRecords);

    // Allowlisted trusted infrastructure suppresses benign noise except ARP conflict
    if (intel.isAllowlisted && category !== 'ARP_SPOOFING') {
      return;
    }

    const prior = priorCounts.get(srcIp) ?? 0;
    const evaluation = calculateRiskScore({
      ...riskInput,
      intelReputation: Math.max(riskInput.intelReputation, intel.reputationScore, dstIntel.reputationScore),
      priorSuspiciousEvents: prior,
    });

    priorCounts.set(srcIp, prior + 1);

    alerts.push({
      id: `alt-${category.toLowerCase()}-${now}-${alerts.length + 1}`,
      timestamp: now,
      category,
      ruleId: rule.id,
      srcIp,
      dstIp,
      dstPort,
      protocol,
      severity: evaluation.severity,
      riskScore: evaluation.score,
      confidence: evaluation.confidence,
      reason: evaluation.explanation,
      evidence,
      falsePositive: false,
      incidentId: null,
      correlatedCount: 1,
    });
  };

  // Group packets by source IP for per-host behavioural algorithms
  const bySrc = new Map<string, PacketMetadata[]>();
  for (const pkt of packets) {
    const arr = bySrc.get(pkt.srcIp) ?? [];
    arr.push(pkt);
    bySrc.set(pkt.srcIp, arr);
  }

  // 1. PORT SCAN & 2. SYN FLOOD & 10. REPEATED SUSPICIOUS PORTS
  const portScanRule = ruleByCategory.get('PORT_SCAN');
  const synRule = ruleByCategory.get('SYN_FLOOD');
  const suspPortRule = ruleByCategory.get('SUSPICIOUS_PORT');
  const suspPortSet = new Set(ctx.config.suspiciousPorts);

  for (const [srcIp, srcPackets] of bySrc.entries()) {
    const tcpPackets = srcPackets.filter((p) => p.protocol === 'TCP');
    const uniquePorts = new Set<number>();
    const synOnlyPackets: PacketMetadata[] = [];
    let ackCount = 0;
    const suspPortHits: PacketMetadata[] = [];

    for (const p of srcPackets) {
      if (p.dstPort !== null) {
        uniquePorts.add(p.dstPort);
        if (suspPortSet.has(p.dstPort)) {
          suspPortHits.push(p);
        }
      }
      if (p.protocol === 'TCP') {
        if (p.tcpFlags.includes('SYN') && !p.tcpFlags.includes('ACK')) {
          synOnlyPackets.push(p);
        }
        if (p.tcpFlags.includes('ACK')) {
          ackCount++;
        }
      }
    }

    // Algorithm 1: Port Scanning
    if (portScanRule?.enabled && uniquePorts.size >= portScanRule.threshold) {
      const dstIp = tcpPackets[0]?.dstIp ?? srcPackets[0].dstIp;
      const synRatio = tcpPackets.length > 0 ? synOnlyPackets.length / tcpPackets.length : 0;
      addAlert(
        'PORT_SCAN',
        srcIp,
        dstIp,
        null,
        'TCP',
        {
          category: 'PORT_SCAN',
          frequencyRatio: uniquePorts.size / portScanRule.threshold,
          packetAnomalyRatio: Math.min(1, synRatio + 0.2),
          behaviorDeviation: Math.min(1, uniquePorts.size / (portScanRule.threshold * 2)),
          confidence: Math.min(0.96, 0.72 + uniquePorts.size * 0.01),
          intelReputation: 0,
          priorSuspiciousEvents: 0,
          targetCriticality: 0.7,
          summaryContext: `Source ${srcIp} probed ${uniquePorts.size} distinct destination ports on ${dstIp} (threshold ${portScanRule.threshold}).`,
        },
        {
          packetCount: srcPackets.length,
          uniquePorts: uniquePorts.size,
          synRatio: Number(synRatio.toFixed(2)),
          samplePacketIds: srcPackets.slice(0, 5).map((p) => p.id),
          indicators: [
            `${uniquePorts.size} unique destination ports targeted`,
            `${synOnlyPackets.length} half-open SYN probes`,
          ],
        }
      );
    }

    // Algorithm 2: TCP SYN Flood
    const synRatio = synOnlyPackets.length / Math.max(1, synOnlyPackets.length + ackCount);
    if (synRule?.enabled && synOnlyPackets.length >= synRule.threshold && synRatio >= 0.75) {
      const targetCounts = new Map<string, number>();
      let topPort: number | null = null;
      for (const p of synOnlyPackets) {
        targetCounts.set(p.dstIp, (targetCounts.get(p.dstIp) ?? 0) + 1);
        if (topPort === null && p.dstPort !== null) topPort = p.dstPort;
      }
      const dstIp = Array.from(targetCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? ctx.config.hostIp;
      addAlert(
        'SYN_FLOOD',
        srcIp,
        dstIp,
        topPort,
        'TCP',
        {
          category: 'SYN_FLOOD',
          frequencyRatio: synOnlyPackets.length / synRule.threshold,
          packetAnomalyRatio: synRatio,
          behaviorDeviation: Math.min(1, synOnlyPackets.length / (synRule.threshold * 1.5)),
          confidence: Math.min(0.98, 0.8 + synRatio * 0.16),
          intelReputation: 0,
          priorSuspiciousEvents: 0,
          targetCriticality: 0.9,
          summaryContext: `Sustained TCP SYN burst from ${srcIp} toward ${dstIp}${topPort ? `:${topPort}` : ''} (${synOnlyPackets.length} SYN packets, ${Math.round(synRatio * 100)}% without ACK).`,
        },
        {
          packetCount: synOnlyPackets.length,
          synRatio: Number(synRatio.toFixed(2)),
          samplePacketIds: synOnlyPackets.slice(0, 5).map((p) => p.id),
          indicators: [
            `${synOnlyPackets.length} SYN-only frames (threshold ${synRule.threshold})`,
            `SYN/ACK imbalance ${Math.round(synRatio * 100)}%`,
          ],
        }
      );
    }

    // Algorithm 10: Repeated Connections to Suspicious Ports
    if (suspPortRule?.enabled && suspPortHits.length >= suspPortRule.threshold) {
      const targetPort = suspPortHits[0].dstPort;
      const dstIp = suspPortHits[0].dstIp;
      addAlert(
        'SUSPICIOUS_PORT',
        srcIp,
        dstIp,
        targetPort,
        suspPortHits[0].protocol,
        {
          category: 'SUSPICIOUS_PORT',
          frequencyRatio: suspPortHits.length / suspPortRule.threshold,
          packetAnomalyRatio: 0.75,
          behaviorDeviation: 0.72,
          confidence: 0.86,
          intelReputation: 0,
          priorSuspiciousEvents: 0,
          targetCriticality: 0.85,
          summaryContext: `Repeated traffic (${suspPortHits.length} packets) from ${srcIp} to high-risk port ${targetPort} on ${dstIp}.`,
        },
        {
          packetCount: suspPortHits.length,
          samplePacketIds: suspPortHits.slice(0, 5).map((p) => p.id),
          indicators: [
            `Targeted monitored port ${targetPort}`,
            `${suspPortHits.length} repeated connection attempts`,
          ],
        }
      );
    }
  }

  // 3. SUSPICIOUS CONNECTION SPIKE (Statistical Baseline Z-Score)
  const spikeRule = ruleByCategory.get('CONNECTION_SPIKE');
  if (spikeRule?.enabled) {
    const metrics = analyzeTrafficWindow(packets, spikeRule.windowSeconds * 1000, now);
    const estPps = packets.length / Math.max(1, Math.min(spikeRule.windowSeconds, 2));
    const ppsZ = computeZScore(
      Math.max(metrics.packetsPerSec, estPps),
      ctx.baseline.meanPacketsPerSec,
      ctx.baseline.stdPacketsPerSec
    );
    const connZ = computeZScore(
      metrics.activeConnections * 6,
      ctx.baseline.meanConnectionsPerMin,
      ctx.baseline.stdConnectionsPerMin
    );
    const maxZ = Math.max(ppsZ, connZ);
    if (maxZ >= spikeRule.threshold && packets.length >= 25) {
      const topSrc = metrics.topSources[0]?.ip ?? packets[0].srcIp;
      const topDst = packets.find((p) => p.srcIp === topSrc)?.dstIp ?? ctx.config.hostIp;
      addAlert(
        'CONNECTION_SPIKE',
        topSrc,
        topDst,
        null,
        'TCP',
        {
          category: 'CONNECTION_SPIKE',
          frequencyRatio: maxZ / spikeRule.threshold,
          packetAnomalyRatio: Math.min(1, maxZ / 8),
          behaviorDeviation: Math.min(1, maxZ / 6),
          confidence: Math.min(0.92, 0.68 + maxZ * 0.04),
          intelReputation: 0,
          priorSuspiciousEvents: 0,
          targetCriticality: 0.75,
          summaryContext: `Traffic rate deviated sharply from baseline (z-score ${maxZ}, baseline ${ctx.baseline.meanPacketsPerSec} pkt/s).`,
        },
        {
          packetCount: packets.length,
          zScore: maxZ,
          samplePacketIds: packets.slice(0, 5).map((p) => p.id),
          indicators: [
            `Statistical z-score ${maxZ} (threshold ${spikeRule.threshold})`,
            `Active connections in window: ${metrics.activeConnections}`,
          ],
        }
      );
    }
  }

  // 4. BRUTE FORCE LOGIN ATTEMPTS (Authorised Auth Logs)
  const bruteRule = ruleByCategory.get('BRUTE_FORCE');
  if (bruteRule?.enabled) {
    const failedByIp = new Map<string, PacketMetadata[]>();
    for (const pkt of packets) {
      if (pkt.protocol === 'AUTH' && pkt.authSuccess === false) {
        const arr = failedByIp.get(pkt.srcIp) ?? [];
        arr.push(pkt);
        failedByIp.set(pkt.srcIp, arr);
      }
    }
    for (const [srcIp, fails] of failedByIp.entries()) {
      if (fails.length >= bruteRule.threshold) {
        const users = Array.from(new Set(fails.map((f) => f.authUser).filter(Boolean)));
        addAlert(
          'BRUTE_FORCE',
          srcIp,
          fails[0].dstIp,
          fails[0].dstPort ?? 22,
          'AUTH',
          {
            category: 'BRUTE_FORCE',
            frequencyRatio: fails.length / bruteRule.threshold,
            packetAnomalyRatio: 0.85,
            behaviorDeviation: Math.min(1, fails.length / (bruteRule.threshold * 2)),
            confidence: 0.94,
            intelReputation: 0,
            priorSuspiciousEvents: 0,
            targetCriticality: 0.95,
            summaryContext: `${fails.length} failed authentication attempts from ${srcIp} targeting port ${fails[0].dstPort ?? 22} (${users.slice(0, 3).join(', ') || 'multiple accounts'}).`,
          },
          {
            packetCount: fails.length,
            samplePacketIds: fails.slice(0, 5).map((p) => p.id),
            indicators: [
              `${fails.length} failed login events (threshold ${bruteRule.threshold})`,
              `Targeted accounts: ${users.join(', ') || 'unknown'}`,
            ],
          }
        );
      }
    }
  }

  // 5. ARP SPOOFING INDICATORS (Conflicting MACs for IP)
  const arpRule = ruleByCategory.get('ARP_SPOOFING');
  if (arpRule?.enabled) {
    const macsByIp = new Map<string, { macs: Set<string>; pkts: PacketMetadata[] }>();
    for (const pkt of packets) {
      if (pkt.protocol === 'ARP' && pkt.srcMac) {
        const entry = macsByIp.get(pkt.srcIp) ?? { macs: new Set<string>(), pkts: [] };
        entry.macs.add(pkt.srcMac);
        entry.pkts.push(pkt);
        macsByIp.set(pkt.srcIp, entry);
      }
    }
    for (const [ip, entry] of macsByIp.entries()) {
      if (entry.macs.size >= arpRule.threshold) {
        const macList = Array.from(entry.macs);
        addAlert(
          'ARP_SPOOFING',
          ip,
          entry.pkts[0].dstIp,
          null,
          'ARP',
          {
            category: 'ARP_SPOOFING',
            frequencyRatio: entry.macs.size / arpRule.threshold,
            packetAnomalyRatio: 0.95,
            behaviorDeviation: 0.9,
            confidence: 0.93,
            intelReputation: 0,
            priorSuspiciousEvents: 0,
            targetCriticality: 0.9,
            summaryContext: `ARP binding conflict detected for ${ip}: ${entry.macs.size} distinct MAC addresses (${macList.join(' vs ')}) advertised the same IP.`,
          },
          {
            packetCount: entry.pkts.length,
            samplePacketIds: entry.pkts.slice(0, 5).map((p) => p.id),
            indicators: [
              `Conflicting MACs: ${macList.join(', ')}`,
              `Claimed IPv4: ${ip}`,
            ],
          }
        );
      }
    }
  }

  // 6. DNS ANOMALIES (High-entropy tunneling labels or NXDOMAIN bursts)
  const dnsRule = ruleByCategory.get('DNS_ANOMALY');
  if (dnsRule?.enabled) {
    const dnsBySrc = new Map<string, { suspicious: PacketMetadata[]; nxCount: number; maxEntropy: number }>();
    for (const pkt of packets) {
      if (pkt.protocol === 'DNS') {
        const entry = dnsBySrc.get(pkt.srcIp) ?? { suspicious: [], nxCount: 0, maxEntropy: 0 };
        const q = pkt.dnsQuery ?? '';
        const firstLabel = q.split('.')[0] ?? '';
        const entropy = shannonEntropy(firstLabel);
        if (entropy > entry.maxEntropy) entry.maxEntropy = entropy;
        const isTunnelLike = firstLabel.length >= 24 || entropy >= 3.7;
        const isNx = pkt.dnsResponseCode === 'NXDOMAIN';
        if (isNx) entry.nxCount++;
        if (isTunnelLike || isNx) {
          entry.suspicious.push(pkt);
        }
        dnsBySrc.set(pkt.srcIp, entry);
      }
    }
    for (const [srcIp, info] of dnsBySrc.entries()) {
      if (info.suspicious.length >= dnsRule.threshold) {
        addAlert(
          'DNS_ANOMALY',
          srcIp,
          info.suspicious[0].dstIp,
          53,
          'DNS',
          {
            category: 'DNS_ANOMALY',
            frequencyRatio: info.suspicious.length / dnsRule.threshold,
            packetAnomalyRatio: Math.min(1, info.maxEntropy / 4.5),
            behaviorDeviation: 0.78,
            confidence: 0.87,
            intelReputation: 0,
            priorSuspiciousEvents: 0,
            targetCriticality: 0.7,
            summaryContext: `Anomalous DNS activity from ${srcIp}: ${info.suspicious.length} suspicious queries (max label entropy ${info.maxEntropy.toFixed(2)}, ${info.nxCount} NXDOMAIN responses).`,
          },
          {
            packetCount: info.suspicious.length,
            samplePacketIds: info.suspicious.slice(0, 5).map((p) => p.id),
            indicators: [
              `Max subdomain Shannon entropy: ${info.maxEntropy.toFixed(2)}`,
              `NXDOMAIN count: ${info.nxCount}`,
              `Sample query: ${info.suspicious[0].dnsQuery ?? 'N/A'}`,
            ],
          }
        );
      }
    }
  }

  // 7. SUSPICIOUS ICMP ACTIVITY
  const icmpRule = ruleByCategory.get('ICMP_ANOMALY');
  if (icmpRule?.enabled) {
    const icmpBySrc = new Map<string, PacketMetadata[]>();
    for (const pkt of packets) {
      if (pkt.protocol === 'ICMP') {
        const arr = icmpBySrc.get(pkt.srcIp) ?? [];
        arr.push(pkt);
        icmpBySrc.set(pkt.srcIp, arr);
      }
    }
    for (const [srcIp, pkts] of icmpBySrc.entries()) {
      const oversized = pkts.filter((p) => p.bytes >= 1000);
      if (pkts.length >= icmpRule.threshold || oversized.length >= 6) {
        addAlert(
          'ICMP_ANOMALY',
          srcIp,
          pkts[0].dstIp,
          null,
          'ICMP',
          {
            category: 'ICMP_ANOMALY',
            frequencyRatio: Math.max(pkts.length / icmpRule.threshold, oversized.length / 6),
            packetAnomalyRatio: oversized.length > 0 ? 0.85 : 0.65,
            behaviorDeviation: 0.75,
            confidence: 0.85,
            intelReputation: 0,
            priorSuspiciousEvents: 0,
            targetCriticality: 0.6,
            summaryContext: `Abnormal ICMP traffic from ${srcIp}: ${pkts.length} ICMP packets (${oversized.length} oversized >= 1000B).`,
          },
          {
            packetCount: pkts.length,
            samplePacketIds: pkts.slice(0, 5).map((p) => p.id),
            indicators: [
              `${pkts.length} ICMP packets observed`,
              `${oversized.length} oversized ICMP payloads`,
            ],
          }
        );
      }
    }
  }

  // 8. UNUSUAL OUTBOUND CONNECTIONS
  const outboundRule = ruleByCategory.get('OUTBOUND_ANOMALY');
  if (outboundRule?.enabled) {
    const outboundByPair = new Map<string, PacketMetadata[]>();
    const commonOutboundPorts = new Set([53, 80, 443, 123, 587, 993]);
    for (const pkt of packets) {
      if (
        pkt.direction === 'OUTBOUND' &&
        pkt.dstPort !== null &&
        !commonOutboundPorts.has(pkt.dstPort)
      ) {
        const key = `${pkt.srcIp}->${pkt.dstIp}:${pkt.dstPort}`;
        const arr = outboundByPair.get(key) ?? [];
        arr.push(pkt);
        outboundByPair.set(key, arr);
      }
    }
    for (const pkts of outboundByPair.values()) {
      if (pkts.length >= outboundRule.threshold) {
        const totalBytes = pkts.reduce((acc, p) => acc + p.bytes, 0);
        addAlert(
          'OUTBOUND_ANOMALY',
          pkts[0].srcIp,
          pkts[0].dstIp,
          pkts[0].dstPort,
          pkts[0].protocol,
          {
            category: 'OUTBOUND_ANOMALY',
            frequencyRatio: pkts.length / outboundRule.threshold,
            packetAnomalyRatio: totalBytes > 10_000 ? 0.8 : 0.6,
            behaviorDeviation: 0.78,
            confidence: 0.83,
            intelReputation: 0,
            priorSuspiciousEvents: 0,
            targetCriticality: 0.75,
            summaryContext: `Unusual outbound traffic from internal host ${pkts[0].srcIp} to ${pkts[0].dstIp}:${pkts[0].dstPort} (${pkts.length} flows, ${totalBytes} bytes).`,
          },
          {
            packetCount: pkts.length,
            samplePacketIds: pkts.slice(0, 5).map((p) => p.id),
            indicators: [
              `Non-standard egress port ${pkts[0].dstPort}`,
              `${totalBytes} bytes transferred in window`,
            ],
          }
        );
      }
    }
  }

  // 9. COMMUNICATION WITH KNOWN MALICIOUS IP ADDRESSES
  const intelRule = ruleByCategory.get('MALICIOUS_IP');
  if (intelRule?.enabled) {
    const matchedByIp = new Map<string, PacketMetadata[]>();
    for (const pkt of packets) {
      const srcIntel = lookupIpIntelligence(pkt.srcIp, ctx.intelRecords);
      const dstIntel = lookupIpIntelligence(pkt.dstIp, ctx.intelRecords);
      if (srcIntel.isBlocklisted || srcIntel.reputationScore >= 75) {
        const arr = matchedByIp.get(pkt.srcIp) ?? [];
        arr.push(pkt);
        matchedByIp.set(pkt.srcIp, arr);
      } else if (dstIntel.isBlocklisted || dstIntel.reputationScore >= 75) {
        const arr = matchedByIp.get(pkt.dstIp) ?? [];
        arr.push(pkt);
        matchedByIp.set(pkt.dstIp, arr);
      }
    }
    for (const [badIp, pkts] of matchedByIp.entries()) {
      if (pkts.length >= intelRule.threshold) {
        const intel = lookupIpIntelligence(badIp, ctx.intelRecords);
        const peerIp = pkts[0].srcIp === badIp ? pkts[0].dstIp : pkts[0].srcIp;
        // Single low-packet intel hit without behavioural anomalies stays moderate confidence
        const hasSuspiciousPort = pkts.some((p) => p.dstPort !== null && suspPortSet.has(p.dstPort));
        addAlert(
          'MALICIOUS_IP',
          badIp,
          peerIp,
          pkts[0].dstPort,
          pkts[0].protocol,
          {
            category: 'MALICIOUS_IP',
            frequencyRatio: Math.max(0.6, pkts.length / 5),
            packetAnomalyRatio: hasSuspiciousPort ? 0.75 : 0.35,
            behaviorDeviation: pkts.length > 3 ? 0.65 : 0.35,
            confidence: hasSuspiciousPort || pkts.length > 3 ? 0.85 : 0.58,
            intelReputation: intel.reputationScore,
            priorSuspiciousEvents: 0,
            targetCriticality: hasSuspiciousPort ? 0.8 : 0.5,
            summaryContext: `Traffic observed involving threat-intel flagged IP ${badIp} (${intel.summaryReason}).`,
          },
          {
            packetCount: pkts.length,
            samplePacketIds: pkts.slice(0, 5).map((p) => p.id),
            indicators: [
              `Intel reputation score: ${intel.reputationScore}/100`,
              `Intel list: ${intel.record?.listType ?? 'WATCHLIST'}`,
              intel.summaryReason,
            ],
          }
        );
      }
    }
  }

  // Event correlation: boost alerts when a source IP triggers multiple distinct categories
  const catsByIp = new Map<string, Set<AttackCategory>>();
  for (const a of alerts) {
    const s = catsByIp.get(a.srcIp) ?? new Set<AttackCategory>();
    s.add(a.category);
    catsByIp.set(a.srcIp, s);
  }
  for (const a of alerts) {
    const count = catsByIp.get(a.srcIp)?.size ?? 1;
    a.correlatedCount = count;
    if (count > 1) {
      a.riskScore = Math.min(100, a.riskScore + (count - 1) * 8);
      a.confidence = Number(Math.min(0.99, a.confidence + 0.05).toFixed(2));
      a.reason = `${a.reason} Correlated across ${count} distinct attack indicators from ${a.srcIp}.`;
    }
  }

  return alerts.sort((a, b) => b.riskScore - a.riskScore);
}
