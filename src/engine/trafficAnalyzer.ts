import type { PacketMetadata, ProtocolType, TrafficBaseline, WindowMetrics } from '../types/straffic.ts';

export function createInitialBaseline(): TrafficBaseline {
  return {
    sampleWindows: 12,
    meanPacketsPerSec: 8.5,
    stdPacketsPerSec: 3.2,
    meanBytesPerSec: 4200,
    meanConnectionsPerMin: 24,
    stdConnectionsPerMin: 6.5,
    lastUpdated: Date.now(),
  };
}

/**
 * Module B: Traffic Analysis Engine.
 * Evaluates rolling time-window metrics, source IP fan-out, protocol distribution,
 * and traffic rate deviations relative to the baseline.
 */
export function analyzeTrafficWindow(
  packets: PacketMetadata[],
  windowMs = 10_000,
  now = Date.now()
): WindowMetrics {
  const windowStart = now - windowMs;
  const recent = packets.filter((p) => p.timestamp >= windowStart && p.timestamp <= now + 5_000);
  const effectivePackets = recent.length > 0 ? recent : packets.slice(-100);

  const protocolCounts: Record<ProtocolType, number> = {
    TCP: 0,
    UDP: 0,
    ICMP: 0,
    ARP: 0,
    DNS: 0,
    AUTH: 0,
  };

  let inboundPackets = 0;
  let outboundPackets = 0;
  let totalBytes = 0;

  const connectionKeys = new Set<string>();
  const sourceStats = new Map<
    string,
    {
      ip: string;
      packetCount: number;
      byteCount: number;
      ports: Set<number>;
      synCount: number;
      ackCount: number;
    }
  >();

  for (const pkt of effectivePackets) {
    protocolCounts[pkt.protocol] = (protocolCounts[pkt.protocol] ?? 0) + 1;
    totalBytes += pkt.bytes;

    if (pkt.direction === 'INBOUND') inboundPackets++;
    if (pkt.direction === 'OUTBOUND') outboundPackets++;

    connectionKeys.add(`${pkt.srcIp}->${pkt.dstIp}:${pkt.dstPort ?? 0}:${pkt.protocol}`);

    let src = sourceStats.get(pkt.srcIp);
    if (!src) {
      src = {
        ip: pkt.srcIp,
        packetCount: 0,
        byteCount: 0,
        ports: new Set<number>(),
        synCount: 0,
        ackCount: 0,
      };
      sourceStats.set(pkt.srcIp, src);
    }
    src.packetCount++;
    src.byteCount += pkt.bytes;
    if (pkt.dstPort !== null) src.ports.add(pkt.dstPort);
    if (pkt.tcpFlags.includes('SYN') && !pkt.tcpFlags.includes('ACK')) src.synCount++;
    if (pkt.tcpFlags.includes('ACK')) src.ackCount++;
  }

  const durationSec = Math.max(windowMs / 1000, 1);
  const topSources = Array.from(sourceStats.values())
    .map((s) => ({
      ip: s.ip,
      packetCount: s.packetCount,
      byteCount: s.byteCount,
      uniqueDstPorts: s.ports.size,
      synCount: s.synCount,
      ackCount: s.ackCount,
    }))
    .sort((a, b) => b.packetCount - a.packetCount)
    .slice(0, 10);

  return {
    windowStart,
    windowEnd: now,
    packetsPerSec: Number((effectivePackets.length / durationSec).toFixed(2)),
    bytesPerSec: Number((totalBytes / durationSec).toFixed(2)),
    inboundPackets,
    outboundPackets,
    activeConnections: connectionKeys.size,
    protocolCounts,
    topSources,
  };
}

/**
 * Updates rolling statistical baseline (used in LEARNING mode and calm intervals).
 */
export function updateBaseline(baseline: TrafficBaseline, metrics: WindowMetrics): TrafficBaseline {
  const n = baseline.sampleWindows + 1;
  const alpha = Math.min(0.25, 2 / (n + 1));

  const nextMeanPps = baseline.meanPacketsPerSec * (1 - alpha) + metrics.packetsPerSec * alpha;
  const diffPps = Math.abs(metrics.packetsPerSec - nextMeanPps);
  const nextStdPps = Math.max(1.5, baseline.stdPacketsPerSec * (1 - alpha) + diffPps * alpha);

  const nextMeanBps = baseline.meanBytesPerSec * (1 - alpha) + metrics.bytesPerSec * alpha;

  const estConnPerMin = metrics.activeConnections * 6;
  const nextMeanConn = baseline.meanConnectionsPerMin * (1 - alpha) + estConnPerMin * alpha;
  const diffConn = Math.abs(estConnPerMin - nextMeanConn);
  const nextStdConn = Math.max(3.0, baseline.stdConnectionsPerMin * (1 - alpha) + diffConn * alpha);

  return {
    sampleWindows: n,
    meanPacketsPerSec: Number(nextMeanPps.toFixed(2)),
    stdPacketsPerSec: Number(nextStdPps.toFixed(2)),
    meanBytesPerSec: Number(nextMeanBps.toFixed(2)),
    meanConnectionsPerMin: Number(nextMeanConn.toFixed(2)),
    stdConnectionsPerMin: Number(nextStdConn.toFixed(2)),
    lastUpdated: Date.now(),
  };
}

export function computeZScore(value: number, mean: number, stdDev: number): number {
  const safeStd = Math.max(stdDev, 0.5);
  return Number(((value - mean) / safeStd).toFixed(2));
}
