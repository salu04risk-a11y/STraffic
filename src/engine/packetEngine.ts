import type { PacketMetadata, ProtocolType } from '../types/straffic.ts';

function formatIpv4(bytes: Uint8Array, offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function formatMac(bytes: Uint8Array, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 6; i++) {
    parts.push(bytes[offset + i].toString(16).padStart(2, '0'));
  }
  return parts.join(':');
}

function decodeTcpFlags(flagByte: number): string[] {
  const flags: string[] = [];
  if (flagByte & 0x01) flags.push('FIN');
  if (flagByte & 0x02) flags.push('SYN');
  if (flagByte & 0x04) flags.push('RST');
  if (flagByte & 0x08) flags.push('PSH');
  if (flagByte & 0x10) flags.push('ACK');
  if (flagByte & 0x20) flags.push('URG');
  return flags;
}

function extractDnsQname(bytes: Uint8Array, startOffset: number, endOffset: number): string | undefined {
  // DNS header is 12 bytes
  if (startOffset + 13 >= endOffset) return undefined;
  let pos = startOffset + 12;
  const labels: string[] = [];
  let guard = 0;
  while (pos < endOffset && guard < 32) {
    guard++;
    const len = bytes[pos];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) break; // compressed pointer
    if (pos + 1 + len > endOffset) break;
    let label = '';
    for (let i = 0; i < len; i++) {
      const ch = bytes[pos + 1 + i];
      if (ch >= 32 && ch <= 126) {
        label += String.fromCharCode(ch);
      }
    }
    if (label) labels.push(label);
    pos += 1 + len;
  }
  return labels.length > 0 ? labels.join('.') : undefined;
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const num = Number(part);
    return num >= 0 && num <= 255 && String(num) === part;
  });
}

export function isPrivateOrInternalIp(ip: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

/**
 * Module A: Real binary libpcap (.pcap) parser.
 * Extracts packet metadata (IPs, ports, TCP flags, protocol, DNS query name, ARP MACs)
 * without storing sensitive application payloads.
 */
export function parsePcapBuffer(
  buffer: Uint8Array,
  interfaceName = 'pcap-import',
  hostIp = '192.168.1.10'
): PacketMetadata[] {
  if (buffer.byteLength < 24) {
    throw new Error('PCAP file is too small to contain a valid global header.');
  }

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const magicLE = view.getUint32(0, true);
  let littleEndian = true;
  let nanoPrecision = false;

  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
  } else if (magicLE === 0xd4c3b2a1) {
    littleEndian = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    nanoPrecision = true;
  } else if (magicLE === 0x4d3cb2a1) {
    littleEndian = false;
    nanoPrecision = true;
  } else {
    throw new Error('Unsupported file signature. Expected standard libpcap (.pcap) magic header.');
  }

  const linkType = view.getUint32(20, littleEndian);
  if (linkType !== 1) {
    throw new Error(`Unsupported link-layer type (${linkType}). Ethernet II (LINKTYPE_ETHERNET = 1) is required.`);
  }

  const packets: PacketMetadata[] = [];
  let offset = 24;
  let index = 0;

  while (offset + 16 <= buffer.byteLength && index < 5000) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsSub = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    const origLen = view.getUint32(offset + 12, littleEndian);
    offset += 16;

    if (inclLen === 0 || offset + inclLen > buffer.byteLength) {
      break;
    }

    const pktStart = offset;
    const pktEnd = offset + inclLen;
    offset += inclLen;
    index++;

    if (inclLen < 14) continue;
    const etherType = (buffer[pktStart + 12] << 8) | buffer[pktStart + 13];
    const timestamp = tsSec * 1000 + Math.floor(tsSub / (nanoPrecision ? 1_000_000 : 1_000));

    if (etherType === 0x0806 && inclLen >= 42) {
      // ARP frame
      const arpStart = pktStart + 14;
      const srcMac = formatMac(buffer, arpStart + 8);
      const srcIp = formatIpv4(buffer, arpStart + 14);
      const dstIp = formatIpv4(buffer, arpStart + 24);
      packets.push({
        id: `pcap-${index}-${timestamp}`,
        timestamp,
        srcIp,
        dstIp,
        srcPort: null,
        dstPort: null,
        protocol: 'ARP',
        tcpFlags: [],
        bytes: origLen,
        direction: 'INTERNAL',
        srcMac,
        interfaceName,
      });
      continue;
    }

    if (etherType !== 0x0800 || inclLen < 34) {
      continue;
    }

    const ipStart = pktStart + 14;
    const ihl = (buffer[ipStart] & 0x0f) * 4;
    if (ihl < 20 || ipStart + ihl > pktEnd) continue;

    const ipProto = buffer[ipStart + 9];
    const srcIp = formatIpv4(buffer, ipStart + 12);
    const dstIp = formatIpv4(buffer, ipStart + 16);
    const transportStart = ipStart + ihl;

    let protocol: ProtocolType = 'TCP';
    let srcPort: number | null = null;
    let dstPort: number | null = null;
    let tcpFlags: string[] = [];
    let dnsQuery: string | undefined;
    let icmpType: number | undefined;

    if (ipProto === 6 && transportStart + 20 <= pktEnd) {
      protocol = 'TCP';
      srcPort = (buffer[transportStart] << 8) | buffer[transportStart + 1];
      dstPort = (buffer[transportStart + 2] << 8) | buffer[transportStart + 3];
      tcpFlags = decodeTcpFlags(buffer[transportStart + 13]);
    } else if (ipProto === 17 && transportStart + 8 <= pktEnd) {
      srcPort = (buffer[transportStart] << 8) | buffer[transportStart + 1];
      dstPort = (buffer[transportStart + 2] << 8) | buffer[transportStart + 3];
      if (srcPort === 53 || dstPort === 53) {
        protocol = 'DNS';
        dnsQuery = extractDnsQname(buffer, transportStart + 8, pktEnd);
      } else {
        protocol = 'UDP';
      }
    } else if (ipProto === 1 && transportStart + 4 <= pktEnd) {
      protocol = 'ICMP';
      icmpType = buffer[transportStart];
    } else {
      continue;
    }

    const srcInternal = isPrivateOrInternalIp(srcIp);
    const dstInternal = isPrivateOrInternalIp(dstIp);
    const direction =
      srcIp === hostIp || (srcInternal && !dstInternal)
        ? 'OUTBOUND'
        : srcInternal && dstInternal
          ? 'INTERNAL'
          : 'INBOUND';

    packets.push({
      id: `pcap-${index}-${timestamp}`,
      timestamp,
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      protocol,
      tcpFlags,
      bytes: origLen,
      direction,
      dnsQuery,
      icmpType,
      interfaceName,
    });
  }

  return packets;
}

/**
 * Generates a valid binary libpcap buffer containing Ethernet+IPv4+TCP/DNS packets
 * for local PCAP upload testing or deterministic unit tests.
 */
export function buildSamplePcapBuffer(baseTimestampSec = Math.floor(Date.now() / 1000)): Uint8Array {
  const frames: Uint8Array[] = [];

  const makeIpv4TcpSynFrame = (
    srcIpParts: [number, number, number, number],
    dstIpParts: [number, number, number, number],
    srcPort: number,
    dstPort: number,
    tcpFlagByte: number
  ): Uint8Array => {
    const frame = new Uint8Array(54);
    // Ethernet dst/src MACs + EtherType 0x0800
    frame[12] = 0x08;
    frame[13] = 0x00;
    // IPv4 header
    frame[14] = 0x45;
    frame[16] = 0x00;
    frame[17] = 40; // total len
    frame[22] = 64; // TTL
    frame[23] = 6; // TCP
    frame.set(srcIpParts, 26);
    frame.set(dstIpParts, 30);
    // TCP header
    frame[34] = (srcPort >> 8) & 0xff;
    frame[35] = srcPort & 0xff;
    frame[36] = (dstPort >> 8) & 0xff;
    frame[37] = dstPort & 0xff;
    frame[46] = 0x50; // data offset 5
    frame[47] = tcpFlagByte;
    return frame;
  };

  // Add 16 SYN scan frames from 203.0.113.77 to 192.168.1.10 across ports
  const scanPorts = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 8080];
  for (const port of scanPorts) {
    frames.push(makeIpv4TcpSynFrame([203, 0, 113, 77], [192, 168, 1, 10], 52000 + port, port, 0x02));
  }

  let totalSize = 24;
  for (const f of frames) {
    totalSize += 16 + f.byteLength;
  }

  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer);
  // Libpcap global header (little-endian)
  view.setUint32(0, 0xa1b2c3d4, true);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 1, true); // Ethernet

  let offset = 24;
  frames.forEach((f, idx) => {
    view.setUint32(offset, baseTimestampSec, true);
    view.setUint32(offset + 4, idx * 5000, true);
    view.setUint32(offset + 8, f.byteLength, true);
    view.setUint32(offset + 12, f.byteLength, true);
    offset += 16;
    out.set(f, offset);
    offset += f.byteLength;
  });

  return out;
}

export type ScenarioId =
  | 'NORMAL_BASELINE'
  | 'PORT_SCAN'
  | 'SYN_FLOOD'
  | 'CONNECTION_SPIKE'
  | 'BRUTE_FORCE'
  | 'ARP_SPOOFING'
  | 'DNS_ANOMALY'
  | 'ICMP_ANOMALY'
  | 'OUTBOUND_ANOMALY'
  | 'MALICIOUS_IP';

export function generateScenarioPackets(
  scenario: ScenarioId,
  options?: { baseTime?: number; interfaceName?: string; hostIp?: string }
): PacketMetadata[] {
  const now = options?.baseTime ?? Date.now();
  const iface = options?.interfaceName ?? 'eth0-lab';
  const hostIp = options?.hostIp ?? '192.168.1.10';
  const packets: PacketMetadata[] = [];
  const uid = (i: number) => `${scenario.toLowerCase()}-${now}-${i}`;

  switch (scenario) {
    case 'NORMAL_BASELINE': {
      const peers = ['151.101.1.69', '142.250.180.14', '1.1.1.1', '192.168.1.50'];
      for (let i = 0; i < 16; i++) {
        const peer = peers[i % peers.length];
        const isDns = peer === '1.1.1.1';
        packets.push({
          id: uid(i),
          timestamp: now + i * 180,
          srcIp: i % 2 === 0 ? hostIp : peer,
          dstIp: i % 2 === 0 ? peer : hostIp,
          srcPort: i % 2 === 0 ? 49152 + (i % 4) : isDns ? 53 : 443,
          dstPort: i % 2 === 0 ? (isDns ? 53 : 443) : 49152 + (i % 4),
          protocol: isDns ? 'DNS' : 'TCP',
          tcpFlags: isDns ? [] : ['ACK', 'PSH'],
          bytes: isDns ? 92 : 640,
          direction: peer.startsWith('192.168.') ? 'INTERNAL' : i % 2 === 0 ? 'OUTBOUND' : 'INBOUND',
          dnsQuery: isDns ? 'updates.ubuntu.com' : undefined,
          dnsResponseCode: isDns ? 'NOERROR' : undefined,
          interfaceName: iface,
        });
      }
      break;
    }

    case 'PORT_SCAN': {
      const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 1433, 3306, 3389, 5432, 5900, 8080];
      ports.forEach((port, i) => {
        packets.push({
          id: uid(i),
          timestamp: now + i * 45,
          srcIp: '198.51.100.44',
          dstIp: hostIp,
          srcPort: 54000 + i,
          dstPort: port,
          protocol: 'TCP',
          tcpFlags: ['SYN'],
          bytes: 60,
          direction: 'INBOUND',
          interfaceName: iface,
        });
      });
      break;
    }

    case 'SYN_FLOOD': {
      for (let i = 0; i < 42; i++) {
        packets.push({
          id: uid(i),
          timestamp: now + i * 15,
          srcIp: '203.0.113.88',
          dstIp: hostIp,
          srcPort: 30000 + i,
          dstPort: 443,
          protocol: 'TCP',
          tcpFlags: ['SYN'],
          bytes: 64,
          direction: 'INBOUND',
          interfaceName: iface,
        });
      }
      break;
    }

    case 'CONNECTION_SPIKE': {
      for (let i = 0; i < 55; i++) {
        packets.push({
          id: uid(i),
          timestamp: now + i * 12,
          srcIp: `198.51.100.${10 + (i % 6)}`,
          dstIp: hostIp,
          srcPort: 41000 + i,
          dstPort: 80,
          protocol: 'TCP',
          tcpFlags: ['SYN', 'ACK'],
          bytes: 128,
          direction: 'INBOUND',
          interfaceName: iface,
        });
      }
      break;
    }

    case 'BRUTE_FORCE': {
      const users = ['root', 'admin', 'ubuntu', 'deploy', 'operator', 'root', 'admin', 'root', 'sysadmin', 'postgres'];
      users.forEach((user, i) => {
        packets.push({
          id: uid(i),
          timestamp: now + i * 250,
          srcIp: '203.0.113.19',
          dstIp: hostIp,
          srcPort: 58000 + i,
          dstPort: 22,
          protocol: 'AUTH',
          tcpFlags: [],
          bytes: 220,
          direction: 'INBOUND',
          authSuccess: false,
          authUser: user,
          interfaceName: iface,
        });
      });
      break;
    }

    case 'ARP_SPOOFING': {
      const macs = ['aa:bb:cc:11:22:33', 'de:ad:be:ef:00:01', 'aa:bb:cc:11:22:33', 'de:ad:be:ef:00:01', 'de:ad:be:ef:00:01', 'de:ad:be:ef:00:01'];
      macs.forEach((mac, i) => {
        packets.push({
          id: uid(i),
          timestamp: now + i * 120,
          srcIp: '192.168.1.1',
          dstIp: hostIp,
          srcPort: null,
          dstPort: null,
          protocol: 'ARP',
          tcpFlags: [],
          bytes: 42,
          direction: 'INTERNAL',
          srcMac: mac,
          interfaceName: iface,
        });
      });
      break;
    }

    case 'DNS_ANOMALY': {
      const labels = [
        'a9f8c7e2b1d04f9a8c7e2b1d04f9a8c7e2b1d0.exfil-c2.example',
        '77f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2.exfil-c2.example',
        '3c9d1e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c.exfil-c2.example',
        '99e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d.exfil-c2.example',
        'x8k2m9p4q1w7z3v6b5n8m2k4j9h1g7f3d5s2a8.exfil-c2.example',
        '11223344556677889900aabbccddeeff001122.exfil-c2.example',
        'nonexistent-host-9912.bad-domain.example',
        'nonexistent-host-9913.bad-domain.example',
        'nonexistent-host-9914.bad-domain.example',
        'nonexistent-host-9915.bad-domain.example',
        'nonexistent-host-9916.bad-domain.example',
        'nonexistent-host-9917.bad-domain.example',
      ];
      labels.forEach((qname, i) => {
        packets.push({
          id: uid(i),
          timestamp: now + i * 90,
          srcIp: '192.168.1.45',
          dstIp: '8.8.8.8',
          srcPort: 53000 + i,
          dstPort: 53,
          protocol: 'DNS',
          tcpFlags: [],
          bytes: 185,
          direction: 'OUTBOUND',
          dnsQuery: qname,
          dnsResponseCode: i >= 6 ? 'NXDOMAIN' : 'NOERROR',
          interfaceName: iface,
        });
      });
      break;
    }

    case 'ICMP_ANOMALY': {
      for (let i = 0; i < 24; i++) {
        packets.push({
          id: uid(i),
          timestamp: now + i * 25,
          srcIp: '198.51.100.73',
          dstIp: hostIp,
          srcPort: null,
          dstPort: null,
          protocol: 'ICMP',
          tcpFlags: [],
          bytes: 1420,
          direction: 'INBOUND',
          icmpType: 8,
          interfaceName: iface,
        });
      }
      break;
    }

    case 'OUTBOUND_ANOMALY': {
      for (let i = 0; i < 14; i++) {
        packets.push({
          id: uid(i),
          timestamp: now + i * 500,
          srcIp: '192.168.1.45',
          dstIp: '45.155.205.91',
          srcPort: 51200 + i,
          dstPort: 4444,
          protocol: 'TCP',
          tcpFlags: ['SYN', 'ACK', 'PSH'],
          bytes: 2800,
          direction: 'OUTBOUND',
          interfaceName: iface,
        });
      }
      break;
    }

    case 'MALICIOUS_IP': {
      for (let i = 0; i < 8; i++) {
        packets.push({
          id: uid(i),
          timestamp: now + i * 200,
          srcIp: '185.220.101.42',
          dstIp: hostIp,
          srcPort: 44800 + i,
          dstPort: 4444,
          protocol: 'TCP',
          tcpFlags: ['SYN', 'PSH'],
          bytes: 512,
          direction: 'INBOUND',
          interfaceName: iface,
        });
      }
      break;
    }
  }

  return packets;
}
