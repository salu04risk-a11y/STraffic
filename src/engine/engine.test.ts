import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSamplePcapBuffer, generateScenarioPackets, parsePcapBuffer } from './packetEngine.ts';
import { createInitialBaseline, analyzeTrafficWindow, updateBaseline } from './trafficAnalyzer.ts';
import { DEFAULT_THREAT_INTEL, parseIntelFeedInput } from './threatIntel.ts';
import { DEFAULT_DETECTION_RULES, detectThreats } from './detectionEngine.ts';
import { evaluateAutomatedDefence, validateBlockSafeguard } from './ipsDefenceEngine.ts';
import { runControlledValidationSuite } from './validationSuite.ts';
import type { SystemConfig } from '../types/straffic.ts';

const baseConfig: SystemConfig = {
  mode: 'PREVENTION',
  interfaceName: 'eth0-lab',
  availableInterfaces: ['eth0-lab', 'wlan0-mon'],
  autoBlockMinScore: 65,
  autoBlockMinConfidence: 0.75,
  defaultBlockDurationMin: 30,
  analystApprovalRequired: false,
  protectedIps: ['192.168.1.1', '192.168.1.10', '10.0.0.1'],
  suspiciousPorts: [23, 1337, 4444, 5555, 6667, 31337],
  captureActive: true,
  hostIp: '192.168.1.10',
  gatewayIp: '192.168.1.1',
};

test('Module A: parsePcapBuffer decodes valid binary libpcap Ethernet+IPv4+TCP SYN frames', () => {
  const pcap = buildSamplePcapBuffer(1733500000);
  const packets = parsePcapBuffer(pcap, 'unit-pcap', baseConfig.hostIp);
  assert.equal(packets.length, 16);
  assert.equal(packets[0].srcIp, '203.0.113.77');
  assert.equal(packets[0].dstIp, '192.168.1.10');
  assert.equal(packets[0].protocol, 'TCP');
  assert.ok(packets[0].tcpFlags.includes('SYN'));
});

test('Module A: parsePcapBuffer rejects invalid or truncated buffers', () => {
  assert.throws(() => parsePcapBuffer(new Uint8Array([1, 2, 3])), /too small/i);
  assert.throws(() => parsePcapBuffer(new Uint8Array(32)), /Unsupported file signature/i);
});

test('Module B: trafficAnalyzer computes window metrics and baseline updates', () => {
  const baseline = createInitialBaseline();
  const pkts = generateScenarioPackets('NORMAL_BASELINE');
  const metrics = analyzeTrafficWindow(pkts, 10_000);
  assert.equal(metrics.inboundPackets + metrics.outboundPackets + 4 >= 16, true);
  assert.ok(metrics.activeConnections > 0);
  const nextBaseline = updateBaseline(baseline, metrics);
  assert.equal(nextBaseline.sampleWindows, baseline.sampleWindows + 1);
});

test('Module C & E: detectThreats flags zero false positives on normal baseline traffic', () => {
  const baseline = createInitialBaseline();
  const pkts = generateScenarioPackets('NORMAL_BASELINE');
  const alerts = detectThreats(pkts, {
    rules: DEFAULT_DETECTION_RULES,
    baseline,
    intelRecords: DEFAULT_THREAT_INTEL,
    config: baseConfig,
  });
  assert.equal(alerts.length, 0);
});

test('Module C & E: detectThreats detects port scan from binary PCAP and generates human explanation', () => {
  const pcap = buildSamplePcapBuffer();
  const packets = parsePcapBuffer(pcap, 'pcap-upload', baseConfig.hostIp);
  const alerts = detectThreats(packets, {
    rules: DEFAULT_DETECTION_RULES,
    baseline: createInitialBaseline(),
    intelRecords: DEFAULT_THREAT_INTEL,
    config: baseConfig,
  });
  assert.ok(alerts.some((a) => a.category === 'PORT_SCAN'));
  const portScanAlert = alerts.find((a) => a.category === 'PORT_SCAN')!;
  assert.ok(portScanAlert.riskScore >= 65);
  assert.ok(portScanAlert.reason.includes('distinct destination ports'));
});

test('Module D: parseIntelFeedInput validates IPv4s and rejects invalid lines', () => {
  const { imported, rejectedCount } = parseIntelFeedInput(
    '198.51.100.200,88,Scanner,Repeated SSH probes\nnot-an-ip,90,Bad,Invalid\n# comment\n203.0.113.55'
  );
  assert.equal(imported.length, 2);
  assert.equal(rejectedCount, 1);
  assert.equal(imported[0].listType, 'BLOCKLIST');
  assert.equal(imported[1].listType, 'WATCHLIST');
});

test('Module G & H: safeguards block self-lockout and DETECTION mode never blocks firewall', () => {
  assert.equal(validateBlockSafeguard('127.0.0.1', baseConfig, DEFAULT_THREAT_INTEL).allowed, false);
  assert.equal(validateBlockSafeguard('192.168.1.1', baseConfig, DEFAULT_THREAT_INTEL).allowed, false);
  assert.equal(validateBlockSafeguard('1.1.1.1', baseConfig, DEFAULT_THREAT_INTEL).allowed, false);
  assert.equal(validateBlockSafeguard('203.0.113.88', baseConfig, DEFAULT_THREAT_INTEL).allowed, true);

  const synPackets = generateScenarioPackets('SYN_FLOOD');
  const alerts = detectThreats(synPackets, {
    rules: DEFAULT_DETECTION_RULES,
    baseline: createInitialBaseline(),
    intelRecords: DEFAULT_THREAT_INTEL,
    config: baseConfig,
  });
  const synAlert = alerts.find((a) => a.category === 'SYN_FLOOD')!;
  assert.ok(synAlert);

  const detectionModeDecision = evaluateAutomatedDefence(
    synAlert,
    DEFAULT_DETECTION_RULES,
    { ...baseConfig, mode: 'DETECTION' },
    [],
    DEFAULT_THREAT_INTEL
  );
  assert.equal(detectionModeDecision.outcome, 'NO_ACTION_MODE');

  const preventionDecision = evaluateAutomatedDefence(
    synAlert,
    DEFAULT_DETECTION_RULES,
    baseConfig,
    [],
    DEFAULT_THREAT_INTEL
  );
  assert.equal(preventionDecision.outcome, 'BLOCK_VERIFIED');
  assert.equal(preventionDecision.block?.ip, '203.0.113.88');
  assert.equal(preventionDecision.block?.status, 'VERIFIED_ACTIVE');
});

test('Section 8: Controlled validation suite achieves 100% recall and 100% precision on all 10 scenarios', () => {
  const report = runControlledValidationSuite(DEFAULT_DETECTION_RULES, baseConfig, DEFAULT_THREAT_INTEL);
  assert.equal(report.totalScenarios, 10);
  assert.equal(report.truePositives, 9);
  assert.equal(report.falsePositives, 0);
  assert.equal(report.falseNegatives, 0);
  assert.equal(report.detectionRate, 100);
  assert.equal(report.precision, 100);
});
