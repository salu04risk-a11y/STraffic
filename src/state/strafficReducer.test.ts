import test from 'node:test';
import assert from 'node:assert/strict';
import { generateScenarioPackets } from '../engine/packetEngine.ts';
import {
  createInitialRealState,
  createInitialStrafficState,
  strafficReducer,
} from './strafficReducer.ts';

test('Initial DEMO state seeds explicitly tagged SIMULATED data and validation suite', () => {
  const state = createInitialStrafficState(1733500000000);
  assert.ok(state.packets.length > 0);
  assert.ok(state.alerts.length > 0);
  assert.ok(state.alerts.every((a) => a.origin === 'SIMULATED'));
  assert.ok(state.validationReport !== null);
  assert.equal(state.validationReport?.detectionRate, 100);
});

test('Initial REAL state starts completely clean with zero simulated data', () => {
  const state = createInitialRealState(1733500000000);
  assert.equal(state.packets.length, 0);
  assert.equal(state.alerts.length, 0);
  assert.equal(state.incidents.length, 0);
  assert.equal(state.firewallBlocks.length, 0);
  assert.equal(state.defensiveLogs.length, 0);
  assert.equal(state.intelRecords.length, 0);
  assert.equal(state.connections.length, 0);
  assert.equal(state.validationReport, null);
  assert.equal(state.config.mode, 'DETECTION');
  assert.ok(state.rules.every((r) => r.autoBlockEligible === false));
});

test('MANUAL_BLOCK enforces safeguards against loopback and gateway IPs', () => {
  let state = createInitialStrafficState(1733500000000);
  const initialBlockCount = state.firewallBlocks.length;

  state = strafficReducer(state, {
    type: 'MANUAL_BLOCK',
    ip: '127.0.0.1',
    reason: 'Attempted loopback block',
    durationMinutes: 30,
  });

  assert.equal(state.firewallBlocks.length, initialBlockCount);
  assert.equal(state.defensiveLogs[0].outcome, 'BLOCKED_BY_SAFEGUARD');
  assert.equal(state.lastFeedback?.kind, 'error');
});

test('DEMO MANUAL_BLOCK stages SIMULATED_POLICY (never VERIFIED_ACTIVE) and supports rollback', () => {
  let state = createInitialStrafficState(1733500000000);

  state = strafficReducer(state, {
    type: 'MANUAL_BLOCK',
    ip: '203.0.113.99',
    reason: 'Confirmed port scan',
    durationMinutes: 45,
    now: 1733500005000,
  });

  const created = state.firewallBlocks[0];
  assert.equal(created.ip, '203.0.113.99');
  assert.equal(created.status, 'SIMULATED_POLICY');
  assert.equal(created.backend, 'WIN_DEFENDER_SIM_POLICY');
  assert.equal(created.verifiedAt, null);
  assert.equal(state.defensiveLogs[0].outcome, 'SIMULATED_ONLY');

  state = strafficReducer(state, {
    type: 'ROLLBACK_BLOCK',
    blockId: created.id,
    now: 1733500009000,
  });

  const rolled = state.firewallBlocks.find((b) => b.id === created.id);
  assert.equal(rolled?.status, 'ROLLED_BACK');
});

test('RECORD_REAL_BLOCK_RESULT never claims VERIFIED_ACTIVE when backend dry-run is unverified', () => {
  let state = createInitialRealState(1733500000000);

  state = strafficReducer(state, {
    type: 'RECORD_REAL_BLOCK_RESULT',
    ip: '198.51.100.44',
    reason: 'Live scan investigation',
    durationMinutes: 30,
    ok: true,
    verified: false,
    executed: false,
    ruleId: 'blk-dry-1',
    commandPreview: 'New-NetFirewallRule -RemoteAddress 198.51.100.44 -Action Block',
    detail: 'Dry-run preview only; host firewall not modified.',
    now: 1733500005000,
  });

  assert.equal(state.firewallBlocks[0].status, 'UNVERIFIED');
  assert.equal(state.firewallBlocks[0].backend, 'WIN_DEFENDER_DRY_RUN');
  assert.equal(state.firewallBlocks[0].verifiedAt, null);
  assert.equal(state.defensiveLogs[0].outcome, 'UNVERIFIED');

  state = strafficReducer(state, {
    type: 'RECORD_REAL_BLOCK_RESULT',
    ip: '198.51.100.45',
    reason: 'Offline check',
    durationMinutes: 30,
    ok: false,
    verified: false,
    executed: false,
    detail: 'Backend offline.',
    now: 1733500006000,
  });
  assert.equal(state.defensiveLogs[0].outcome, 'FAILED');
});

test('INGEST_WS_FRAME tags live packets and alerts as LIVE_BACKEND and updates connections', () => {
  let state = createInitialRealState(1733500000000);

  state = strafficReducer(state, {
    type: 'INGEST_WS_FRAME',
    now: 1733500010000,
    frame: {
      type: 'PACKET_BATCH',
      origin: 'LIVE_BACKEND',
      packets: [
        {
          id: 'live-pkt-1',
          timestamp: 1733500010000,
          srcIp: '203.0.113.10',
          dstIp: '192.168.1.10',
          srcPort: 54321,
          dstPort: 22,
          protocol: 'TCP',
          tcpFlags: ['SYN'],
          bytes: 64,
          direction: 'INBOUND',
          interfaceName: 'Ethernet',
        },
      ],
    },
  });

  assert.equal(state.packets.length, 1);
  assert.equal(state.packets[0].origin, 'LIVE_BACKEND');

  state = strafficReducer(state, {
    type: 'INGEST_WS_FRAME',
    now: 1733500011000,
    frame: {
      type: 'TRAFFIC_STATS',
      origin: 'LIVE_BACKEND',
      metrics: {
        windowStart: 1733500001000,
        windowEnd: 1733500011000,
        packetsPerSec: 12,
        bytesPerSec: 768,
        inboundPackets: 10,
        outboundPackets: 2,
        activeConnections: 1,
        protocolCounts: { TCP: 10, UDP: 2, ICMP: 0, ARP: 0, DNS: 0, AUTH: 0 },
        topSources: [],
      },
      baseline: state.baseline,
      connections: [
        {
          key: '203.0.113.10:54321->192.168.1.10:22/TCP',
          srcIp: '203.0.113.10',
          dstIp: '192.168.1.10',
          srcPort: 54321,
          dstPort: 22,
          protocol: 'TCP',
          state: 'SYN_SENT',
          packetCount: 1,
          byteCount: 64,
          firstSeen: 1733500010000,
          lastSeen: 1733500010000,
          direction: 'INBOUND',
        },
      ],
    },
  });

  assert.equal(state.connections.length, 1);
  assert.equal(state.windowMetrics.packetsPerSec, 12);
});

test('INJECT_PACKETS tags PCAP_FILE origin accurately and triggers correlated incident', () => {
  let state = createInitialStrafficState(1733500000000);
  const synPackets = generateScenarioPackets('SYN_FLOOD', {
    baseTime: 1733500020000,
  });

  state = strafficReducer(state, {
    type: 'INJECT_PACKETS',
    packets: synPackets,
    origin: 'PCAP_FILE',
    now: 1733500020000,
    label: 'PCAP (capture.pcap)',
  });

  const synAlert = state.alerts.find(
    (a) => a.category === 'SYN_FLOOD' && a.origin === 'PCAP_FILE'
  );
  assert.ok(synAlert);
  assert.ok(synAlert.incidentId !== null);
});
