import test from 'node:test';
import assert from 'node:assert/strict';
import { generateScenarioPackets } from '../engine/packetEngine.ts';
import {
  createInitialStrafficState,
  strafficReducer,
} from './strafficReducer.ts';

test('Initial STRAFFIC state seeds realistic SIMULATED data and validation suite', () => {
  const state = createInitialStrafficState(1733500000000);
  assert.ok(state.packets.length > 0);
  assert.ok(state.alerts.length > 0);
  assert.ok(state.alerts.every((a) => a.origin === 'SIMULATED'));
  assert.ok(state.validationReport !== null);
  assert.equal(state.validationReport?.detectionRate, 100);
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

test('MANUAL_BLOCK creates SIMULATED_POLICY rule for valid external IP and supports rollback', () => {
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
  assert.equal(created.status, 'VERIFIED_ACTIVE');
  assert.equal(created.backend, 'WIN_DEFENDER_SIM_POLICY');

  state = strafficReducer(state, {
    type: 'ROLLBACK_BLOCK',
    blockId: created.id,
    now: 1733500009000,
  });

  const rolled = state.firewallBlocks.find((b) => b.id === created.id);
  assert.equal(rolled?.status, 'ROLLED_BACK');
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
