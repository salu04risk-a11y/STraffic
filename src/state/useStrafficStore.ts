import { useCallback, useEffect, useReducer, useState } from 'react';
import { generateScenarioPackets, parsePcapBuffer, type ScenarioId } from '../engine/packetEngine';
import {
  createInitialBackendState,
  probeFastApiBackend,
  requestDryRunFirewallPreview,
  syncModeToBackend,
} from '../services/apiClient';
import type {
  BackendConnectionState,
  OperationalMode,
} from '../types/straffic';
import {
  createInitialStrafficState,
  strafficReducer,
} from './strafficReducer';

export function useStrafficStore() {
  const [state, dispatch] = useReducer(strafficReducer, undefined, () =>
    createInitialStrafficState()
  );
  const [backend, setBackend] = useState<BackendConnectionState>(() =>
    createInitialBackendState()
  );

  const checkBackend = useCallback(
    async (customUrl?: string) => {
      const targetUrl = customUrl ?? backend.apiUrl;
      setBackend((prev) => ({ ...prev, apiUrl: targetUrl, checking: true }));
      const result = await probeFastApiBackend(targetUrl);
      setBackend({
        apiUrl: targetUrl,
        connected: result.connected,
        checking: false,
        lastCheckedAt: Date.now(),
        statusMessage: result.statusMessage,
        backendInfo: result.backendInfo,
      });
      return result;
    },
    [backend.apiUrl]
  );

  // Silent initial FastAPI probe on mount
  useEffect(() => {
    void checkBackend(backend.apiUrl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Optional simulated lab stream when user starts streaming
  useEffect(() => {
    if (!state.streamActive) return;
    const scenarios: ScenarioId[] = [
      'NORMAL_BASELINE',
      'NORMAL_BASELINE',
      'NORMAL_BASELINE',
      'PORT_SCAN',
      'NORMAL_BASELINE',
      'DNS_ANOMALY',
    ];
    let tick = 0;
    const timer = window.setInterval(() => {
      const scenario = scenarios[tick % scenarios.length];
      tick++;
      const packets = generateScenarioPackets(scenario, {
        interfaceName: state.config.interfaceName,
        hostIp: state.config.hostIp,
      });
      dispatch({
        type: 'INJECT_PACKETS',
        packets,
        origin: 'SIMULATED',
      });
    }, 3000);

    return () => window.clearInterval(timer);
  }, [state.streamActive, state.config.hostIp, state.config.interfaceName]);

  const injectScenario = useCallback(
    (scenario: ScenarioId, label?: string) => {
      const packets = generateScenarioPackets(scenario, {
        interfaceName: state.config.interfaceName,
        hostIp: state.config.hostIp,
      });
      dispatch({
        type: 'INJECT_PACKETS',
        packets,
        origin: 'SIMULATED',
        label: label ?? `Scenario ${scenario}`,
      });
    },
    [state.config.hostIp, state.config.interfaceName]
  );

  const importPcapBytes = useCallback(
    (bytes: Uint8Array, fileName: string) => {
      const packets = parsePcapBuffer(bytes, fileName, state.config.hostIp);
      dispatch({
        type: 'INJECT_PACKETS',
        packets,
        origin: 'PCAP_FILE',
        label: `PCAP (${fileName})`,
      });
      return packets.length;
    },
    [state.config.hostIp]
  );

  const changeMode = useCallback(
    async (mode: OperationalMode) => {
      dispatch({ type: 'CHANGE_MODE', mode });
      if (backend.connected) {
        await syncModeToBackend(backend.apiUrl, mode);
      }
    },
    [backend.apiUrl, backend.connected]
  );

  const manualBlock = useCallback(
    async (ip: string, reason: string, durationMinutes: number) => {
      dispatch({ type: 'MANUAL_BLOCK', ip, reason, durationMinutes });
      if (backend.connected) {
        await requestDryRunFirewallPreview(backend.apiUrl, ip, reason, durationMinutes);
      }
    },
    [backend.apiUrl, backend.connected]
  );

  return {
    state,
    dispatch,
    backend,
    checkBackend,
    injectScenario,
    importPcapBytes,
    changeMode,
    manualBlock,
  };
}
