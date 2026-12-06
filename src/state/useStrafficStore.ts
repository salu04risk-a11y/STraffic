import { useCallback, useEffect, useReducer, useState } from 'react';
import { generateScenarioPackets, parsePcapBuffer, type ScenarioId } from '../engine/packetEngine';
import {
  connectTelemetryWebSocket,
  createInitialBackendState,
  fetchRealBackendSnapshot,
  importBackendIntel,
  markBackendAlertFalsePositive,
  probeFastApiBackend,
  requestBackendFirewallBlock,
  startBackendCapture,
  stopBackendCapture,
  syncIncidentStatusToBackend,
  syncModeToBackend,
  updateBackendRule,
} from '../services/apiClient';
import type {
  AppRunMode,
  BackendConnectionState,
  DetectionRule,
  IncidentStatus,
  OperationalMode,
  ThreatIntelRecord,
} from '../types/straffic';
import {
  createInitialRealState,
  createInitialStrafficState,
  strafficReducer,
  type StrafficAction,
} from './strafficReducer';

export function useStrafficStore() {
  const [runMode, setRunMode] = useState<AppRunMode>('DEMO');
  const [demoState, dispatchDemo] = useReducer(strafficReducer, undefined, () =>
    createInitialStrafficState()
  );
  const [realState, dispatchReal] = useReducer(strafficReducer, undefined, () =>
    createInitialRealState()
  );
  const [backend, setBackend] = useState<BackendConnectionState>(() =>
    createInitialBackendState()
  );

  const state = runMode === 'DEMO' ? demoState : realState;
  const dispatch = useCallback(
    (action: StrafficAction) => {
      if (runMode === 'DEMO') {
        dispatchDemo(action);
      } else {
        dispatchReal(action);
      }
    },
    [runMode]
  );

  const refreshRealState = useCallback(
    async (targetUrl: string) => {
      const snap = await fetchRealBackendSnapshot(targetUrl);
      if (!snap) return;

      const ifaceNames = snap.interfaces.map((i) => i.name);
      const preferredIface =
        snap.activeInterface ||
        snap.interfaces.find((i) => !i.isLoopback && i.ipv4)?.name ||
        ifaceNames[0] ||
        '';
      const hostIp =
        snap.interfaces.find((i) => i.name === preferredIface)?.ipv4 ?? '127.0.0.1';

      setBackend((prev) => ({
        ...prev,
        interfaces: snap.interfaces,
        captureRunning: snap.captureRunning,
        activeInterface: snap.activeInterface ?? (preferredIface || null),
      }));

      dispatchReal({
        type: 'HYDRATE_REAL_STATE',
        payload: {
          packets: snap.packets,
          connections: snap.connections,
          alerts: snap.alerts,
          incidents: snap.incidents,
          rules: snap.rules,
          intelRecords: snap.intelRecords,
          firewallBlocks: snap.firewallBlocks,
          defensiveLogs: snap.defensiveLogs,
          windowMetrics: snap.metrics ?? undefined,
          baseline: snap.baseline ?? undefined,
          streamActive: snap.captureRunning,
          config: {
            availableInterfaces: ifaceNames,
            ...(preferredIface ? { interfaceName: preferredIface } : {}),
            captureActive: snap.captureRunning,
            hostIp,
          },
        },
      });
    },
    []
  );

  const checkBackend = useCallback(
    async (customUrl?: string) => {
      const targetUrl = customUrl ?? backend.apiUrl;
      setBackend((prev) => ({ ...prev, apiUrl: targetUrl, checking: true }));
      const result = await probeFastApiBackend(targetUrl);
      setBackend((prev) => ({
        ...prev,
        apiUrl: targetUrl,
        connected: result.connected,
        checking: false,
        captureRunning: Boolean(result.backendInfo?.capture_running),
        activeInterface: result.backendInfo?.active_interface ?? null,
        lastCheckedAt: Date.now(),
        statusMessage: result.statusMessage,
        backendInfo: result.backendInfo,
      }));
      if (result.connected) {
        await refreshRealState(targetUrl);
      }
      return result;
    },
    [backend.apiUrl, refreshRealState]
  );

  // Silent initial FastAPI probe on mount
  useEffect(() => {
    void checkBackend(backend.apiUrl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Connect real-time WebSocket when in REAL MODE and backend is connected
  useEffect(() => {
    if (runMode !== 'REAL' || !backend.connected) {
      setBackend((prev) => (prev.wsConnected ? { ...prev, wsConnected: false } : prev));
      return;
    }

    let effectActive = true;
    const disconnect = connectTelemetryWebSocket(backend.apiUrl, {
      onOpen: () => {
        if (!effectActive) return;
        setBackend((prev) => ({ ...prev, wsConnected: true }));
      },
      onClose: () => {
        if (!effectActive) return;
        setBackend((prev) => ({ ...prev, wsConnected: false }));
        void probeFastApiBackend(backend.apiUrl).then((probe) => {
          if (!effectActive || probe.connected) return;
          setBackend((prev) => ({
            ...prev,
            connected: false,
            wsConnected: false,
            captureRunning: false,
            lastCheckedAt: Date.now(),
            statusMessage: probe.statusMessage,
            backendInfo: null,
          }));
          dispatchReal({
            type: 'SET_FEEDBACK',
            kind: 'warning',
            text: 'Python FastAPI backend disconnected. REAL MODE telemetry paused until the backend is reachable again.',
          });
        });
      },
      onFrame: (frame) => {
        if (!effectActive) return;
        if (frame.type === 'ENGINE_STATUS' || frame.type === 'CAPTURE_STATUS') {
          setBackend((prev) => ({
            ...prev,
            captureRunning: frame.captureRunning,
            activeInterface:
              frame.type === 'ENGINE_STATUS'
                ? frame.activeInterface
                : frame.interfaceName,
          }));
        }
        dispatchReal({ type: 'INGEST_WS_FRAME', frame });
      },
    });

    return () => {
      effectActive = false;
      disconnect();
    };
  }, [runMode, backend.connected, backend.apiUrl]);

  // Simulated lab stream ONLY runs in DEMO MODE
  useEffect(() => {
    if (runMode !== 'DEMO' || !demoState.streamActive) return;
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
        interfaceName: demoState.config.interfaceName,
        hostIp: demoState.config.hostIp,
      });
      dispatchDemo({
        type: 'INJECT_PACKETS',
        packets,
        origin: 'SIMULATED',
      });
    }, 3000);

    return () => window.clearInterval(timer);
  }, [runMode, demoState.streamActive, demoState.config.hostIp, demoState.config.interfaceName]);

  const switchRunMode = useCallback(
    async (nextMode: AppRunMode) => {
      setRunMode(nextMode);
      if (nextMode === 'REAL') {
        const probe = await checkBackend(backend.apiUrl);
        if (!probe.connected) {
          dispatchReal({
            type: 'SET_FEEDBACK',
            kind: 'warning',
            text: 'REAL MODE active: Python FastAPI backend is offline. Start backend/app/main.py on Windows to stream live Scapy packets.',
          });
        }
      }
    },
    [backend.apiUrl, checkBackend]
  );

  const toggleLiveCapture = useCallback(async () => {
    if (runMode === 'DEMO') {
      dispatchDemo({ type: 'TOGGLE_STREAM' });
      return;
    }

    if (!backend.connected) {
      dispatchReal({
        type: 'SET_FEEDBACK',
        kind: 'error',
        text: 'Cannot start real packet capture: Python FastAPI backend is not connected.',
      });
      return;
    }

    if (backend.captureRunning) {
      const res = await stopBackendCapture(backend.apiUrl);
      setBackend((prev) => ({ ...prev, captureRunning: false }));
      dispatchReal({
        type: 'SET_FEEDBACK',
        kind: res.ok ? 'info' : 'error',
        text: res.detail,
      });
    } else {
      const iface =
        realState.config.interfaceName ||
        backend.interfaces[0]?.name ||
        'Ethernet';
      const res = await startBackendCapture(backend.apiUrl, iface);
      setBackend((prev) => ({ ...prev, captureRunning: res.ok }));
      dispatchReal({
        type: 'SET_FEEDBACK',
        kind: res.ok ? 'success' : 'error',
        text: res.detail,
      });
    }
  }, [
    runMode,
    backend.connected,
    backend.captureRunning,
    backend.apiUrl,
    backend.interfaces,
    realState.config.interfaceName,
  ]);

  const injectScenario = useCallback(
    (scenario: ScenarioId, label?: string) => {
      if (runMode !== 'DEMO') {
        dispatchReal({
          type: 'SET_FEEDBACK',
          kind: 'warning',
          text: 'Scenario injection is disabled in REAL MODE. Switch to DEMO MODE to run simulated traffic.',
        });
        return;
      }
      const packets = generateScenarioPackets(scenario, {
        interfaceName: demoState.config.interfaceName,
        hostIp: demoState.config.hostIp,
      });
      dispatchDemo({
        type: 'INJECT_PACKETS',
        packets,
        origin: 'SIMULATED',
        label: label ?? `Scenario ${scenario}`,
      });
    },
    [runMode, demoState.config.hostIp, demoState.config.interfaceName]
  );

  const importPcapBytes = useCallback(
    (bytes: Uint8Array, fileName: string) => {
      const targetConfig = runMode === 'DEMO' ? demoState.config : realState.config;
      const packets = parsePcapBuffer(bytes, fileName, targetConfig.hostIp);
      dispatch({
        type: 'INJECT_PACKETS',
        packets,
        origin: 'PCAP_FILE',
        label: `PCAP (${fileName})`,
      });
      return packets.length;
    },
    [runMode, demoState.config, realState.config, dispatch]
  );

  const changeMode = useCallback(
    async (mode: OperationalMode) => {
      dispatch({ type: 'CHANGE_MODE', mode });
      if (runMode === 'REAL' && backend.connected) {
        await syncModeToBackend(backend.apiUrl, mode);
      }
    },
    [runMode, backend.apiUrl, backend.connected, dispatch]
  );

  const manualBlock = useCallback(
    async (ip: string, reason: string, durationMinutes: number) => {
      if (runMode === 'DEMO') {
        dispatchDemo({ type: 'MANUAL_BLOCK', ip, reason, durationMinutes });
        return;
      }

      if (!backend.connected) {
        dispatchReal({
          type: 'RECORD_REAL_BLOCK_RESULT',
          ip,
          reason,
          durationMinutes,
          ok: false,
          verified: false,
          executed: false,
          detail: 'Firewall action NOT executed: FastAPI backend is offline.',
        });
        return;
      }

      // Honest verification: dry_run=true validates command without faking host enforcement
      const result = await requestBackendFirewallBlock(
        backend.apiUrl,
        ip,
        reason,
        durationMinutes,
        true
      );
      dispatchReal({
        type: 'RECORD_REAL_BLOCK_RESULT',
        ip,
        reason,
        durationMinutes,
        ok: result.ok,
        verified: result.verified,
        executed: result.executed,
        ruleId: result.ruleId,
        commandPreview: result.commandPreview,
        detail: result.detail,
      });
    },
    [runMode, backend.apiUrl, backend.connected]
  );

  const updateIncidentStatus = useCallback(
    async (incidentId: string, status: IncidentStatus, note?: string) => {
      dispatch({ type: 'UPDATE_INCIDENT_STATUS', incidentId, status, note });
      if (runMode === 'REAL' && backend.connected) {
        await syncIncidentStatusToBackend(backend.apiUrl, incidentId, status);
      }
    },
    [runMode, backend.apiUrl, backend.connected, dispatch]
  );

  const updateRule = useCallback(
    async (
      ruleId: string,
      patch: Partial<Pick<DetectionRule, 'threshold' | 'windowSeconds' | 'autoBlockEligible' | 'enabled'>>
    ) => {
      dispatch({ type: 'UPDATE_RULE', ruleId, patch });
      if (runMode === 'REAL' && backend.connected) {
        await updateBackendRule(backend.apiUrl, ruleId, patch);
      }
    },
    [runMode, backend.apiUrl, backend.connected, dispatch]
  );

  const toggleRule = useCallback(
    async (ruleId: string) => {
      const current = state.rules.find((r) => r.id === ruleId);
      dispatch({ type: 'TOGGLE_RULE', ruleId });
      if (runMode === 'REAL' && backend.connected && current) {
        await updateBackendRule(backend.apiUrl, ruleId, { enabled: !current.enabled });
      }
    },
    [runMode, backend.apiUrl, backend.connected, state.rules, dispatch]
  );

  const markFalsePositive = useCallback(
    async (alertId: string, value: boolean) => {
      dispatch({ type: 'MARK_FALSE_POSITIVE', alertId, value });
      if (runMode === 'REAL' && backend.connected) {
        await markBackendAlertFalsePositive(backend.apiUrl, alertId, value);
      }
    },
    [runMode, backend.apiUrl, backend.connected, dispatch]
  );

  const addIntelRecords = useCallback(
    async (records: ThreatIntelRecord[]) => {
      dispatch({ type: 'ADD_INTEL_RECORDS', records });
      if (runMode === 'REAL' && backend.connected) {
        await importBackendIntel(backend.apiUrl, records);
      }
    },
    [runMode, backend.apiUrl, backend.connected, dispatch]
  );

  return {
    runMode,
    switchRunMode,
    state,
    dispatch,
    backend,
    checkBackend,
    toggleLiveCapture,
    injectScenario,
    importPcapBytes,
    changeMode,
    manualBlock,
    updateIncidentStatus,
    updateRule,
    toggleRule,
    markFalsePositive,
    addIntelRecords,
  };
}
