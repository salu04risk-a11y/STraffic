import type {
  BackendConnectionState,
  BackendHealthInfo,
  DefensiveActionLog,
  DetectionRule,
  IncidentStatus,
  NetworkInterfaceInfo,
  OperationalMode,
  OriginTaggedAlert,
  OriginTaggedBlock,
  OriginTaggedIncident,
  OriginTaggedPacket,
  ThreatIntelRecord,
  TrackedConnection,
  TrafficBaseline,
  WebSocketTelemetryFrame,
  WindowMetrics,
} from '../types/straffic';

export interface ApiProbeResult {
  connected: boolean;
  statusMessage: string;
  backendInfo: BackendHealthInfo | null;
}

export interface FastApiEndpointSpec {
  method: 'GET' | 'POST' | 'PATCH' | 'WS';
  path: string;
  purpose: string;
  phase1Behavior: string;
}

export const FASTAPI_ENDPOINTS: FastApiEndpointSpec[] = [
  {
    method: 'GET',
    path: '/api/v1/health',
    purpose: 'Verify FastAPI readiness, SQLite counts, and Scapy capture state',
    phase1Behavior: 'Returns SQLite table counts, Scapy availability, and capture status',
  },
  {
    method: 'GET',
    path: '/api/v1/interfaces',
    purpose: 'Enumerate real host Windows Npcap/Scapy network adapters',
    phase1Behavior: 'Returns discovered adapter names, IPv4s, MACs, and descriptions',
  },
  {
    method: 'POST',
    path: '/api/v1/capture/start',
    purpose: 'Start live Scapy AsyncSniffer metadata capture on selected interface',
    phase1Behavior: 'Starts background Scapy sensor and streams frames over WebSocket',
  },
  {
    method: 'POST',
    path: '/api/v1/capture/stop',
    purpose: 'Stop active Scapy packet capture cleanly',
    phase1Behavior: 'Stops AsyncSniffer and broadcasts CAPTURE_STATUS update',
  },
  {
    method: 'GET',
    path: '/api/v1/packets',
    purpose: 'Fetch recent live captured packet metadata buffer',
    phase1Behavior: 'Returns sanitized L2-L4 + DNS metadata (origin=LIVE_BACKEND)',
  },
  {
    method: 'GET',
    path: '/api/v1/connections',
    purpose: 'Inspect live 5-tuple connection tracking state table',
    phase1Behavior: 'Returns active SYN_SENT / ESTABLISHED / FIN_WAIT / STATELESS flows',
  },
  {
    method: 'GET',
    path: '/api/v1/alerts',
    purpose: 'Fetch persisted Python detection alerts from SQLite',
    phase1Behavior: 'Queries security_alerts table in straffic.db',
  },
  {
    method: 'POST',
    path: '/api/v1/incidents',
    purpose: 'Persist escalated security incident record in SQLite',
    phase1Behavior: 'Writes incident record to security_incidents table',
  },
  {
    method: 'PATCH',
    path: '/api/v1/incidents/{id}',
    purpose: 'Update incident triage status in SQLite',
    phase1Behavior: 'Updates status and timestamp in security_incidents',
  },
  {
    method: 'POST',
    path: '/api/v1/firewall/blocks',
    purpose: 'Validate IPv4 and preview/verify Windows Defender Firewall rule',
    phase1Behavior: 'Dry-run command validation; never claims enforcement without verification',
  },
  {
    method: 'POST',
    path: '/api/v1/config/mode',
    purpose: 'Persist operational mode (DETECTION / PREVENTION / LEARNING)',
    phase1Behavior: 'Persists mode into SQLite system_config table',
  },
  {
    method: 'WS',
    path: '/ws/telemetry',
    purpose: 'Real-time packet batches, connection stats, and Python detection alerts',
    phase1Behavior: 'Broadcasts PACKET_BATCH, TRAFFIC_STATS, SECURITY_ALERT, and CAPTURE_STATUS',
  },
];

export function isLoopbackUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1')
    );
  } catch {
    return false;
  }
}

function buildHeaders(apiUrl: string, json = false): HeadersInit {
  const headers: Record<string, string> = {
    'X-Straffic-Backend': apiUrl.trim().replace(/\/$/, ''),
  };
  if (json) headers['Content-Type'] = 'application/json';
  return headers;
}

export async function probeFastApiBackend(apiUrl: string): Promise<ApiProbeResult> {
  const cleanUrl = apiUrl.trim().replace(/\/$/, '');
  if (!cleanUrl || !isLoopbackUrl(cleanUrl)) {
    return {
      connected: false,
      statusMessage: 'Invalid or non-loopback URL. FastAPI integration expects http://127.0.0.1:8000 or http://localhost:8000.',
      backendInfo: null,
    };
  }

  try {
    const response = await fetch('/api/bridge/status', {
      headers: buildHeaders(cleanUrl),
    });

    if (!response.ok) {
      return {
        connected: false,
        statusMessage: `Bridge check failed (HTTP ${response.status}). DEMO MODE remains available.`,
        backendInfo: null,
      };
    }

    const bridge = (await response.json()) as {
      fastApiConnected: boolean;
      message?: string;
      backendInfo?: BackendHealthInfo;
    };

    if (!bridge.fastApiConnected || !bridge.backendInfo) {
      return {
        connected: false,
        statusMessage:
          bridge.message ||
          'Python FastAPI backend offline. Switch to DEMO MODE for sandbox simulation or start FastAPI locally for REAL MODE.',
        backendInfo: null,
      };
    }

    return {
      connected: true,
      statusMessage: `Connected to ${bridge.backendInfo.service} (${bridge.backendInfo.phase}). SQLite ready.`,
      backendInfo: bridge.backendInfo,
    };
  } catch {
    return {
      connected: false,
      statusMessage:
        'Python FastAPI backend offline. Start backend/app/main.py locally for REAL MODE.',
      backendInfo: null,
    };
  }
}

export interface RealBackendSnapshot {
  interfaces: NetworkInterfaceInfo[];
  captureRunning: boolean;
  activeInterface: string | null;
  packets: OriginTaggedPacket[];
  connections: TrackedConnection[];
  metrics: WindowMetrics | null;
  baseline: TrafficBaseline | null;
  alerts: OriginTaggedAlert[];
  incidents: OriginTaggedIncident[];
  rules: DetectionRule[];
  intelRecords: ThreatIntelRecord[];
  firewallBlocks: OriginTaggedBlock[];
  defensiveLogs: DefensiveActionLog[];
}

export async function fetchRealBackendSnapshot(apiUrl: string): Promise<RealBackendSnapshot | null> {
  if (!isLoopbackUrl(apiUrl)) return null;
  const headers = buildHeaders(apiUrl);
  try {
    const [ifRes, pktRes, connRes, statsRes, alertRes, incRes, rulesRes, intelRes, blkRes, logRes] =
      await Promise.all([
        fetch('/api/v1/interfaces', { headers }),
        fetch('/api/v1/packets?limit=150', { headers }),
        fetch('/api/v1/connections?limit=100', { headers }),
        fetch('/api/v1/stats', { headers }),
        fetch('/api/v1/alerts?limit=150', { headers }),
        fetch('/api/v1/incidents', { headers }),
        fetch('/api/v1/rules', { headers }),
        fetch('/api/v1/intel', { headers }),
        fetch('/api/v1/firewall/blocks', { headers }),
        fetch('/api/v1/firewall/logs?limit=100', { headers }),
      ]);

    if (!ifRes.ok) return null;

    const ifData = await ifRes.json();
    const pktData = pktRes.ok ? await pktRes.json() : { packets: [] };
    const connData = connRes.ok ? await connRes.json() : { connections: [] };
    const statsData = statsRes.ok ? await statsRes.json() : { metrics: null, baseline: null };
    const alertData = alertRes.ok ? await alertRes.json() : { alerts: [] };
    const incData = incRes.ok ? await incRes.json() : { incidents: [] };
    const rulesData = rulesRes.ok ? await rulesRes.json() : { rules: [] };
    const intelData = intelRes.ok ? await intelRes.json() : { records: [] };
    const blkData = blkRes.ok ? await blkRes.json() : { blocks: [] };
    const logData = logRes.ok ? await logRes.json() : { logs: [] };

    return {
      interfaces: ifData.interfaces ?? [],
      captureRunning: Boolean(ifData.capture_running),
      activeInterface: ifData.active_interface ?? null,
      packets: pktData.packets ?? [],
      connections: connData.connections ?? [],
      metrics: statsData.metrics ?? null,
      baseline: statsData.baseline ?? null,
      alerts: alertData.alerts ?? [],
      incidents: incData.incidents ?? [],
      rules: rulesData.rules ?? [],
      intelRecords: intelData.records ?? [],
      firewallBlocks: blkData.blocks ?? [],
      defensiveLogs: logData.logs ?? [],
    };
  } catch {
    return null;
  }
}

export async function startBackendCapture(
  apiUrl: string,
  interfaceName: string
): Promise<{ ok: boolean; detail: string }> {
  try {
    const res = await fetch('/api/v1/capture/start', {
      method: 'POST',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify({ interface_name: interfaceName }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { ok: false, detail: data.detail || data.error || `HTTP ${res.status}` };
    }
    return { ok: true, detail: `Live Scapy capture started on ${interfaceName}.` };
  } catch {
    return { ok: false, detail: 'FastAPI backend offline.' };
  }
}

export async function stopBackendCapture(
  apiUrl: string
): Promise<{ ok: boolean; detail: string }> {
  try {
    const res = await fetch('/api/v1/capture/stop', {
      method: 'POST',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify({}),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      return { ok: false, detail: data.detail || data.error || `HTTP ${res.status}` };
    }
    return { ok: true, detail: 'Live Scapy capture stopped.' };
  } catch {
    return { ok: false, detail: 'FastAPI backend offline.' };
  }
}

export async function syncModeToBackend(
  apiUrl: string,
  mode: OperationalMode
): Promise<{ ok: boolean; detail: string }> {
  try {
    const res = await fetch('/api/v1/config/mode', {
      method: 'POST',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify({ mode }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      return { ok: false, detail: data.error || data.detail || `HTTP ${res.status}` };
    }
    return { ok: true, detail: `Mode ${mode} synced to FastAPI SQLite.` };
  } catch {
    return { ok: false, detail: 'FastAPI backend offline.' };
  }
}

export async function requestBackendFirewallBlock(
  apiUrl: string,
  ip: string,
  reason: string,
  durationMinutes: number,
  dryRun = true
): Promise<{
  ok: boolean;
  executed: boolean;
  verified: boolean;
  ruleId?: string;
  commandPreview?: string;
  detail: string;
}> {
  try {
    const res = await fetch('/api/v1/firewall/blocks', {
      method: 'POST',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify({
        ip,
        reason,
        duration_minutes: durationMinutes,
        dry_run: dryRun,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        ok: false,
        executed: false,
        verified: false,
        detail: data.detail || data.error || `HTTP ${res.status}`,
      };
    }
    return {
      ok: true,
      executed: Boolean(data.executed),
      verified: Boolean(data.verified),
      ruleId: data.rule_id,
      commandPreview: data.command_preview,
      detail: data.detail || 'Firewall request evaluated.',
    };
  } catch {
    return {
      ok: false,
      executed: false,
      verified: false,
      detail: 'FastAPI backend offline; host firewall enforcement could not be verified.',
    };
  }
}

export async function syncIncidentStatusToBackend(
  apiUrl: string,
  incidentId: string,
  status: IncidentStatus
): Promise<{ ok: boolean; detail: string }> {
  try {
    const res = await fetch(`/api/v1/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'PATCH',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify({ status }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      return { ok: false, detail: data.error || data.detail || `HTTP ${res.status}` };
    }
    return { ok: true, detail: 'Updated in SQLite.' };
  } catch {
    return { ok: false, detail: 'FastAPI backend offline.' };
  }
}

export async function updateBackendRule(
  apiUrl: string,
  ruleId: string,
  patch: { enabled?: boolean; threshold?: number; windowSeconds?: number }
): Promise<{ ok: boolean }> {
  try {
    const res = await fetch(`/api/v1/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify(patch),
    });
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}

export async function markBackendAlertFalsePositive(
  apiUrl: string,
  alertId: string,
  falsePositive: boolean
): Promise<{ ok: boolean }> {
  try {
    const res = await fetch(`/api/v1/alerts/${encodeURIComponent(alertId)}/false-positive`, {
      method: 'POST',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify({ false_positive: falsePositive }),
    });
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}

export async function importBackendIntel(
  apiUrl: string,
  records: ThreatIntelRecord[]
): Promise<{ ok: boolean }> {
  try {
    const res = await fetch('/api/v1/intel', {
      method: 'POST',
      headers: buildHeaders(apiUrl, true),
      body: JSON.stringify(records),
    });
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}

export function buildTelemetryWebSocketUrl(apiUrl: string): string | null {
  if (!isLoopbackUrl(apiUrl)) return null;
  try {
    const parsed = new URL(apiUrl);
    const wsProto = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${wsProto}//${parsed.host}/ws/telemetry`;
  } catch {
    return null;
  }
}

export function connectTelemetryWebSocket(
  apiUrl: string,
  callbacks: {
    onOpen: () => void;
    onClose: () => void;
    onFrame: (frame: WebSocketTelemetryFrame) => void;
  }
): () => void {
  const wsUrl = buildTelemetryWebSocketUrl(apiUrl);
  if (!wsUrl || typeof WebSocket === 'undefined') {
    callbacks.onClose();
    return () => {};
  }

  let closedByCaller = false;
  const socket = new WebSocket(wsUrl);

  socket.onopen = () => {
    if (!closedByCaller) callbacks.onOpen();
  };

  socket.onmessage = (event) => {
    if (closedByCaller) return;
    try {
      const frame = JSON.parse(String(event.data)) as WebSocketTelemetryFrame;
      callbacks.onFrame(frame);
    } catch {
      // Ignore malformed telemetry frames
    }
  };

  socket.onerror = () => {
    if (!closedByCaller) callbacks.onClose();
  };

  socket.onclose = () => {
    if (!closedByCaller) callbacks.onClose();
  };

  return () => {
    closedByCaller = true;
    try {
      socket.close();
    } catch {
      // Ignore close errors
    }
  };
}

export function createInitialBackendState(): BackendConnectionState {
  return {
    apiUrl: 'http://127.0.0.1:8000',
    connected: false,
    wsConnected: false,
    checking: false,
    captureRunning: false,
    activeInterface: null,
    interfaces: [],
    lastCheckedAt: null,
    statusMessage: 'Python FastAPI engine not connected. Running DEMO MODE sandbox.',
    backendInfo: null,
  };
}
