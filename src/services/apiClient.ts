import type {
  BackendConnectionState,
  BackendHealthInfo,
  IncidentStatus,
  OperationalMode,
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
    purpose: 'Verify FastAPI readiness, SQLite counts, and Scapy availability',
    phase1Behavior: 'Returns live SQLite table counts and Phase 1 capability flags',
  },
  {
    method: 'GET',
    path: '/api/v1/interfaces',
    purpose: 'Enumerate Windows Npcap/Scapy network adapters',
    phase1Behavior: 'Lists detected host interfaces when Scapy is installed',
  },
  {
    method: 'POST',
    path: '/api/v1/capture/start',
    purpose: 'Start live promiscuous Scapy packet metadata inspection',
    phase1Behavior: 'Returns HTTP 501 (scheduled for Phase 2 engine activation)',
  },
  {
    method: 'GET',
    path: '/api/v1/alerts',
    purpose: 'Fetch persisted security alerts from SQLite',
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
    purpose: 'Validate IPv4 and preview/apply Windows Defender Firewall rule',
    phase1Behavior: 'Dry-run command preview; live NetFirewall enforcement returns HTTP 501',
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
    purpose: 'Real-time packet rate, alert, and enforcement telemetry stream',
    phase1Behavior: 'Connects and reports Phase 1 engine status frame',
  },
];

function isLoopbackUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1';
  } catch {
    return false;
  }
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
      headers: {
        'X-Straffic-Backend': cleanUrl,
      },
    });

    if (!response.ok) {
      return {
        connected: false,
        statusMessage: `Bridge check failed (HTTP ${response.status}). Running in Sandbox Simulation / PCAP Inspection mode.`,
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
          'Python FastAPI backend offline. Running in Sandbox Simulation / PCAP Inspection mode.',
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
        'Python FastAPI backend offline. Operating in Sandbox Simulation / PCAP Inspection mode.',
      backendInfo: null,
    };
  }
}

export async function syncModeToBackend(
  apiUrl: string,
  mode: OperationalMode
): Promise<{ ok: boolean; detail: string }> {
  try {
    const res = await fetch('/api/v1/config/mode', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Straffic-Backend': apiUrl.trim(),
      },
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

export async function requestDryRunFirewallPreview(
  apiUrl: string,
  ip: string,
  reason: string,
  durationMinutes: number
): Promise<{ ok: boolean; commandPreview?: string; detail: string }> {
  try {
    const res = await fetch('/api/v1/firewall/blocks', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Straffic-Backend': apiUrl.trim(),
      },
      body: JSON.stringify({
        ip,
        reason,
        duration_minutes: durationMinutes,
        dry_run: true,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { ok: false, detail: data.error || data.detail || `HTTP ${res.status}` };
    }
    return {
      ok: true,
      commandPreview: data.command_preview,
      detail: data.detail || 'Dry-run command validated by FastAPI.',
    };
  } catch {
    return { ok: false, detail: 'FastAPI backend offline; local safeguard engine validated policy.' };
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
      headers: {
        'Content-Type': 'application/json',
        'X-Straffic-Backend': apiUrl.trim(),
      },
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

export function createInitialBackendState(): BackendConnectionState {
  return {
    apiUrl: 'http://127.0.0.1:8000',
    connected: false,
    checking: false,
    lastCheckedAt: null,
    statusMessage: 'Python FastAPI engine not connected. Running Sandbox Simulation & local PCAP engine.',
    backendInfo: null,
  };
}
