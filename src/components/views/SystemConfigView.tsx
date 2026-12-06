import { useEffect, useState, type FormEvent } from 'react';
import { FASTAPI_ENDPOINTS } from '../../services/apiClient';
import type { BackendConnectionState, SystemConfig } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';

interface SystemConfigViewProps {
  state: StrafficState;
  backend: BackendConnectionState;
  onCheckBackend: (customUrl?: string) => Promise<unknown>;
  onUpdateConfig: (patch: Partial<SystemConfig>) => void;
}

export function SystemConfigView({
  state,
  backend,
  onCheckBackend,
  onUpdateConfig,
}: SystemConfigViewProps) {
  const [urlInput, setUrlInput] = useState(backend.apiUrl);
  const [protectedIpsText, setProtectedIpsText] = useState(
    state.config.protectedIps.join(', ')
  );
  const [suspiciousPortsText, setSuspiciousPortsText] = useState(
    state.config.suspiciousPorts.join(', ')
  );

  useEffect(() => {
    setUrlInput(backend.apiUrl);
  }, [backend.apiUrl]);

  useEffect(() => {
    setProtectedIpsText(state.config.protectedIps.join(', '));
  }, [state.config.protectedIps]);

  useEffect(() => {
    setSuspiciousPortsText(state.config.suspiciousPorts.join(', '));
  }, [state.config.suspiciousPorts]);

  const handleTestBackend = async (e: FormEvent) => {
    e.preventDefault();
    await onCheckBackend(urlInput);
  };

  const handleSaveNetworkConfig = (e: FormEvent) => {
    e.preventDefault();
    const ips = protectedIpsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const ports = suspiciousPortsText
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    onUpdateConfig({
      protectedIps: ips,
      suspiciousPorts: ports,
    });
  };

  return (
    <div className="space-y-6">
      {/* Python FastAPI Engine Connection */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Python FastAPI Security Engine Integration
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Connect the SOC frontend to your local Windows Python FastAPI + SQLite + Scapy backend
            </p>
          </div>
          <span
            className={`text-xs font-mono px-2 py-1 rounded border ${
              backend.connected
                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                : 'bg-amber-500/10 text-amber-300 border-amber-500/30'
            }`}
          >
            {backend.connected ? 'FASTAPI CONNECTED' : 'BACKEND OFFLINE'}
          </span>
        </div>

        <form onSubmit={handleTestBackend} className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[240px]">
            <label htmlFor="fastapi-url-input" className="block text-xs text-slate-300 mb-1">
              Loopback FastAPI Base URL
            </label>
            <input
              id="fastapi-url-input"
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            />
          </div>
          <button
            type="submit"
            disabled={backend.checking}
            className="px-4 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            {backend.checking ? 'Testing...' : 'Test FastAPI Connection'}
          </button>
        </form>

        <div className="bg-[#060A13] border border-slate-800 rounded-md p-3 text-xs text-slate-300 space-y-1">
          <div>{backend.statusMessage}</div>
          {backend.backendInfo && (
            <div className="font-mono text-[11px] text-slate-400">
              SQLite Ready: {String(backend.backendInfo.sqlite_ready)} · Scapy Installed:{' '}
              {String(backend.backendInfo.scapy_available)} · Live Capture Active:{' '}
              {String(backend.captureRunning)} · WebSocket:{' '}
              {backend.wsConnected ? 'CONNECTED' : 'IDLE/DISCONNECTED'}
            </div>
          )}
        </div>

        {backend.interfaces.length > 0 && (
          <div className="border border-slate-800/80 rounded-md overflow-hidden">
            <div className="px-3 py-2 bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
              Discovered Host Network Adapters ({backend.interfaces.length})
            </div>
            <div className="overflow-x-auto max-h-48 overflow-y-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[#060A13] border-b border-slate-800 text-[11px] text-slate-400">
                  <tr>
                    <th className="py-2 px-3">Adapter</th>
                    <th className="py-2 px-3">IPv4</th>
                    <th className="py-2 px-3">MAC</th>
                    <th className="py-2 px-3">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {backend.interfaces.map((iface) => (
                    <tr key={iface.name} className="hover:bg-slate-900/40">
                      <td className="py-2 px-3 font-mono text-cyan-300 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onUpdateConfig({ interfaceName: iface.name })}
                          className="hover:underline text-left"
                        >
                          {iface.name}
                        </button>
                      </td>
                      <td className="py-2 px-3 font-mono text-slate-200 whitespace-nowrap">
                        {iface.ipv4 ?? '—'}
                      </td>
                      <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                        {iface.mac ?? '—'}
                      </td>
                      <td className="py-2 px-3 text-slate-400 truncate max-w-xs">
                        {iface.description}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Sensor & Safeguard Configuration */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5 space-y-4">
        <h2 className="text-sm font-display font-semibold text-slate-100">
          Host Interface & Safeguard Parameters
        </h2>

        <form onSubmit={handleSaveNetworkConfig} className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="sensor-interface-select" className="block text-xs text-slate-300 mb-1">
              Active Network Adapter
            </label>
            <select
              id="sensor-interface-select"
              value={state.config.interfaceName}
              onChange={(e) => onUpdateConfig({ interfaceName: e.target.value })}
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            >
              {state.config.availableInterfaces.length === 0 ? (
                <option value="">No host adapters discovered yet</option>
              ) : (
                state.config.availableInterfaces.map((iface) => (
                  <option key={iface} value={iface}>
                    {iface}
                  </option>
                ))
              )}
            </select>
          </div>

          <div>
            <label htmlFor="default-ttl-input" className="block text-xs text-slate-300 mb-1">
              Default Containment TTL (Minutes)
            </label>
            <input
              id="default-ttl-input"
              type="number"
              min={5}
              max={1440}
              value={state.config.defaultBlockDurationMin}
              onChange={(e) =>
                onUpdateConfig({
                  defaultBlockDurationMin: Math.max(5, Number(e.target.value) || 30),
                })
              }
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            />
          </div>

          <div>
            <label htmlFor="protected-ips-input" className="block text-xs text-slate-300 mb-1">
              Protected Infrastructure IPs (comma-separated)
            </label>
            <input
              id="protected-ips-input"
              type="text"
              value={protectedIpsText}
              onChange={(e) => setProtectedIpsText(e.target.value)}
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            />
          </div>

          <div>
            <label htmlFor="suspicious-ports-input" className="block text-xs text-slate-300 mb-1">
              Monitored High-Risk Ports (comma-separated)
            </label>
            <input
              id="suspicious-ports-input"
              type="text"
              value={suspiciousPortsText}
              onChange={(e) => setSuspiciousPortsText(e.target.value)}
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            />
          </div>

          <div className="md:col-span-2 flex justify-end">
            <button
              type="submit"
              className="px-4 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors"
            >
              Save Interface & Safeguards
            </button>
          </div>
        </form>
      </section>

      {/* FastAPI Contract Reference & Windows Local Launch */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-display font-semibold text-slate-100">
              FastAPI & Windows Deployment Reference
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Run <code className="text-cyan-300">start_windows.bat</code> on Windows 10/11 to start FastAPI (:8000) and React (:3000) together
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
              <tr>
                <th className="py-2 px-4">Method</th>
                <th className="py-2 px-4">Endpoint</th>
                <th className="py-2 px-4">Purpose</th>
                <th className="py-2 px-4">Phase 1 Behavior</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-xs">
              {FASTAPI_ENDPOINTS.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`}>
                  <td className="py-2.5 px-4 font-mono text-cyan-300 whitespace-nowrap">
                    {ep.method}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-100 whitespace-nowrap">
                    {ep.path}
                  </td>
                  <td className="py-2.5 px-4 text-slate-300">{ep.purpose}</td>
                  <td className="py-2.5 px-4 text-slate-400">{ep.phase1Behavior}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
