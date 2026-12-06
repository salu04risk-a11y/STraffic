import { useMemo, useRef, useState } from 'react';
import { FileUp, Pause, Play, Search } from 'lucide-react';
import { buildSamplePcapBuffer, type ScenarioId } from '../../engine/packetEngine';
import type { OriginTaggedPacket, ProtocolType } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';
import { EmptyState } from '../common/EmptyState';
import { OriginTag } from '../common/OriginTag';
import { StatTile } from '../common/StatTile';

interface LiveMonitorViewProps {
  state: StrafficState;
  runMode: 'DEMO' | 'REAL';
  backendConnected: boolean;
  wsConnected: boolean;
  captureRunning: boolean;
  onToggleStream: () => void;
  onToggleLiveCapture: () => void;
  onInjectScenario: (scenario: ScenarioId) => void;
  onImportPcap: (bytes: Uint8Array, fileName: string) => number;
}

const SCENARIO_OPTIONS: Array<{ id: ScenarioId; label: string }> = [
  { id: 'NORMAL_BASELINE', label: 'Normal Baseline Traffic' },
  { id: 'PORT_SCAN', label: 'Multi-Port SYN Scan' },
  { id: 'SYN_FLOOD', label: 'TCP SYN Flood' },
  { id: 'BRUTE_FORCE', label: 'SSH Brute-Force Auth' },
  { id: 'ARP_SPOOFING', label: 'ARP Spoofing Conflict' },
  { id: 'DNS_ANOMALY', label: 'DNS Tunnelling / NXDOMAIN' },
  { id: 'ICMP_ANOMALY', label: 'Oversized ICMP Flood' },
  { id: 'OUTBOUND_ANOMALY', label: 'Outbound C2 Beaconing' },
];

export function LiveMonitorView({
  state,
  runMode,
  backendConnected,
  wsConnected,
  captureRunning,
  onToggleStream,
  onToggleLiveCapture,
  onInjectScenario,
  onImportPcap,
}: LiveMonitorViewProps) {
  const [protocolFilter, setProtocolFilter] = useState<'ALL' | ProtocolType>('ALL');
  const [ipQuery, setIpQuery] = useState('');
  const [selectedScenario, setSelectedScenario] = useState<ScenarioId>('PORT_SCAN');
  const [selectedPacket, setSelectedPacket] = useState<OriginTaggedPacket | null>(null);
  const [pcapError, setPcapError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const filteredPackets = useMemo(() => {
    const q = ipQuery.trim().toLowerCase();
    return state.packets.filter((pkt) => {
      if (protocolFilter !== 'ALL' && pkt.protocol !== protocolFilter) return false;
      if (q) {
        const hay = `${pkt.srcIp} ${pkt.dstIp} ${pkt.dstPort ?? ''} ${pkt.dnsQuery ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [state.packets, protocolFilter, ipQuery]);

  const handlePcapUpload = async (file: File | undefined) => {
    if (!file) return;
    setPcapError(null);
    try {
      const buffer = new Uint8Array(await file.arrayBuffer());
      onImportPcap(buffer, file.name);
    } catch (err) {
      setPcapError(err instanceof Error ? err.message : 'Failed to parse .pcap file.');
    }
  };

  const handleLoadBuiltInSamplePcap = () => {
    setPcapError(null);
    const bytes = buildSamplePcapBuffer();
    onImportPcap(bytes, 'sample-port-scan.pcap');
  };

  return (
    <div className="space-y-5">
      {/* Control Toolbar */}
      <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          {runMode === 'DEMO' ? (
            <>
              <button
                type="button"
                onClick={onToggleStream}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-semibold transition-colors whitespace-nowrap ${
                  state.streamActive
                    ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30 hover:bg-amber-500/25'
                    : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950'
                }`}
              >
                {state.streamActive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                {state.streamActive ? 'Pause Lab Stream' : 'Start Lab Stream'}
              </button>

              <div className="flex items-center gap-2">
                <label htmlFor="scenario-select" className="sr-only">
                  Select traffic scenario
                </label>
                <select
                  id="scenario-select"
                  value={selectedScenario}
                  onChange={(e) => setSelectedScenario(e.target.value as ScenarioId)}
                  className="bg-[#060A13] border border-slate-700/80 rounded-md px-2.5 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                >
                  {SCENARIO_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={() => onInjectScenario(selectedScenario)}
                  className="px-3 py-2 rounded-md border border-slate-700 hover:border-cyan-500/50 text-xs font-medium text-slate-200 hover:text-cyan-300 transition-colors whitespace-nowrap"
                >
                  Inject Scenario
                </button>
              </div>
            </>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={onToggleLiveCapture}
                disabled={!backendConnected}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-semibold transition-colors whitespace-nowrap disabled:opacity-50 ${
                  captureRunning
                    ? 'bg-red-500/15 text-red-300 border border-red-500/35 hover:bg-red-500/25'
                    : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950'
                }`}
              >
                {captureRunning ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                {captureRunning ? 'Stop Live Scapy Capture' : 'Start Live Scapy Capture'}
              </button>
              <span className="text-xs font-mono text-slate-400">
                {backendConnected
                  ? `Adapter: ${state.config.interfaceName || 'Unselected'} · WS: ${wsConnected ? 'LIVE' : 'CONNECTING'}`
                  : 'FastAPI offline — start Windows backend on port 8000'}
              </span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,.cap"
            className="hidden"
            onChange={(e) => {
              void handlePcapUpload(e.target.files?.[0]);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 hover:border-cyan-500/50 text-xs font-medium text-slate-200 hover:text-cyan-300 transition-colors whitespace-nowrap"
          >
            <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
            Upload .pcap
          </button>
          {runMode === 'DEMO' && (
            <button
              type="button"
              onClick={handleLoadBuiltInSamplePcap}
              className="px-3 py-2 rounded-md border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-300 hover:text-slate-100 transition-colors whitespace-nowrap"
            >
              Analyze Sample PCAP
            </button>
          )}
        </div>
      </div>

      {pcapError && (
        <div role="alert" className="bg-red-500/10 border border-red-500/30 rounded-lg px-4 py-2.5 text-xs text-red-300">
          {pcapError}
        </div>
      )}

      {/* Window Telemetry Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatTile label="Packets / Sec" value={state.windowMetrics.packetsPerSec} tone="cyan" />
        <StatTile
          label="Bytes / Sec"
          value={state.windowMetrics.bytesPerSec.toLocaleString()}
          sublabel={`Baseline ${state.baseline.meanBytesPerSec} B/s`}
        />
        <StatTile
          label="Active Connections"
          value={state.windowMetrics.activeConnections}
          sublabel={`Interface: ${state.config.interfaceName || 'None selected'}`}
        />
        <StatTile
          label="Captured Buffer"
          value={state.packets.length}
          sublabel="Metadata only (no payload stored)"
        />
      </div>

      {/* Filters + Table & Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-start">
        <div className="xl:col-span-2 bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1 flex-wrap" role="group" aria-label="Protocol filter">
              {(['ALL', 'TCP', 'UDP', 'DNS', 'ICMP', 'ARP', 'AUTH'] as const).map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtocolFilter(proto)}
                  className={`px-2.5 py-1 rounded text-xs font-mono transition-colors ${
                    protocolFilter === proto
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>
            <div className="relative w-full sm:w-60">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="search"
                value={ipQuery}
                onChange={(e) => setIpQuery(e.target.value)}
                placeholder="Filter IP, port, DNS query..."
                aria-label="Filter captured packets"
                className="w-full bg-[#060A13] border border-slate-700/80 rounded-md pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
              />
            </div>
          </div>

          {filteredPackets.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No matching packets"
                description="Clear the protocol or IP filter, upload a libpcap (.pcap) file, or inject a lab scenario."
              />
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[480px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
                  <tr>
                    <th className="py-2.5 px-3">Time</th>
                    <th className="py-2.5 px-3">Source</th>
                    <th className="py-2.5 px-3">Destination</th>
                    <th className="py-2.5 px-3">Proto</th>
                    <th className="py-2.5 px-3">Flags / Detail</th>
                    <th className="py-2.5 px-3 text-right">Bytes</th>
                    <th className="py-2.5 px-3">Origin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {filteredPackets.slice(0, 80).map((pkt) => {
                    const isSelected = selectedPacket?.id === pkt.id;
                    return (
                      <tr
                        key={pkt.id}
                        className={`transition-colors ${
                          isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-900/50'
                        }`}
                      >
                        <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                          {new Date(pkt.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-200 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setSelectedPacket(pkt)}
                            className="text-left hover:text-cyan-300 underline-offset-2 hover:underline focus-visible:outline-none focus-visible:text-cyan-300"
                          >
                            {pkt.srcIp}
                            {pkt.srcPort ? `:${pkt.srcPort}` : ''}
                          </button>
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-300 whitespace-nowrap">
                          {pkt.dstIp}
                          {pkt.dstPort ? `:${pkt.dstPort}` : ''}
                        </td>
                        <td className="py-2 px-3 font-mono text-cyan-300 whitespace-nowrap">
                          {pkt.protocol}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-400 truncate max-w-[180px]">
                          {pkt.tcpFlags.length > 0
                            ? pkt.tcpFlags.join(' ')
                            : pkt.dnsQuery || pkt.srcMac || (pkt.authUser ? `user=${pkt.authUser}` : pkt.direction)}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-300 text-right tabular-nums whitespace-nowrap">
                          {pkt.bytes}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <OriginTag origin={pkt.origin} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Packet Metadata Inspector */}
        <aside className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Packet Metadata Inspector
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">
            Select a source IP row to inspect extracted L2–L4 header fields
          </p>

          {selectedPacket ? (
            <dl className="divide-y divide-slate-800/70 text-xs">
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Packet ID</dt>
                <dd className="font-mono text-slate-200 truncate">{selectedPacket.id}</dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Data Origin</dt>
                <dd><OriginTag origin={selectedPacket.origin} /></dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Direction</dt>
                <dd className="font-mono text-slate-200">{selectedPacket.direction}</dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Source Endpoint</dt>
                <dd className="font-mono text-slate-100">
                  {selectedPacket.srcIp}{selectedPacket.srcPort ? `:${selectedPacket.srcPort}` : ''}
                </dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Destination Endpoint</dt>
                <dd className="font-mono text-slate-100">
                  {selectedPacket.dstIp}{selectedPacket.dstPort ? `:${selectedPacket.dstPort}` : ''}
                </dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Protocol & Size</dt>
                <dd className="font-mono text-cyan-300">
                  {selectedPacket.protocol} · {selectedPacket.bytes} bytes
                </dd>
              </div>
              {selectedPacket.tcpFlags.length > 0 && (
                <div className="py-2 flex justify-between gap-3">
                  <dt className="text-slate-400">TCP Flags</dt>
                  <dd className="font-mono text-amber-300">{selectedPacket.tcpFlags.join(', ')}</dd>
                </div>
              )}
              {selectedPacket.srcMac && (
                <div className="py-2 flex justify-between gap-3">
                  <dt className="text-slate-400">Source MAC</dt>
                  <dd className="font-mono text-slate-200">{selectedPacket.srcMac}</dd>
                </div>
              )}
              {selectedPacket.dnsQuery && (
                <div className="py-2 space-y-1">
                  <dt className="text-slate-400">DNS Query</dt>
                  <dd className="font-mono text-slate-200 break-all">{selectedPacket.dnsQuery}</dd>
                </div>
              )}
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-400">Sensor Interface</dt>
                <dd className="font-mono text-slate-300">{selectedPacket.interfaceName}</dd>
              </div>
            </dl>
          ) : (
            <EmptyState
              title="No Packet Selected"
              description="Click any source IP in the live packet table to inspect its decoded headers."
            />
          )}
        </aside>
      </div>

      {/* 5-Tuple Connection Tracking (Phase 2 Python Sensor) */}
      {(runMode === 'REAL' || state.connections.length > 0) && (
        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              5-Tuple Connection Tracking ({state.connections.length})
            </h2>
            <span className="text-xs font-mono text-slate-400">
              Stateful Python TrafficTracker
            </span>
          </div>
          {state.connections.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No Tracked Connections Yet"
                description="Start Live Scapy Capture in REAL MODE to populate stateful TCP/UDP/ICMP/DNS flow entries."
              />
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[260px] overflow-y-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="sticky top-0 bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
                  <tr>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 px-3">Destination</th>
                    <th className="py-2 px-3">Proto</th>
                    <th className="py-2 px-3">State</th>
                    <th className="py-2 px-3 text-right">Packets</th>
                    <th className="py-2 px-3 text-right">Bytes</th>
                    <th className="py-2 px-3 text-right">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {state.connections.slice(0, 60).map((conn) => (
                    <tr key={conn.key} className="hover:bg-slate-900/40">
                      <td className="py-2 px-3 font-mono text-slate-200 whitespace-nowrap">
                        {conn.srcIp}{conn.srcPort ? `:${conn.srcPort}` : ''}
                      </td>
                      <td className="py-2 px-3 font-mono text-slate-300 whitespace-nowrap">
                        {conn.dstIp}{conn.dstPort ? `:${conn.dstPort}` : ''}
                      </td>
                      <td className="py-2 px-3 font-mono text-cyan-300 whitespace-nowrap">
                        {conn.protocol}
                      </td>
                      <td className="py-2 px-3 font-mono text-amber-300 whitespace-nowrap">
                        {conn.state}
                      </td>
                      <td className="py-2 px-3 font-mono text-right tabular-nums text-slate-300">
                        {conn.packetCount}
                      </td>
                      <td className="py-2 px-3 font-mono text-right tabular-nums text-slate-300">
                        {conn.byteCount.toLocaleString()}
                      </td>
                      <td className="py-2 px-3 font-mono text-right text-slate-400 whitespace-nowrap">
                        {new Date(conn.lastSeen).toLocaleTimeString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
