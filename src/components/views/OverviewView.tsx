import { useMemo } from 'react';
import type { ChartConfiguration } from 'chart.js';
import type { NavSection } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';
import { computeProtocolDistribution, computeSeverityCounts } from '../../state/strafficReducer';
import { ChartJsCanvas } from '../charts/ChartJsCanvas';
import { OriginTag } from '../common/OriginTag';
import { SeverityTag } from '../common/SeverityTag';
import { StatTile } from '../common/StatTile';

interface OverviewViewProps {
  state: StrafficState;
  runMode: 'DEMO' | 'REAL';
  backendConnected: boolean;
  wsConnected: boolean;
  captureRunning: boolean;
  onNavigate: (section: NavSection) => void;
}

export function OverviewView({
  state,
  runMode,
  backendConnected,
  wsConnected,
  captureRunning,
  onNavigate,
}: OverviewViewProps) {
  const activeAlerts = state.alerts.filter((a) => !a.falsePositive);
  const sevCounts = useMemo(() => computeSeverityCounts(state.alerts), [state.alerts]);
  const protoDist = useMemo(() => computeProtocolDistribution(state.packets), [state.packets]);
  const openIncidents = state.incidents.filter(
    (i) => i.status === 'OPEN' || i.status === 'INVESTIGATING'
  );
  const verifiedBlocks = state.firewallBlocks.filter((b) => b.status === 'VERIFIED_ACTIVE');
  const simulatedBlocks = state.firewallBlocks.filter((b) => b.status === 'SIMULATED_POLICY');
  const pendingBlocks = state.firewallBlocks.filter((b) => b.status === 'PENDING_APPROVAL');

  const trafficChartConfig = useMemo<ChartConfiguration<'line'>>(() => {
    const labels = state.timeline.map((t) => t.label);
    return {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Inbound Packets',
            data: state.timeline.map((t) => t.inboundPackets),
            borderColor: '#22D3EE',
            backgroundColor: 'rgba(34, 211, 238, 0.12)',
            borderWidth: 2,
            tension: 0.25,
            fill: true,
            pointRadius: 2.5,
          },
          {
            label: 'Outbound / Internal',
            data: state.timeline.map((t) => t.outboundPackets),
            borderColor: '#3B82F6',
            backgroundColor: 'rgba(59, 130, 246, 0.06)',
            borderWidth: 1.75,
            tension: 0.25,
            fill: false,
            pointRadius: 2,
          },
          {
            label: 'Alerts Triggered',
            data: state.timeline.map((t) => t.alerts),
            borderColor: '#EF4444',
            backgroundColor: '#EF4444',
            borderWidth: 2,
            tension: 0.2,
            fill: false,
            pointRadius: 3,
          },
        ],
      },
      options: {
        layout: {
          padding: { right: 14 },
        },
        plugins: {
          legend: {
            labels: {
              color: '#94A3B8',
              boxWidth: 12,
              font: { family: 'DM Sans', size: 11 },
            },
          },
        },
        scales: {
          x: {
            ticks: { color: '#64748B', font: { family: 'JetBrains Mono', size: 10 } },
            grid: { color: 'rgba(148, 163, 184, 0.08)' },
          },
          y: {
            beginAtZero: true,
            ticks: { color: '#64748B', font: { family: 'JetBrains Mono', size: 10 } },
            grid: { color: 'rgba(148, 163, 184, 0.08)' },
          },
        },
      },
    };
  }, [state.timeline]);

  const protocolChartConfig = useMemo<ChartConfiguration<'doughnut'>>(() => {
    const entries = Object.entries(protoDist);
    return {
      type: 'doughnut',
      data: {
        labels: entries.map(([k]) => k),
        datasets: [
          {
            data: entries.map(([, v]) => v),
            backgroundColor: ['#22D3EE', '#3B82F6', '#F59E0B', '#EF4444', '#10B981', '#8B5CF6'],
            borderColor: '#0B1220',
            borderWidth: 2,
          },
        ],
      },
      options: {
        cutout: '66%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              color: '#94A3B8',
              padding: 12,
              boxWidth: 10,
              font: { family: 'JetBrains Mono', size: 11 },
            },
          },
        },
      },
    };
  }, [protoDist]);

  return (
    <div className="space-y-6">
      {/* Honest Data-Origin Notice */}
      <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="text-xs text-slate-300 leading-relaxed min-w-0">
          <span
            className={`font-semibold ${
              runMode === 'DEMO'
                ? 'text-amber-300'
                : backendConnected
                  ? 'text-emerald-300'
                  : 'text-red-300'
            }`}
          >
            {runMode === 'DEMO'
              ? 'DEMO MODE · Simulated Lab & Local PCAP Sandbox'
              : backendConnected
                ? captureRunning
                  ? 'REAL MODE · Live Python Scapy Sensor Active'
                  : 'REAL MODE · FastAPI + SQLite Ready (Capture Idle)'
                : 'REAL MODE · Python FastAPI Backend Offline'}
          </span>
          <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
          <span>
            {runMode === 'DEMO'
              ? 'Displaying explicitly tagged SIMULATED scenarios for evaluation. Switch to REAL MODE in the top bar for genuine Python FastAPI + Scapy monitoring.'
              : backendConnected
                ? `WebSocket stream ${wsConnected ? 'connected' : 'connecting'}. Automatic firewall blocking remains disabled until host verification is enabled.`
                : 'Start backend/app/main.py locally on Windows (port 8000) to discover network interfaces and capture live packets.'}
          </span>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('system-config')}
          className="text-xs font-medium text-cyan-300 hover:text-cyan-200 whitespace-nowrap shrink-0"
        >
          Configure Backend →
        </button>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        <StatTile
          label="Packets Inspected"
          value={state.packets.length}
          sublabel={`${state.windowMetrics.packetsPerSec} pkt/s · ${state.windowMetrics.activeConnections} active flows`}
          tone="cyan"
        />
        <StatTile
          label="Active Threat Alerts"
          value={activeAlerts.length}
          sublabel={`${sevCounts.CRITICAL} Critical · ${sevCounts.HIGH} High`}
          tone={sevCounts.CRITICAL > 0 ? 'red' : sevCounts.HIGH > 0 ? 'amber' : 'default'}
        />
        <StatTile
          label="Open Incidents"
          value={openIncidents.length}
          sublabel={`${state.incidents.length} total correlated`}
          tone={openIncidents.length > 0 ? 'amber' : 'emerald'}
        />
        <StatTile
          label={runMode === 'DEMO' ? 'Simulated Policies' : 'Verified Firewall Rules'}
          value={runMode === 'DEMO' ? simulatedBlocks.length : verifiedBlocks.length}
          sublabel={`${pendingBlocks.length} awaiting approval`}
          tone="cyan"
        />
        <StatTile
          label="Validation F1 Score"
          value={state.validationReport ? `${state.validationReport.f1Score}%` : '—'}
          sublabel={
            state.validationReport
              ? `Recall ${state.validationReport.detectionRate}% · Precision ${state.validationReport.precision}%`
              : runMode === 'REAL'
                ? 'Run benchmark in Analytics'
                : 'Not evaluated'
          }
          tone="emerald"
        />
      </div>

      {/* Primary Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <section className="lg:col-span-2 bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
          <div className="flex items-center justify-between gap-4 mb-4">
            <div>
              <h2 className="text-sm font-display font-semibold text-slate-100">
                Network Traffic & Alert Velocity
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Packet direction volume vs triggered detections across rolling windows
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('live-monitor')}
              className="text-xs font-medium text-cyan-300 hover:text-cyan-200 whitespace-nowrap"
            >
              Open Live Monitor
            </button>
          </div>
          <ChartJsCanvas
            config={trafficChartConfig}
            height={250}
            testId="overview-traffic-chart"
            ariaLabel="Network traffic and alert velocity line chart"
          />
        </section>

        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
          <div className="mb-4">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Protocol Distribution
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Captured packet classification breakdown
            </p>
          </div>
          <ChartJsCanvas
            config={protocolChartConfig}
            height={250}
            testId="overview-protocol-chart"
            ariaLabel="Protocol distribution doughnut chart"
          />
        </section>
      </div>

      {/* Recent Threats + Active Containment Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Recent Threat Detections
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('threat-detection')}
              className="text-xs font-medium text-cyan-300 hover:text-cyan-200 whitespace-nowrap"
            >
              View All ({activeAlerts.length})
            </button>
          </div>
          {activeAlerts.length === 0 ? (
            <div className="px-5 py-8 text-xs text-slate-400 text-center">
              {runMode === 'REAL'
                ? 'No real threat detections recorded yet. Start Live Capture in Live Network Monitor or upload a .pcap file.'
                : 'No active threat alerts in queue.'}
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {activeAlerts.slice(0, 5).map((alert) => (
                <div key={alert.id} className="px-5 py-3 flex items-start justify-between gap-4 hover:bg-slate-900/40">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityTag severity={alert.severity} />
                      <span className="text-xs font-semibold text-slate-100">
                        {alert.category.replace(/_/g, ' ')}
                      </span>
                      <OriginTag origin={alert.origin} />
                    </div>
                    <div className="mt-1 text-xs text-slate-400 font-mono truncate">
                      {alert.srcIp} → {alert.dstIp}
                      {alert.dstPort ? `:${alert.dstPort}` : ''} · {alert.protocol}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="text-sm font-mono font-semibold text-slate-100 tabular-nums">
                      {alert.riskScore}/100
                    </div>
                    <div className="text-[11px] text-slate-400 tabular-nums">
                      {Math.round(alert.confidence * 100)}% conf
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Latest Defensive & Policy Actions
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('active-defence')}
              className="text-xs font-medium text-cyan-300 hover:text-cyan-200 whitespace-nowrap"
            >
              Active Defence
            </button>
          </div>
          {state.defensiveLogs.length === 0 ? (
            <div className="px-5 py-8 text-xs text-slate-400 text-center">
              No defensive or firewall policy actions recorded in this workspace yet.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {state.defensiveLogs.slice(0, 5).map((log) => (
                <div key={log.id} className="px-5 py-3 flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="font-mono font-medium text-cyan-300">{log.actionType}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="font-mono text-slate-200">{log.targetIp}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-400 line-clamp-1">{log.reason}</p>
                  </div>
                  <span
                    className={`text-[11px] font-mono shrink-0 ${
                      log.outcome === 'SUCCESS'
                        ? 'text-emerald-400'
                        : log.outcome === 'BLOCKED_BY_SAFEGUARD' || log.outcome === 'FAILED'
                          ? 'text-red-400'
                          : 'text-amber-300'
                    }`}
                  >
                    {log.outcome}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
