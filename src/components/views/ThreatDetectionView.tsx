import { useMemo, useState } from 'react';
import type { OriginTaggedAlert, ThreatSeverity } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';
import { EmptyState } from '../common/EmptyState';
import { OriginTag } from '../common/OriginTag';
import { SeverityTag } from '../common/SeverityTag';

interface ThreatDetectionViewProps {
  state: StrafficState;
  onMarkFalsePositive: (alertId: string, value: boolean) => void;
  onEscalateToIncident: (alertId: string) => void;
}

export function ThreatDetectionView({
  state,
  onMarkFalsePositive,
  onEscalateToIncident,
}: ThreatDetectionViewProps) {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | ThreatSeverity>('ALL');
  const [showFalsePositives, setShowFalsePositives] = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(
    state.alerts[0]?.id ?? null
  );

  const filteredAlerts = useMemo(() => {
    return state.alerts.filter((a) => {
      if (!showFalsePositives && a.falsePositive) return false;
      if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
      return true;
    });
  }, [state.alerts, severityFilter, showFalsePositives]);

  const selectedAlert: OriginTaggedAlert | null =
    filteredAlerts.find((a) => a.id === selectedAlertId) ?? filteredAlerts[0] ?? null;

  return (
    <div className="space-y-5">
      {/* Filter Bar */}
      <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 flex-wrap" role="group" aria-label="Filter alerts by severity">
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 rounded text-xs font-mono transition-colors ${
                severityFilter === sev
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={showFalsePositives}
            onChange={(e) => setShowFalsePositives(e.target.checked)}
            className="rounded border-slate-700 bg-[#060A13] text-cyan-500 focus:ring-cyan-400"
          />
          Include False Positives
        </label>
      </div>

      {/* Alert List + Evidence Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-start">
        <div className="xl:col-span-2 bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Custom Engine Detections ({filteredAlerts.length})
            </h2>
            <span className="text-xs text-slate-400">
              Multi-algorithm correlation · Zero third-party IDS
            </span>
          </div>

          {filteredAlerts.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No Matching Threat Alerts"
                description="Adjust the severity filter or inject a test scenario in Live Network Monitor."
              />
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70 max-h-[540px] overflow-y-auto">
              {filteredAlerts.map((alert) => {
                const isSelected = selectedAlert?.id === alert.id;
                return (
                  <div
                    key={alert.id}
                    className={`px-4 py-3.5 transition-colors ${
                      isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-900/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityTag severity={alert.severity} />
                          <button
                            type="button"
                            onClick={() => setSelectedAlertId(alert.id)}
                            className="text-sm font-semibold text-slate-100 hover:text-cyan-300 text-left focus-visible:outline-none focus-visible:text-cyan-300"
                          >
                            {alert.category.replace(/_/g, ' ')}
                          </button>
                          <OriginTag origin={alert.origin} />
                          {alert.falsePositive && (
                            <span className="text-[11px] font-mono text-slate-400">
                              [Marked False Positive]
                            </span>
                          )}
                        </div>
                        <p className="mt-1 text-xs text-slate-400 leading-relaxed">
                          {alert.reason}
                        </p>
                        <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
                          <span>{alert.srcIp} → {alert.dstIp}{alert.dstPort ? `:${alert.dstPort}` : ''}</span>
                          <span aria-hidden="true">·</span>
                          <span>{alert.protocol}</span>
                          <span aria-hidden="true">·</span>
                          <span>{new Date(alert.timestamp).toLocaleTimeString()}</span>
                        </div>
                      </div>
                      <div className="text-right shrink-0">
                        <div className="text-base font-mono font-semibold text-slate-100 tabular-nums">
                          {alert.riskScore}
                        </div>
                        <div className="text-[11px] text-slate-400">Risk / 100</div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <aside className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5 space-y-4">
          {selectedAlert ? (
            <>
              <div>
                <div className="flex items-center justify-between gap-2">
                  <SeverityTag severity={selectedAlert.severity} />
                  <OriginTag origin={selectedAlert.origin} />
                </div>
                <h3 className="mt-2.5 text-base font-display font-semibold text-slate-100">
                  {selectedAlert.category.replace(/_/g, ' ')}
                </h3>
                <p className="mt-1 text-xs text-slate-400 leading-relaxed">
                  {selectedAlert.reason}
                </p>
              </div>

              <div className="border-t border-slate-800/80 pt-3">
                <h4 className="text-xs font-semibold text-slate-200 mb-2">
                  Observed Evidence
                </h4>
                <ul className="space-y-1.5 text-xs text-slate-300 font-mono">
                  {selectedAlert.evidence.indicators.map((ind, idx) => (
                    <li key={idx} className="text-slate-300">
                      - {ind}
                    </li>
                  ))}
                  <li className="text-slate-400">
                    - Packets analyzed: {selectedAlert.evidence.packetCount}
                  </li>
                  <li className="text-slate-400">
                    - Correlated categories: {selectedAlert.correlatedCount}
                  </li>
                </ul>
              </div>

              <div className="border-t border-slate-800/80 pt-3 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onEscalateToIncident(selectedAlert.id)}
                  className="px-3 py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
                >
                  {selectedAlert.incidentId ? `Linked: ${selectedAlert.incidentId}` : 'Escalate to Incident'}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onMarkFalsePositive(selectedAlert.id, !selectedAlert.falsePositive)
                  }
                  className="px-3 py-1.5 rounded-md border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-300 hover:text-slate-100 transition-colors whitespace-nowrap"
                >
                  {selectedAlert.falsePositive ? 'Restore Alert' : 'Mark False Positive'}
                </button>
              </div>
            </>
          ) : (
            <EmptyState
              title="No Alert Selected"
              description="Select an alert from the list to inspect its scoring breakdown and evidence."
            />
          )}
        </aside>
      </div>
    </div>
  );
}
