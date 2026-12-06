import { useMemo, useState } from 'react';
import type { IncidentStatus, OriginTaggedIncident } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';
import { EmptyState } from '../common/EmptyState';
import { OriginTag } from '../common/OriginTag';
import { SeverityTag } from '../common/SeverityTag';

interface IncidentManagementViewProps {
  state: StrafficState;
  onUpdateStatus: (incidentId: string, status: IncidentStatus, note?: string) => void;
}

const STATUS_OPTIONS: IncidentStatus[] = [
  'OPEN',
  'INVESTIGATING',
  'CONTAINED',
  'RESOLVED',
  'FALSE_POSITIVE',
];

export function IncidentManagementView({
  state,
  onUpdateStatus,
}: IncidentManagementViewProps) {
  const [statusFilter, setStatusFilter] = useState<'ALL' | IncidentStatus>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(
    state.incidents[0]?.id ?? null
  );
  const [noteInput, setNoteInput] = useState('');

  const filtered = useMemo(() => {
    return state.incidents.filter((inc) =>
      statusFilter === 'ALL' ? true : inc.status === statusFilter
    );
  }, [state.incidents, statusFilter]);

  const selected: OriginTaggedIncident | null =
    filtered.find((i) => i.id === selectedId) ?? filtered[0] ?? null;

  const linkedAlerts = useMemo(() => {
    if (!selected) return [];
    const set = new Set(selected.alertIds);
    return state.alerts.filter((a) => set.has(a.id));
  }, [selected, state.alerts]);

  return (
    <div className="space-y-5">
      <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 flex-wrap" role="group" aria-label="Filter incidents by status">
          {(['ALL', ...STATUS_OPTIONS] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`px-2.5 py-1 rounded text-xs font-mono transition-colors ${
                statusFilter === st
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
        <span className="text-xs text-slate-400 font-mono">
          {state.incidents.length} Correlated Record(s)
        </span>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-start">
        <div className="xl:col-span-2 bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
          {filtered.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No Incidents Match Filter"
                description="High-risk alerts automatically correlate into incidents, or you can escalate any alert manually."
              />
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {filtered.map((inc) => {
                const isSelected = selected?.id === inc.id;
                return (
                  <div
                    key={inc.id}
                    className={`px-5 py-4 transition-colors ${
                      isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-900/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityTag severity={inc.severity} />
                          <button
                            type="button"
                            onClick={() => setSelectedId(inc.id)}
                            className="text-sm font-semibold text-slate-100 hover:text-cyan-300 text-left focus-visible:outline-none focus-visible:text-cyan-300"
                          >
                            {inc.title}
                          </button>
                          <OriginTag origin={inc.origin} />
                        </div>
                        <p className="mt-1 text-xs text-slate-400 line-clamp-2">{inc.summary}</p>
                        <div className="mt-1.5 text-[11px] font-mono text-slate-400">
                          {inc.id} · {inc.alertIds.length} alert(s) · Target {inc.targetIp}
                        </div>
                      </div>
                      <div className="text-right shrink-0">
                        <span className="text-xs font-mono text-cyan-300">{inc.status}</span>
                        <div className="text-xs font-mono text-slate-400 mt-1 tabular-nums">
                          Peak {inc.maxRiskScore}/100
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <aside className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5 space-y-4">
          {selected ? (
            <>
              <div>
                <div className="flex items-center justify-between gap-2">
                  <SeverityTag severity={selected.severity} />
                  <span className="text-xs font-mono text-cyan-300">{selected.status}</span>
                </div>
                <h3 className="mt-2.5 text-base font-display font-semibold text-slate-100">
                  {selected.title}
                </h3>
                <p className="mt-1 text-xs text-slate-400 leading-relaxed">{selected.summary}</p>
              </div>

              <div className="border-t border-slate-800/80 pt-3 space-y-2">
                <label htmlFor="incident-status-select" className="block text-xs font-medium text-slate-300">
                  Update Triage Status
                </label>
                <select
                  id="incident-status-select"
                  value={selected.status}
                  onChange={(e) =>
                    onUpdateStatus(selected.id, e.target.value as IncidentStatus, noteInput)
                  }
                  className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                >
                  {STATUS_OPTIONS.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder="Optional analyst triage note..."
                  aria-label="Analyst triage note"
                  className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                />
                <button
                  type="button"
                  onClick={() => {
                    if (!noteInput.trim()) return;
                    onUpdateStatus(selected.id, selected.status, noteInput);
                    setNoteInput('');
                  }}
                  className="px-3 py-1.5 rounded-md border border-slate-700 hover:border-cyan-500/50 text-xs font-medium text-slate-200 hover:text-cyan-300 transition-colors"
                >
                  Append Analyst Note
                </button>
              </div>

              <div className="border-t border-slate-800/80 pt-3">
                <h4 className="text-xs font-semibold text-slate-200 mb-2">
                  Linked Alerts ({linkedAlerts.length})
                </h4>
                <div className="space-y-1.5 text-xs font-mono text-slate-400">
                  {linkedAlerts.map((a) => (
                    <div key={a.id} className="flex justify-between gap-2">
                      <span>{a.category}</span>
                      <span>{a.riskScore}/100</span>
                    </div>
                  ))}
                </div>
              </div>

              {selected.analystNotes && selected.analystNotes.length > 0 && (
                <div className="border-t border-slate-800/80 pt-3">
                  <h4 className="text-xs font-semibold text-slate-200 mb-1.5">
                    Analyst Timeline
                  </h4>
                  <ul className="space-y-1 text-xs text-slate-400">
                    {selected.analystNotes.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          ) : (
            <EmptyState
              title="No Incident Selected"
              description="Select an incident to manage triage status and inspect linked alerts."
            />
          )}
        </aside>
      </div>
    </div>
  );
}
