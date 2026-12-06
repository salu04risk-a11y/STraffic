import { useMemo, useState, type FormEvent } from 'react';
import { parseIntelFeedInput } from '../../engine/threatIntel';
import type { ThreatIntelRecord } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';
import { EmptyState } from '../common/EmptyState';

interface ThreatIntelViewProps {
  state: StrafficState;
  onAddRecords: (records: ThreatIntelRecord[]) => void;
  onUpdateListType: (ip: string, listType: ThreatIntelRecord['listType']) => void;
}

export function ThreatIntelView({
  state,
  onAddRecords,
  onUpdateListType,
}: ThreatIntelViewProps) {
  const [listFilter, setListFilter] = useState<'ALL' | ThreatIntelRecord['listType']>('ALL');
  const [feedText, setFeedText] = useState('');
  const [feedError, setFeedError] = useState<string | null>(null);

  const filteredRecords = useMemo(() => {
    return state.intelRecords.filter((r) =>
      listFilter === 'ALL' ? true : r.listType === listFilter
    );
  }, [state.intelRecords, listFilter]);

  const handleImportFeed = (e: FormEvent) => {
    e.preventDefault();
    setFeedError(null);
    const { imported, rejectedCount } = parseIntelFeedInput(feedText, 'SOC Analyst Feed Import');
    if (imported.length === 0) {
      setFeedError(
        rejectedCount > 0
          ? `Rejected ${rejectedCount} invalid row(s). Provide valid IPv4 lines such as 203.0.113.55,85,Scanner,Probe.`
          : 'Enter one or more IPv4 IOC records or JSON array items before importing.'
      );
      return;
    }
    onAddRecords(imported);
    setFeedText('');
    if (rejectedCount > 0) {
      setFeedError(`Imported ${imported.length} valid record(s); skipped ${rejectedCount} malformed line(s).`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Bulk Feed Importer */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
        <h2 className="text-sm font-display font-semibold text-slate-100">
          Import Threat Intelligence IOCs
        </h2>
        <p className="text-xs text-slate-400 mt-0.5 mb-3">
          Paste CSV lines (<code className="text-cyan-300">ip,score,category,reason</code>) or JSON IOC arrays. Reputation enriches risk scoring and never auto-blocks alone.
        </p>

        <form onSubmit={handleImportFeed} className="space-y-3">
          <label htmlFor="intel-feed-textarea" className="sr-only">
            Threat intelligence feed input
          </label>
          <textarea
            id="intel-feed-textarea"
            rows={3}
            value={feedText}
            onChange={(e) => setFeedText(e.target.value)}
            placeholder="198.51.100.200,88,Scanner,Repeated SSH probes"
            className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-red-400">{feedError ?? ''}</div>
            <button
              type="submit"
              className="px-4 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
            >
              Import IOC Feed
            </button>
          </div>
        </form>
      </section>

      {/* IOC Table */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Indicator Store ({filteredRecords.length})
          </h2>
          <div className="flex items-center gap-1" role="group" aria-label="Filter IOC list type">
            {(['ALL', 'BLOCKLIST', 'WATCHLIST', 'ALLOWLIST'] as const).map((lt) => (
              <button
                key={lt}
                type="button"
                onClick={() => setListFilter(lt)}
                className={`px-2.5 py-1 rounded text-xs font-mono transition-colors ${
                  listFilter === lt
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {lt}
              </button>
            ))}
          </div>
        </div>

        {filteredRecords.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No Threat Intel Records"
              description="No IOCs match the active list filter."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
                <tr>
                  <th className="py-2.5 px-4">IPv4 Address</th>
                  <th className="py-2.5 px-4">List Classification</th>
                  <th className="py-2.5 px-4 text-right">Reputation</th>
                  <th className="py-2.5 px-4">Category & Context</th>
                  <th className="py-2.5 px-4">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {filteredRecords.map((rec) => (
                  <tr key={rec.ip} className="hover:bg-slate-900/40">
                    <td className="py-3 px-4 font-mono text-slate-100 whitespace-nowrap">
                      {rec.ip}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <select
                        aria-label={`List classification for ${rec.ip}`}
                        value={rec.listType}
                        onChange={(e) =>
                          onUpdateListType(rec.ip, e.target.value as ThreatIntelRecord['listType'])
                        }
                        className="bg-[#060A13] border border-slate-700/80 rounded px-2 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                      >
                        <option value="BLOCKLIST">BLOCKLIST</option>
                        <option value="WATCHLIST">WATCHLIST</option>
                        <option value="ALLOWLIST">ALLOWLIST</option>
                        <option value="NEUTRAL">NEUTRAL</option>
                      </select>
                    </td>
                    <td className="py-3 px-4 font-mono text-right tabular-nums whitespace-nowrap">
                      <span
                        className={
                          rec.reputationScore >= 80
                            ? 'text-red-400'
                            : rec.reputationScore >= 50
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }
                      >
                        {rec.reputationScore}/100
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-200">{rec.category}</div>
                      <div className="text-[11px] text-slate-400 truncate max-w-md">
                        {rec.reasons.join(' · ')}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">{rec.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
