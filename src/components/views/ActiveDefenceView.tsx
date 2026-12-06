import { useState, type FormEvent } from 'react';
import type { StrafficState } from '../../state/strafficReducer';
import { EmptyState } from '../common/EmptyState';
import { OriginTag } from '../common/OriginTag';

interface ActiveDefenceViewProps {
  state: StrafficState;
  runMode: 'DEMO' | 'REAL';
  backendConnected: boolean;
  onManualBlock: (ip: string, reason: string, durationMinutes: number) => void;
  onRollbackBlock: (blockId: string) => void;
}

export function ActiveDefenceView({
  state,
  runMode,
  backendConnected,
  onManualBlock,
  onRollbackBlock,
}: ActiveDefenceViewProps) {
  const [ipInput, setIpInput] = useState('');
  const [reasonInput, setReasonInput] = useState('');
  const [durationInput, setDurationInput] = useState(30);
  const [formError, setFormError] = useState<string | null>(null);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!ipInput.trim()) {
      setFormError('Enter a valid IPv4 address to evaluate.');
      return;
    }
    if (!reasonInput.trim()) {
      setFormError('Provide a brief analyst justification for the audit log.');
      return;
    }
    onManualBlock(ipInput.trim(), reasonInput.trim(), durationInput);
    setIpInput('');
    setReasonInput('');
  };

  return (
    <div className="space-y-6">
      {/* Honest Windows Defender Status Banner */}
      <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg px-4 py-3 text-xs text-slate-300">
        <span className="font-semibold text-amber-300">Enforcement Scope:</span>{' '}
        {runMode === 'DEMO'
          ? 'DEMO MODE (WIN_DEFENDER_SIM_POLICY). Rules created here test safeguard checks and preview PowerShell New-NetFirewallRule commands without modifying your host firewall.'
          : backendConnected
            ? 'REAL MODE · FastAPI dry-run validation active. Windows Defender Firewall commands are validated and logged as UNVERIFIED until Administrator enforcement and rule verification are enabled.'
            : 'REAL MODE · Python FastAPI backend is offline. Defensive rules cannot be verified or enforced while disconnected.'}
      </div>

      {/* Manual Containment Form */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
        <h2 className="text-sm font-display font-semibold text-slate-100">
          Stage Containment Policy Rule
        </h2>
        <p className="text-xs text-slate-400 mt-0.5 mb-4">
          Validated through self-lockout safeguards before creating a Windows Defender Firewall policy preview
        </p>

        <form onSubmit={handleSubmit} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label htmlFor="block-ip-input" className="block text-xs text-slate-300 mb-1">
              Target IPv4 Address
            </label>
            <input
              id="block-ip-input"
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="e.g. 203.0.113.55"
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            />
          </div>
          <div className="md:col-span-2">
            <label htmlFor="block-reason-input" className="block text-xs text-slate-300 mb-1">
              Justification
            </label>
            <input
              id="block-reason-input"
              type="text"
              value={reasonInput}
              onChange={(e) => setReasonInput(e.target.value)}
              placeholder="e.g. Confirmed SSH credential stuffing source"
              className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
            />
          </div>
          <div className="flex items-end gap-2">
            <div className="w-24">
              <label htmlFor="block-duration-input" className="block text-xs text-slate-300 mb-1">
                Minutes
              </label>
              <input
                id="block-duration-input"
                type="number"
                min={1}
                max={1440}
                value={durationInput}
                onChange={(e) => setDurationInput(Number(e.target.value))}
                className="w-full bg-[#060A13] border border-slate-700/80 rounded-md px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
              />
            </div>
            <button
              type="submit"
              className="flex-1 px-4 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
            >
              {runMode === 'DEMO' ? 'Stage Simulated Policy' : 'Validate Dry-Run'}
            </button>
          </div>
        </form>

        {formError && (
          <div role="alert" className="mt-3 text-xs text-red-400">
            {formError}
          </div>
        )}
      </section>

      {/* Firewall Rules Table */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Firewall Policy Rules ({state.firewallBlocks.length})
          </h2>
          <span className="text-xs text-slate-400">Windows Defender Adapter</span>
        </div>

        {state.firewallBlocks.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No Policy Rules Created"
              description="Use the form above or approve an IPS containment proposal to stage a Defender Firewall policy."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
                <tr>
                  <th className="py-2.5 px-4">Target IP</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Command Preview</th>
                  <th className="py-2.5 px-4">Origin</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {state.firewallBlocks.map((blk) => {
                  const canRollback =
                    blk.status === 'VERIFIED_ACTIVE' || blk.status === 'SIMULATED_POLICY';
                  return (
                    <tr key={blk.id} className="hover:bg-slate-900/40">
                      <td className="py-3 px-4 font-mono text-slate-100 whitespace-nowrap">
                        <div>{blk.ip}</div>
                        <div className="text-[11px] text-slate-400">{blk.durationMinutes}m TTL</div>
                      </td>
                      <td className="py-3 px-4 font-mono whitespace-nowrap">
                        <span
                          className={
                            blk.status === 'VERIFIED_ACTIVE'
                              ? 'text-emerald-400'
                              : blk.status === 'SIMULATED_POLICY'
                                ? 'text-cyan-300'
                                : blk.status === 'PENDING_APPROVAL' || blk.status === 'UNVERIFIED'
                                  ? 'text-amber-300'
                                  : 'text-slate-400'
                          }
                        >
                          {blk.status}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-400 max-w-md truncate">
                        {blk.commandPreview}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <OriginTag origin={blk.origin} />
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {canRollback ? (
                          <button
                            type="button"
                            onClick={() => onRollbackBlock(blk.id)}
                            className="px-2.5 py-1 rounded border border-slate-700 hover:border-red-500/50 text-xs text-slate-300 hover:text-red-300 transition-colors"
                          >
                            Rollback
                          </button>
                        ) : (
                          <span className="text-slate-500 font-mono">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Immutable Audit Log */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800/80">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Defensive Action Audit Log
          </h2>
        </div>
        {state.defensiveLogs.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No Audit Entries Recorded"
              description="All firewall policy evaluations, safeguard blocks, and mode changes are recorded here with explicit verification outcomes."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-800/70 max-h-[300px] overflow-y-auto">
            {state.defensiveLogs.map((log) => (
              <div key={log.id} className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <span className="font-mono text-slate-400 mr-2">
                    {new Date(log.timestamp).toLocaleTimeString()}
                  </span>
                  <span className="font-mono text-cyan-300 mr-2">{log.actionType}</span>
                  <span className="font-mono text-slate-200 mr-2">{log.targetIp}</span>
                  <span className="text-slate-400">{log.reason}</span>
                </div>
                <span
                  className={`font-mono text-[11px] shrink-0 ${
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
  );
}
