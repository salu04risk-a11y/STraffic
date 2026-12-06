import type { OperationalMode, SystemConfig } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';
import { EmptyState } from '../common/EmptyState';
import { OriginTag } from '../common/OriginTag';

interface IntrusionPreventionViewProps {
  state: StrafficState;
  onChangeMode: (mode: OperationalMode) => void;
  onUpdateConfig: (patch: Partial<SystemConfig>) => void;
  onApproveBlock: (blockId: string) => void;
  onRejectBlock: (blockId: string) => void;
}

const MODE_DESCRIPTIONS: Record<OperationalMode, { title: string; summary: string }> = {
  DETECTION: {
    title: 'Detection Only',
    summary: 'Passive packet inspection and alert generation. Never alters firewall policy.',
  },
  PREVENTION: {
    title: 'Intrusion Prevention',
    summary: 'Evaluates risk, confidence, and safeguards to stage or enforce containment blocks.',
  },
  LEARNING: {
    title: 'Baseline Learning',
    summary: 'Continuously calibrates mean and standard deviation traffic baselines without blocking.',
  },
};

export function IntrusionPreventionView({
  state,
  onChangeMode,
  onUpdateConfig,
  onApproveBlock,
  onRejectBlock,
}: IntrusionPreventionViewProps) {
  const pendingBlocks = state.firewallBlocks.filter((b) => b.status === 'PENDING_APPROVAL');

  return (
    <div className="space-y-6">
      {/* Operational Mode Selector */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
        <h2 className="text-sm font-display font-semibold text-slate-100">
          IPS Operational Mode
        </h2>
        <p className="text-xs text-slate-400 mt-0.5 mb-4">
          Control whether STRAFFIC operates passively, learns baseline traffic, or stages automated containment
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {(['DETECTION', 'PREVENTION', 'LEARNING'] as OperationalMode[]).map((mode) => {
            const active = state.config.mode === mode;
            const info = MODE_DESCRIPTIONS[mode];
            return (
              <button
                key={mode}
                type="button"
                onClick={() => onChangeMode(mode)}
                aria-pressed={active}
                className={`text-left p-4 rounded-lg border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                  active
                    ? 'bg-cyan-500/10 border-cyan-500/40'
                    : 'bg-[#060A13] border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-display font-semibold text-sm text-slate-100">
                    {info.title}
                  </span>
                  <span className={`text-[11px] font-mono ${active ? 'text-cyan-300' : 'text-slate-500'}`}>
                    {active ? 'ACTIVE' : mode}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">{info.summary}</p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Auto-Block Policy & Safeguards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5 space-y-4">
          <div>
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Automated Enforcement Thresholds
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Minimum evidence required before proposing or applying temporary containment
            </p>
          </div>

          <div className="space-y-3 text-xs">
            <label className="block">
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Minimum Risk Score</span>
                <span className="font-mono text-cyan-300">{state.config.autoBlockMinScore} / 100</span>
              </div>
              <input
                type="range"
                min={50}
                max={95}
                step={5}
                value={state.config.autoBlockMinScore}
                onChange={(e) =>
                  onUpdateConfig({ autoBlockMinScore: Number(e.target.value) })
                }
                className="w-full accent-cyan-400"
              />
            </label>

            <label className="block">
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Minimum Confidence</span>
                <span className="font-mono text-cyan-300">
                  {Math.round(state.config.autoBlockMinConfidence * 100)}%
                </span>
              </div>
              <input
                type="range"
                min={50}
                max={95}
                step={5}
                value={Math.round(state.config.autoBlockMinConfidence * 100)}
                onChange={(e) =>
                  onUpdateConfig({ autoBlockMinConfidence: Number(e.target.value) / 100 })
                }
                className="w-full accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between gap-3 pt-2 border-t border-slate-800/80 cursor-pointer">
              <div>
                <div className="font-medium text-slate-200">Require Analyst Approval</div>
                <div className="text-slate-400">
                  Queue automated block proposals for human sign-off before enforcement
                </div>
              </div>
              <input
                type="checkbox"
                checked={state.config.analystApprovalRequired}
                onChange={(e) =>
                  onUpdateConfig({ analystApprovalRequired: e.target.checked })
                }
                className="rounded border-slate-700 bg-[#060A13] text-cyan-500 focus:ring-cyan-400"
              />
            </label>
          </div>
        </section>

        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Self-Lockout Safeguards
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 mb-3">
            Addresses unconditionally protected from automated or manual containment
          </p>
          <dl className="divide-y divide-slate-800/70 text-xs">
            <div className="py-2 flex justify-between gap-4">
              <dt className="text-slate-400">Loopback & Multicast</dt>
              <dd className="font-mono text-slate-200">127.0.0.0/8 · 224.0.0.0/4</dd>
            </div>
            <div className="py-2 flex justify-between gap-4">
              <dt className="text-slate-400">STRAFFIC Host IP</dt>
              <dd className="font-mono text-emerald-300">{state.config.hostIp}</dd>
            </div>
            <div className="py-2 flex justify-between gap-4">
              <dt className="text-slate-400">Default Gateway</dt>
              <dd className="font-mono text-emerald-300">{state.config.gatewayIp}</dd>
            </div>
            <div className="py-2 flex justify-between gap-4">
              <dt className="text-slate-400">Protected Infrastructure</dt>
              <dd className="font-mono text-slate-200 truncate">
                {state.config.protectedIps.join(', ')}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      {/* Pending Analyst Approval Queue */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Containment Approval Queue ({pendingBlocks.length})
          </h2>
          <span className="text-xs text-slate-400">
            Temporary rules expire after {state.config.defaultBlockDurationMin} minutes
          </span>
        </div>

        {pendingBlocks.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="Approval Queue Clear"
              description="When Prevention Mode detects a high-confidence threat with analyst approval enabled, proposed firewall rules appear here."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-800/70">
            {pendingBlocks.map((blk) => (
              <div key={blk.id} className="px-5 py-4 flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 max-w-2xl">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-amber-300">{blk.ip}</span>
                    <OriginTag origin={blk.origin} />
                    <span className="text-xs text-slate-400 font-mono">
                      {blk.durationMinutes}m · {blk.backend}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-300">{blk.reason}</p>
                  <pre className="mt-1.5 text-[11px] font-mono text-slate-400 overflow-x-auto">
                    {blk.commandPreview}
                  </pre>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onApproveBlock(blk.id)}
                    className="px-3 py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
                  >
                    Approve Block
                  </button>
                  <button
                    type="button"
                    onClick={() => onRejectBlock(blk.id)}
                    className="px-3 py-1.5 rounded-md border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-300 hover:text-slate-100 transition-colors whitespace-nowrap"
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
