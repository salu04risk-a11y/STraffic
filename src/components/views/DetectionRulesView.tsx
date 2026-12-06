import type { DetectionRule } from '../../types/straffic';
import type { StrafficState } from '../../state/strafficReducer';

interface DetectionRulesViewProps {
  state: StrafficState;
  onToggleRule: (ruleId: string) => void;
  onUpdateRule: (
    ruleId: string,
    patch: Partial<Pick<DetectionRule, 'threshold' | 'windowSeconds' | 'autoBlockEligible' | 'enabled'>>
  ) => void;
}

export function DetectionRulesView({
  state,
  onToggleRule,
  onUpdateRule,
}: DetectionRulesViewProps) {
  return (
    <div className="space-y-5">
      <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg px-4 py-3 text-xs text-slate-300">
        All 10 rules execute inside STRAFFIC&apos;s custom detection modules without Snort, Suricata, or Zeek signatures. Tuning thresholds directly updates live scenario detection and the Validation Suite.
      </div>

      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
              <tr>
                <th className="py-2.5 px-4">Rule & Algorithm</th>
                <th className="py-2.5 px-4">Threshold</th>
                <th className="py-2.5 px-4">Window (s)</th>
                <th className="py-2.5 px-4">Auto-Block</th>
                <th className="py-2.5 px-4 text-right">Enabled</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-xs">
              {state.rules.map((rule) => (
                <tr key={rule.id} className="hover:bg-slate-900/40">
                  <td className="py-3.5 px-4 max-w-md">
                    <div className="font-semibold text-slate-100">{rule.name}</div>
                    <div className="text-[11px] font-mono text-cyan-300 mt-0.5">
                      {rule.category}
                    </div>
                    <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                      {rule.description}
                    </p>
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <input
                      type="number"
                      min={1}
                      max={500}
                      aria-label={`Threshold for ${rule.name}`}
                      value={rule.threshold}
                      onChange={(e) =>
                        onUpdateRule(rule.id, {
                          threshold: Math.max(1, Number(e.target.value) || 1),
                        })
                      }
                      className="w-20 bg-[#060A13] border border-slate-700/80 rounded px-2 py-1 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                    />
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <input
                      type="number"
                      min={5}
                      max={3600}
                      aria-label={`Window seconds for ${rule.name}`}
                      value={rule.windowSeconds}
                      onChange={(e) =>
                        onUpdateRule(rule.id, {
                          windowSeconds: Math.max(5, Number(e.target.value) || 5),
                        })
                      }
                      className="w-20 bg-[#060A13] border border-slate-700/80 rounded px-2 py-1 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                    />
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rule.autoBlockEligible}
                        onChange={(e) =>
                          onUpdateRule(rule.id, { autoBlockEligible: e.target.checked })
                        }
                        className="rounded border-slate-700 bg-[#060A13] text-cyan-500 focus:ring-cyan-400"
                      />
                      <span className="font-mono text-[11px]">
                        {rule.autoBlockEligible ? 'Eligible' : 'Alert Only'}
                      </span>
                    </label>
                  </td>
                  <td className="py-3.5 px-4 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onToggleRule(rule.id)}
                      aria-pressed={rule.enabled}
                      className={`px-3 py-1 rounded text-xs font-mono transition-colors ${
                        rule.enabled
                          ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                          : 'bg-slate-800 text-slate-400 border border-slate-700'
                      }`}
                    >
                      {rule.enabled ? 'ENABLED' : 'DISABLED'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
