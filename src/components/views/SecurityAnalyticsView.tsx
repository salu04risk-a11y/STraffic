import { useMemo } from 'react';
import type { ChartConfiguration } from 'chart.js';
import type { StrafficState } from '../../state/strafficReducer';
import { computeCategoryCounts, computeSeverityCounts } from '../../state/strafficReducer';
import { ChartJsCanvas } from '../charts/ChartJsCanvas';
import { StatTile } from '../common/StatTile';

interface SecurityAnalyticsViewProps {
  state: StrafficState;
  onRunValidation: () => void;
}

export function SecurityAnalyticsView({
  state,
  onRunValidation,
}: SecurityAnalyticsViewProps) {
  const sevCounts = useMemo(() => computeSeverityCounts(state.alerts), [state.alerts]);
  const catCounts = useMemo(() => computeCategoryCounts(state.alerts), [state.alerts]);
  const report = state.validationReport;

  const categoryChartConfig = useMemo<ChartConfiguration<'bar'>>(() => {
    const entries = Object.entries(catCounts);
    return {
      type: 'bar',
      data: {
        labels: entries.map(([k]) => k.replace(/_/g, ' ')),
        datasets: [
          {
            label: 'Triggered Alerts',
            data: entries.map(([, v]) => v),
            backgroundColor: '#22D3EE',
            borderRadius: 4,
          },
        ],
      },
      options: {
        indexAxis: 'y',
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            beginAtZero: true,
            ticks: { stepSize: 1, color: '#64748B', font: { family: 'JetBrains Mono', size: 10 } },
            grid: { color: 'rgba(148, 163, 184, 0.08)' },
          },
          y: {
            ticks: { color: '#94A3B8', font: { family: 'JetBrains Mono', size: 10 } },
            grid: { display: false },
          },
        },
      },
    };
  }, [catCounts]);

  const severityChartConfig = useMemo<ChartConfiguration<'bar'>>(() => {
    const keys = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as const;
    return {
      type: 'bar',
      data: {
        labels: [...keys],
        datasets: [
          {
            label: 'Alerts',
            data: keys.map((k) => sevCounts[k]),
            backgroundColor: ['#EF4444', '#F59E0B', '#22D3EE', '#3B82F6', '#64748B'],
            borderRadius: 4,
          },
        ],
      },
      options: {
        plugins: { legend: { display: false } },
        scales: {
          x: {
            ticks: { color: '#94A3B8', font: { family: 'JetBrains Mono', size: 10 } },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { stepSize: 1, color: '#64748B', font: { family: 'JetBrains Mono', size: 10 } },
            grid: { color: 'rgba(148, 163, 184, 0.08)' },
          },
        },
      },
    };
  }, [sevCounts]);

  return (
    <div className="space-y-6">
      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Detections by Attack Category
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">
            Distribution across the 10 custom STRAFFIC algorithms
          </p>
          <ChartJsCanvas
            config={categoryChartConfig}
            height={260}
            testId="analytics-category-chart"
            ariaLabel="Detections by attack category horizontal bar chart"
          />
        </section>

        <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5">
          <h2 className="text-sm font-display font-semibold text-slate-100">
            Severity Breakdown
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">
            7-factor weighted threat risk classification counts
          </p>
          <ChartJsCanvas
            config={severityChartConfig}
            height={260}
            testId="analytics-severity-chart"
            ariaLabel="Alert severity distribution bar chart"
          />
        </section>
      </div>

      {/* Controlled Validation Framework */}
      <section className="bg-[#0B1220] border border-slate-800/80 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Controlled Engine Validation Suite
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Benchmarks your current detection rules against 10 ground-truth lab scenarios (1 benign + 9 attack classes)
            </p>
          </div>
          <button
            type="button"
            onClick={onRunValidation}
            className="px-4 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            Run Validation Suite
          </button>
        </div>

        {report && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <StatTile label="Recall (Detection Rate)" value={`${report.detectionRate}%`} tone="cyan" />
              <StatTile label="Precision" value={`${report.precision}%`} tone="emerald" />
              <StatTile label="F1 Score" value={`${report.f1Score}%`} tone="cyan" />
              <StatTile label="Avg Engine Latency" value={`${report.avgLatencyMs} ms`} />
            </div>

            <div className="overflow-x-auto border border-slate-800/80 rounded-lg">
              <table className="w-full text-left border-collapse">
                <thead className="bg-[#080D18] border-b border-slate-800 text-[11px] font-medium text-slate-400">
                  <tr>
                    <th className="py-2.5 px-3">Scenario</th>
                    <th className="py-2.5 px-3">Expected</th>
                    <th className="py-2.5 px-3">Detected</th>
                    <th className="py-2.5 px-3 text-right">Max Risk</th>
                    <th className="py-2.5 px-3 text-right">Latency</th>
                    <th className="py-2.5 px-3">IPS Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {report.scenarios.map((sc) => (
                    <tr key={sc.scenarioId} className="hover:bg-slate-900/40">
                      <td className="py-2.5 px-3 font-medium text-slate-200">{sc.name}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">
                        {sc.expectedCategory ?? 'BENIGN'}
                      </td>
                      <td className="py-2.5 px-3 font-mono">
                        {sc.expectedAttack ? (
                          sc.truePositive === 1 ? (
                            <span className="text-emerald-400">MATCHED</span>
                          ) : (
                            <span className="text-red-400">MISSED</span>
                          )
                        ) : sc.falsePositive === 0 ? (
                          <span className="text-emerald-400">0 FALSE POS</span>
                        ) : (
                          <span className="text-red-400">{sc.falsePositive} FALSE POS</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-200">
                        {sc.maxRiskScore}/100
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-400">
                        {sc.detectionLatencyMs} ms
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">{sc.preventionAction}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
