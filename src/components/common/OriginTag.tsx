import type { DataOrigin } from '../../types/straffic';

interface OriginTagProps {
  origin?: DataOrigin;
}

export function OriginTag({ origin = 'SIMULATED' }: OriginTagProps) {
  if (origin === 'LIVE_BACKEND') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-mono font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/25 whitespace-nowrap">
        LIVE BACKEND
      </span>
    );
  }
  if (origin === 'PCAP_FILE') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-mono font-medium bg-cyan-500/10 text-cyan-300 border border-cyan-500/25 whitespace-nowrap">
        PCAP FILE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-mono font-medium bg-slate-800 text-slate-300 border border-slate-700 whitespace-nowrap">
      SIMULATED
    </span>
  );
}
