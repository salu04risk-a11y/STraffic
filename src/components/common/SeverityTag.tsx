import { AlertOctagon, AlertTriangle, Info, ShieldAlert } from 'lucide-react';
import type { ThreatSeverity } from '../../types/straffic';

interface SeverityTagProps {
  severity: ThreatSeverity;
}

export function SeverityTag({ severity }: SeverityTagProps) {
  switch (severity) {
    case 'CRITICAL':
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono font-semibold bg-red-500/15 text-red-400 border border-red-500/30 whitespace-nowrap">
          <AlertOctagon className="w-3 h-3" aria-hidden="true" />
          CRITICAL
        </span>
      );
    case 'HIGH':
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30 whitespace-nowrap">
          <AlertTriangle className="w-3 h-3" aria-hidden="true" />
          HIGH
        </span>
      );
    case 'MEDIUM':
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 whitespace-nowrap">
          <ShieldAlert className="w-3 h-3" aria-hidden="true" />
          MEDIUM
        </span>
      );
    case 'LOW':
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono font-medium bg-blue-500/10 text-blue-300 border border-blue-500/25 whitespace-nowrap">
          <Info className="w-3 h-3" aria-hidden="true" />
          LOW
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono font-medium bg-slate-800 text-slate-300 border border-slate-700 whitespace-nowrap">
          INFO
        </span>
      );
  }
}
