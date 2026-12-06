interface StatTileProps {
  label: string;
  value: string | number;
  sublabel?: string;
  tone?: 'default' | 'cyan' | 'red' | 'amber' | 'emerald';
}

export function StatTile({ label, value, sublabel, tone = 'default' }: StatTileProps) {
  const valueClass =
    tone === 'red'
      ? 'text-red-400'
      : tone === 'amber'
        ? 'text-amber-300'
        : tone === 'cyan'
          ? 'text-cyan-300'
          : tone === 'emerald'
            ? 'text-emerald-400'
            : 'text-slate-100';

  return (
    <div className="bg-[#0B1220] border border-slate-800/80 rounded-lg px-4 py-3.5">
      <div className="text-xs font-medium text-slate-400">{label}</div>
      <div className={`mt-1.5 text-2xl font-display font-semibold tabular-nums ${valueClass}`}>
        {value}
      </div>
      {sublabel && (
        <div className="mt-1 text-xs text-slate-400 truncate">{sublabel}</div>
      )}
    </div>
  );
}
