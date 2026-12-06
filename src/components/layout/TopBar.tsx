import { Menu } from 'lucide-react';
import type { NavSection, OperationalMode } from '../../types/straffic';
import { NAV_ITEMS } from './Sidebar';

interface TopBarProps {
  activeSection: NavSection;
  mode: OperationalMode;
  onModeChange: (mode: OperationalMode) => void;
  backendConnected: boolean;
  onOpenMobileNav: () => void;
  onQuickInjectPortScan: () => void;
}

export function TopBar({
  activeSection,
  mode,
  onModeChange,
  backendConnected,
  onOpenMobileNav,
  onQuickInjectPortScan,
}: TopBarProps) {
  const currentTitle =
    NAV_ITEMS.find((i) => i.id === activeSection)?.label ?? 'Overview';

  return (
    <header className="h-14 px-4 lg:px-6 bg-[#080D18] border-b border-slate-800/80 flex items-center justify-between gap-4 shrink-0">
      {/* Zone 1: Mobile toggle + Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          className="lg:hidden p-2 rounded-md text-slate-300 hover:text-white hover:bg-slate-800/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          aria-label="Open navigation menu"
        >
          <Menu className="w-4 h-4" />
        </button>
        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-slate-400 hidden sm:inline whitespace-nowrap">STRAFFIC</span>
          <span className="text-slate-600 hidden sm:inline" aria-hidden="true">/</span>
          <h1 className="font-display font-semibold text-slate-100 truncate whitespace-nowrap">
            {currentTitle}
          </h1>
        </div>
      </div>

      {/* Zone 2: Operational Mode & Environment Context */}
      <div className="hidden md:flex items-center gap-4 text-xs text-slate-400 shrink-0">
        <span>
          Source:{' '}
          <strong className={backendConnected ? 'text-emerald-300 font-medium' : 'text-amber-300 font-medium'}>
            {backendConnected ? 'FastAPI + SQLite' : 'Simulated Lab'}
          </strong>
        </span>
        <span aria-hidden="true">·</span>
        <label htmlFor="topbar-mode-select" className="flex items-center gap-2 whitespace-nowrap">
          <span>Mode</span>
          <select
            id="topbar-mode-select"
            value={mode}
            onChange={(e) => onModeChange(e.target.value as OperationalMode)}
            className="bg-[#0B1220] border border-slate-700/80 rounded px-2 py-1 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400"
          >
            <option value="DETECTION">DETECTION</option>
            <option value="PREVENTION">PREVENTION</option>
            <option value="LEARNING">LEARNING</option>
          </select>
        </label>
      </div>

      {/* Zone 3: Single Primary Action */}
      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onQuickInjectPortScan}
          className="px-3.5 py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
        >
          Run Threat Test
        </button>
      </div>
    </header>
  );
}
