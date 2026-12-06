import { Menu } from 'lucide-react';
import type { NavSection, OperationalMode } from '../../types/straffic';
import { NAV_ITEMS } from './Sidebar';

interface TopBarProps {
  activeSection: NavSection;
  runMode: 'DEMO' | 'REAL';
  onRunModeChange: (runMode: 'DEMO' | 'REAL') => void;
  mode: OperationalMode;
  onModeChange: (mode: OperationalMode) => void;
  backendConnected: boolean;
  wsConnected: boolean;
  captureRunning: boolean;
  onOpenMobileNav: () => void;
  onQuickInjectPortScan: () => void;
  onToggleLiveCapture: () => void;
}

export function TopBar({
  activeSection,
  runMode,
  onRunModeChange,
  mode,
  onModeChange,
  backendConnected,
  wsConnected,
  captureRunning,
  onOpenMobileNav,
  onQuickInjectPortScan,
  onToggleLiveCapture,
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

      {/* Zone 2: Environment Mode (DEMO vs REAL) & Operational Mode */}
      <div className="hidden md:flex items-center gap-3.5 text-xs text-slate-400 shrink-0">
        <div
          role="group"
          aria-label="Workspace telemetry source"
          className="inline-flex rounded-md border border-slate-700/80 bg-[#0B1220] p-0.5 shrink-0"
        >
          <button
            type="button"
            onClick={() => onRunModeChange('DEMO')}
            aria-pressed={runMode === 'DEMO'}
            className={`px-2.5 py-1 rounded text-[11px] font-mono font-semibold transition-colors whitespace-nowrap ${
              runMode === 'DEMO'
                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/35'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            DEMO MODE
          </button>
          <button
            type="button"
            onClick={() => onRunModeChange('REAL')}
            aria-pressed={runMode === 'REAL'}
            className={`px-2.5 py-1 rounded text-[11px] font-mono font-semibold transition-colors whitespace-nowrap ${
              runMode === 'REAL'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            REAL MODE
          </button>
        </div>

        <span className="whitespace-nowrap">
          Source:{' '}
          <strong
            className={
              runMode === 'DEMO'
                ? 'text-amber-300 font-medium'
                : backendConnected
                  ? 'text-emerald-300 font-medium'
                  : 'text-red-300 font-medium'
            }
          >
            {runMode === 'DEMO'
              ? 'Simulated Sandbox'
              : backendConnected
                ? wsConnected
                  ? 'FastAPI + WS Live'
                  : 'FastAPI (REST)'
                : 'Backend Offline'}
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
        {runMode === 'DEMO' ? (
          <button
            type="button"
            onClick={onQuickInjectPortScan}
            className="px-3.5 py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
          >
            Run Threat Test
          </button>
        ) : (
          <button
            type="button"
            onClick={onToggleLiveCapture}
            className={`px-3.5 py-1.5 rounded-md font-semibold text-xs transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 ${
              captureRunning
                ? 'bg-red-500/20 text-red-300 border border-red-500/40 hover:bg-red-500/30'
                : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950'
            }`}
          >
            {captureRunning ? 'Stop Live Capture' : 'Start Live Capture'}
          </button>
        )}
      </div>
    </header>
  );
}
