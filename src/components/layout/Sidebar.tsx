import {
  Activity,
  BarChart3,
  Database,
  FileWarning,
  LayoutDashboard,
  Lock,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { NavSection } from '../../types/straffic';

export interface NavItemSpec {
  id: NavSection;
  label: string;
  group: 'Monitoring' | 'Defence' | 'Operations' | 'Platform';
}

export const NAV_ITEMS: NavItemSpec[] = [
  { id: 'overview', label: 'Overview', group: 'Monitoring' },
  { id: 'live-monitor', label: 'Live Network Monitor', group: 'Monitoring' },
  { id: 'threat-detection', label: 'Threat Detection', group: 'Monitoring' },
  { id: 'intrusion-prevention', label: 'Intrusion Prevention', group: 'Defence' },
  { id: 'active-defence', label: 'Active Defence', group: 'Defence' },
  { id: 'threat-intel', label: 'Threat Intelligence', group: 'Defence' },
  { id: 'incident-management', label: 'Incident Management', group: 'Operations' },
  { id: 'security-analytics', label: 'Security Analytics', group: 'Operations' },
  { id: 'detection-rules', label: 'Detection Rules', group: 'Platform' },
  { id: 'system-config', label: 'System Configuration', group: 'Platform' },
];

function getNavIcon(id: NavSection) {
  switch (id) {
    case 'overview':
      return LayoutDashboard;
    case 'live-monitor':
      return Activity;
    case 'threat-detection':
      return Radar;
    case 'intrusion-prevention':
      return ShieldAlert;
    case 'active-defence':
      return Lock;
    case 'threat-intel':
      return Database;
    case 'incident-management':
      return FileWarning;
    case 'security-analytics':
      return BarChart3;
    case 'detection-rules':
      return ShieldCheck;
    case 'system-config':
      return Settings;
  }
}

interface SidebarProps {
  activeSection: NavSection;
  onSelect: (section: NavSection) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  counts: {
    activeAlerts: number;
    pendingBlocks: number;
    openIncidents: number;
  };
  runMode: 'DEMO' | 'REAL';
  backendConnected: boolean;
  wsConnected: boolean;
}

export function Sidebar({
  activeSection,
  onSelect,
  mobileOpen,
  onCloseMobile,
  counts,
  runMode,
  backendConnected,
  wsConnected,
}: SidebarProps) {
  const groups: NavItemSpec['group'][] = ['Monitoring', 'Defence', 'Operations', 'Platform'];

  const renderCount = (id: NavSection) => {
    if (id === 'threat-detection' && counts.activeAlerts > 0) {
      return (
        <span className="text-xs font-mono tabular-nums text-amber-300">
          {counts.activeAlerts}
        </span>
      );
    }
    if (id === 'intrusion-prevention' && counts.pendingBlocks > 0) {
      return (
        <span className="text-xs font-mono tabular-nums text-cyan-300">
          {counts.pendingBlocks}
        </span>
      );
    }
    if (id === 'incident-management' && counts.openIncidents > 0) {
      return (
        <span className="text-xs font-mono tabular-nums text-red-400">
          {counts.openIncidents}
        </span>
      );
    }
    return null;
  };

  const navBody = (
    <div className="flex flex-col h-full bg-[#080D18] border-r border-slate-800/80 w-[260px]">
      <div className="h-14 px-5 flex items-center justify-between border-b border-slate-800/80 shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded bg-cyan-500/15 border border-cyan-500/35 flex items-center justify-center text-cyan-300 font-display font-bold text-sm">
            S
          </div>
          <span className="font-display font-bold tracking-tight text-base text-slate-100 whitespace-nowrap">
            STRAFFIC
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800/60"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary SOC Navigation">
        {groups.map((group) => (
          <div key={group}>
            <div className="px-2.5 mb-1.5 text-[11px] font-medium text-slate-500 tracking-wide">
              {group}
            </div>
            <div className="space-y-0.5">
              {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                const Icon = getNavIcon(item.id);
                const isActive = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      onSelect(item.id);
                      onCloseMobile();
                    }}
                    aria-current={isActive ? 'page' : undefined}
                    className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 rounded-md text-[13px] font-medium transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                      isActive
                        ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/25'
                        : 'text-slate-300 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-300' : 'text-slate-400'}`}
                        aria-hidden="true"
                      />
                      <span className="truncate whitespace-nowrap">{item.label}</span>
                    </span>
                    {renderCount(item.id)}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-slate-800/80 text-xs space-y-1 shrink-0">
        <div className="flex items-center justify-between text-slate-400">
          <span>Engine Link</span>
          <span
            className={
              runMode === 'DEMO'
                ? 'text-amber-300 font-medium'
                : backendConnected
                  ? 'text-emerald-400 font-medium'
                  : 'text-red-400 font-medium'
            }
          >
            {runMode === 'DEMO'
              ? 'DEMO MODE'
              : backendConnected
                ? wsConnected
                  ? 'REAL · WS LIVE'
                  : 'REAL · REST'
                : 'REAL · OFFLINE'}
          </span>
        </div>
        <div className="text-[11px] text-slate-500 leading-snug">
          {runMode === 'DEMO'
            ? 'Simulated scenarios & local PCAP parser'
            : backendConnected
              ? 'Live Python Scapy + SQLite telemetry'
              : 'Start FastAPI (:8000) for real capture'}
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block shrink-0">{navBody}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <button
            type="button"
            aria-label="Close navigation backdrop"
            onClick={onCloseMobile}
            className="fixed inset-0 bg-black/70"
          />
          <aside className="relative z-10 h-full">{navBody}</aside>
        </div>
      )}
    </>
  );
}
