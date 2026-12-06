/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState } from 'react';
import { X } from 'lucide-react';
import type { NavSection } from './types/straffic';
import { useStrafficStore } from './state/useStrafficStore';
import { Sidebar } from './components/layout/Sidebar';
import { TopBar } from './components/layout/TopBar';
import { OverviewView } from './components/views/OverviewView';
import { LiveMonitorView } from './components/views/LiveMonitorView';
import { ThreatDetectionView } from './components/views/ThreatDetectionView';
import { IntrusionPreventionView } from './components/views/IntrusionPreventionView';
import { ActiveDefenceView } from './components/views/ActiveDefenceView';
import { ThreatIntelView } from './components/views/ThreatIntelView';
import { IncidentManagementView } from './components/views/IncidentManagementView';
import { SecurityAnalyticsView } from './components/views/SecurityAnalyticsView';
import { DetectionRulesView } from './components/views/DetectionRulesView';
import { SystemConfigView } from './components/views/SystemConfigView';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const {
    runMode,
    switchRunMode,
    state,
    dispatch,
    backend,
    checkBackend,
    toggleLiveCapture,
    injectScenario,
    importPcapBytes,
    changeMode,
    manualBlock,
    updateIncidentStatus,
    updateRule,
    toggleRule,
    markFalsePositive,
    addIntelRecords,
  } = useStrafficStore();

  const activeAlertsCount = state.alerts.filter((a) => !a.falsePositive).length;
  const pendingBlocksCount = state.firewallBlocks.filter(
    (b) => b.status === 'PENDING_APPROVAL'
  ).length;
  const openIncidentsCount = state.incidents.filter(
    (i) => i.status === 'OPEN' || i.status === 'INVESTIGATING'
  ).length;

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex">
      <Sidebar
        activeSection={activeSection}
        onSelect={setActiveSection}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
        counts={{
          activeAlerts: activeAlertsCount,
          pendingBlocks: pendingBlocksCount,
          openIncidents: openIncidentsCount,
        }}
        runMode={runMode}
        backendConnected={backend.connected}
        wsConnected={backend.wsConnected}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeSection={activeSection}
          runMode={runMode}
          onRunModeChange={(next) => {
            void switchRunMode(next);
          }}
          mode={state.config.mode}
          onModeChange={(m) => {
            void changeMode(m);
          }}
          backendConnected={backend.connected}
          wsConnected={backend.wsConnected}
          captureRunning={backend.captureRunning}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onQuickInjectPortScan={() => {
            injectScenario('SYN_FLOOD', 'Quick Threat Test (SYN Flood)');
          }}
          onToggleLiveCapture={() => {
            void toggleLiveCapture();
          }}
        />

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto space-y-5">
          {state.lastFeedback && (
            <div
              role="status"
              className={`rounded-lg px-4 py-2.5 border flex items-center justify-between gap-3 text-xs ${
                state.lastFeedback.kind === 'error'
                  ? 'bg-red-500/10 border-red-500/30 text-red-300'
                  : state.lastFeedback.kind === 'warning'
                    ? 'bg-amber-500/10 border-amber-500/30 text-amber-200'
                    : state.lastFeedback.kind === 'success'
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                      : 'bg-cyan-500/10 border-cyan-500/30 text-cyan-200'
              }`}
            >
              <span>{state.lastFeedback.text}</span>
              <button
                type="button"
                onClick={() => dispatch({ type: 'CLEAR_FEEDBACK' })}
                aria-label="Dismiss notification"
                className="p-1 rounded hover:bg-white/10"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {activeSection === 'overview' && (
            <OverviewView
              state={state}
              runMode={runMode}
              backendConnected={backend.connected}
              wsConnected={backend.wsConnected}
              captureRunning={backend.captureRunning}
              onNavigate={setActiveSection}
            />
          )}

          {activeSection === 'live-monitor' && (
            <LiveMonitorView
              state={state}
              runMode={runMode}
              backendConnected={backend.connected}
              wsConnected={backend.wsConnected}
              captureRunning={backend.captureRunning}
              onToggleStream={() => dispatch({ type: 'TOGGLE_STREAM' })}
              onToggleLiveCapture={() => {
                void toggleLiveCapture();
              }}
              onInjectScenario={(scenario) => injectScenario(scenario)}
              onImportPcap={importPcapBytes}
            />
          )}

          {activeSection === 'threat-detection' && (
            <ThreatDetectionView
              state={state}
              onMarkFalsePositive={(alertId, value) => {
                void markFalsePositive(alertId, value);
              }}
              onEscalateToIncident={(alertId) =>
                dispatch({ type: 'ESCALATE_ALERT', alertId })
              }
            />
          )}

          {activeSection === 'intrusion-prevention' && (
            <IntrusionPreventionView
              state={state}
              onChangeMode={(m) => {
                void changeMode(m);
              }}
              onUpdateConfig={(patch) => dispatch({ type: 'UPDATE_CONFIG', patch })}
              onApproveBlock={(blockId) => dispatch({ type: 'APPROVE_BLOCK', blockId })}
              onRejectBlock={(blockId) => dispatch({ type: 'REJECT_BLOCK', blockId })}
            />
          )}

          {activeSection === 'active-defence' && (
            <ActiveDefenceView
              state={state}
              runMode={runMode}
              backendConnected={backend.connected}
              onManualBlock={(ip, reason, durationMinutes) => {
                void manualBlock(ip, reason, durationMinutes);
              }}
              onRollbackBlock={(blockId) => dispatch({ type: 'ROLLBACK_BLOCK', blockId })}
            />
          )}

          {activeSection === 'threat-intel' && (
            <ThreatIntelView
              state={state}
              onAddRecords={(records) => {
                void addIntelRecords(records);
              }}
              onUpdateListType={(ip, listType) =>
                dispatch({ type: 'UPDATE_INTEL_LIST_TYPE', ip, listType })
              }
            />
          )}

          {activeSection === 'incident-management' && (
            <IncidentManagementView
              state={state}
              onUpdateStatus={(incidentId, status, note) => {
                void updateIncidentStatus(incidentId, status, note);
              }}
            />
          )}

          {activeSection === 'security-analytics' && (
            <SecurityAnalyticsView
              state={state}
              onRunValidation={() => dispatch({ type: 'RUN_VALIDATION_SUITE' })}
            />
          )}

          {activeSection === 'detection-rules' && (
            <DetectionRulesView
              state={state}
              onToggleRule={(ruleId) => {
                void toggleRule(ruleId);
              }}
              onUpdateRule={(ruleId, patch) => {
                void updateRule(ruleId, patch);
              }}
            />
          )}

          {activeSection === 'system-config' && (
            <SystemConfigView
              state={state}
              backend={backend}
              onCheckBackend={checkBackend}
              onUpdateConfig={(patch) => dispatch({ type: 'UPDATE_CONFIG', patch })}
            />
          )}
        </main>
      </div>
    </div>
  );
}
