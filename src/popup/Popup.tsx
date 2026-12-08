import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cookie,
  ExternalLink,
  Lock,
  PauseCircle,
  PlayCircle,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import { RiskBadge } from '../dashboard/components/RiskBadge';
import { ShieldLogo } from '../dashboard/components/ShieldLogo';
import {
  type DashboardStateResponse,
  sendExtensionMessage,
} from '../shared/messaging';
import type { PageSecurityReport, RedirectHop } from '../shared/types';
import { isProtectionCurrentlyActive } from '../storage/settings-storage';

interface TabReportPayload {
  report: PageSecurityReport | null;
  tabId?: number;
  tabUrl?: string;
  redirectHops?: RedirectHop[];
}

export const Popup: React.FC = () => {
  const [state, setState] = useState<DashboardStateResponse | null>(null);
  const [tabReport, setTabReport] = useState<TabReportPayload | null>(null);
  const [loading, setLoading] = useState(true);

  const loadData = async () => {
    try {
      const [dash, tab] = await Promise.all([
        sendExtensionMessage<DashboardStateResponse & { error?: string }>({
          type: 'GET_DASHBOARD_STATE',
        }),
        sendExtensionMessage<TabReportPayload>({ type: 'GET_TAB_REPORT', payload: {} }),
      ]);
      if (dash && dash.settings) {
        setState(dash);
      }
      if (tab && !('error' in tab)) {
        setTabReport(tab);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const openDashboard = (section?: string) => {
    const url = chrome.runtime.getURL(
      section ? `dashboard.html#${section}` : 'dashboard.html'
    );
    void chrome.tabs.create({ url });
  };

  const togglePause = async () => {
    if (!state) return;
    const isActive = isProtectionCurrentlyActive(state.settings);
    await sendExtensionMessage({
      type: 'TOGGLE_PAUSE',
      payload: { minutes: isActive ? 15 : null },
    });
    await loadData();
  };

  if (loading || !state) {
    return (
      <div className="p-5 bg-[#060a13] text-slate-400 text-xs">
        Loading SessionGuard telemetry...
      </div>
    );
  }

  const active = isProtectionCurrentlyActive(state.settings);
  const report = tabReport?.report;
  const level = report?.assessment.level ?? 'LOW';
  const score = report?.assessment.score ?? 0;

  const shieldStatus = !active
    ? 'paused'
    : level === 'CRITICAL' || level === 'HIGH'
    ? 'danger'
    : level === 'MEDIUM'
    ? 'warning'
    : 'protected';

  return (
    <div className="w-[380px] bg-[#060a13] text-slate-200 p-4 space-y-3.5">
      {/* Header */}
      <div className="flex items-center justify-between pb-3 border-b border-slate-800/80">
        <div className="flex items-center gap-2.5">
          <ShieldLogo size={30} status={shieldStatus} />
          <div>
            <div className="text-xs font-extrabold tracking-widest text-white">
              SESSIONGUARD
            </div>
            <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  active ? 'bg-emerald-400' : 'bg-slate-500'
                }`}
              />
              {active ? 'Real-Time Protection Active' : 'Protection Paused'}
            </div>
          </div>
        </div>

        <button
          onClick={() => void togglePause()}
          title={active ? 'Pause protection for 15 minutes' : 'Resume protection'}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-[11px] font-medium text-slate-200 transition cursor-pointer"
        >
          {active ? (
            <>
              <PauseCircle className="w-3.5 h-3.5 text-amber-400" />
              Pause 15m
            </>
          ) : (
            <>
              <PlayCircle className="w-3.5 h-3.5 text-emerald-400" />
              Resume
            </>
          )}
        </button>
      </div>

      {/* Current Tab Inspection Card */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-xl p-3.5 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">
              Active Tab Security
            </div>
            <div className="font-mono text-xs font-semibold text-white truncate">
              {report?.hostname ?? tabReport?.tabUrl ?? 'Browser Internal / No HTTP Tab'}
            </div>
          </div>
          <RiskBadge level={level} score={score} />
        </div>

        <div className="grid grid-cols-3 gap-2 pt-1 text-[11px]">
          <div className="bg-[#070b14] border border-slate-800/80 rounded-lg p-2 flex items-center gap-1.5">
            {report?.isHttps ? (
              <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            ) : (
              <Unlock className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            )}
            <span className="truncate">{report ? (report.isHttps ? 'HTTPS' : 'HTTP') : 'N/A'}</span>
          </div>

          <div className="bg-[#070b14] border border-slate-800/80 rounded-lg p-2 flex items-center gap-1.5">
            <Cookie className="w-3.5 h-3.5 text-blue-400 shrink-0" />
            <span className="truncate">
              {report?.cookieFindings.length ?? 0} Cookie{(report?.cookieFindings.length ?? 0) === 1 ? '' : 's'}
            </span>
          </div>

          <div className="bg-[#070b14] border border-slate-800/80 rounded-lg p-2 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span className="truncate">
              {tabReport?.redirectHops?.length ?? 0} Hop{(tabReport?.redirectHops?.length ?? 0) === 1 ? '' : 's'}
            </span>
          </div>
        </div>

        {report && report.assessment.explanation.length > 0 && (
          <div className="bg-amber-950/25 border border-amber-700/40 rounded-lg p-2.5 text-[11px] text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
            <span className="line-clamp-2">{report.assessment.explanation[0]}</span>
          </div>
        )}
      </div>

      {/* Real Recorded Counters */}
      <div className="grid grid-cols-3 gap-2 text-center">
        <div className="bg-[#0b1120] border border-slate-800 rounded-xl p-2.5">
          <div className="text-base font-bold text-white">
            {state.metrics.websitesMonitored}
          </div>
          <div className="text-[10px] text-slate-400">Monitored</div>
        </div>
        <div className="bg-[#0b1120] border border-slate-800 rounded-xl p-2.5">
          <div className="text-base font-bold text-amber-400">
            {state.metrics.suspiciousEvents}
          </div>
          <div className="text-[10px] text-slate-400">Warnings</div>
        </div>
        <div className="bg-[#0b1120] border border-slate-800 rounded-xl p-2.5">
          <div className="text-base font-bold text-red-400">
            {state.metrics.threatsBlocked}
          </div>
          <div className="text-[10px] text-slate-400">Blocked</div>
        </div>
      </div>

      {/* Permission warning if host access was restricted */}
      {!state.permissions.hostPermissionsGranted && (
        <div className="bg-red-950/30 border border-red-700/40 rounded-xl p-2.5 text-[11px] text-red-200">
          HTTP/HTTPS host permissions are currently restricted. Open Live Protection in the dashboard to review site access.
        </div>
      )}

      {/* Actions */}
      <div className="flex gap-2 pt-1">
        <button
          onClick={() => openDashboard('report')}
          className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition cursor-pointer"
        >
          <ShieldCheck className="w-3.5 h-3.5 text-blue-400" />
          Site Report
        </button>
        <button
          onClick={() => openDashboard('dashboard')}
          className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition cursor-pointer"
        >
          Open SOC
          <ExternalLink className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
};
