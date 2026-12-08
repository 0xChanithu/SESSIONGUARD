import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FileSearch,
  History,
  LayoutDashboard,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  Settings,
  ShieldAlert,
} from 'lucide-react';
import { ShieldLogo } from './components/ShieldLogo';
import { DashboardPage } from './pages/DashboardPage';
import { LiveProtectionPage } from './pages/LiveProtectionPage';
import { SecurityHistoryPage } from './pages/SecurityHistoryPage';
import { SettingsPage } from './pages/SettingsPage';
import { ThreatDetectionPage } from './pages/ThreatDetectionPage';
import { WebsiteReportPage } from './pages/WebsiteReportPage';
import {
  type DashboardStateResponse,
  sendExtensionMessage,
} from '../shared/messaging';
import type { SessionGuardSettings } from '../shared/types';
import { isProtectionCurrentlyActive } from '../storage/settings-storage';

type NavTab = 'dashboard' | 'live' | 'threats' | 'history' | 'report' | 'settings';

function readInitialTab(): NavTab {
  const hash = window.location.hash.replace('#', '');
  const valid: NavTab[] = ['dashboard', 'live', 'threats', 'history', 'report', 'settings'];
  return valid.includes(hash as NavTab) ? (hash as NavTab) : 'dashboard';
}

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavTab>(readInitialTab);
  const [data, setData] = useState<DashboardStateResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const state = await sendExtensionMessage<
        DashboardStateResponse & { error?: string }
      >({
        type: 'GET_DASHBOARD_STATE',
      });
      if (state && state.settings) {
        setData(state);
        setErrorMsg(null);
      } else {
        setErrorMsg(state?.error ?? 'Unable to load SessionGuard telemetry.');
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to reach SessionGuard service worker.'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleUpdateSettings = async (patch: Partial<SessionGuardSettings>) => {
    await sendExtensionMessage({ type: 'UPDATE_SETTINGS', payload: patch });
    await refresh();
  };

  const handleClearEvents = async () => {
    await sendExtensionMessage({ type: 'CLEAR_ALL_EVENTS' });
    await refresh();
  };

  const handleTogglePause = async () => {
    if (!data) return;
    const active = isProtectionCurrentlyActive(data.settings);
    await sendExtensionMessage({
      type: 'TOGGLE_PAUSE',
      payload: { minutes: active ? 15 : null },
    });
    await refresh();
  };

  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'live', label: 'Live Protection', icon: Activity },
    { id: 'threats', label: 'Threat Detection', icon: ShieldAlert },
    { id: 'history', label: 'Security History', icon: History },
    { id: 'report', label: 'Website Report', icon: FileSearch },
    { id: 'settings', label: 'Settings', icon: Settings },
  ];

  const active = data ? isProtectionCurrentlyActive(data.settings) : true;

  return (
    <div className="min-h-screen bg-[#060a13] text-slate-200 flex flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="w-full md:w-64 bg-[#080d19] border-b md:border-b-0 md:border-r border-slate-800/80 p-5 flex flex-col justify-between shrink-0">
        <div className="space-y-6">
          <div className="flex items-center gap-3">
            <ShieldLogo size={36} status={active ? 'protected' : 'paused'} />
            <div>
              <div className="text-sm font-extrabold tracking-widest text-white">
                SESSIONGUARD
              </div>
              <div className="text-[11px] text-blue-400 font-medium">
                Browser SOC Console
              </div>
            </div>
          </div>

          <nav className="space-y-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const selected = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setActiveTab(item.id);
                    window.location.hash = item.id;
                  }}
                  className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
                    selected
                      ? 'bg-blue-600/20 text-blue-300 border border-blue-500/35'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/60 border border-transparent'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="pt-6 border-t border-slate-800/80 space-y-2.5 hidden md:block">
          <div className="text-[11px] text-slate-400">
            Privacy-first local analysis. Zero session tokens or passwords stored.
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 p-6 lg:p-8 space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
          <div>
            <h1 className="text-xl font-bold text-white capitalize">
              {navItems.find((n) => n.id === activeTab)?.label}
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Real-time anti-phishing, redirect inspection, cookie security & session-theft telemetry
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={() => void refresh()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>

            <button
              onClick={() => void handleTogglePause()}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border text-xs font-semibold cursor-pointer ${
                active
                  ? 'bg-amber-500/10 border-amber-500/35 text-amber-300 hover:bg-amber-500/20'
                  : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
              }`}
            >
              {active ? (
                <>
                  <PauseCircle className="w-3.5 h-3.5" />
                  Pause 15m
                </>
              ) : (
                <>
                  <PlayCircle className="w-3.5 h-3.5" />
                  Resume Protection
                </>
              )}
            </button>
          </div>
        </header>

        {loading ? (
          <div className="py-16 text-center text-sm text-slate-400">
            Loading SessionGuard SOC telemetry...
          </div>
        ) : !data ? (
          <div className="py-16 text-center space-y-3">
            <div className="text-sm text-red-300">
              {errorMsg ?? 'Unable to load SessionGuard telemetry.'}
            </div>
            <button
              onClick={() => void refresh()}
              className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
            >
              Retry Connection
            </button>
          </div>
        ) : (
          <>
            {activeTab === 'dashboard' && (
              <DashboardPage
                data={data}
                onNavigate={(t) => setActiveTab(t as NavTab)}
              />
            )}
            {activeTab === 'live' && (
              <LiveProtectionPage
                data={data}
                onUpdateSettings={handleUpdateSettings}
                onRefresh={refresh}
              />
            )}
            {activeTab === 'threats' && <ThreatDetectionPage data={data} />}
            {activeTab === 'history' && <SecurityHistoryPage data={data} />}
            {activeTab === 'report' && (
              <WebsiteReportPage data={data} onRefresh={refresh} />
            )}
            {activeTab === 'settings' && (
              <SettingsPage
                data={data}
                onUpdateSettings={handleUpdateSettings}
                onClearAllEvents={handleClearEvents}
              />
            )}
          </>
        )}
      </main>
    </div>
  );
};
