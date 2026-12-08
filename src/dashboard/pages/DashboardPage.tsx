import React from 'react';
import {
  Activity,
  AlertTriangle,
  Globe,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { RiskBadge } from '../components/RiskBadge';
import type { DashboardStateResponse } from '../../shared/messaging';
import { isProtectionCurrentlyActive } from '../../storage/settings-storage';

interface DashboardPageProps {
  data: DashboardStateResponse;
  onNavigate: (tab: string) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({ data, onNavigate }) => {
  const active = isProtectionCurrentlyActive(data.settings);
  const recentEvents = data.events.slice(0, 8);

  const statCards = [
    {
      label: 'Websites Monitored',
      value: data.metrics.websitesMonitored,
      icon: Globe,
      accent: 'text-blue-400',
      border: 'border-blue-500/25',
    },
    {
      label: 'Threats Detected',
      value: data.metrics.threatsDetected,
      icon: ShieldAlert,
      accent: 'text-red-400',
      border: 'border-red-500/25',
    },
    {
      label: 'Threats Blocked',
      value: data.metrics.threatsBlocked,
      icon: ShieldCheck,
      accent: 'text-emerald-400',
      border: 'border-emerald-500/25',
    },
    {
      label: 'Suspicious Events',
      value: data.metrics.suspiciousEvents,
      icon: AlertTriangle,
      accent: 'text-amber-400',
      border: 'border-amber-500/25',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Protection Status Banner */}
      <div
        className={`rounded-2xl border p-5 flex flex-wrap items-center justify-between gap-4 ${
          active
            ? 'bg-gradient-to-r from-blue-950/40 via-[#0b1120] to-emerald-950/25 border-blue-500/30'
            : 'bg-gradient-to-r from-amber-950/40 via-[#0b1120] to-[#0b1120] border-amber-500/35'
        }`}
      >
        <div className="flex items-center gap-4">
          <div
            className={`w-12 h-12 rounded-xl flex items-center justify-center border ${
              active
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                : 'bg-amber-500/10 border-amber-500/30 text-amber-400'
            }`}
          >
            {active ? <ShieldCheck className="w-6 h-6" /> : <ShieldOff className="w-6 h-6" />}
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">
              {active
                ? 'SessionGuard Protection Active'
                : 'SessionGuard Protection Paused / Disabled'}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {active
                ? 'Local-first link inspection, phishing heuristics, redirect tracking, cookie auditing, and DNR threat blocking are operational.'
                : 'Real-time interception is currently paused. Re-enable protection to resume blocking.'}
            </p>
          </div>
        </div>
        <button
          onClick={() => onNavigate('live')}
          className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-slate-200 transition cursor-pointer"
        >
          Inspect Modules
        </button>
      </div>

      {/* Real Telemetry Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className={`bg-[#0b1120] border ${card.border} rounded-2xl p-5 flex items-center justify-between`}
            >
              <div>
                <div className="text-xs font-medium text-slate-400">{card.label}</div>
                <div className="text-3xl font-bold text-white mt-1.5 tabular-nums">
                  {card.value}
                </div>
              </div>
              <div className={`p-3 rounded-xl bg-[#070b14] border border-slate-800 ${card.accent}`}>
                <Icon className="w-5 h-5" />
              </div>
            </div>
          );
        })}
      </div>

      {/* Recent Security Activity */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-blue-400" />
            <h3 className="text-sm font-semibold text-white">Recent Security Activity</h3>
          </div>
          <button
            onClick={() => onNavigate('history')}
            className="text-xs text-blue-400 hover:text-blue-300 font-medium cursor-pointer"
          >
            View Full Timeline →
          </button>
        </div>

        {recentEvents.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No security incidents recorded yet. All telemetry displayed here is captured from real browsing and security checks.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#070b14] text-slate-400 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="px-5 py-3">Time</th>
                  <th className="px-5 py-3">Hostname</th>
                  <th className="px-5 py-3">Category</th>
                  <th className="px-5 py-3">Risk</th>
                  <th className="px-5 py-3">Detection Reason</th>
                  <th className="px-5 py-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {recentEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-900/40">
                    <td className="px-5 py-3 text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="px-5 py-3 font-mono text-slate-200">{ev.hostname}</td>
                    <td className="px-5 py-3 text-slate-300 capitalize">
                      {ev.category.replace(/_/g, ' ')}
                    </td>
                    <td className="px-5 py-3">
                      <RiskBadge level={ev.riskLevel} score={ev.riskScore} />
                    </td>
                    <td className="px-5 py-3 text-slate-300 max-w-md truncate">
                      {ev.reason}
                    </td>
                    <td className="px-5 py-3">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 uppercase text-[10px] font-semibold">
                        {ev.actionTaken.replace(/_/g, ' ')}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
