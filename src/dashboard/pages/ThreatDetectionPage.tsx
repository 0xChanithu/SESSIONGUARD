import React, { useState } from 'react';
import { Bug, Cookie, Link2, Repeat, ShieldAlert } from 'lucide-react';
import { RiskBadge } from '../components/RiskBadge';
import type { DashboardStateResponse } from '../../shared/messaging';
import type { ThreatCategory } from '../../shared/types';

export const ThreatDetectionPage: React.FC<{ data: DashboardStateResponse }> = ({
  data,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<'all' | ThreatCategory>('all');

  const buckets: Array<{
    key: ThreatCategory;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    count: number;
  }> = [
    {
      key: 'phishing',
      label: 'Phishing & Impersonation',
      icon: ShieldAlert,
      count: data.events.filter(
        (e) => e.category === 'phishing' || e.category === 'credential_harvesting'
      ).length,
    },
    {
      key: 'malicious_link',
      label: 'Malicious Links & Domains',
      icon: Link2,
      count: data.events.filter(
        (e) => e.category === 'malicious_link' || e.category === 'malicious_domain'
      ).length,
    },
    {
      key: 'suspicious_redirect',
      label: 'Suspicious Redirects',
      icon: Repeat,
      count: data.events.filter((e) => e.category === 'suspicious_redirect').length,
    },
    {
      key: 'cookie_security',
      label: 'Cookie Security Warnings',
      icon: Cookie,
      count: data.events.filter((e) => e.category === 'cookie_security').length,
    },
    {
      key: 'session_theft',
      label: 'Suspicious Script Behavior',
      icon: Bug,
      count: data.events.filter((e) => e.category === 'session_theft').length,
    },
  ];

  const filtered =
    selectedCategory === 'all'
      ? data.events
      : data.events.filter((e) => {
          if (selectedCategory === 'phishing') {
            return e.category === 'phishing' || e.category === 'credential_harvesting';
          }
          if (selectedCategory === 'malicious_link') {
            return e.category === 'malicious_link' || e.category === 'malicious_domain';
          }
          return e.category === selectedCategory;
        });

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {buckets.map((b) => {
          const Icon = b.icon;
          const active = selectedCategory === b.key;
          return (
            <button
              key={b.key}
              onClick={() => setSelectedCategory(active ? 'all' : b.key)}
              className={`text-left rounded-2xl border p-4 transition cursor-pointer ${
                active
                  ? 'bg-blue-950/40 border-blue-500/60'
                  : 'bg-[#0b1120] border-slate-800 hover:border-slate-700'
              }`}
            >
              <Icon className="w-4 h-4 text-blue-400 mb-2" />
              <div className="text-2xl font-bold text-white tabular-nums">{b.count}</div>
              <div className="text-xs text-slate-400 mt-0.5">{b.label}</div>
            </button>
          );
        })}
      </div>

      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">
            Detected Signals ({filtered.length})
          </h3>
          {selectedCategory !== 'all' && (
            <button
              onClick={() => setSelectedCategory('all')}
              className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
            >
              Show All Categories
            </button>
          )}
        </div>

        {filtered.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">
            No detections in this category.
          </div>
        ) : (
          <div className="space-y-3">
            {filtered.map((ev) => (
              <div
                key={ev.id}
                className="bg-[#070b14] border border-slate-800 rounded-xl p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-sm font-semibold text-white">
                      {ev.hostname}
                    </span>
                    <RiskBadge level={ev.riskLevel} score={ev.riskScore} />
                  </div>
                  <span className="text-[11px] text-slate-400">
                    {new Date(ev.timestamp).toLocaleString()}
                  </span>
                </div>
                <div className="text-xs text-slate-300">{ev.reason}</div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {ev.signals.map((sig, idx) => (
                    <span
                      key={idx}
                      className="text-[10px] px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300"
                    >
                      {sig.ruleId} (+{sig.weight})
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
