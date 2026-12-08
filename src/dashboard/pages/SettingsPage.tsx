import React, { useState } from 'react';
import {
  Database,
  Globe,
  Plus,
  Shield,
  Sliders,
  Trash2,
} from 'lucide-react';
import { RULE_DESCRIPTIONS } from '../../shared/constants';
import type { DashboardStateResponse } from '../../shared/messaging';
import type { SessionGuardSettings } from '../../shared/types';
import { isValidHostname, normalizeHostname } from '../../shared/validation';

interface SettingsPageProps {
  data: DashboardStateResponse;
  onUpdateSettings: (patch: Partial<SessionGuardSettings>) => Promise<void>;
  onClearAllEvents: () => Promise<void>;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  data,
  onUpdateSettings,
  onClearAllEvents,
}) => {
  const [allowInput, setAllowInput] = useState('');
  const [blockInput, setBlockInput] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);

  const { settings } = data;

  const handleAddAllowlist = async () => {
    const clean = normalizeHostname(allowInput);
    if (!isValidHostname(clean)) {
      setFeedback('Enter a valid hostname (e.g. example.com).');
      return;
    }
    await onUpdateSettings({
      allowlist: Array.from(new Set([...settings.allowlist, clean])),
      blocklist: settings.blocklist.filter((d) => d !== clean),
    });
    setAllowInput('');
    setFeedback(`Added ${clean} to allowlist.`);
  };

  const handleAddBlocklist = async () => {
    const clean = normalizeHostname(blockInput);
    if (!isValidHostname(clean)) {
      setFeedback('Enter a valid hostname (e.g. suspicious-site.example).');
      return;
    }
    await onUpdateSettings({
      blocklist: Array.from(new Set([...settings.blocklist, clean])),
      allowlist: settings.allowlist.filter((d) => d !== clean),
    });
    setBlockInput('');
    setFeedback(`Added ${clean} to blocklist & synced DNR blocking rules.`);
  };

  return (
    <div className="space-y-6">
      {feedback && (
        <div className="bg-blue-950/35 border border-blue-700/40 rounded-xl px-4 py-2.5 text-xs text-blue-200">
          {feedback}
        </div>
      )}

      {/* Global Protection */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Shield className="w-5 h-5 text-blue-400" />
          <div>
            <div className="text-sm font-semibold text-white">Global Protection</div>
            <div className="text-xs text-slate-400">
              Master switch for link protection, phishing heuristics, redirect analysis, and DNR blocking.
            </div>
          </div>
        </div>
        <button
          onClick={() =>
            void onUpdateSettings({ globalProtection: !settings.globalProtection, pauseUntil: null })
          }
          className={`px-4 py-2 rounded-xl text-xs font-semibold border transition cursor-pointer ${
            settings.globalProtection
              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
              : 'bg-red-500/15 border-red-500/40 text-red-300'
          }`}
        >
          {settings.globalProtection ? 'Protection Enabled' : 'Protection Disabled'}
        </button>
      </div>

      {/* Allowlist & Blocklist */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Trusted Allowlist</h3>
          <div className="flex gap-2">
            <input
              type="text"
              value={allowInput}
              onChange={(e) => setAllowInput(e.target.value)}
              placeholder="e.g. intranet.company.example"
              className="flex-1 bg-[#070b14] border border-slate-800 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
            />
            <button
              onClick={() => void handleAddAllowlist()}
              className="inline-flex items-center gap-1 px-3 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> Add
            </button>
          </div>
          <div className="space-y-1.5 max-h-44 overflow-y-auto">
            {settings.allowlist.length === 0 ? (
              <div className="text-xs text-slate-500">No custom allowlisted domains.</div>
            ) : (
              settings.allowlist.map((d) => (
                <div
                  key={d}
                  className="flex items-center justify-between bg-[#070b14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono"
                >
                  <span>{d}</span>
                  <button
                    onClick={() =>
                      void onUpdateSettings({
                        allowlist: settings.allowlist.filter((item) => item !== d),
                      })
                    }
                    className="text-slate-400 hover:text-red-400 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">User Blocklist (DNR Rules)</h3>
          <div className="flex gap-2">
            <input
              type="text"
              value={blockInput}
              onChange={(e) => setBlockInput(e.target.value)}
              placeholder="e.g. bad-actor.example"
              className="flex-1 bg-[#070b14] border border-slate-800 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
            />
            <button
              onClick={() => void handleAddBlocklist()}
              className="inline-flex items-center gap-1 px-3 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-xs font-semibold text-white cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> Block
            </button>
          </div>
          <div className="space-y-1.5 max-h-44 overflow-y-auto">
            {settings.blocklist.length === 0 ? (
              <div className="text-xs text-slate-500">No user-blocklisted domains.</div>
            ) : (
              settings.blocklist.map((d) => (
                <div
                  key={d}
                  className="flex items-center justify-between bg-[#070b14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono"
                >
                  <span>{d}</span>
                  <button
                    onClick={() =>
                      void onUpdateSettings({
                        blocklist: settings.blocklist.filter((item) => item !== d),
                      })
                    }
                    className="text-slate-400 hover:text-red-400 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Optional External Threat Intelligence */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-blue-400" />
          <h3 className="text-sm font-semibold text-white">
            External Threat Intelligence (Optional, Disabled by Default)
          </h3>
        </div>
        <p className="text-xs text-slate-400">
          When enabled with your own Google Safe Browsing API key, SessionGuard only queries sanitized origins (scheme + hostname) and caches results locally. Full browsing history and query parameters are never uploaded.
        </p>

        <div className="flex flex-wrap items-center gap-4">
          <label className="inline-flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.threatIntel.externalProviderEnabled}
              onChange={(e) =>
                void onUpdateSettings({
                  threatIntel: {
                    ...settings.threatIntel,
                    externalProviderEnabled: e.target.checked,
                    providerType: e.target.checked ? 'google_safe_browsing' : 'none',
                  },
                })
              }
              className="rounded border-slate-700 bg-slate-900"
            />
            Enable Google Safe Browsing Lookup v4
          </label>

          {settings.threatIntel.externalProviderEnabled && (
            <input
              type="password"
              value={settings.threatIntel.apiKey}
              onChange={(e) =>
                void onUpdateSettings({
                  threatIntel: { ...settings.threatIntel, apiKey: e.target.value },
                })
              }
              placeholder="Enter your Google Safe Browsing API key"
              className="flex-1 min-w-[260px] bg-[#070b14] border border-slate-800 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
            />
          )}
        </div>
      </div>

      {/* Risk Rules */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Sliders className="w-4 h-4 text-blue-400" />
          <h3 className="text-sm font-semibold text-white">
            Configurable Detection Rules & Heuristic Weights
          </h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {Object.entries(settings.ruleWeights).map(([ruleId, weight]) => {
            const enabled = settings.enabledRules[ruleId] !== false;
            return (
              <div
                key={ruleId}
                className="bg-[#070b14] border border-slate-800 rounded-xl p-3 flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="font-mono text-[11px] font-semibold text-white truncate">
                    {ruleId}
                  </div>
                  <div className="text-[11px] text-slate-400 truncate">
                    {RULE_DESCRIPTIONS[ruleId] ?? ''}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-xs font-mono text-blue-300">+{weight}</span>
                  <button
                    onClick={() =>
                      void onUpdateSettings({
                        enabledRules: { ...settings.enabledRules, [ruleId]: !enabled },
                      })
                    }
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer ${
                      enabled
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {enabled ? 'On' : 'Off'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Privacy & Data Retention */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Database className="w-4 h-4 text-blue-400" />
          <h3 className="text-sm font-semibold text-white">
            Privacy & Local Data Retention
          </h3>
        </div>
        <p className="text-xs text-slate-400">
          SessionGuard processes security telemetry locally in your browser. It never stores cookie values, session tokens, or passwords, and strips sensitive query parameters before logging URLs.
        </p>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 text-xs">
            <span className="text-slate-300">Event Retention:</span>
            <select
              value={settings.privacy.eventRetentionDays}
              onChange={(e) =>
                void onUpdateSettings({
                  privacy: {
                    ...settings.privacy,
                    eventRetentionDays: Number(e.target.value),
                  },
                })
              }
              className="bg-[#070b14] border border-slate-800 rounded-lg px-2.5 py-1.5 text-white"
            >
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
            </select>
          </div>

          <button
            onClick={() => void onClearAllEvents()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-xs font-semibold text-red-300 transition cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear All Stored Events
          </button>
        </div>
      </div>
    </div>
  );
};
