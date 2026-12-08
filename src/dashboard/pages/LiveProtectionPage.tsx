import React, { useState } from 'react';
import { CheckCircle2, Lock, Shield, XCircle } from 'lucide-react';
import type { DashboardStateResponse } from '../../shared/messaging';
import type { SessionGuardSettings } from '../../shared/types';
import { isProtectionCurrentlyActive } from '../../storage/settings-storage';

interface LiveProtectionPageProps {
  data: DashboardStateResponse;
  onUpdateSettings: (patch: Partial<SessionGuardSettings>) => Promise<void>;
  onRefresh: () => Promise<void>;
}

export const LiveProtectionPage: React.FC<LiveProtectionPageProps> = ({
  data,
  onUpdateSettings,
  onRefresh,
}) => {
  const [permMsg, setPermMsg] = useState<string | null>(null);
  const active = isProtectionCurrentlyActive(data.settings);
  const enabledModuleCount = Object.values(data.settings.modules).filter(Boolean).length;

  const protectionLevel = !active
    ? 'PAUSED'
    : enabledModuleCount >= 6
    ? 'FULL SOC MONITORING'
    : enabledModuleCount >= 3
    ? 'STANDARD'
    : 'MINIMAL';

  const moduleList: Array<{
    key: keyof SessionGuardSettings['modules'];
    label: string;
    desc: string;
  }> = [
    {
      key: 'linkProtection',
      label: 'Real-Time Link Protection',
      desc: 'Checks clicked links and navigations for typosquatting, punycode, shorteners, and threat-intel matches.',
    },
    {
      key: 'phishingDetection',
      label: 'Phishing Detection Engine',
      desc: 'Detects external credential forms, unencrypted password collection, and brand impersonation.',
    },
    {
      key: 'redirectAnalysis',
      label: 'Redirect Chain Analyzer',
      desc: 'Monitors observable HTTP redirect hops, shortener chains, and open-redirect query patterns.',
    },
    {
      key: 'cookieAuditing',
      label: 'Cookie Security Auditor',
      desc: 'Audits observable Set-Cookie HttpOnly, Secure, SameSite, and scope attributes with immediate value redaction.',
    },
    {
      key: 'sessionTheftMonitoring',
      label: 'Session-Theft Behavior Monitor',
      desc: 'Detects suspicious document.cookie access correlated with unexpected third-party network transmissions.',
    },
    {
      key: 'mainWorldHook',
      label: 'Optional Main-World Instrumentation',
      desc: 'Best-effort MAIN-world wrapper for fetch/XHR/sendBeacon/document.cookie correlation (does not access HttpOnly cookies).',
    },
    {
      key: 'notifications',
      label: 'Real-Time Desktop Alerts',
      desc: 'Emits Chrome notifications for high-risk warnings and blocked threats.',
    },
  ];

  const requestOptionalCookiesPermission = async () => {
    if (!chrome.permissions?.request) return;
    const granted = await chrome.permissions.request({ permissions: ['cookies'] });
    if (granted) {
      await onUpdateSettings({
        privacy: { ...data.settings.privacy, deepCookieAuditEnabled: true },
      });
      setPermMsg('Optional cookies permission granted for metadata-only deep audits.');
    } else {
      setPermMsg('Optional cookies permission declined. Header-based auditing remains active.');
    }
    await onRefresh();
  };

  const requestHostPermissions = async () => {
    if (!chrome.permissions?.request) return;
    const granted = await chrome.permissions.request({
      origins: ['http://*/*', 'https://*/*'],
    });
    setPermMsg(
      granted
        ? 'HTTP/HTTPS host permissions verified.'
        : 'Host permissions remain restricted. SessionGuard will run in degraded mode.'
    );
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      {/* Status Header */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5">
          <div className="text-xs text-slate-400">Monitoring Status</div>
          <div className="text-xl font-bold text-white mt-1">
            {active ? 'Active & Listening' : 'Paused'}
          </div>
          <div className="text-xs text-slate-400 mt-1">
            {enabledModuleCount} of {moduleList.length} protection modules enabled
          </div>
        </div>

        <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5">
          <div className="text-xs text-slate-400">Browser Protection Level</div>
          <div className="text-xl font-bold text-blue-400 mt-1">{protectionLevel}</div>
          <div className="text-xs text-slate-400 mt-1">
            Warn threshold: {data.settings.thresholds.warn} · Critical: {data.settings.thresholds.critical}
          </div>
        </div>

        <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5">
          <div className="text-xs text-slate-400">Declarative Net Request</div>
          <div className="text-xl font-bold text-emerald-400 mt-1">
            {data.permissions.declarativeNetRequestReady ? 'MV3 Engine Ready' : 'Unavailable'}
          </div>
          <div className="text-xs text-slate-400 mt-1">
            {data.settings.blocklist.length} user blocklist rule(s) · {data.settings.allowlist.length} allowlist
          </div>
        </div>
      </div>

      {/* Protection Modules */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-blue-400" />
          <h3 className="text-sm font-semibold text-white">Enabled Protection Modules</h3>
        </div>

        <div className="divide-y divide-slate-800/80">
          {moduleList.map((mod) => {
            const enabled = data.settings.modules[mod.key];
            return (
              <div key={mod.key} className="py-3.5 flex items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-white">{mod.label}</div>
                  <div className="text-xs text-slate-400 mt-0.5">{mod.desc}</div>
                </div>
                <button
                  onClick={() =>
                    void onUpdateSettings({
                      modules: { ...data.settings.modules, [mod.key]: !enabled },
                    })
                  }
                  className={`px-3.5 py-1.5 rounded-xl text-xs font-semibold border transition cursor-pointer shrink-0 ${
                    enabled
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                      : 'bg-slate-900 border-slate-700 text-slate-400'
                  }`}
                >
                  {enabled ? 'Enabled' : 'Disabled'}
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* Permission Status */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Lock className="w-4 h-4 text-blue-400" />
          <h3 className="text-sm font-semibold text-white">Browser Permission Status</h3>
        </div>

        {permMsg && (
          <div className="text-xs bg-blue-950/40 border border-blue-700/40 text-blue-200 rounded-xl px-4 py-2.5">
            {permMsg}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="bg-[#070b14] border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
            <div>
              <div className="font-semibold text-white flex items-center gap-1.5">
                {data.permissions.hostPermissionsGranted ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <XCircle className="w-4 h-4 text-red-400" />
                )}
                HTTP/HTTPS Host Access
              </div>
              <div className="text-slate-400 mt-1">
                Required for link interception, form inspection, and response header observation.
              </div>
            </div>
            {!data.permissions.hostPermissionsGranted && (
              <button
                onClick={() => void requestHostPermissions()}
                className="px-3 py-1.5 rounded-lg bg-blue-600 text-white font-semibold shrink-0 cursor-pointer"
              >
                Grant
              </button>
            )}
          </div>

          <div className="bg-[#070b14] border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
            <div>
              <div className="font-semibold text-white flex items-center gap-1.5">
                {data.permissions.cookiesPermissionGranted ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <XCircle className="w-4 h-4 text-slate-400" />
                )}
                Optional Cookies Metadata Permission
              </div>
              <div className="text-slate-400 mt-1">
                Optional & disabled by default. Only reads HttpOnly/Secure/SameSite flags on request — never cookie values.
              </div>
            </div>
            {!data.permissions.cookiesPermissionGranted && (
              <button
                onClick={() => void requestOptionalCookiesPermission()}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold shrink-0 cursor-pointer"
              >
                Enable Optional
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
