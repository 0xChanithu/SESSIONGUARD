import React, { useMemo, useState } from 'react';
import {
  Cookie,
  FileSearch,
  FormInput,
  Globe,
  Lock,
  Repeat,
  Unlock,
} from 'lucide-react';
import { RiskBadge } from '../components/RiskBadge';
import {
  type DashboardStateResponse,
  sendExtensionMessage,
} from '../../shared/messaging';
import type { PageSecurityReport } from '../../shared/types';

export const WebsiteReportPage: React.FC<{
  data: DashboardStateResponse;
  onRefresh: () => Promise<void>;
}> = ({ data, onRefresh }) => {
  const reports = useMemo(() => {
    const map = new Map<string, PageSecurityReport>();
    for (const r of Object.values(data.reports)) {
      if (!r.hostname) continue;
      const existing = map.get(r.hostname);
      if (!existing || r.timestamp > existing.timestamp) {
        map.set(r.hostname, r);
      }
    }
    return Array.from(map.values()).sort((a, b) => b.timestamp - a.timestamp);
  }, [data.reports]);

  const [selectedHost, setSelectedHost] = useState<string>(reports[0]?.hostname ?? '');
  const [auditStatus, setAuditStatus] = useState<string | null>(null);

  const activeReport =
    reports.find((r) => r.hostname === selectedHost) ?? reports[0] ?? null;

  const runDeepCookieAudit = async () => {
    if (!activeReport) return;
    if (!data.permissions.cookiesPermissionGranted && chrome.permissions?.request) {
      const granted = await chrome.permissions.request({ permissions: ['cookies'] });
      if (!granted) {
        setAuditStatus('Optional cookies permission declined. Showing Set-Cookie header audit only.');
        return;
      }
    }

    const res = await sendExtensionMessage<{ ok: boolean; error?: string }>({
      type: 'RUN_DEEP_COOKIE_AUDIT',
      payload: {
        url: activeReport.sanitizedUrl,
        tabId: activeReport.tabId,
      },
    });
    if (res.ok) {
      setAuditStatus('Cookie metadata audit completed (all cookie values redacted).');
      await onRefresh();
    } else {
      setAuditStatus(res.error ?? 'Unable to run deep cookie audit.');
    }
  };

  if (reports.length === 0) {
    return (
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-10 text-center space-y-2">
        <FileSearch className="w-8 h-8 text-blue-400 mx-auto" />
        <h3 className="text-sm font-semibold text-white">No Website Reports Recorded Yet</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Navigate to any HTTP or HTTPS website in Chrome and SessionGuard will generate a real-time security report covering HTTPS, cookies, redirects, login forms, and script behavior.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Selector Bar */}
      <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Globe className="w-4 h-4 text-blue-400" />
          <span className="text-xs font-medium text-slate-300">Inspected Website:</span>
          <select
            value={activeReport?.hostname ?? ''}
            onChange={(e) => setSelectedHost(e.target.value)}
            className="bg-[#070b14] border border-slate-700 rounded-xl px-3 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-blue-500"
          >
            {reports.map((r) => (
              <option key={r.hostname} value={r.hostname}>
                {r.hostname} ({r.assessment.level} · {r.assessment.score}/100)
              </option>
            ))}
          </select>
        </div>

        <button
          onClick={() => void runDeepCookieAudit()}
          className="px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition cursor-pointer"
        >
          Run Cookie Metadata Audit
        </button>
      </div>

      {auditStatus && (
        <div className="text-xs bg-blue-950/35 border border-blue-700/40 text-blue-200 rounded-xl px-4 py-2.5">
          {auditStatus}
        </div>
      )}

      {activeReport && (
        <>
          {/* Domain Overview & Overall Risk Assessment */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-1.5">
              <div className="text-xs text-slate-400">Domain Information</div>
              <div className="font-mono text-base font-bold text-white break-all">
                {activeReport.hostname}
              </div>
              <div className="text-[11px] font-mono text-slate-400 break-all">
                {activeReport.sanitizedUrl}
              </div>
            </div>

            <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-1.5">
              <div className="text-xs text-slate-400">Transport Security</div>
              <div className="flex items-center gap-2 text-base font-bold text-white">
                {activeReport.isHttps ? (
                  <>
                    <Lock className="w-4 h-4 text-emerald-400" />
                    HTTPS Encrypted
                  </>
                ) : (
                  <>
                    <Unlock className="w-4 h-4 text-red-400" />
                    Unencrypted HTTP
                  </>
                )}
              </div>
              <div className="text-xs text-slate-400">
                Last evaluated: {new Date(activeReport.timestamp).toLocaleTimeString()}
              </div>
            </div>

            <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-2">
              <div className="text-xs text-slate-400">Overall Risk Assessment</div>
              <div>
                <RiskBadge
                  level={activeReport.assessment.level}
                  score={activeReport.assessment.score}
                />
              </div>
              <div className="text-xs text-slate-300">
                {activeReport.assessment.recommendedAction}
              </div>
            </div>
          </div>

          {/* Suspicious Indicators */}
          <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Suspicious Indicators & Score Breakdown
            </h3>
            {activeReport.assessment.explanation.length === 0 ? (
              <div className="text-xs text-emerald-300">
                No suspicious indicators detected for this website.
              </div>
            ) : (
              <ul className="space-y-2">
                {activeReport.assessment.explanation.map((line, i) => (
                  <li
                    key={i}
                    className="text-xs bg-[#070b14] border border-slate-800 rounded-xl px-3.5 py-2.5 text-slate-200"
                  >
                    {line}
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Login Form & Redirect Info */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <FormInput className="w-4 h-4 text-blue-400" />
                <h3 className="text-sm font-semibold text-white">Login Form Analysis</h3>
              </div>
              {activeReport.formAnalysis ? (
                <div className="grid grid-cols-2 gap-2.5 text-xs">
                  <div className="bg-[#070b14] border border-slate-800 rounded-xl p-3">
                    <div className="text-slate-400">Forms Detected</div>
                    <div className="text-lg font-bold text-white mt-0.5">
                      {activeReport.formAnalysis.totalForms}
                    </div>
                  </div>
                  <div className="bg-[#070b14] border border-slate-800 rounded-xl p-3">
                    <div className="text-slate-400">Password Fields</div>
                    <div className="text-lg font-bold text-white mt-0.5">
                      {activeReport.formAnalysis.passwordFieldCount}
                    </div>
                  </div>
                  <div className="bg-[#070b14] border border-slate-800 rounded-xl p-3">
                    <div className="text-slate-400">External Form Targets</div>
                    <div className="font-mono text-slate-200 mt-0.5">
                      {activeReport.formAnalysis.externalActionTargets.length > 0
                        ? activeReport.formAnalysis.externalActionTargets.join(', ')
                        : 'None'}
                    </div>
                  </div>
                  <div className="bg-[#070b14] border border-slate-800 rounded-xl p-3">
                    <div className="text-slate-400">Misleading Links</div>
                    <div className="text-lg font-bold text-white mt-0.5">
                      {activeReport.formAnalysis.hiddenOrMisleadingLinks}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-400">
                  No DOM form analysis recorded yet for this page.
                </div>
              )}
            </div>

            <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Repeat className="w-4 h-4 text-blue-400" />
                <h3 className="text-sm font-semibold text-white">Redirect Information</h3>
              </div>
              {activeReport.redirectAnalysis &&
              activeReport.redirectAnalysis.hops.length > 0 ? (
                <div className="space-y-2 text-xs">
                  <div className="text-slate-400">
                    Observed {activeReport.redirectAnalysis.hopCount} hop(s) ·{' '}
                    {activeReport.redirectAnalysis.crossDomainCount} cross-domain transition(s)
                  </div>
                  <div className="space-y-1.5">
                    {activeReport.redirectAnalysis.hops.map((hop, idx) => (
                      <div
                        key={idx}
                        className="bg-[#070b14] border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-300 truncate"
                      >
                        #{idx + 1} {hop.sanitizedUrl}
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-400">
                  Direct navigation (no multi-hop redirect chain observed).
                </div>
              )}
            </div>
          </div>

          {/* Cookie Security Configuration */}
          <div className="bg-[#0b1120] border border-slate-800 rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Cookie className="w-4 h-4 text-blue-400" />
                <h3 className="text-sm font-semibold text-white">
                  Cookie Security Configuration (Metadata Only — Values Redacted)
                </h3>
              </div>
              <span className="text-[11px] text-slate-400">
                {activeReport.cookieFindings.length} cookie(s) audited
              </span>
            </div>

            {activeReport.cookieFindings.length === 0 ? (
              <div className="text-xs text-slate-400">
                No Set-Cookie headers observed on the main document response. Click &ldquo;Run Cookie Metadata Audit&rdquo; above to inspect existing cookies via optional permission.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#070b14] text-slate-400 text-[10px] uppercase">
                    <tr>
                      <th className="px-4 py-2.5">Cookie Name</th>
                      <th className="px-4 py-2.5">Domain / Path</th>
                      <th className="px-4 py-2.5">HttpOnly</th>
                      <th className="px-4 py-2.5">Secure</th>
                      <th className="px-4 py-2.5">SameSite</th>
                      <th className="px-4 py-2.5">Warnings</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {activeReport.cookieFindings.map((c, idx) => (
                      <tr key={idx}>
                        <td className="px-4 py-2.5 font-mono text-white">
                          {c.name}
                          {c.hasAuthLikeName && (
                            <span className="ml-1.5 text-[10px] px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-300">
                              auth-like
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">
                          {c.domain}
                          {c.path}
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={
                              c.httpOnly ? 'text-emerald-400' : 'text-amber-400 font-semibold'
                            }
                          >
                            {c.httpOnly ? 'Yes' : 'No'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={
                              c.secure ? 'text-emerald-400' : 'text-amber-400 font-semibold'
                            }
                          >
                            {c.secure ? 'Yes' : 'No'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-300">{c.sameSite}</td>
                        <td className="px-4 py-2.5 text-slate-300">
                          {c.warnings.length > 0 ? c.warnings.join('; ') : 'OK'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
