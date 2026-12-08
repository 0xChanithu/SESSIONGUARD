import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  Flag,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { RiskBadge } from '../dashboard/components/RiskBadge';
import { ShieldLogo } from '../dashboard/components/ShieldLogo';
import {
  sendExtensionMessage,
  type WarningDetailsResponse,
} from '../shared/messaging';
import type { WarningPendingEntry } from '../shared/types';

export const WarningApp: React.FC = () => {
  const params = new URLSearchParams(window.location.search);
  const warningId = params.get('id');
  const dnrReason = params.get('reason');
  const dnrDomain = params.get('domain');
  const dnrCategory = params.get('category');

  const [entry, setEntry] = useState<WarningPendingEntry | null>(null);
  const [loading, setLoading] = useState(Boolean(warningId));
  const [showDestination, setShowDestination] = useState(false);
  const [confirmProceed, setConfirmProceed] = useState(false);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  useEffect(() => {
    if (!warningId) {
      setLoading(false);
      return;
    }
    void sendExtensionMessage<WarningDetailsResponse>({
      type: 'GET_WARNING_DETAILS',
      payload: { warningId },
    })
      .then((res) => {
        if (res.found && res.entry) {
          setEntry(res.entry);
        }
      })
      .finally(() => setLoading(false));
  }, [warningId]);

  const hostname = entry?.hostname ?? dnrDomain ?? 'Unknown Destination';
  const isBlocked = entry?.assessment.autoBlock || Boolean(dnrReason);
  const score = entry?.assessment.score ?? (dnrReason ? 85 : 50);
  const level = entry?.assessment.level ?? (dnrReason ? 'CRITICAL' : 'HIGH');

  const handleBackToSafety = () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = chrome.runtime.getURL('dashboard.html');
    }
  };

  const handleProceedOnce = async () => {
    if (!confirmProceed) {
      setConfirmProceed(true);
      return;
    }
    if (entry && warningId) {
      const res = await sendExtensionMessage<{ ok: boolean; targetUrl?: string }>({
        type: 'RESOLVE_WARNING_ACTION',
        payload: { warningId, action: 'proceed_once' },
      });
      if (res.ok && res.targetUrl) {
        window.location.assign(res.targetUrl);
      } else {
        setStatusNote('Unable to override expired warning session.');
      }
      return;
    }
    if (dnrDomain) {
      // For static DNR blocks, navigate via temporary override is restricted unless user trusts domain in settings
      setStatusNote(
        'Static threat-intel rule blocked this domain. To override, add the domain to your Allowlist in Settings.'
      );
    }
  };

  const handleReportFalsePositive = async () => {
    if (entry && warningId) {
      await sendExtensionMessage({
        type: 'RESOLVE_WARNING_ACTION',
        payload: {
          warningId,
          action: 'report_false_positive',
          reason: 'User reported false positive from warning page',
        },
      });
      setStatusNote('False positive report saved locally. Thank you for tuning SessionGuard.');
      return;
    }
    setStatusNote('False positive feedback noted.');
  };

  const handleTrustDomain = async () => {
    if (entry && warningId) {
      const res = await sendExtensionMessage<{ ok: boolean; targetUrl?: string }>({
        type: 'RESOLVE_WARNING_ACTION',
        payload: { warningId, action: 'trust_domain' },
      });
      if (res.ok && res.targetUrl) {
        window.location.assign(res.targetUrl);
      }
      return;
    }
    setStatusNote('You can add trusted domains in SessionGuard Settings -> Allowlist.');
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-[#060a13] flex items-center justify-center text-slate-400 text-sm">
        Inspecting security assessment...
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#060a13] text-slate-200 flex items-center justify-center p-6">
      <div className="max-w-2xl w-full bg-[#0b1120] border border-red-500/35 rounded-2xl shadow-2xl overflow-hidden">
        <div className="bg-gradient-to-r from-red-950/70 via-[#0f172a] to-[#0b1120] px-7 py-5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3.5">
            <ShieldLogo size={38} status="danger" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold tracking-widest uppercase text-blue-400">
                  SESSIONGUARD
                </span>
                <RiskBadge level={level} score={score} />
              </div>
              <h1 className="text-xl font-bold text-white mt-0.5">
                {isBlocked
                  ? 'Navigation Blocked to Protect Your Session'
                  : 'Suspicious Destination Warning'}
              </h1>
            </div>
          </div>
          <ShieldAlert className="w-8 h-8 text-red-400 shrink-0" />
        </div>

        <div className="p-7 space-y-5">
          <div className="bg-[#070b14] border border-slate-800 rounded-xl p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400 mb-1">
              Target Hostname
            </div>
            <div className="font-mono text-base font-semibold text-red-300 break-all">
              {hostname}
            </div>
            {dnrCategory && (
              <div className="text-xs text-slate-400 mt-1">
                Rule category: <span className="text-slate-200">{dnrCategory.replace(/_/g, ' ')}</span>
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              Why SessionGuard Flagged This Destination
            </div>
            <ul className="space-y-2">
              {entry ? (
                entry.assessment.explanation.map((line, i) => (
                  <li
                    key={i}
                    className="text-xs bg-slate-900/70 border border-slate-800 rounded-lg px-3.5 py-2.5 text-slate-300"
                  >
                    {line}
                  </li>
                ))
              ) : (
                <li className="text-xs bg-slate-900/70 border border-slate-800 rounded-lg px-3.5 py-2.5 text-slate-300">
                  Blocked by Declarative Net Request threat-intelligence rule ({dnrReason ?? 'confirmed malicious rule'}).
                </li>
              )}
            </ul>
          </div>

          {entry?.redirectChain && entry.redirectChain.length > 1 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Observed Redirect Path ({entry.redirectChain.length} hops)
              </div>
              <div className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-1.5">
                {entry.redirectChain.map((hop, idx) => (
                  <div key={idx} className="text-xs font-mono text-slate-300 flex items-center gap-2">
                    <span className="text-blue-400">#{idx + 1}</span>
                    <span className="truncate">{hop.sanitizedUrl}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {showDestination && (
            <div className="bg-[#070b14] border border-slate-800 rounded-xl p-4 space-y-1.5">
              <div className="text-xs font-semibold text-slate-400 uppercase">
                Sanitized Destination Details
              </div>
              <div className="text-xs font-mono text-slate-300 break-all">
                {entry?.sanitizedTargetUrl ?? `https://${hostname}/`}
              </div>
              {entry?.sourceUrl && (
                <div className="text-xs text-slate-500">
                  Originating page: <span className="font-mono">{entry.sourceUrl}</span>
                </div>
              )}
            </div>
          )}

          <div className="bg-blue-950/25 border border-blue-800/40 rounded-xl px-4 py-3 text-xs text-blue-200">
            <strong>Recommended Action:</strong>{' '}
            {entry?.assessment.recommendedAction ??
              'Return to safety. Do not enter passwords or authentication tokens.'}
          </div>

          {statusNote && (
            <div className="bg-emerald-950/30 border border-emerald-700/40 rounded-xl px-4 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{statusNote}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <button
              onClick={handleBackToSafety}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-semibold text-sm transition cursor-pointer"
            >
              <ArrowLeft className="w-4 h-4" />
              Back to Safety
            </button>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => setShowDestination((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition cursor-pointer"
              >
                <Eye className="w-3.5 h-3.5" />
                {showDestination ? 'Hide Destination' : 'View Destination'}
              </button>

              <button
                onClick={() => void handleReportFalsePositive()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition cursor-pointer"
              >
                <Flag className="w-3.5 h-3.5" />
                Report False Positive
              </button>

              <button
                onClick={() => void handleTrustDomain()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-emerald-300 text-xs font-medium transition cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Trust Domain
              </button>

              {!isBlocked && (
                <button
                  onClick={() => void handleProceedOnce()}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold transition cursor-pointer ${
                    confirmProceed
                      ? 'bg-red-600 hover:bg-red-500 text-white'
                      : 'bg-slate-900 border border-red-500/40 text-red-300 hover:bg-red-950/40'
                  }`}
                >
                  {confirmProceed ? 'Confirm: Proceed Once (10 min)' : 'Proceed Once'}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
