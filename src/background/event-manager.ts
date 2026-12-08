import type {
  CookieAuditFinding,
  FormAnalysisSummary,
  PageSecurityReport,
  PhishingAnalysisResult,
  ProtectionAction,
  RedirectAnalysisResult,
  RiskAssessment,
  SecurityEvent,
  SessionBehaviorSignal,
  SessionGuardSettings,
  UrlAnalysisResult,
} from '../shared/types';
import {
  appendSecurityEvent,
  getTabReport,
  recordMonitoredWebsite,
  savePageReport,
} from '../storage/event-storage';
import { dispatchSecurityNotification } from './notification-manager';

export async function updateTabBadge(
  tabId: number | undefined,
  assessment: RiskAssessment
): Promise<void> {
  if (tabId === undefined || typeof chrome === 'undefined' || !chrome.action) return;
  try {
    if (assessment.level === 'CRITICAL' || assessment.autoBlock) {
      await chrome.action.setBadgeText({ tabId, text: '!' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
    } else if (assessment.level === 'HIGH') {
      await chrome.action.setBadgeText({ tabId, text: String(assessment.score) });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#ef4444' });
    } else if (assessment.level === 'MEDIUM') {
      await chrome.action.setBadgeText({ tabId, text: String(assessment.score) });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#f59e0b' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab might have closed before badge update
  }
}

export async function recordDetectionEvent(params: {
  hostname: string;
  sanitizedUrl: string;
  assessment: RiskAssessment;
  actionTaken: ProtectionAction;
  settings: SessionGuardSettings;
  tabId?: number;
}): Promise<SecurityEvent | null> {
  const { hostname, sanitizedUrl, assessment, actionTaken, settings, tabId } = params;
  if (assessment.signals.length === 0 && actionTaken === 'allowed') {
    return null;
  }

  const primarySignal =
    [...assessment.signals].sort((a, b) => b.weight - a.weight)[0] ?? null;

  const event = await appendSecurityEvent({
    timestamp: Date.now(),
    hostname,
    sanitizedUrl,
    category: primarySignal?.category ?? 'malicious_link',
    riskScore: assessment.score,
    riskLevel: assessment.level,
    reason:
      primarySignal?.reason ??
      assessment.explanation[0] ??
      'Security threshold exceeded',
    signals: assessment.signals,
    recommendedAction: assessment.recommendedAction,
    actionTaken,
    tabId,
  });

  await dispatchSecurityNotification(event, settings);
  return event;
}

export async function upsertPageSecurityReport(params: {
  tabId?: number;
  hostname: string;
  sanitizedUrl: string;
  isHttps: boolean;
  assessment: RiskAssessment;
  urlAnalysis?: UrlAnalysisResult;
  phishingAnalysis?: PhishingAnalysisResult;
  redirectAnalysis?: RedirectAnalysisResult;
  cookieFindings?: CookieAuditFinding[];
  sessionSignals?: SessionBehaviorSignal[];
  formAnalysis?: FormAnalysisSummary;
}): Promise<PageSecurityReport> {
  const existing = await getTabReport(params.tabId, params.hostname);
  await recordMonitoredWebsite(params.hostname);

  const report: PageSecurityReport = {
    tabId: params.tabId ?? existing?.tabId,
    hostname: params.hostname,
    sanitizedUrl: params.sanitizedUrl,
    isHttps: params.isHttps,
    timestamp: Date.now(),
    assessment: params.assessment,
    urlAnalysis: params.urlAnalysis ?? existing?.urlAnalysis,
    phishingAnalysis: params.phishingAnalysis ?? existing?.phishingAnalysis,
    redirectAnalysis: params.redirectAnalysis ?? existing?.redirectAnalysis,
    cookieFindings: params.cookieFindings ?? existing?.cookieFindings ?? [],
    sessionSignals: params.sessionSignals ?? existing?.sessionSignals ?? [],
    formAnalysis: params.formAnalysis ?? existing?.formAnalysis,
  };

  await savePageReport(params.tabId, report);
  await updateTabBadge(params.tabId, params.assessment);
  return report;
}
