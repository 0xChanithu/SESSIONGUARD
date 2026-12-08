import { auditChromeCookieMetadata } from '../detection/cookie-auditor';
import { evaluatePhishingSignals } from '../detection/phishing-detector';
import { calculateRiskAssessment } from '../detection/risk-engine';
import { evaluateSessionBehavior } from '../detection/session-detector';
import { analyzeUrl } from '../detection/url-analyzer';
import {
  addTemporaryDnrOverride,
  syncDnrProtectionRules,
} from '../protection/blocker';
import { createWarningForNavigation } from '../protection/warning-manager';
import {
  type LinkCheckResponse,
  validateRuntimeMessage,
} from '../shared/messaging';
import type { PermissionStatus } from '../shared/types';
import {
  isRestrictedUrl,
  normalizeHostname,
  parseHttpUrl,
} from '../shared/validation';
import {
  clearAllStoredSecurityData,
  getEvents,
  getPageReports,
  getPendingWarning,
  getTabReport,
  grantOneTimeOverride,
} from '../storage/event-storage';
import {
  addAllowlistDomain,
  getSettings,
  isProtectionCurrentlyActive,
  reportFalsePositive,
  updateSettings,
} from '../storage/settings-storage';
import {
  recordDetectionEvent,
  upsertPageSecurityReport,
} from './event-manager';
import {
  appendTabSessionSignals,
  getTabCachedCookies,
  getTabCachedSessionSignals,
  mergeTabSignals,
  redirectTracker,
  registerNavigationListeners,
} from './navigation-monitor';
import { getDashboardMetrics } from '../storage/event-storage';

async function checkPermissions(): Promise<PermissionStatus> {
  if (typeof chrome === 'undefined' || !chrome.permissions) {
    return {
      hostPermissionsGranted: false,
      cookiesPermissionGranted: false,
      notificationsGranted: false,
      declarativeNetRequestReady: false,
    };
  }

  const [hostPerm, cookiesPerm, notifPerm] = await Promise.all([
    chrome.permissions.contains({ origins: ['http://*/*', 'https://*/*'] }).catch(() => false),
    chrome.permissions.contains({ permissions: ['cookies'] }).catch(() => false),
    chrome.permissions.contains({ permissions: ['notifications'] }).catch(() => false),
  ]);

  return {
    hostPermissionsGranted: hostPerm,
    cookiesPermissionGranted: cookiesPerm,
    notificationsGranted: notifPerm,
    declarativeNetRequestReady: Boolean(chrome.declarativeNetRequest),
  };
}

async function syncMainWorldHookRegistration(): Promise<void> {
  if (typeof chrome === 'undefined' || !chrome.scripting?.registerContentScripts) {
    return;
  }
  const settings = await getSettings();
  const perms = await checkPermissions();
  const scriptId = 'sessionguard-main-world-monitor';

  try {
    const existing = await chrome.scripting.getRegisteredContentScripts({
      ids: [scriptId],
    });
    const shouldRegister =
      isProtectionCurrentlyActive(settings) &&
      settings.modules.sessionTheftMonitoring &&
      settings.modules.mainWorldHook &&
      perms.hostPermissionsGranted;

    if (shouldRegister && existing.length === 0) {
      await chrome.scripting.registerContentScripts([
        {
          id: scriptId,
          matches: ['http://*/*', 'https://*/*'],
          js: ['page-world-hook.js'],
          runAt: 'document_start',
          world: 'MAIN',
          allFrames: false,
        },
      ]);
    } else if (!shouldRegister && existing.length > 0) {
      await chrome.scripting.unregisterContentScripts({ ids: [scriptId] });
    }
  } catch {
    // Graceful degradation if scripting registration fails or permission is restricted
  }
}

async function initializeServiceWorker(): Promise<void> {
  const settings = await getSettings();
  await syncDnrProtectionRules(settings);
  await syncMainWorldHookRegistration();
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  chrome.runtime.onInstalled.addListener(() => {
    void initializeServiceWorker();
  });

  chrome.runtime.onStartup.addListener(() => {
    void initializeServiceWorker();
  });

  registerNavigationListeners();

  // Ensure DNR rules and hooks stay synchronized on SW wakeups
  void initializeServiceWorker();

  chrome.runtime.onMessage.addListener((rawMessage, sender, sendResponse) => {
    const validation = validateRuntimeMessage(rawMessage, sender);
    if (!validation.valid || !validation.msg) {
      sendResponse({ error: validation.reason ?? 'Rejected invalid message' });
      return false;
    }

    const msg = validation.msg;

    void (async () => {
      try {
        switch (msg.type) {
          case 'CHECK_LINK_BEFORE_NAVIGATE': {
            const settings = await getSettings();
            if (
              !isProtectionCurrentlyActive(settings) ||
              !settings.modules.linkProtection
            ) {
              sendResponse({ action: 'allow' } satisfies LinkCheckResponse);
              return;
            }

            const { href, sourceUrl } = msg.payload;
            if (isRestrictedUrl(href)) {
              sendResponse({ action: 'allow' } satisfies LinkCheckResponse);
              return;
            }

            const urlAnalysis = await analyzeUrl(href, settings);
            const assessment = calculateRiskAssessment(urlAnalysis.signals, settings);

            if (assessment.autoBlock || assessment.shouldWarn) {
              const { warningId, warningUrl } = await createWarningForNavigation({
                targetUrl: href,
                sourceUrl,
                hostname: urlAnalysis.hostname,
                assessment,
                redactQueryParams: settings.privacy.redactQueryParams,
              });

              await recordDetectionEvent({
                hostname: urlAnalysis.hostname,
                sanitizedUrl: href,
                assessment,
                actionTaken: assessment.autoBlock ? 'blocked' : 'warned',
                settings,
                tabId: sender.tab?.id,
              });

              sendResponse({
                action: assessment.autoBlock ? 'block' : 'warn',
                warningId,
                warningUrl,
                reason: assessment.explanation[0],
                score: assessment.score,
              } satisfies LinkCheckResponse);
              return;
            }

            sendResponse({ action: 'allow', score: assessment.score } satisfies LinkCheckResponse);
            return;
          }

          case 'PAGE_DOM_ANALYSIS': {
            const tabId = sender.tab?.id;
            const { url, title, formSummary, visibleBrandText } = msg.payload;
            if (isRestrictedUrl(url)) {
              sendResponse({ ok: true });
              return;
            }

            const settings = await getSettings();
            const parsed = parseHttpUrl(url);
            if (!parsed) {
              sendResponse({ ok: false });
              return;
            }
            const hostname = normalizeHostname(parsed.hostname);

            const urlAnalysis = await analyzeUrl(url, settings);
            const phishingAnalysis = settings.modules.phishingDetection
              ? evaluatePhishingSignals(
                  { urlAnalysis, title, formSummary, visibleBrandText },
                  settings
                )
              : undefined;

            const newSignals = [
              ...urlAnalysis.signals,
              ...(phishingAnalysis?.signals ?? []),
            ];
            const allSignals =
              tabId !== undefined ? mergeTabSignals(tabId, newSignals) : newSignals;
            const assessment = calculateRiskAssessment(allSignals, settings);

            await upsertPageSecurityReport({
              tabId,
              hostname,
              sanitizedUrl: urlAnalysis.sanitizedUrl,
              isHttps: parsed.protocol === 'https:',
              assessment,
              urlAnalysis,
              phishingAnalysis,
              formAnalysis: formSummary,
              cookieFindings: tabId !== undefined ? getTabCachedCookies(tabId) : undefined,
              sessionSignals:
                tabId !== undefined ? getTabCachedSessionSignals(tabId) : undefined,
            });

            if (
              isProtectionCurrentlyActive(settings) &&
              (assessment.autoBlock || assessment.shouldWarn)
            ) {
              await recordDetectionEvent({
                hostname,
                sanitizedUrl: url,
                assessment,
                actionTaken: assessment.autoBlock ? 'blocked' : 'warned',
                settings,
                tabId,
              });
            }

            sendResponse({
              ok: true,
              score: assessment.score,
              level: assessment.level,
              shouldWarn: assessment.shouldWarn,
              autoBlock: assessment.autoBlock,
              explanation: assessment.explanation,
            });
            return;
          }

          case 'SESSION_BEHAVIOR_SIGNAL': {
            const tabId = sender.tab?.id;
            const { url, signals } = msg.payload;
            if (isRestrictedUrl(url)) {
              sendResponse({ ok: true });
              return;
            }
            const settings = await getSettings();
            if (
              !isProtectionCurrentlyActive(settings) ||
              !settings.modules.sessionTheftMonitoring
            ) {
              sendResponse({ ok: true });
              return;
            }

            const parsed = parseHttpUrl(url);
            if (!parsed) {
              sendResponse({ ok: false });
              return;
            }
            const hostname = normalizeHostname(parsed.hostname);

            const mergedBehavior =
              tabId !== undefined ? appendTabSessionSignals(tabId, signals) : signals;
            const detectedSignals = await evaluateSessionBehavior(
              hostname,
              mergedBehavior,
              settings
            );

            const allSignals =
              tabId !== undefined
                ? mergeTabSignals(tabId, detectedSignals)
                : detectedSignals;
            const assessment = calculateRiskAssessment(allSignals, settings);

            await upsertPageSecurityReport({
              tabId,
              hostname,
              sanitizedUrl: (await analyzeUrl(url, settings)).sanitizedUrl,
              isHttps: parsed.protocol === 'https:',
              assessment,
              sessionSignals: mergedBehavior,
            });

            if (detectedSignals.length > 0 && assessment.score >= settings.thresholds.warn) {
              await recordDetectionEvent({
                hostname,
                sanitizedUrl: url,
                assessment,
                actionTaken: 'monitored',
                settings,
                tabId,
              });
            }

            sendResponse({ ok: true, score: assessment.score, level: assessment.level });
            return;
          }

          case 'GET_DASHBOARD_STATE': {
            const [settings, events, reports, permissions] = await Promise.all([
              getSettings(),
              getEvents(),
              getPageReports(),
              checkPermissions(),
            ]);
            const metrics = await getDashboardMetrics(settings);
            sendResponse({ settings, metrics, events, reports, permissions });
            return;
          }

          case 'GET_TAB_REPORT': {
            let tabId = msg.payload.tabId;
            let tabUrl: string | undefined;

            if (tabId === undefined && chrome.tabs?.query) {
              const [activeTab] = await chrome.tabs.query({
                active: true,
                currentWindow: true,
              });
              tabId = activeTab?.id;
              tabUrl = activeTab?.url;
            } else if (tabId !== undefined && chrome.tabs?.get) {
              const tab = await chrome.tabs.get(tabId).catch(() => null);
              tabUrl = tab?.url;
            }

            const parsed = tabUrl ? parseHttpUrl(tabUrl) : null;
            const hostname = parsed ? normalizeHostname(parsed.hostname) : undefined;
            const report = await getTabReport(tabId, hostname);
            const redirectHops =
              tabId !== undefined ? redirectTracker.getChain(tabId) : [];
            sendResponse({ report, tabId, tabUrl: parsed ? parsed.origin + parsed.pathname : tabUrl, redirectHops });
            return;
          }

          case 'GET_WARNING_DETAILS': {
            const entry = await getPendingWarning(msg.payload.warningId);
            sendResponse({ found: Boolean(entry), entry: entry ?? undefined });
            return;
          }

          case 'RESOLVE_WARNING_ACTION': {
            const entry = await getPendingWarning(msg.payload.warningId);
            const settings = await getSettings();

            if (!entry) {
              sendResponse({ ok: false, error: 'Warning session expired' });
              return;
            }

            if (msg.payload.action === 'proceed_once') {
              await grantOneTimeOverride(entry.hostname);
              await addTemporaryDnrOverride(entry.hostname, settings);
              await recordDetectionEvent({
                hostname: entry.hostname,
                sanitizedUrl: entry.sanitizedTargetUrl,
                assessment: entry.assessment,
                actionTaken: 'overridden_once',
                settings,
                tabId: sender.tab?.id,
              });
              sendResponse({ ok: true, targetUrl: entry.targetUrl });
              return;
            }

            if (msg.payload.action === 'trust_domain') {
              const updated = await addAllowlistDomain(entry.hostname);
              await syncDnrProtectionRules(updated);
              sendResponse({ ok: true, targetUrl: entry.targetUrl });
              return;
            }

            if (msg.payload.action === 'report_false_positive') {
              await reportFalsePositive(entry.hostname, msg.payload.reason);
              sendResponse({ ok: true });
              return;
            }

            sendResponse({ ok: true });
            return;
          }

          case 'UPDATE_SETTINGS': {
            const updated = await updateSettings(msg.payload);
            await syncDnrProtectionRules(updated);
            await syncMainWorldHookRegistration();
            sendResponse({ ok: true, settings: updated });
            return;
          }

          case 'CLEAR_ALL_EVENTS': {
            await clearAllStoredSecurityData();
            sendResponse({ ok: true });
            return;
          }

          case 'TOGGLE_PAUSE': {
            const pauseUntil =
              msg.payload.minutes && msg.payload.minutes > 0
                ? Date.now() + msg.payload.minutes * 60 * 1000
                : null;
            const updated = await updateSettings({ pauseUntil });
            await syncDnrProtectionRules(updated);
            await syncMainWorldHookRegistration();
            sendResponse({ ok: true, settings: updated });
            return;
          }

          case 'RUN_DEEP_COOKIE_AUDIT': {
            const perms = await checkPermissions();
            if (!perms.cookiesPermissionGranted || !chrome.cookies) {
              sendResponse({
                ok: false,
                error: 'Optional cookies permission is not granted.',
              });
              return;
            }
            const parsed = parseHttpUrl(msg.payload.url);
            if (!parsed) {
              sendResponse({ ok: false, error: 'Invalid or restricted URL' });
              return;
            }
            const settings = await getSettings();
            const hostname = normalizeHostname(parsed.hostname);
            const isHttps = parsed.protocol === 'https:';
            const cookies = await chrome.cookies.getAll({ url: parsed.origin });
            // Never read or return cookie.value!
            const findings = cookies.map((c) =>
              auditChromeCookieMetadata(c, hostname, isHttps, settings)
            );
            const cookieSignals = findings.flatMap((f) => f.signals);
            const existing = await getTabReport(msg.payload.tabId, hostname);
            const combinedSignals = [
              ...(existing?.assessment.signals ?? []),
              ...cookieSignals,
            ];
            const assessment = calculateRiskAssessment(combinedSignals, settings);

            const report = await upsertPageSecurityReport({
              tabId: msg.payload.tabId,
              hostname,
              sanitizedUrl: existing?.sanitizedUrl ?? parsed.origin + parsed.pathname,
              isHttps,
              assessment,
              cookieFindings: findings,
            });

            sendResponse({ ok: true, findings, report });
            return;
          }

          case 'CHECK_PERMISSIONS': {
            const permissions = await checkPermissions();
            sendResponse({ permissions });
            return;
          }
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unexpected background error';
        sendResponse({ error: message });
      }
    })();

    return true;
  });
}
