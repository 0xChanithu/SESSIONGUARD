import { parseSetCookieMetadata } from '../detection/cookie-auditor';
import {
  analyzeRedirectChain,
  RedirectChainTracker,
} from '../detection/redirect-analyzer';
import { calculateRiskAssessment } from '../detection/risk-engine';
import { analyzeUrl } from '../detection/url-analyzer';
import { createWarningForNavigation } from '../protection/warning-manager';
import type {
  CookieAuditFinding,
  DetectionSignal,
  SessionBehaviorSignal,
} from '../shared/types';
import {
  isRestrictedUrl,
  normalizeHostname,
  parseHttpUrl,
  sanitizeUrl,
} from '../shared/validation';
import {
  consumeOrCheckOneTimeOverride,
  getTabReport,
} from '../storage/event-storage';
import {
  getSettings,
  isProtectionCurrentlyActive,
} from '../storage/settings-storage';
import { recordDetectionEvent, upsertPageSecurityReport } from './event-manager';

export const redirectTracker = new RedirectChainTracker();
const tabSignalsCache = new Map<number, DetectionSignal[]>();
const tabCookieCache = new Map<number, CookieAuditFinding[]>();
const tabSessionSignalsCache = new Map<number, SessionBehaviorSignal[]>();

export function getTabCachedSignals(tabId: number): DetectionSignal[] {
  return tabSignalsCache.get(tabId) ?? [];
}

export function getTabCachedCookies(tabId: number): CookieAuditFinding[] {
  return tabCookieCache.get(tabId) ?? [];
}

export function getTabCachedSessionSignals(tabId: number): SessionBehaviorSignal[] {
  return tabSessionSignalsCache.get(tabId) ?? [];
}

export function appendTabSessionSignals(
  tabId: number,
  signals: SessionBehaviorSignal[]
): SessionBehaviorSignal[] {
  const existing = tabSessionSignalsCache.get(tabId) ?? [];
  const merged = [...existing, ...signals].slice(-50);
  tabSessionSignalsCache.set(tabId, merged);
  return merged;
}

export function mergeTabSignals(
  tabId: number,
  newSignals: DetectionSignal[]
): DetectionSignal[] {
  const existing = tabSignalsCache.get(tabId) ?? [];
  const combined = [...existing, ...newSignals];
  // Deduplicate by dedupeKey keeping latest
  const map = new Map<string, DetectionSignal>();
  for (const s of combined) {
    map.set(s.dedupeKey, s);
  }
  const result = Array.from(map.values());
  tabSignalsCache.set(tabId, result);
  return result;
}

export function clearTabState(tabId: number): void {
  redirectTracker.clearTab(tabId);
  tabSignalsCache.delete(tabId);
  tabCookieCache.delete(tabId);
  tabSessionSignalsCache.delete(tabId);
}

export function registerNavigationListeners(): void {
  if (typeof chrome === 'undefined') return;

  // 1. Observe server redirect hops (read-only metadata)
  if (chrome.webRequest?.onBeforeRedirect) {
    chrome.webRequest.onBeforeRedirect.addListener(
      (details) => {
        if (details.type !== 'main_frame' || details.tabId < 0) return;
        if (isRestrictedUrl(details.url)) return;

        void (async () => {
          const settings = await getSettings();
          if (!isProtectionCurrentlyActive(settings) || !settings.modules.redirectAnalysis) {
            return;
          }
          redirectTracker.recordHop(
            details.tabId,
            details.url,
            details.statusCode,
            settings.privacy.redactQueryParams
          );
          if (!isRestrictedUrl(details.redirectUrl)) {
            redirectTracker.recordHop(
              details.tabId,
              details.redirectUrl,
              undefined,
              settings.privacy.redactQueryParams
            );
          }
        })();
      },
      { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }
    );
  }

  // 2. Observe Set-Cookie response metadata (redacting values immediately)
  if (chrome.webRequest?.onHeadersReceived) {
    chrome.webRequest.onHeadersReceived.addListener(
      (details) => {
        if (details.type !== 'main_frame' || details.tabId < 0) return;
        if (isRestrictedUrl(details.url) || !details.responseHeaders) return;

        const parsed = parseHttpUrl(details.url);
        if (!parsed) return;
        const hostname = normalizeHostname(parsed.hostname);
        const isHttps = parsed.protocol === 'https:';

        void (async () => {
          const settings = await getSettings();
          if (!isProtectionCurrentlyActive(settings) || !settings.modules.cookieAuditing) {
            return;
          }

          const findings: CookieAuditFinding[] = [];
          const cookieSignals: DetectionSignal[] = [];

          for (const header of details.responseHeaders ?? []) {
            if (header.name.toLowerCase() === 'set-cookie' && header.value) {
              // parseSetCookieMetadata discards the cookie value immediately at split time
              const finding = parseSetCookieMetadata(
                header.value,
                hostname,
                isHttps,
                settings
              );
              if (finding) {
                findings.push(finding);
                cookieSignals.push(...finding.signals);
              }
            }
          }

          if (findings.length > 0) {
            const existing = tabCookieCache.get(details.tabId) ?? [];
            const byName = new Map<string, CookieAuditFinding>();
            for (const f of [...existing, ...findings]) {
              byName.set(`${f.domain}:${f.name}`, f);
            }
            const mergedFindings = Array.from(byName.values());
            tabCookieCache.set(details.tabId, mergedFindings);

            const allSignals = mergeTabSignals(details.tabId, cookieSignals);
            const assessment = calculateRiskAssessment(allSignals, settings);

            await upsertPageSecurityReport({
              tabId: details.tabId,
              hostname,
              sanitizedUrl: sanitizeUrl(details.url, settings.privacy.redactQueryParams),
              isHttps,
              assessment,
              cookieFindings: mergedFindings,
            });

            if (cookieSignals.length > 0 && assessment.score >= settings.thresholds.warn) {
              await recordDetectionEvent({
                hostname,
                sanitizedUrl: details.url,
                assessment,
                actionTaken: 'monitored',
                settings,
                tabId: details.tabId,
              });
            }
          }
        })();
      },
      { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] },
      ['responseHeaders', 'extraHeaders']
    );
  }

  // 3. Evaluate top-level navigation before or as navigation begins
  if (chrome.webNavigation?.onBeforeNavigate) {
    chrome.webNavigation.onBeforeNavigate.addListener((details) => {
      if (details.frameId !== 0 || details.tabId < 0) return;
      if (isRestrictedUrl(details.url)) return;

      // Always reset per-page telemetry caches when a new top-level navigation begins
      // (HTTP 30x server redirects trigger webRequest.onBeforeRedirect, not onBeforeNavigate)
      clearTabState(details.tabId);

      void evaluateTopLevelNavigation(details.tabId, details.url);
    });
  }

  // 4. Evaluate final committed navigation (including completed redirect chain)
  if (chrome.webNavigation?.onCommitted) {
    chrome.webNavigation.onCommitted.addListener((details) => {
      if (details.frameId !== 0 || details.tabId < 0) return;
      if (isRestrictedUrl(details.url)) return;

      void evaluateCommittedNavigation(details.tabId, details.url);
    });
  }

  // 5. Clean up state when tab closes
  if (chrome.tabs?.onRemoved) {
    chrome.tabs.onRemoved.addListener((tabId) => {
      clearTabState(tabId);
    });
  }
}

async function evaluateTopLevelNavigation(tabId: number, rawUrl: string): Promise<void> {
  const settings = await getSettings();
  if (!isProtectionCurrentlyActive(settings)) return;

  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return;
  const hostname = normalizeHostname(parsed.hostname);

  const overrideActive = await consumeOrCheckOneTimeOverride(hostname);
  if (overrideActive) return;

  if (!settings.modules.linkProtection) return;

  const urlAnalysis = await analyzeUrl(rawUrl, settings);
  const allSignals = mergeTabSignals(tabId, urlAnalysis.signals);
  const assessment = calculateRiskAssessment(allSignals, settings);

  await upsertPageSecurityReport({
    tabId,
    hostname,
    sanitizedUrl: urlAnalysis.sanitizedUrl,
    isHttps: parsed.protocol === 'https:',
    assessment,
    urlAnalysis,
  });

  if (assessment.autoBlock || assessment.shouldWarn) {
    const chain = redirectTracker.getChain(tabId);
    const { warningUrl } = await createWarningForNavigation({
      targetUrl: rawUrl,
      hostname,
      assessment,
      redirectChain: chain,
      redactQueryParams: settings.privacy.redactQueryParams,
    });

    await recordDetectionEvent({
      hostname,
      sanitizedUrl: rawUrl,
      assessment,
      actionTaken: assessment.autoBlock ? 'blocked' : 'warned',
      settings,
      tabId,
    });

    try {
      await chrome.tabs.update(tabId, { url: warningUrl });
    } catch {
      // Tab closed or navigated away
    }
  }
}

async function evaluateCommittedNavigation(tabId: number, rawUrl: string): Promise<void> {
  const settings = await getSettings();
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return;
  const hostname = normalizeHostname(parsed.hostname);

  const hops = redirectTracker.recordHop(
    tabId,
    rawUrl,
    undefined,
    settings.privacy.redactQueryParams
  );

  const urlAnalysis = await analyzeUrl(rawUrl, settings);
  const redirectAnalysis = settings.modules.redirectAnalysis
    ? analyzeRedirectChain(tabId, hops, settings)
    : undefined;

  const newSignals = [
    ...urlAnalysis.signals,
    ...(redirectAnalysis?.signals ?? []),
  ];
  const allSignals = mergeTabSignals(tabId, newSignals);
  const assessment = calculateRiskAssessment(allSignals, settings);

  const existingReport = await getTabReport(tabId, hostname);
  await upsertPageSecurityReport({
    tabId,
    hostname,
    sanitizedUrl: urlAnalysis.sanitizedUrl,
    isHttps: parsed.protocol === 'https:',
    assessment,
    urlAnalysis,
    redirectAnalysis,
    cookieFindings: tabCookieCache.get(tabId) ?? existingReport?.cookieFindings ?? [],
    sessionSignals: tabSessionSignalsCache.get(tabId) ?? existingReport?.sessionSignals ?? [],
  });

  if (
    isProtectionCurrentlyActive(settings) &&
    redirectAnalysis &&
    redirectAnalysis.signals.length > 0
  ) {
    const overrideActive = await consumeOrCheckOneTimeOverride(hostname);
    if (!overrideActive && assessment.shouldWarn) {
      await recordDetectionEvent({
        hostname,
        sanitizedUrl: rawUrl,
        assessment,
        actionTaken: 'warned',
        settings,
        tabId,
      });
    }
  }
}
