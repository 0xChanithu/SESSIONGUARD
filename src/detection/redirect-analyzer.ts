import { KNOWN_URL_SHORTENERS } from '../shared/constants';
import type {
  DetectionSignal,
  RedirectAnalysisResult,
  RedirectHop,
  SessionGuardSettings,
} from '../shared/types';
import {
  getRegistrableDomain,
  isExactOrSubdomain,
  normalizeHostname,
  parseHttpUrl,
  sanitizeUrl,
} from '../shared/validation';
import {
  isOfficialTrustedDomain,
  isTrustedPaymentOrAuthProvider,
} from './threat-intelligence';

function getWeight(settings: SessionGuardSettings, ruleId: string, fallback: number): number {
  if (settings.enabledRules[ruleId] === false) return 0;
  return settings.ruleWeights[ruleId] ?? fallback;
}

export class RedirectChainTracker {
  private readonly chains = new Map<number, RedirectHop[]>();
  private readonly MAX_TABS = 100;

  recordHop(
    tabId: number,
    rawUrl: string,
    statusCode?: number,
    redactParams = true
  ): RedirectHop[] {
    const parsed = parseHttpUrl(rawUrl);
    if (!parsed) return this.chains.get(tabId) ?? [];

    const hop: RedirectHop = {
      sanitizedUrl: sanitizeUrl(rawUrl, redactParams),
      hostname: normalizeHostname(parsed.hostname),
      statusCode,
      timestamp: Date.now(),
    };

    const existing = this.chains.get(tabId) ?? [];
    // Reset chain if last hop was more than 15 seconds ago
    const recent =
      existing.length > 0 && hop.timestamp - existing[existing.length - 1].timestamp < 15_000
        ? existing
        : [];

    // Avoid duplicate consecutive entries for the exact same sanitized URL
    if (recent.length > 0 && recent[recent.length - 1].sanitizedUrl === hop.sanitizedUrl) {
      return recent;
    }

    const updated = [...recent, hop].slice(-12);
    this.chains.set(tabId, updated);

    if (this.chains.size > this.MAX_TABS) {
      const oldestKey = this.chains.keys().next().value;
      if (oldestKey !== undefined) {
        this.chains.delete(oldestKey);
      }
    }

    return updated;
  }

  getChain(tabId: number): RedirectHop[] {
    return this.chains.get(tabId) ?? [];
  }

  clearTab(tabId: number): void {
    this.chains.delete(tabId);
  }
}

export function analyzeRedirectChain(
  tabId: number,
  hops: RedirectHop[],
  settings: SessionGuardSettings
): RedirectAnalysisResult {
  if (hops.length <= 1) {
    return {
      tabId,
      hops,
      hopCount: hops.length,
      crossDomainCount: 0,
      hasShortener: false,
      hasOpenRedirectPattern: false,
      suspiciousReasons: [],
      signals: [],
    };
  }

  const domains = hops.map((h) => getRegistrableDomain(h.hostname));
  const uniqueDomains = Array.from(new Set(domains));
  const crossDomainCount = Math.max(0, uniqueDomains.length - 1);
  const hasShortener = domains.some((d) => KNOWN_URL_SHORTENERS.has(d));

  const lastHost = hops[hops.length - 1].hostname;
  const firstHost = hops[0].hostname;

  // Legitimate payment or OAuth SSO transition (e.g., shop -> stripe.com or app -> accounts.google.com)
  const isLegitimateAuthOrPaymentFlow =
    (isTrustedPaymentOrAuthProvider(lastHost) ||
      Boolean(isOfficialTrustedDomain(lastHost)) ||
      isTrustedPaymentOrAuthProvider(firstHost)) &&
    hops.length <= 3 &&
    !hasShortener;

  // Open-redirect pattern: first hop had redirect query param or multiple distinct domains ending in a third-party domain
  const firstUrl = hops[0].sanitizedUrl.toLowerCase();
  const hasOpenRedirectQuery =
    /(?:redirect|next|url|return|dest|goto|continue)=https?%3a|https?:\/\//i.test(firstUrl) &&
    uniqueDomains.length >= 2;

  const suspiciousReasons: string[] = [];
  const signals: DetectionSignal[] = [];
  const now = Date.now();

  if (
    !isLegitimateAuthOrPaymentFlow &&
    (hops.length >= 3 || (crossDomainCount >= 2 && hasShortener))
  ) {
    suspiciousReasons.push(
      `Observed ${hops.length} redirect hops across ${uniqueDomains.length} domain(s)`
    );
    const weight = getWeight(settings, 'SUSPICIOUS_REDIRECT_CHAIN', 20);
    if (weight > 0) {
      signals.push({
        ruleId: 'SUSPICIOUS_REDIRECT_CHAIN',
        category: 'suspicious_redirect',
        weight,
        reason: `Multi-hop redirect chain (${hops.length} hops across ${uniqueDomains.join(' -> ')})`,
        detail: `${firstHost} -> ${lastHost}`,
        timestamp: now,
        dedupeKey: `redirect_chain:${firstHost}:${lastHost}`,
      });
    }
  }

  if (
    hasOpenRedirectQuery &&
    !isLegitimateAuthOrPaymentFlow &&
    !settings.allowlist.some((d) => isExactOrSubdomain(lastHost, d))
  ) {
    suspiciousReasons.push(
      `Open-redirect pattern from ${firstHost} to ${lastHost}`
    );
    const weight = getWeight(settings, 'OPEN_REDIRECT_PATTERN', 20);
    if (weight > 0) {
      signals.push({
        ruleId: 'OPEN_REDIRECT_PATTERN',
        category: 'suspicious_redirect',
        weight,
        reason: `Observable open-redirect parameter bounced navigation from ${firstHost} to ${lastHost}`,
        timestamp: now,
        dedupeKey: `open_redirect:${firstHost}:${lastHost}`,
      });
    }
  }

  return {
    tabId,
    hops,
    hopCount: hops.length,
    crossDomainCount,
    hasShortener,
    hasOpenRedirectPattern: hasOpenRedirectQuery,
    suspiciousReasons,
    signals,
  };
}
