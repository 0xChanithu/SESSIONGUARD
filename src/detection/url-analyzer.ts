import { KNOWN_URL_SHORTENERS, TRUSTED_BRANDS } from '../shared/constants';
import type {
  DetectionSignal,
  SessionGuardSettings,
  UrlAnalysisResult,
} from '../shared/types';
import {
  getRegistrableDomain,
  isExactOrSubdomain,
  isIpAddress,
  isRestrictedUrl,
  normalizeHostname,
  parseHttpUrl,
  sanitizeUrl,
} from '../shared/validation';
import { isOfficialTrustedDomain, lookupThreatIntelligence } from './threat-intelligence';

const REDIRECT_PARAM_NAMES = new Set([
  'url',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'return',
  'returnto',
  'return_url',
  'dest',
  'destination',
  'goto',
  'continue',
  'target',
  'u',
]);

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

/**
 * Normalizes common typosquatting / visual homoglyph substitutions (rn -> m, 0 -> o, 1 -> l, vv -> w)
 * strictly for similarity comparison, never for domain trust decisions.
 */
function normalizeLookalikes(label: string): string {
  return label
    .toLowerCase()
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/@/g, 'a');
}

function detectHomoglyphOrPunycode(hostname: string): boolean {
  if (hostname.split('.').some((label) => label.startsWith('xn--'))) {
    return true;
  }
  // Non-ASCII characters in raw host string indicate potential IDN homoglyph
  return /[^\x20-\x7e]/.test(hostname);
}

function detectBrandImpersonation(
  hostname: string,
  registrableDomain: string
): UrlAnalysisResult['impersonatedBrand'] | undefined {
  // Official brand domain is never impersonation
  if (isOfficialTrustedDomain(hostname)) {
    return undefined;
  }

  const hostParts = hostname.split('.');
  const domainRoot = registrableDomain.split('.')[0] ?? '';
  const normalizedRoot = normalizeLookalikes(domainRoot);

  for (const brand of TRUSTED_BRANDS) {
    const primaryOfficial = brand.officialDomains[0];
    const officialRoot = primaryOfficial.split('.')[0];

    // 1. Brand keyword embedded in subdomain of unrelated registrable domain (e.g. accounts.google.com.evil.example)
    const subdomains = hostParts.slice(0, Math.max(0, hostParts.length - 2));
    if (
      subdomains.some((sub) => {
        const normSub = normalizeLookalikes(sub);
        return normSub === officialRoot || brand.keywords.some((kw) => normSub.includes(kw));
      })
    ) {
      return {
        brand: brand.name,
        similarityScore: 0.92,
        technique: 'Brand name placed inside misleading subdomain',
      };
    }

    // 2. Explicit brand keyword / hyphenated impersonation in registrable domain (e.g. google-security.example, discord-gift.example)
    if (
      brand.keywords.some((kw) => domainRoot.includes(kw) || normalizedRoot.includes(kw))
    ) {
      return {
        brand: brand.name,
        similarityScore: 0.9,
        technique: 'Deceptive brand keyword in domain name',
      };
    }

    // 3. Typosquatting / visual lookalike (e.g., instagrarn -> instagram, g00gle -> google)
    const rawDist = levenshtein(domainRoot, officialRoot);
    const normDist = levenshtein(normalizedRoot, officialRoot);
    const bestDist = Math.min(rawDist, normDist);
    const maxLen = Math.max(domainRoot.length, officialRoot.length);

    if (maxLen >= 5 && bestDist <= 2) {
      const similarity = Number((1 - bestDist / maxLen).toFixed(2));
      return {
        brand: brand.name,
        similarityScore: similarity,
        technique:
          normDist < rawDist
            ? 'Visual homoglyph / character substitution typosquatting'
            : 'Edit-distance typosquatting',
      };
    }
  }

  return undefined;
}

function getWeight(settings: SessionGuardSettings, ruleId: string, fallback: number): number {
  if (settings.enabledRules[ruleId] === false) return 0;
  return settings.ruleWeights[ruleId] ?? fallback;
}

export async function analyzeUrl(
  rawUrl: string,
  settings: SessionGuardSettings
): Promise<UrlAnalysisResult> {
  if (isRestrictedUrl(rawUrl)) {
    return {
      valid: false,
      sanitizedUrl: '[restricted-or-invalid]',
      hostname: '',
      registrableDomain: '',
      protocol: '',
      isRestricted: true,
      isIpAddress: false,
      isShortener: false,
      hasPunycodeOrHomoglyph: false,
      hasExcessiveSubdomains: false,
      hasObfuscatedEncoding: false,
      hasSuspiciousRedirectParam: false,
      signals: [],
    };
  }

  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) {
    return {
      valid: false,
      sanitizedUrl: '[invalid-url]',
      hostname: '',
      registrableDomain: '',
      protocol: '',
      isRestricted: true,
      isIpAddress: false,
      isShortener: false,
      hasPunycodeOrHomoglyph: false,
      hasExcessiveSubdomains: false,
      hasObfuscatedEncoding: false,
      hasSuspiciousRedirectParam: false,
      signals: [],
    };
  }

  const hostname = normalizeHostname(parsed.hostname);
  const registrableDomain = getRegistrableDomain(hostname);
  const sanitized = sanitizeUrl(rawUrl, settings.privacy.redactQueryParams);
  const signals: DetectionSignal[] = [];
  const now = Date.now();

  // Check Threat Intelligence first
  const intel = await lookupThreatIntelligence(hostname, settings);
  if (intel.status === 'trusted') {
    return {
      valid: true,
      sanitizedUrl: sanitized,
      hostname,
      registrableDomain,
      protocol: parsed.protocol,
      isRestricted: false,
      isIpAddress: isIpAddress(hostname),
      isShortener: false,
      hasPunycodeOrHomoglyph: false,
      hasExcessiveSubdomains: false,
      hasObfuscatedEncoding: false,
      hasSuspiciousRedirectParam: false,
      signals: [],
    };
  }

  let knownMaliciousMatch: UrlAnalysisResult['knownMaliciousMatch'];
  if (intel.status === 'malicious') {
    knownMaliciousMatch = {
      source: intel.source,
      category: intel.category ?? 'malicious_domain',
      reason: intel.reason ?? 'Known malicious destination',
    };
    const weight = getWeight(settings, 'KNOWN_MALICIOUS_DOMAIN', 60);
    if (weight > 0) {
      signals.push({
        ruleId: 'KNOWN_MALICIOUS_DOMAIN',
        category: intel.category ?? 'malicious_domain',
        weight,
        reason: knownMaliciousMatch.reason,
        detail: `Matched via ${intel.source}`,
        timestamp: now,
        dedupeKey: `malicious:${registrableDomain}`,
        highConfidenceBlock: true,
      });
    }
  }

  // IP address check (exclude local loopback localhost / 127.0.0.1 for safe dev/testing)
  const ipHost = isIpAddress(hostname);
  const isLoopback = LOOPBACK_HOSTS.has(hostname);
  if (ipHost && !isLoopback) {
    const weight = getWeight(settings, 'IP_ADDRESS_URL', 25);
    if (weight > 0) {
      signals.push({
        ruleId: 'IP_ADDRESS_URL',
        category: 'malicious_link',
        weight,
        reason: 'URL uses a direct IP address instead of a domain name',
        detail: hostname,
        timestamp: now,
        dedupeKey: `ip:${hostname}`,
      });
    }
  }

  // URL shortener check
  const isShortener = KNOWN_URL_SHORTENERS.has(registrableDomain);
  if (isShortener) {
    const weight = getWeight(settings, 'URL_SHORTENER', 15);
    if (weight > 0) {
      signals.push({
        ruleId: 'URL_SHORTENER',
        category: 'malicious_link',
        weight,
        reason: 'Link uses a URL shortener that conceals the final destination',
        detail: registrableDomain,
        timestamp: now,
        dedupeKey: `shortener:${hostname}`,
      });
    }
  }

  // Punycode / homoglyph check
  const hasPunycodeOrHomoglyph = detectHomoglyphOrPunycode(hostname);
  if (hasPunycodeOrHomoglyph) {
    const weight = getWeight(settings, 'HOMOGLYPH_OR_PUNYCODE', 30);
    if (weight > 0) {
      signals.push({
        ruleId: 'HOMOGLYPH_OR_PUNYCODE',
        category: 'phishing',
        weight,
        reason: 'Domain uses Punycode (xn--) or lookalike Unicode characters',
        detail: hostname,
        timestamp: now,
        dedupeKey: `homoglyph:${hostname}`,
      });
    }
  }

  // Excessive subdomains
  const labelCount = hostname.split('.').length;
  const hasExcessiveSubdomains = !ipHost && labelCount >= 5;
  if (hasExcessiveSubdomains) {
    const weight = getWeight(settings, 'EXCESSIVE_SUBDOMAINS', 15);
    if (weight > 0) {
      signals.push({
        ruleId: 'EXCESSIVE_SUBDOMAINS',
        category: 'phishing',
        weight,
        reason: `Domain has ${labelCount} nested hostname labels`,
        detail: hostname,
        timestamp: now,
        dedupeKey: `subdomains:${hostname}`,
      });
    }
  }

  // Obfuscated encoding / @-user-info trick
  const hasUserInfoTrick = Boolean(parsed.username || parsed.password || rawUrl.includes('@'));
  const hasDoublePercentEncoding = /%25[0-9a-f]{2}/i.test(rawUrl);
  const percentMatches = rawUrl.match(/%[0-9a-f]{2}/gi) ?? [];
  const hasObfuscatedEncoding =
    hasUserInfoTrick || hasDoublePercentEncoding || percentMatches.length > 10;

  if (hasObfuscatedEncoding) {
    const weight = getWeight(settings, 'OBFUSCATED_URL_ENCODING', 20);
    if (weight > 0) {
      signals.push({
        ruleId: 'OBFUSCATED_URL_ENCODING',
        category: 'malicious_link',
        weight,
        reason: hasUserInfoTrick
          ? 'URL contains embedded credentials/@ authority obfuscation'
          : 'URL contains heavy or double percent-encoding obfuscation',
        timestamp: now,
        dedupeKey: `obfuscation:${hostname}`,
      });
    }
  }

  // Suspicious redirect query parameter pointing to a different external HTTP/HTTPS domain
  let hasSuspiciousRedirectParam = false;
  let suspiciousRedirectTarget: string | undefined;
  parsed.searchParams.forEach((value, key) => {
    if (hasSuspiciousRedirectParam) return;
    if (REDIRECT_PARAM_NAMES.has(key.toLowerCase())) {
      const candidate = parseHttpUrl(value);
      if (candidate && !isExactOrSubdomain(candidate.hostname, registrableDomain)) {
        hasSuspiciousRedirectParam = true;
        suspiciousRedirectTarget = normalizeHostname(candidate.hostname);
      }
    }
  });

  if (hasSuspiciousRedirectParam) {
    const weight = getWeight(settings, 'SUSPICIOUS_REDIRECT_PARAM', 20);
    if (weight > 0) {
      signals.push({
        ruleId: 'SUSPICIOUS_REDIRECT_PARAM',
        category: 'suspicious_redirect',
        weight,
        reason: `Query parameter embeds an external redirect target (${suspiciousRedirectTarget})`,
        detail: suspiciousRedirectTarget,
        timestamp: now,
        dedupeKey: `redirect_param:${hostname}:${suspiciousRedirectTarget}`,
      });
    }
  }

  // Brand impersonation check
  const impersonatedBrand = detectBrandImpersonation(hostname, registrableDomain);
  if (impersonatedBrand) {
    const strong = impersonatedBrand.similarityScore >= 0.78;
    const ruleId = strong ? 'STRONG_BRAND_IMPERSONATION' : 'MODERATE_BRAND_SIMILARITY';
    const weight = getWeight(settings, ruleId, strong ? 35 : 20);
    if (weight > 0) {
      signals.push({
        ruleId,
        category: 'phishing',
        weight,
        reason: `Possible impersonation of ${impersonatedBrand.brand} (${impersonatedBrand.technique})`,
        detail: `${hostname} vs official ${impersonatedBrand.brand} domains`,
        timestamp: now,
        dedupeKey: `brand:${impersonatedBrand.brand}:${registrableDomain}`,
      });
    }
  }

  return {
    valid: true,
    sanitizedUrl: sanitized,
    hostname,
    registrableDomain,
    protocol: parsed.protocol,
    isRestricted: false,
    isIpAddress: ipHost,
    isShortener,
    hasPunycodeOrHomoglyph,
    hasExcessiveSubdomains,
    hasObfuscatedEncoding,
    hasSuspiciousRedirectParam,
    suspiciousRedirectTarget,
    impersonatedBrand,
    knownMaliciousMatch,
    signals,
  };
}
