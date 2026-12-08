import {
  LOCAL_MALICIOUS_DOMAINS,
  RECOGNIZED_INFRASTRUCTURE_DOMAINS,
  STORAGE_KEYS,
  TRUSTED_BRANDS,
  TRUSTED_PAYMENT_AND_AUTH_PROVIDERS,
} from '../shared/constants';
import type { SessionGuardSettings, ThreatCategory } from '../shared/types';
import {
  getRegistrableDomain,
  isDomainInList,
  isExactOrSubdomain,
  normalizeHostname,
  parseHttpUrl,
} from '../shared/validation';
import { getLocalItem, setLocalItem } from '../storage/database';

export interface ThreatIntelMatch {
  status: 'trusted' | 'malicious' | 'neutral';
  source: 'allowlist' | 'blocklist' | 'local_intel' | 'trusted_brands' | 'external_provider' | 'none';
  category?: ThreatCategory;
  reason?: string;
  cached?: boolean;
}

export interface ExternalProviderCheckResult {
  matched: boolean;
  category?: ThreatCategory;
  reason?: string;
  provider: string;
  error?: string;
}

export interface ExternalThreatIntelProvider {
  readonly name: string;
  checkOrigin(originOrHostname: string): Promise<ExternalProviderCheckResult>;
}

interface IntelCacheEntry {
  result: ThreatIntelMatch;
  expiresAt: number;
}

/**
 * Adapter for Google Safe Browsing Lookup API v4.
 * Disabled by default. Requires explicit user opt-in and user-supplied API key.
 * Sends only the sanitized origin (scheme + host + port), never query strings or browsing history.
 */
export class GoogleSafeBrowsingAdapter implements ExternalThreatIntelProvider {
  readonly name = 'google_safe_browsing';
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private rateLimitedUntil = 0;

  constructor(apiKey: string, timeoutMs = 3500) {
    this.apiKey = apiKey.trim();
    this.timeoutMs = timeoutMs;
  }

  async checkOrigin(originOrHostname: string): Promise<ExternalProviderCheckResult> {
    if (!this.apiKey) {
      return {
        matched: false,
        provider: this.name,
        error: 'No API key configured',
      };
    }

    if (Date.now() < this.rateLimitedUntil) {
      return {
        matched: false,
        provider: this.name,
        error: 'Rate limit backoff active',
      };
    }

    const parsed = parseHttpUrl(
      originOrHostname.startsWith('http') ? originOrHostname : `https://${originOrHostname}`
    );
    if (!parsed) {
      return { matched: false, provider: this.name, error: 'Invalid origin' };
    }

    // Privacy rule: never upload full URLs or sensitive query strings; send origin only.
    const sanitizedOrigin = `${parsed.protocol}//${parsed.hostname}/`;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(
        this.apiKey
      )}`;
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: 'sessionguard-extension', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: sanitizedOrigin }],
          },
        }),
      });

      if (response.status === 429) {
        this.rateLimitedUntil = Date.now() + 5 * 60 * 1000;
        return { matched: false, provider: this.name, error: 'HTTP 429 rate limited' };
      }

      if (!response.ok) {
        return {
          matched: false,
          provider: this.name,
          error: `Provider HTTP ${response.status}`,
        };
      }

      const data = (await response.json()) as {
        matches?: Array<{ threatType?: string }>;
      };
      if (Array.isArray(data.matches) && data.matches.length > 0) {
        const threatType = data.matches[0].threatType ?? 'SOCIAL_ENGINEERING';
        return {
          matched: true,
          provider: this.name,
          category: threatType === 'SOCIAL_ENGINEERING' ? 'phishing' : 'malicious_domain',
          reason: `Flagged by Google Safe Browsing (${threatType})`,
        };
      }
      return { matched: false, provider: this.name };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Request failed';
      return { matched: false, provider: this.name, error: message };
    } finally {
      clearTimeout(timer);
    }
  }
}

export function isOfficialTrustedDomain(hostname: string): string | null {
  const host = normalizeHostname(hostname);
  for (const brand of TRUSTED_BRANDS) {
    if (brand.officialDomains.some((d) => isExactOrSubdomain(host, d))) {
      return brand.name;
    }
  }
  return null;
}

export function isTrustedPaymentOrAuthProvider(hostname: string): boolean {
  const host = normalizeHostname(hostname);
  return TRUSTED_PAYMENT_AND_AUTH_PROVIDERS.some((d) => isExactOrSubdomain(host, d));
}

export function isRecognizedInfrastructureDomain(hostname: string): boolean {
  const host = normalizeHostname(hostname);
  return RECOGNIZED_INFRASTRUCTURE_DOMAINS.some((d) => isExactOrSubdomain(host, d));
}

export async function lookupThreatIntelligence(
  rawUrlOrHost: string,
  settings: SessionGuardSettings,
  externalProvider?: ExternalThreatIntelProvider
): Promise<ThreatIntelMatch> {
  const parsed = parseHttpUrl(
    rawUrlOrHost.startsWith('http') ? rawUrlOrHost : `https://${rawUrlOrHost}`
  );
  const hostname = normalizeHostname(parsed ? parsed.hostname : rawUrlOrHost);
  if (!hostname) {
    return { status: 'neutral', source: 'none' };
  }

  // 1. User-maintained allowlist takes precedence (except never bypass explicit blocklist if same, though settings enforces exclusivity)
  if (isDomainInList(hostname, settings.allowlist)) {
    return {
      status: 'trusted',
      source: 'allowlist',
      reason: 'Domain is on user allowlist',
    };
  }

  // 2. User-maintained blocklist
  if (isDomainInList(hostname, settings.blocklist)) {
    return {
      status: 'malicious',
      source: 'blocklist',
      category: 'malicious_domain',
      reason: 'Domain is on user blocklist',
    };
  }

  // 3. Official protected brand & payment domains
  const trustedBrand = isOfficialTrustedDomain(hostname);
  if (trustedBrand) {
    return {
      status: 'trusted',
      source: 'trusted_brands',
      reason: `Verified official ${trustedBrand} domain`,
    };
  }

  // 4. Local malicious-domain database
  const localMatch = LOCAL_MALICIOUS_DOMAINS.find((entry) =>
    isExactOrSubdomain(hostname, entry.domain)
  );
  if (localMatch) {
    return {
      status: 'malicious',
      source: 'local_intel',
      category: localMatch.category,
      reason: localMatch.reason,
    };
  }

  // 5. Reputation cache lookup
  const cacheKey = getRegistrableDomain(hostname);
  const cache = await getLocalItem<Record<string, IntelCacheEntry>>(
    STORAGE_KEYS.INTEL_CACHE,
    {}
  );
  const cached = cache[cacheKey];
  if (cached && cached.expiresAt > Date.now()) {
    return { ...cached.result, cached: true };
  }

  // 6. Optional external threat intelligence provider (disabled by default)
  const provider =
    externalProvider ??
    (settings.threatIntel.externalProviderEnabled &&
    settings.threatIntel.providerType === 'google_safe_browsing' &&
    settings.threatIntel.apiKey
      ? new GoogleSafeBrowsingAdapter(settings.threatIntel.apiKey)
      : undefined);

  if (provider) {
    const ext = await provider.checkOrigin(hostname);
    if (!ext.error) {
      const result: ThreatIntelMatch = ext.matched
        ? {
            status: 'malicious',
            source: 'external_provider',
            category: ext.category ?? 'malicious_domain',
            reason: ext.reason ?? `Flagged by ${ext.provider}`,
          }
        : { status: 'neutral', source: 'external_provider' };

      const ttlMs = Math.max(5, settings.threatIntel.cacheTtlMinutes) * 60 * 1000;
      cache[cacheKey] = { result, expiresAt: Date.now() + ttlMs };
      // Bound cache size to 500 entries
      const keys = Object.keys(cache);
      if (keys.length > 500) {
        delete cache[keys[0]];
      }
      await setLocalItem(STORAGE_KEYS.INTEL_CACHE, cache);
      return result;
    }
  }

  return { status: 'neutral', source: 'none' };
}
