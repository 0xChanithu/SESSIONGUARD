import { SENSITIVE_QUERY_KEYS } from './constants';

const RESTRICTED_PROTOCOLS = new Set([
  'chrome:',
  'chrome-extension:',
  'edge:',
  'about:',
  'devtools:',
  'view-source:',
  'data:',
  'javascript:',
  'blob:',
  'file:',
]);

const RESTRICTED_HOSTS = new Set([
  'chromewebstore.google.com',
  'chrome.google.com',
  'microsoftedge.microsoft.com',
]);

// Common two-part public suffixes for accurate registrable domain extraction without large PSL blobs
const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'co.jp',
  'co.kr',
  'com.au',
  'net.au',
  'org.au',
  'com.br',
  'com.cn',
  'co.in',
  'co.nz',
  'co.za',
  'com.sg',
  'com.mx',
]);

export function parseHttpUrl(rawUrl: string): URL | null {
  if (!rawUrl || typeof rawUrl !== 'string' || rawUrl.length > 4096) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.hostname) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function isRestrictedUrl(rawUrl: string): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') return true;
  try {
    const parsed = new URL(rawUrl.trim());
    if (RESTRICTED_PROTOCOLS.has(parsed.protocol)) {
      return true;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return true;
    }
    const host = parsed.hostname.toLowerCase();
    if (RESTRICTED_HOSTS.has(host)) {
      return true;
    }
    if (host === 'chrome.google.com' && parsed.pathname.startsWith('/webstore')) {
      return true;
    }
    return false;
  } catch {
    return true;
  }
}

export function normalizeHostname(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/\.+$/, '');
}

export function isValidHostname(hostname: string): boolean {
  const clean = normalizeHostname(hostname);
  if (!clean || clean.length > 253) return false;
  if (clean === 'localhost' || isIpAddress(clean)) return true;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
    clean
  );
}

export function isIpAddress(hostname: string): boolean {
  const clean = normalizeHostname(hostname).replace(/^\[|\]$/g, '');
  // IPv4
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
    return clean.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  // IPv6
  if (clean.includes(':') && /^[0-9a-f:]+$/i.test(clean)) {
    return true;
  }
  return false;
}

export function getRegistrableDomain(hostname: string): string {
  const clean = normalizeHostname(hostname);
  if (!clean || clean === 'localhost' || isIpAddress(clean)) {
    return clean;
  }
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) {
    return parts.join('.');
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/**
 * Proper domain boundary check: returns true only when hostname equals domain
 * or is a direct/nested subdomain of domain (never substring match).
 */
export function isExactOrSubdomain(hostname: string, targetDomain: string): boolean {
  const host = normalizeHostname(hostname);
  const domain = normalizeHostname(targetDomain);
  if (!host || !domain) return false;
  return host === domain || host.endsWith(`.${domain}`);
}

export function isDomainInList(hostname: string, list: string[]): boolean {
  const host = normalizeHostname(hostname);
  if (!host) return false;
  return list.some((entry) => isExactOrSubdomain(host, entry));
}

/**
 * Sanitizes URLs before storage or display so sensitive query parameters,
 * credentials, or auth tokens are never persisted or logged.
 */
export function sanitizeUrl(rawUrl: string, stripAllQuery = false): string {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) {
    return '[invalid-or-restricted-url]';
  }

  const sanitized = new URL(parsed.origin + parsed.pathname);
  if (!stripAllQuery && parsed.search) {
    const safeParams = new URLSearchParams();
    parsed.searchParams.forEach((value, key) => {
      const lowerKey = key.toLowerCase();
      const isSensitive = SENSITIVE_QUERY_KEYS.some(
        (s) => lowerKey === s || lowerKey.includes(s)
      );
      if (isSensitive) {
        safeParams.set(key, '[REDACTED]');
      } else if (value.length > 80) {
        safeParams.set(key, `${value.slice(0, 32)}...[truncated]`);
      } else {
        safeParams.set(key, value);
      }
    });
    const qs = safeParams.toString();
    if (qs) {
      sanitized.search = `?${qs}`;
    }
  }
  return sanitized.toString();
}

export function sanitizeText(input: string, maxLength = 240): string {
  if (typeof input !== 'string') return '';
  return input
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLength);
}
