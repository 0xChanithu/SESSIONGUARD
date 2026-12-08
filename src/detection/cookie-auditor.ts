import type {
  CookieAuditFinding,
  DetectionSignal,
  SessionGuardSettings,
} from '../shared/types';
import { getRegistrableDomain, normalizeHostname } from '../shared/validation';

const AUTH_COOKIE_EXACT_OR_SUFFIX = [
  'phpsessid',
  'jsessionid',
  'aspsessionid',
  'connect.sid',
  'sessionid',
  'session_id',
];

const AUTH_COOKIE_TOKEN_REGEX =
  /(?:^|[._-])(session|sess|sid|auth|token|jwt|access|refresh|sso)(?:$|[._-])/i;

function isAuthLikeCookieName(name: string): boolean {
  const lower = name.toLowerCase();
  // Double-submit CSRF/XSRF cookies are intentionally readable by client scripts (not HttpOnly)
  if (lower.includes('csrf') || lower.includes('xsrf')) {
    return false;
  }
  if (AUTH_COOKIE_EXACT_OR_SUFFIX.some((exact) => lower === exact || lower.endsWith(exact))) {
    return true;
  }
  return AUTH_COOKIE_TOKEN_REGEX.test(lower);
}

export const COOKIE_ATTRIBUTE_EXPLANATIONS = {
  httpOnly:
    'HttpOnly prevents client-side JavaScript (document.cookie) from reading the cookie, mitigating XSS session theft.',
  secure:
    'Secure ensures the browser only transmits the cookie over encrypted HTTPS connections.',
  sameSite:
    'SameSite controls whether cookies are sent on cross-site requests (Strict/Lax protect against CSRF; None requires Secure).',
  domainScope:
    'A broad Domain attribute (e.g., parent domain) shares the cookie with all subdomains, expanding attack surface.',
  pathScope:
    'Path=/ exposes the cookie across all routes on the host rather than limiting it to authentication paths.',
  expiration:
    'Long-lived persistent expiration keeps session tokens valid after browser restart; session cookies expire on close.',
};

function getWeight(settings: SessionGuardSettings, ruleId: string, fallback: number): number {
  if (settings.enabledRules[ruleId] === false) return 0;
  return settings.ruleWeights[ruleId] ?? fallback;
}

/**
 * Parses a single Set-Cookie header string while IMMEDIATELY redacting and discarding
 * the cookie value so no session ID or token ever enters memory beyond initial split.
 */
export function parseSetCookieMetadata(
  rawSetCookieHeader: string,
  requestHostname: string,
  isHttps: boolean,
  settings: SessionGuardSettings
): CookieAuditFinding | null {
  if (!rawSetCookieHeader || typeof rawSetCookieHeader !== 'string') {
    return null;
  }

  const segments = rawSetCookieHeader.split(';').map((s) => s.trim()).filter(Boolean);
  if (segments.length === 0) return null;

  // First segment is name=value -> extract ONLY the name and discard the value immediately
  const eqIndex = segments[0].indexOf('=');
  const cookieName = (eqIndex >= 0 ? segments[0].slice(0, eqIndex) : segments[0]).trim();
  if (!cookieName) return null;

  let httpOnly = false;
  let secure = false;
  let sameSite: CookieAuditFinding['sameSite'] = 'Unspecified';
  let domain = normalizeHostname(requestHostname);
  let hasExplicitDomain = false;
  let path = '/';
  let expires: string | undefined;

  for (let i = 1; i < segments.length; i++) {
    const attr = segments[i];
    const sep = attr.indexOf('=');
    const key = (sep >= 0 ? attr.slice(0, sep) : attr).trim().toLowerCase();
    const val = sep >= 0 ? attr.slice(sep + 1).trim() : '';

    if (key === 'httponly') {
      httpOnly = true;
    } else if (key === 'secure') {
      secure = true;
    } else if (key === 'samesite') {
      const normalized = val.toLowerCase();
      if (normalized === 'strict') sameSite = 'Strict';
      else if (normalized === 'lax') sameSite = 'Lax';
      else if (normalized === 'none') sameSite = 'None';
    } else if (key === 'domain' && val) {
      domain = normalizeHostname(val.replace(/^\./, ''));
      hasExplicitDomain = true;
    } else if (key === 'path' && val) {
      path = val;
    } else if (key === 'expires' && val) {
      expires = val;
    } else if (key === 'max-age' && val) {
      expires = `Max-Age=${val}s`;
    }
  }

  return buildCookieFinding(
    {
      name: cookieName,
      domain,
      hasExplicitDomain,
      path,
      httpOnly,
      secure,
      sameSite,
      expires,
    },
    requestHostname,
    isHttps,
    settings
  );
}

export function auditChromeCookieMetadata(
  cookie: chrome.cookies.Cookie,
  requestHostname: string,
  isHttps: boolean,
  settings: SessionGuardSettings
): CookieAuditFinding {
  // Never access or store cookie.value!
  const cleanDomain = normalizeHostname(cookie.domain.replace(/^\./, ''));
  const sameSiteMap: Record<string, CookieAuditFinding['sameSite']> = {
    strict: 'Strict',
    lax: 'Lax',
    no_restriction: 'None',
    unspecified: 'Unspecified',
  };

  return buildCookieFinding(
    {
      name: cookie.name,
      domain: cleanDomain,
      hasExplicitDomain: !cookie.hostOnly,
      path: cookie.path || '/',
      httpOnly: cookie.httpOnly,
      secure: cookie.secure,
      sameSite: sameSiteMap[cookie.sameSite] ?? 'Unspecified',
      expires: cookie.expirationDate
        ? new Date(cookie.expirationDate * 1000).toISOString()
        : 'Session',
    },
    requestHostname,
    isHttps,
    settings
  );
}

function buildCookieFinding(
  meta: {
    name: string;
    domain: string;
    hasExplicitDomain: boolean;
    path: string;
    httpOnly: boolean;
    secure: boolean;
    sameSite: CookieAuditFinding['sameSite'];
    expires?: string;
  },
  requestHostname: string,
  isHttps: boolean,
  settings: SessionGuardSettings
): CookieAuditFinding {
  const hasAuthLikeName = isAuthLikeCookieName(meta.name);
  const warnings: string[] = [];
  const signals: DetectionSignal[] = [];
  const now = Date.now();
  const host = normalizeHostname(requestHostname);
  const registrable = getRegistrableDomain(host);

  const overbroadDomain =
    meta.hasExplicitDomain &&
    meta.domain === registrable &&
    host !== registrable &&
    host.endsWith(`.${registrable}`);
  const overbroadScope = overbroadDomain || (hasAuthLikeName && meta.path === '/' && meta.hasExplicitDomain);

  if (hasAuthLikeName && !meta.httpOnly) {
    warnings.push('Auth-like cookie is missing HttpOnly flag (readable by page scripts)');
  }
  if ((hasAuthLikeName || isHttps) && !meta.secure) {
    warnings.push('Cookie is missing Secure flag (could be sent over unencrypted HTTP)');
  }
  if (meta.sameSite === 'Unspecified') {
    warnings.push('SameSite attribute is unspecified (relies on browser default Lax)');
  } else if (meta.sameSite === 'None' && !meta.secure) {
    warnings.push('SameSite=None configured without Secure flag');
  }
  if (overbroadScope) {
    warnings.push(`Cookie scope covers entire domain (${meta.domain}, path ${meta.path})`);
  }

  // Only emit risk signals for auth-like cookies missing core protections (warnings, not attack proof)
  if (hasAuthLikeName && (!meta.httpOnly || !meta.secure)) {
    const weight = getWeight(settings, 'INSECURE_AUTH_COOKIE', 15);
    if (weight > 0) {
      signals.push({
        ruleId: 'INSECURE_AUTH_COOKIE',
        category: 'cookie_security',
        weight,
        reason: `Authentication-like cookie "${meta.name}" is missing ${
          !meta.httpOnly && !meta.secure
            ? 'HttpOnly and Secure'
            : !meta.httpOnly
            ? 'HttpOnly'
            : 'Secure'
        } attribute(s)`,
        detail: 'Configuration warning (does not prove active compromise)',
        timestamp: now,
        dedupeKey: `cookie_insecure:${registrable}:${meta.name}`,
      });
    }
  }

  if (hasAuthLikeName && overbroadScope) {
    const weight = getWeight(settings, 'OVERBROAD_COOKIE_SCOPE', 10);
    if (weight > 0) {
      signals.push({
        ruleId: 'OVERBROAD_COOKIE_SCOPE',
        category: 'cookie_security',
        weight,
        reason: `Auth-like cookie "${meta.name}" has broad domain/path scope (${meta.domain}${meta.path})`,
        timestamp: now,
        dedupeKey: `cookie_scope:${registrable}:${meta.name}`,
      });
    }
  }

  return {
    name: meta.name,
    domain: meta.domain,
    path: meta.path,
    httpOnly: meta.httpOnly,
    secure: meta.secure,
    sameSite: meta.sameSite,
    expires: meta.expires,
    hasAuthLikeName,
    overbroadScope,
    warnings,
    explanations: COOKIE_ATTRIBUTE_EXPLANATIONS,
    signals,
  };
}
