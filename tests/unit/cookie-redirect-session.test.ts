import { describe, expect, it } from 'vitest';
import { parseSetCookieMetadata } from '../../src/detection/cookie-auditor';
import { analyzeRedirectChain } from '../../src/detection/redirect-analyzer';
import { evaluateSessionBehavior } from '../../src/detection/session-detector';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';

describe('Redirect, Cookie Auditor, and Session-Theft Detectors', () => {
  it('flags multi-hop cross-domain redirect chains and open-redirect patterns', () => {
    const res = analyzeRedirectChain(
      1,
      [
        {
          sanitizedUrl: 'https://news.example/out?redirect=https%3A%2F%2Fbit.ly%2Fabc',
          hostname: 'news.example',
          statusCode: 302,
          timestamp: 1000,
        },
        {
          sanitizedUrl: 'https://bit.ly/abc',
          hostname: 'bit.ly',
          statusCode: 302,
          timestamp: 1200,
        },
        {
          sanitizedUrl: 'https://google-security.example/login',
          hostname: 'google-security.example',
          statusCode: 200,
          timestamp: 1500,
        },
      ],
      DEFAULT_SETTINGS
    );

    expect(res.hopCount).toBe(3);
    expect(res.hasShortener).toBe(true);
    expect(res.signals.some((s) => s.ruleId === 'SUSPICIOUS_REDIRECT_CHAIN')).toBe(true);
  });

  it('does not false-flag legitimate payment redirect to Stripe', () => {
    const res = analyzeRedirectChain(
      2,
      [
        {
          sanitizedUrl: 'https://merch-store.example/pay',
          hostname: 'merch-store.example',
          statusCode: 302,
          timestamp: 1000,
        },
        {
          sanitizedUrl: 'https://checkout.stripe.com/c/pay',
          hostname: 'checkout.stripe.com',
          statusCode: 200,
          timestamp: 1200,
        },
      ],
      DEFAULT_SETTINGS
    );

    expect(res.signals).toHaveLength(0);
  });

  it('audits Set-Cookie security flags while immediately redacting cookie values', () => {
    const secretToken = 'SUPER_SECRET_SESSION_VALUE_987654321';
    const finding = parseSetCookieMetadata(
      `session_id=${secretToken}; Domain=.app.example; Path=/`,
      'login.app.example',
      true,
      DEFAULT_SETTINGS
    );

    expect(finding).not.toBeNull();
    expect(finding!.name).toBe('session_id');
    expect(finding!.httpOnly).toBe(false);
    expect(finding!.secure).toBe(false);
    expect(finding!.overbroadScope).toBe(true);
    expect(finding!.signals.some((s) => s.ruleId === 'INSECURE_AUTH_COOKIE')).toBe(true);

    // Privacy invariant: cookie value must NEVER appear anywhere in serialized finding
    expect(JSON.stringify(finding)).not.toContain(secretToken);
  });

  it('correlates document.cookie reads with unexpected third-party transmissions', async () => {
    const now = Date.now();
    const signals = await evaluateSessionBehavior(
      'app.example',
      [
        { type: 'cookie_read', detail: 'Read #1', timestamp: now },
        { type: 'cookie_read', detail: 'Read #2', timestamp: now + 50 },
        {
          type: 'cookie_like_exfiltration',
          targetHost: 'session-exfil.example',
          detail: 'fetch() to session-exfil.example',
          timestamp: now + 200,
        },
      ],
      DEFAULT_SETTINGS
    );

    expect(signals.some((s) => s.ruleId === 'CORRELATED_SESSION_THEFT')).toBe(true);
    expect(signals.some((s) => s.ruleId === 'UNUSUAL_EXTERNAL_TRANSMISSION')).toBe(true);
  });

  it('does not false-flag modern SPAs like chatgpt.com or CSRF double-submit cookies', async () => {
    const now = Date.now();
    const spaSignals = await evaluateSessionBehavior(
      'chatgpt.com',
      [
        { type: 'cookie_read', detail: 'Read #1', timestamp: now },
        { type: 'cookie_read', detail: 'Read #2', timestamp: now + 30 },
        {
          type: 'dynamic_script_injection',
          targetHost: 'cdn.oaistatic.com',
          detail: 'App chunk',
          timestamp: now + 50,
        },
        {
          type: 'suspicious_beacon_or_xhr',
          targetHost: 'statsigapi.net',
          detail: 'Feature gate check',
          timestamp: now + 100,
        },
      ],
      DEFAULT_SETTINGS
    );
    expect(spaSignals).toHaveLength(0);

    const csrfCookie = parseSetCookieMetadata(
      '__Host-next-auth.csrf-token=synthetic_csrf_123; Path=/; Secure; SameSite=Lax',
      'chatgpt.com',
      true,
      DEFAULT_SETTINGS
    );
    expect(csrfCookie).not.toBeNull();
    expect(csrfCookie!.signals).toHaveLength(0);

    // SIDCC must not falsely match "sid" via substring matching
    const sidccCookie = parseSetCookieMetadata(
      'SIDCC=synthetic_google_cookie; Path=/; Secure',
      'google.com',
      true,
      DEFAULT_SETTINGS
    );
    expect(sidccCookie).not.toBeNull();
    expect(sidccCookie!.hasAuthLikeName).toBe(false);
    expect(sidccCookie!.signals).toHaveLength(0);

    // Real session cookies like connect.sid and PHPSESSID still match
    const realSid = parseSetCookieMetadata(
      'connect.sid=synthetic_sess; Path=/',
      'app.example',
      true,
      DEFAULT_SETTINGS
    );
    expect(realSid!.hasAuthLikeName).toBe(true);
    expect(realSid!.signals.some((s) => s.ruleId === 'INSECURE_AUTH_COOKIE')).toBe(true);
  });
});
