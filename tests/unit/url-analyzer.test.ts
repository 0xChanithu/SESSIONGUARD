import { describe, expect, it } from 'vitest';
import { analyzeUrl } from '../../src/detection/url-analyzer';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import { isExactOrSubdomain, isRestrictedUrl } from '../../src/shared/validation';

describe('URL Analyzer & Hostname Parsing', () => {
  it('uses strict domain boundary matching rather than substring matching', () => {
    expect(isExactOrSubdomain('accounts.google.com', 'google.com')).toBe(true);
    expect(isExactOrSubdomain('google.com.evil.example', 'google.com')).toBe(false);
    expect(isExactOrSubdomain('notinstagram.com', 'instagram.com')).toBe(false);
  });

  it('never scans restricted Chrome internal or extension URLs', async () => {
    expect(isRestrictedUrl('chrome://settings')).toBe(true);
    expect(isRestrictedUrl('chrome-extension://abcdef/dashboard.html')).toBe(true);
    expect(isRestrictedUrl('https://chromewebstore.google.com/detail/test')).toBe(true);

    const res = await analyzeUrl('chrome://settings', DEFAULT_SETTINGS);
    expect(res.valid).toBe(false);
    expect(res.isRestricted).toBe(true);
    expect(res.signals).toHaveLength(0);
  });

  it('detects fake Instagram typosquatting domain (instagrarn-login.example)', async () => {
    const res = await analyzeUrl('https://instagrarn-login.example/accounts/login', DEFAULT_SETTINGS);
    expect(res.valid).toBe(true);
    expect(res.knownMaliciousMatch).toBeDefined();
    expect(res.impersonatedBrand?.brand).toBe('Instagram');
    expect(res.signals.some((s) => s.ruleId === 'KNOWN_MALICIOUS_DOMAIN')).toBe(true);
  });

  it('detects fake Google authentication domain (google-security.example)', async () => {
    const res = await analyzeUrl('https://google-security.example/signin', DEFAULT_SETTINGS);
    expect(res.impersonatedBrand?.brand).toBe('Google');
    expect(res.signals.some((s) => s.ruleId === 'STRONG_BRAND_IMPERSONATION')).toBe(true);
  });

  it('detects fake Discord verification domain (discord-gift.example)', async () => {
    const res = await analyzeUrl('https://discord-gift.example/claim', DEFAULT_SETTINGS);
    expect(res.impersonatedBrand?.brand).toBe('Discord');
    expect(res.signals.length).toBeGreaterThanOrEqual(2);
  });

  it('never classifies official brand domains as malicious', async () => {
    for (const url of [
      'https://www.instagram.com/accounts/login/',
      'https://accounts.google.com/v3/signin',
      'https://discord.com/login',
      'https://www.paypal.com/signin',
      'https://login.microsoftonline.com/',
    ]) {
      const res = await analyzeUrl(url, DEFAULT_SETTINGS);
      expect(res.signals).toHaveLength(0);
      expect(res.impersonatedBrand).toBeUndefined();
    }
  });

  it('detects IP-address URLs, shorteners, punycode, @-obfuscation, and redirect params', async () => {
    const ipRes = await analyzeUrl('http://198.51.100.42/login', DEFAULT_SETTINGS);
    expect(ipRes.isIpAddress).toBe(true);
    expect(ipRes.signals.some((s) => s.ruleId === 'IP_ADDRESS_URL')).toBe(true);

    const shortRes = await analyzeUrl('https://bit.ly/3xyz999', DEFAULT_SETTINGS);
    expect(shortRes.isShortener).toBe(true);
    expect(shortRes.signals.some((s) => s.ruleId === 'URL_SHORTENER')).toBe(true);

    const punyRes = await analyzeUrl('https://xn--gogle-1qa.example/auth', DEFAULT_SETTINGS);
    expect(punyRes.hasPunycodeOrHomoglyph).toBe(true);
    expect(punyRes.signals.some((s) => s.ruleId === 'HOMOGLYPH_OR_PUNYCODE')).toBe(true);

    const obfRes = await analyzeUrl(
      'https://instagram.com@evil-login.example/signin?next=https://credential-drop.example/p',
      DEFAULT_SETTINGS
    );
    expect(obfRes.hasObfuscatedEncoding).toBe(true);
    expect(obfRes.hasSuspiciousRedirectParam).toBe(true);
  });
});
