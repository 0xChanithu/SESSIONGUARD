import { beforeEach, describe, expect, it } from 'vitest';
import { parseSetCookieMetadata } from '../../src/detection/cookie-auditor';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import { validateRuntimeMessage } from '../../src/shared/messaging';
import { isRestrictedUrl, sanitizeUrl } from '../../src/shared/validation';
import { clearMemoryStorageForTests } from '../../src/storage/database';
import { appendSecurityEvent, getEvents } from '../../src/storage/event-storage';

describe('Privacy & Component Security Controls', () => {
  beforeEach(() => {
    clearMemoryStorageForTests();
  });

  it('redacts sensitive query parameters and credentials from stored URLs', async () => {
    const secretUrl =
      'https://user:superpass@auth-check.example/callback?access_token=SECRET_JWT_123&code=OAUTH99&page=2';
    const sanitized = sanitizeUrl(secretUrl, false);

    expect(sanitized).not.toContain('superpass');
    expect(sanitized).not.toContain('SECRET_JWT_123');
    expect(sanitized).not.toContain('OAUTH99');
    expect(sanitized).toContain('REDACTED');
    expect(sanitized).toContain('page=2');

    // Full redaction mode strips query string completely
    const stripped = sanitizeUrl(secretUrl, true);
    expect(stripped).toBe('https://auth-check.example/callback');

    await appendSecurityEvent({
      timestamp: Date.now(),
      hostname: 'auth-check.example',
      sanitizedUrl: secretUrl,
      category: 'malicious_link',
      riskScore: 45,
      riskLevel: 'MEDIUM',
      reason: 'Redirect check',
      signals: [],
      recommendedAction: 'Verify link',
      actionTaken: 'warned',
    });

    const stored = await getEvents();
    expect(stored[0].sanitizedUrl).toBe('https://auth-check.example/callback');
    expect(JSON.stringify(stored)).not.toContain('SECRET_JWT_123');
  });

  it('never stores or leaks raw cookie values during Set-Cookie auditing', () => {
    const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE_SESSION_PAYLOAD';
    const finding = parseSetCookieMetadata(
      `auth_token=${token}; HttpOnly; SameSite=Lax; Path=/`,
      'example.com',
      true,
      DEFAULT_SETTINGS
    );
    expect(finding).not.toBeNull();
    expect(JSON.stringify(finding)).not.toContain(token);
  });

  it('rejects forged privileged runtime messages sent from web tabs while allowing extension tabs', () => {
    const prevChrome = (globalThis as unknown as { chrome?: unknown }).chrome;
    (globalThis as unknown as { chrome: unknown }).chrome = {
      runtime: { id: 'sg-ext-id' },
    };

    try {
      const forgedSender = {
        id: 'sg-ext-id',
        tab: { id: 42 } as chrome.tabs.Tab,
        url: 'https://evil-page.example/',
        origin: 'https://evil-page.example',
      } as chrome.runtime.MessageSender;

      for (const type of [
        'GET_DASHBOARD_STATE',
        'UPDATE_SETTINGS',
        'CLEAR_ALL_EVENTS',
        'TOGGLE_PAUSE',
      ] as const) {
        const res = validateRuntimeMessage({ type }, forgedSender);
        expect(res.valid).toBe(false);
      }

      // Extension pages opened in a Chrome tab (dashboard.html#report, warning.html) have sender.tab set
      const dashboardTabSender = {
        id: 'sg-ext-id',
        tab: { id: 99 } as chrome.tabs.Tab,
        url: 'chrome-extension://sg-ext-id/dashboard.html#report',
        origin: 'chrome-extension://sg-ext-id',
      } as chrome.runtime.MessageSender;

      expect(
        validateRuntimeMessage({ type: 'GET_DASHBOARD_STATE' }, dashboardTabSender).valid
      ).toBe(true);

      // Content scripts are allowed to send unprivileged telemetry messages
      const allowedTelemetry = validateRuntimeMessage(
        {
          type: 'CHECK_LINK_BEFORE_NAVIGATE',
          payload: { href: 'https://example.com', sourceUrl: 'https://example.org' },
        },
        forgedSender
      );
      expect(allowedTelemetry.valid).toBe(true);
    } finally {
      (globalThis as unknown as { chrome?: unknown }).chrome = prevChrome;
    }
  });

  it('refuses restricted internal browser URLs', () => {
    for (const url of [
      'chrome://extensions',
      'edge://settings',
      'about:blank',
      'file:///C:/Users/User/secret.html',
      'https://chrome.google.com/webstore/detail/xyz',
      'https://chromewebstore.google.com/',
    ]) {
      expect(isRestrictedUrl(url)).toBe(true);
    }
  });
});
