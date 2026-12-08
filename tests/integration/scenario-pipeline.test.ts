import { beforeEach, describe, expect, it } from 'vitest';
import { parseSetCookieMetadata } from '../../src/detection/cookie-auditor';
import { evaluatePhishingSignals } from '../../src/detection/phishing-detector';
import { analyzeRedirectChain } from '../../src/detection/redirect-analyzer';
import { calculateRiskAssessment } from '../../src/detection/risk-engine';
import { evaluateSessionBehavior } from '../../src/detection/session-detector';
import { analyzeUrl } from '../../src/detection/url-analyzer';
import { buildBlocklistDnrRules } from '../../src/protection/protection-rules';
import { createWarningForNavigation } from '../../src/protection/warning-manager';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import { clearMemoryStorageForTests } from '../../src/storage/database';
import {
  appendSecurityEvent,
  getDashboardMetrics,
  recordMonitoredWebsite,
} from '../../src/storage/event-storage';
import { handleLabRequest } from '../lab/test-server.mjs';

function invokeLabRoute(path: string): {
  status: number;
  headers: Record<string, string>;
  body: string;
} {
  let status = 200;
  let headers: Record<string, string> = {};
  let body = '';
  handleLabRequest(
    { url: path },
    {
      writeHead(code, h) {
        status = code;
        headers = Object.fromEntries(
          Object.entries(h).map(([k, v]) => [k.toLowerCase(), v])
        );
      },
      end(chunk = '') {
        body = chunk;
      },
    }
  );
  return { status, headers, body };
}

describe('End-to-End 10 Security Test Scenarios & Local Test Lab Integration', () => {
  const baseUrl = 'http://127.0.0.1:4173';

  beforeEach(() => {
    clearMemoryStorageForTests();
  });

  it('Scenario 1-3: Blocks fake Instagram, Google, and Discord test domains & creates warning entries', async () => {
    for (const target of [
      'https://instagrarn-login.example/accounts/login',
      'https://google-security.example/signin',
      'https://discord-gift.example/claim',
    ]) {
      const urlRes = await analyzeUrl(target, DEFAULT_SETTINGS);
      const assessment = calculateRiskAssessment(urlRes.signals, DEFAULT_SETTINGS);
      expect(assessment.autoBlock).toBe(true);
      expect(assessment.score).toBeGreaterThanOrEqual(80);

      const warning = await createWarningForNavigation({
        targetUrl: target,
        hostname: urlRes.hostname,
        assessment,
      });
      expect(warning.warningUrl).toContain('warning.html?id=');

      await appendSecurityEvent({
        timestamp: Date.now(),
        hostname: urlRes.hostname,
        sanitizedUrl: urlRes.sanitizedUrl,
        category: 'phishing',
        riskScore: assessment.score,
        riskLevel: assessment.level,
        reason: assessment.explanation[0],
        signals: assessment.signals,
        recommendedAction: assessment.recommendedAction,
        actionTaken: 'blocked',
      });
    }

    const metrics = await getDashboardMetrics(DEFAULT_SETTINGS);
    expect(metrics.threatsBlocked).toBe(3);
  });

  it('Scenario 4 & 9: Distinguishes suspicious multi-hop redirect chain from legitimate payment redirect', () => {
    const hop1 = invokeLabRoute('/redirect-hop-1');
    expect(hop1.status).toBe(302);
    const hop2Path = hop1.headers['location'];
    const hop2 = invokeLabRoute(hop2Path);
    expect(hop2.status).toBe(302);
    const hop3Path = hop2.headers['location'];

    const suspiciousChain = analyzeRedirectChain(
      10,
      [
        { sanitizedUrl: `${baseUrl}/redirect-hop-1`, hostname: '127.0.0.1', statusCode: 302, timestamp: 1000 },
        { sanitizedUrl: `${baseUrl}${hop2Path}`, hostname: '127.0.0.1', statusCode: 302, timestamp: 1100 },
        { sanitizedUrl: `${baseUrl}${hop3Path}`, hostname: '127.0.0.1', statusCode: 200, timestamp: 1200 },
      ],
      DEFAULT_SETTINGS
    );
    expect(suspiciousChain.signals.some((s) => s.ruleId === 'SUSPICIOUS_REDIRECT_CHAIN')).toBe(true);

    const payResp = invokeLabRoute('/legit-payment-redirect');
    expect(payResp.status).toBe(302);
    const stripeLoc = payResp.headers['location'];
    const legitChain = analyzeRedirectChain(
      11,
      [
        { sanitizedUrl: `${baseUrl}/legit-payment-redirect`, hostname: '127.0.0.1', statusCode: 302, timestamp: 1000 },
        { sanitizedUrl: stripeLoc, hostname: 'checkout.stripe.com', statusCode: 200, timestamp: 1100 },
      ],
      DEFAULT_SETTINGS
    );
    expect(legitChain.signals).toHaveLength(0);
  });

  it('Scenario 5: Detects external credential submission from /external-login test page', async () => {
    const resp = invokeLabRoute('/external-login');
    expect(resp.status).toBe(200);
    expect(resp.body).toContain('credential-drop.example');

    const urlAnalysis = await analyzeUrl('https://portal-check.example/login', DEFAULT_SETTINGS);
    const phish = evaluatePhishingSignals(
      {
        urlAnalysis,
        title: 'Sign in with Google',
        formSummary: {
          totalForms: 1,
          passwordFieldCount: 1,
          externalActionTargets: ['credential-drop.example'],
          insecureHttpAction: false,
          hiddenOrMisleadingLinks: 0,
          suspiciousBrandMentions: ['Google'],
        },
        visibleBrandText: ['Google'],
      },
      DEFAULT_SETTINGS
    );
    const assessment = calculateRiskAssessment(phish.signals, DEFAULT_SETTINGS);
    expect(assessment.score).toBeGreaterThanOrEqual(45);
    expect(assessment.shouldWarn).toBe(true);
  });

  it('Scenario 6 & 8: Flags correlated cookie exfiltration while allowing benign external scripts', async () => {
    const simResp = invokeLabRoute('/cookie-theft-sim');
    expect(simResp.status).toBe(200);
    expect(simResp.body).toContain('session-exfil.example');

    const now = Date.now();
    const theftSignals = await evaluateSessionBehavior(
      '127.0.0.1',
      [
        { type: 'cookie_read', detail: 'Read 1', timestamp: now },
        { type: 'cookie_read', detail: 'Read 2', timestamp: now + 20 },
        {
          type: 'cookie_like_exfiltration',
          targetHost: 'session-exfil.example',
          detail: 'sendBeacon to session-exfil.example',
          timestamp: now + 150,
        },
      ],
      DEFAULT_SETTINGS
    );
    expect(theftSignals.some((s) => s.ruleId === 'CORRELATED_SESSION_THEFT')).toBe(true);

    // Scenario 8: benign external CDN script with zero cookie access
    const legitResp = invokeLabRoute('/legit-external-scripts');
    expect(legitResp.status).toBe(200);
    const benignSignals = await evaluateSessionBehavior(
      'daily-news.example',
      [
        {
          type: 'dynamic_script_injection',
          targetHost: 'cdn.jsdelivr.net',
          detail: 'Article widget',
          timestamp: now,
        },
      ],
      DEFAULT_SETTINGS
    );
    const benignAssessment = calculateRiskAssessment(benignSignals, DEFAULT_SETTINGS);
    expect(benignAssessment.autoBlock).toBe(false);
    expect(benignAssessment.level).toBe('LOW');
  });

  it('Scenario 7: Audits Set-Cookie from /insecure-cookie endpoint without storing token value', () => {
    const resp = invokeLabRoute('/insecure-cookie');
    const setCookie = resp.headers['set-cookie'];
    const finding = parseSetCookieMetadata(setCookie, '127.0.0.1', false, DEFAULT_SETTINGS);

    expect(finding).not.toBeNull();
    expect(finding!.name).toBe('session_demo_id');
    expect(finding!.httpOnly).toBe(false);
    expect(finding!.secure).toBe(false);
    expect(JSON.stringify(finding)).not.toContain('SYNTHETIC_TEST_TOKEN_DO_NOT_LOG');
  });

  it('Scenario 10: Blocks known malicious test domain and builds DNR rules', async () => {
    const urlRes = await analyzeUrl('https://malicious-test.example/payload', DEFAULT_SETTINGS);
    const assessment = calculateRiskAssessment(urlRes.signals, DEFAULT_SETTINGS);
    expect(assessment.autoBlock).toBe(true);

    const dnrRules = buildBlocklistDnrRules(['malicious-test.example']);
    expect(dnrRules).toHaveLength(1);
    expect(dnrRules[0].action.type).toBe('redirect');
    expect(dnrRules[0].condition.urlFilter).toBe('||malicious-test.example^');

    await recordMonitoredWebsite('127.0.0.1');
    const metrics = await getDashboardMetrics(DEFAULT_SETTINGS);
    expect(metrics.websitesMonitored).toBe(1);
  });
});
