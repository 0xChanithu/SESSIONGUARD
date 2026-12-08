import { describe, expect, it } from 'vitest';
import { evaluatePhishingSignals } from '../../src/detection/phishing-detector';
import { analyzeUrl } from '../../src/detection/url-analyzer';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';

describe('Phishing Detection Engine', () => {
  it('detects external credential submission on unverified domain', async () => {
    const urlAnalysis = await analyzeUrl('https://portal-verify.example/login', DEFAULT_SETTINGS);
    const result = evaluatePhishingSignals(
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

    expect(result.confidence).toBe('high');
    expect(result.signals.some((s) => s.ruleId === 'EXTERNAL_LOGIN_FORM')).toBe(true);
    expect(result.signals.some((s) => s.ruleId === 'MODERATE_BRAND_SIMILARITY')).toBe(true);
  });

  it('never classifies a site as malicious from visual/brand text alone without forms or domain impersonation', async () => {
    const urlAnalysis = await analyzeUrl('https://tech-blog.example/review-instagram', DEFAULT_SETTINGS);
    const result = evaluatePhishingSignals(
      {
        urlAnalysis,
        title: 'Instagram Login UX Review',
        formSummary: {
          totalForms: 0,
          passwordFieldCount: 0,
          externalActionTargets: [],
          insecureHttpAction: false,
          hiddenOrMisleadingLinks: 0,
          suspiciousBrandMentions: ['Instagram'],
        },
        visibleBrandText: ['Instagram'],
      },
      DEFAULT_SETTINGS
    );

    expect(result.signals).toHaveLength(0);
    expect(result.confidence).toBe('none');
  });

  it('does not penalize legitimate OAuth / Stripe form targets', async () => {
    const urlAnalysis = await analyzeUrl('https://shop-demo.example/checkout', DEFAULT_SETTINGS);
    const result = evaluatePhishingSignals(
      {
        urlAnalysis,
        title: 'Checkout',
        formSummary: {
          totalForms: 1,
          passwordFieldCount: 1,
          externalActionTargets: ['checkout.stripe.com', 'accounts.google.com'],
          insecureHttpAction: false,
          hiddenOrMisleadingLinks: 0,
          suspiciousBrandMentions: [],
        },
      },
      DEFAULT_SETTINGS
    );

    expect(result.signals.some((s) => s.ruleId === 'EXTERNAL_LOGIN_FORM')).toBe(false);
  });
});
