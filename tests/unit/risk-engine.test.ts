import { describe, expect, it } from 'vitest';
import { calculateRiskAssessment } from '../../src/detection/risk-engine';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import type { DetectionSignal } from '../../src/shared/types';

describe('Risk Scoring Engine', () => {
  it('deduplicates identical dedupeKeys and caps score at 100', () => {
    const signals: DetectionSignal[] = [
      {
        ruleId: 'KNOWN_MALICIOUS_DOMAIN',
        category: 'malicious_domain',
        weight: 60,
        reason: 'Known malicious',
        timestamp: 1,
        dedupeKey: 'dup:1',
        highConfidenceBlock: true,
      },
      {
        ruleId: 'KNOWN_MALICIOUS_DOMAIN',
        category: 'malicious_domain',
        weight: 60,
        reason: 'Duplicate signal',
        timestamp: 2,
        dedupeKey: 'dup:1',
        highConfidenceBlock: true,
      },
      {
        ruleId: 'STRONG_BRAND_IMPERSONATION',
        category: 'phishing',
        weight: 35,
        reason: 'Brand impersonation',
        timestamp: 3,
        dedupeKey: 'brand:1',
      },
      {
        ruleId: 'EXTERNAL_LOGIN_FORM',
        category: 'credential_harvesting',
        weight: 25,
        reason: 'External form',
        timestamp: 4,
        dedupeKey: 'form:1',
      },
    ];

    const res = calculateRiskAssessment(signals, DEFAULT_SETTINGS);
    expect(res.score).toBe(100);
    expect(res.level).toBe('CRITICAL');
    expect(res.autoBlock).toBe(true);
    expect(res.signals).toHaveLength(3);
  });

  it('warns but never auto-blocks when score comes only from weak/heuristic indicators', () => {
    const weakSignals: DetectionSignal[] = [
      {
        ruleId: 'URL_SHORTENER',
        category: 'malicious_link',
        weight: 15,
        reason: 'Shortener',
        timestamp: 1,
        dedupeKey: 's1',
      },
      {
        ruleId: 'EXCESSIVE_SUBDOMAINS',
        category: 'phishing',
        weight: 15,
        reason: 'Many subdomains',
        timestamp: 2,
        dedupeKey: 's2',
      },
      {
        ruleId: 'SUSPICIOUS_REDIRECT_CHAIN',
        category: 'suspicious_redirect',
        weight: 20,
        reason: '3 hops',
        timestamp: 3,
        dedupeKey: 's3',
      },
      {
        ruleId: 'INSECURE_AUTH_COOKIE',
        category: 'cookie_security',
        weight: 15,
        reason: 'Missing HttpOnly',
        timestamp: 4,
        dedupeKey: 's4',
      },
    ];

    const res = calculateRiskAssessment(weakSignals, DEFAULT_SETTINGS);
    expect(res.score).toBeGreaterThanOrEqual(60);
    expect(res.shouldWarn).toBe(true);
    expect(res.autoBlock).toBe(false);
  });
});
