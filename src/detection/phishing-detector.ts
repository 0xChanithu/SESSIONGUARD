import { TRUSTED_BRANDS } from '../shared/constants';
import type {
  DetectionSignal,
  FormAnalysisSummary,
  PhishingAnalysisResult,
  SessionGuardSettings,
  UrlAnalysisResult,
} from '../shared/types';
import { getRegistrableDomain, isExactOrSubdomain, normalizeHostname } from '../shared/validation';
import {
  isOfficialTrustedDomain,
  isTrustedPaymentOrAuthProvider,
} from './threat-intelligence';

function getWeight(settings: SessionGuardSettings, ruleId: string, fallback: number): number {
  if (settings.enabledRules[ruleId] === false) return 0;
  return settings.ruleWeights[ruleId] ?? fallback;
}

export interface PagePhishingContext {
  urlAnalysis: UrlAnalysisResult;
  title: string;
  formSummary: FormAnalysisSummary;
  visibleBrandText?: string[];
}

export function evaluatePhishingSignals(
  ctx: PagePhishingContext,
  settings: SessionGuardSettings
): PhishingAnalysisResult {
  const { urlAnalysis, title, formSummary, visibleBrandText = [] } = ctx;
  const signals: DetectionSignal[] = [];
  const now = Date.now();

  if (!urlAnalysis.valid || urlAnalysis.isRestricted) {
    return { confidence: 'none', signals, formSummary };
  }

  const host = normalizeHostname(urlAnalysis.hostname);
  const officialBrand = isOfficialTrustedDomain(host);
  const registrable = urlAnalysis.registrableDomain;

  // Never classify an official brand domain or user-allowlisted domain as phishing
  if (officialBrand || settings.allowlist.some((d) => isExactOrSubdomain(host, d))) {
    return { confidence: 'none', signals, formSummary };
  }

  // 1. Check insecure password form (HTTP page or HTTP form action)
  const isLocalhost = host === 'localhost' || host === '127.0.0.1';
  if (
    formSummary.passwordFieldCount > 0 &&
    (urlAnalysis.protocol === 'http:' || formSummary.insecureHttpAction) &&
    !isLocalhost
  ) {
    const weight = getWeight(settings, 'INSECURE_LOGIN_FORM', 30);
    if (weight > 0) {
      signals.push({
        ruleId: 'INSECURE_LOGIN_FORM',
        category: 'credential_harvesting',
        weight,
        reason: 'Password form presented or submitted over unencrypted HTTP',
        detail: `${formSummary.passwordFieldCount} password field(s) on ${host}`,
        timestamp: now,
        dedupeKey: `insecure_login:${registrable}`,
      });
    }
  }

  // 2. Check external credential form submission
  const suspiciousExternalTargets = formSummary.externalActionTargets.filter((targetHost) => {
    const targetReg = getRegistrableDomain(targetHost);
    if (targetReg === registrable) return false;
    // Allow recognized OAuth / payment providers
    if (isTrustedPaymentOrAuthProvider(targetHost) || isOfficialTrustedDomain(targetHost)) {
      return false;
    }
    return true;
  });

  if (formSummary.passwordFieldCount > 0 && suspiciousExternalTargets.length > 0) {
    const weight = getWeight(settings, 'EXTERNAL_LOGIN_FORM', 25);
    if (weight > 0) {
      signals.push({
        ruleId: 'EXTERNAL_LOGIN_FORM',
        category: 'credential_harvesting',
        weight,
        reason: `Login form submits credentials to external domain (${suspiciousExternalTargets.join(', ')})`,
        detail: `Page host ${host} -> form target ${suspiciousExternalTargets.join(', ')}`,
        timestamp: now,
        dedupeKey: `ext_form:${registrable}:${suspiciousExternalTargets[0]}`,
      });
    }
  }

  // 3. Hidden or misleading links
  if (formSummary.hiddenOrMisleadingLinks > 0) {
    const weight = getWeight(settings, 'HIDDEN_MISLEADING_LINKS', 15);
    if (weight > 0) {
      signals.push({
        ruleId: 'HIDDEN_MISLEADING_LINKS',
        category: 'phishing',
        weight,
        reason: `Detected ${formSummary.hiddenOrMisleadingLinks} link(s) whose visible destination differs from href target`,
        timestamp: now,
        dedupeKey: `misleading_links:${registrable}`,
      });
    }
  }

  // 4. Correlated brand impersonation on page with password collection
  // Important rule: Never classify a site as malicious solely from visual/text similarity!
  // Only score when password collection or domain impersonation co-occurs with brand login cues.
  const combinedText = `${title} ${visibleBrandText.join(' ')} ${formSummary.suspiciousBrandMentions.join(' ')}`.toLowerCase();
  let matchedPageBrand: string | undefined = urlAnalysis.impersonatedBrand?.brand;

  if (!matchedPageBrand && formSummary.passwordFieldCount > 0) {
    for (const brand of TRUSTED_BRANDS) {
      const hasBrandLoginCue = brand.loginKeywords.some((kw) => combinedText.includes(kw));
      if (hasBrandLoginCue) {
        matchedPageBrand = brand.name;
        const weight = getWeight(settings, 'MODERATE_BRAND_SIMILARITY', 20);
        if (weight > 0) {
          signals.push({
            ruleId: 'MODERATE_BRAND_SIMILARITY',
            category: 'phishing',
            weight,
            reason: `Login form references ${brand.name} branding on an unverified domain (${host})`,
            detail: `Expected official domains: ${brand.officialDomains.join(', ')}`,
            timestamp: now,
            dedupeKey: `brand_page:${brand.name}:${registrable}`,
          });
        }
        break;
      }
    }
  }

  let confidence: PhishingAnalysisResult['confidence'] = 'none';
  if (signals.length >= 2 || (urlAnalysis.impersonatedBrand && formSummary.passwordFieldCount > 0)) {
    confidence = 'high';
  } else if (signals.length === 1 || urlAnalysis.impersonatedBrand) {
    confidence = 'medium';
  }

  return {
    impersonatedBrand: matchedPageBrand,
    confidence,
    signals,
    formSummary,
  };
}
