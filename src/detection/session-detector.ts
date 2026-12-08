import type {
  DetectionSignal,
  SessionBehaviorSignal,
  SessionGuardSettings,
} from '../shared/types';
import { getRegistrableDomain, normalizeHostname } from '../shared/validation';
import {
  isOfficialTrustedDomain,
  isRecognizedInfrastructureDomain,
  isTrustedPaymentOrAuthProvider,
  lookupThreatIntelligence,
} from './threat-intelligence';

function getWeight(settings: SessionGuardSettings, ruleId: string, fallback: number): number {
  if (settings.enabledRules[ruleId] === false) return 0;
  return settings.ruleWeights[ruleId] ?? fallback;
}

/**
 * Evaluates observable script behavior signals for session-theft indicators.
 * Individual signals are treated as low/medium evidence; correlated multi-signal
 * activity (e.g. cookie read + unexpected third-party exfiltration call) raises a
 * higher-severity correlated indicator.
 */
export async function evaluateSessionBehavior(
  pageHostname: string,
  observedSignals: SessionBehaviorSignal[],
  settings: SessionGuardSettings
): Promise<DetectionSignal[]> {
  const host = normalizeHostname(pageHostname);
  const registrable = getRegistrableDomain(host);
  const now = Date.now();
  const output: DetectionSignal[] = [];

  if (!host || observedSignals.length === 0) {
    return output;
  }

  // Skip trusted allowlisted or official domains unless malicious destination is contacted
  const isPageAllowlisted =
    Boolean(isOfficialTrustedDomain(host)) ||
    settings.allowlist.some((d) => getRegistrableDomain(d) === registrable);

  const cookieReads = observedSignals.filter((s) => s.type === 'cookie_read');
  const scriptInjections = observedSignals.filter((s) => s.type === 'dynamic_script_injection');
  const externalTransmissions = observedSignals.filter(
    (s) => s.type === 'cookie_like_exfiltration' || s.type === 'suspicious_beacon_or_xhr'
  );

  // Filter third-party targets to exclude same registrable domain and recognized auth/CDN/analytics safely
  const unexpectedThirdPartyTargets: string[] = [];
  let maliciousTargetMatch: string | undefined;

  for (const sig of externalTransmissions) {
    if (!sig.targetHost) continue;
    const targetReg = getRegistrableDomain(sig.targetHost);
    if (targetReg === registrable) continue;

    const intel = await lookupThreatIntelligence(sig.targetHost, settings);
    if (intel.status === 'malicious') {
      maliciousTargetMatch = sig.targetHost;
      unexpectedThirdPartyTargets.push(sig.targetHost);
      continue;
    }

    if (
      isTrustedPaymentOrAuthProvider(sig.targetHost) ||
      isOfficialTrustedDomain(sig.targetHost) ||
      isRecognizedInfrastructureDomain(sig.targetHost)
    ) {
      continue;
    }

    unexpectedThirdPartyTargets.push(sig.targetHost);
  }

  // 1. Excessive document.cookie reads on non-allowlisted pages
  if (!isPageAllowlisted && cookieReads.length >= 6) {
    const weight = getWeight(settings, 'SUSPICIOUS_COOKIE_ACCESS', 20);
    if (weight > 0) {
      output.push({
        ruleId: 'SUSPICIOUS_COOKIE_ACCESS',
        category: 'session_theft',
        weight,
        reason: `Observed ${cookieReads.length} script read accesses to document.cookie`,
        detail: 'Best-effort indicator: HttpOnly cookies remain inaccessible to page scripts',
        timestamp: now,
        dedupeKey: `cookie_read:${registrable}`,
      });
    }
  }

  // 2. Dynamic external script injection from unrecognized third-party hosts
  const unrecognizedScriptTargets = Array.from(
    new Set(
      scriptInjections
        .map((s) => s.targetHost)
        .filter((h): h is string =>
          Boolean(
            h &&
              !isRecognizedInfrastructureDomain(h) &&
              !isOfficialTrustedDomain(h) &&
              !isTrustedPaymentOrAuthProvider(h)
          )
        )
    )
  );
  if (!isPageAllowlisted && unrecognizedScriptTargets.length > 0 && (cookieReads.length >= 1 || unrecognizedScriptTargets.length >= 2)) {
    const targets = unrecognizedScriptTargets.join(', ');
    const weight = getWeight(settings, 'SUSPICIOUS_SCRIPT_INJECTION', 20);
    if (weight > 0) {
      output.push({
        ruleId: 'SUSPICIOUS_SCRIPT_INJECTION',
        category: 'session_theft',
        weight,
        reason: `Dynamic external script injection detected (${targets})`,
        timestamp: now,
        dedupeKey: `script_inject:${registrable}:${targets}`,
      });
    }
  }

  // 3. Unusual external transmission carrying cookie-like markers
  const explicitCookieLike = observedSignals.filter(
    (s) => s.type === 'cookie_like_exfiltration' && s.targetHost
  );
  if (explicitCookieLike.length > 0 && unexpectedThirdPartyTargets.length > 0) {
    const weight = getWeight(settings, 'UNUSUAL_EXTERNAL_TRANSMISSION', 25);
    if (weight > 0) {
      output.push({
        ruleId: 'UNUSUAL_EXTERNAL_TRANSMISSION',
        category: 'session_theft',
        weight,
        reason: `Outbound request to ${unexpectedThirdPartyTargets[0]} included cookie-like payload indicators`,
        detail: maliciousTargetMatch
          ? `Destination ${maliciousTargetMatch} is in threat intelligence`
          : undefined,
        timestamp: now,
        dedupeKey: `ext_tx:${registrable}:${unexpectedThirdPartyTargets[0]}`,
      });
    }
  }

  // 4. Correlated multi-signal session theft indicator:
  // cookie read + explicit cookie-like exfiltration or repeated suspicious beacons to an untrusted host
  if (cookieReads.length >= 1 && unexpectedThirdPartyTargets.length >= 1) {
    const firstRead = Math.min(...cookieReads.map((r) => r.timestamp));
    const matchingTx = externalTransmissions.find(
      (t) =>
        t.targetHost &&
        unexpectedThirdPartyTargets.includes(t.targetHost) &&
        (t.type === 'cookie_like_exfiltration' || cookieReads.length >= 2) &&
        Math.abs(t.timestamp - firstRead) <= 10_000
    );

    if (matchingTx) {
      const weight = getWeight(settings, 'CORRELATED_SESSION_THEFT', 35);
      if (weight > 0) {
        output.push({
          ruleId: 'CORRELATED_SESSION_THEFT',
          category: 'session_theft',
          weight,
          reason: `Correlated behavior: document.cookie read followed by outbound transmission to ${matchingTx.targetHost}`,
          detail: 'Correlated behavioral alert (values redacted for privacy)',
          timestamp: now,
          dedupeKey: `corr_theft:${registrable}:${matchingTx.targetHost}`,
        });
      }
    }
  }

  return output;
}
