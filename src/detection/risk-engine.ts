import type {
  DetectionSignal,
  RiskAssessment,
  RiskLevel,
  SessionGuardSettings,
} from '../shared/types';

export function computeRiskLevel(
  score: number,
  settings: SessionGuardSettings
): RiskLevel {
  if (score >= settings.thresholds.critical) return 'CRITICAL';
  if (score >= settings.thresholds.high) return 'HIGH';
  if (score >= settings.thresholds.warn) return 'MEDIUM';
  return 'LOW';
}

/**
 * Evaluates a set of detection signals with deduplication, correlation,
 * explainability, and false-positive-safe blocking policy.
 */
export function calculateRiskAssessment(
  rawSignals: DetectionSignal[],
  settings: SessionGuardSettings
): RiskAssessment {
  // 1. Deduplicate by dedupeKey (retain highest-weight signal per key)
  const dedupedMap = new Map<string, DetectionSignal>();
  for (const sig of rawSignals) {
    if (settings.enabledRules[sig.ruleId] === false) continue;
    const existing = dedupedMap.get(sig.dedupeKey);
    if (!existing || sig.weight > existing.weight) {
      dedupedMap.set(sig.dedupeKey, sig);
    }
  }

  const signals = Array.from(dedupedMap.values());

  // 2. Sum weights and cap at 100
  let rawScore = signals.reduce((sum, s) => sum + Math.max(0, s.weight), 0);

  // Small correlation boost (+10) only when >= 2 distinct threat categories corroborate
  const distinctCategories = new Set(signals.map((s) => s.category));
  const explanation = signals.map(
    (s) => `[+${s.weight}] ${s.reason}${s.detail ? ` (${s.detail})` : ''}`
  );

  if (distinctCategories.size >= 2 && rawScore > 0) {
    rawScore += 10;
    explanation.push(
      `[+10] Multi-vector correlation across ${distinctCategories.size} categories (${Array.from(
        distinctCategories
      ).join(', ')})`
    );
  }

  const score = Math.min(100, Math.max(0, rawScore));
  const level = computeRiskLevel(score, settings);

  // 3. Blocking policy:
  // Only auto-block on an independent high-confidence rule (known malicious / blocklist)
  // OR strong brand impersonation corroborated by credential-harvesting / phishing signals >= critical threshold.
  // Weak indicators alone MUST only warn, never auto-block.
  const hasHighConfidenceRule = signals.some((s) => Boolean(s.highConfidenceBlock));
  const hasStrongImpersonation = signals.some(
    (s) => s.ruleId === 'STRONG_BRAND_IMPERSONATION'
  );
  const hasCredentialHarvester = signals.some(
    (s) => s.ruleId === 'EXTERNAL_LOGIN_FORM' || s.ruleId === 'INSECURE_LOGIN_FORM'
  );

  const autoBlock =
    hasHighConfidenceRule ||
    (score >= settings.thresholds.critical &&
      hasStrongImpersonation &&
      hasCredentialHarvester);

  const shouldWarn = !autoBlock && score >= settings.thresholds.warn;

  let recommendedAction = 'No action required; continue browsing safely.';
  if (autoBlock) {
    recommendedAction =
      'Blocked navigation to protect credentials and sessions. Return to safety.';
  } else if (level === 'HIGH' || level === 'CRITICAL') {
    recommendedAction =
      'Do not enter passwords or tokens. Verify the domain independently before proceeding.';
  } else if (level === 'MEDIUM') {
    recommendedAction =
      'Review security indicators carefully before signing in or submitting sensitive data.';
  }

  return {
    score,
    level,
    signals,
    explanation,
    recommendedAction,
    autoBlock,
    shouldWarn,
  };
}
