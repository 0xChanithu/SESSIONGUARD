import { DEFAULT_RULE_WEIGHTS, DEFAULT_SETTINGS, STORAGE_KEYS } from '../shared/constants';
import type { SessionGuardSettings } from '../shared/types';
import { isValidHostname, normalizeHostname } from '../shared/validation';
import { getLocalItem, setLocalItem } from './database';

function mergeSettings(stored: Partial<SessionGuardSettings> | null): SessionGuardSettings {
  if (!stored) {
    return structuredClone(DEFAULT_SETTINGS);
  }
  return {
    globalProtection: stored.globalProtection ?? DEFAULT_SETTINGS.globalProtection,
    pauseUntil: stored.pauseUntil ?? null,
    modules: {
      ...DEFAULT_SETTINGS.modules,
      ...(stored.modules ?? {}),
    },
    thresholds: {
      ...DEFAULT_SETTINGS.thresholds,
      ...(stored.thresholds ?? {}),
    },
    enabledRules: {
      ...DEFAULT_SETTINGS.enabledRules,
      ...(stored.enabledRules ?? {}),
    },
    ruleWeights: {
      ...DEFAULT_RULE_WEIGHTS,
      ...(stored.ruleWeights ?? {}),
    },
    allowlist: Array.isArray(stored.allowlist) ? stored.allowlist : [],
    blocklist: Array.isArray(stored.blocklist) ? stored.blocklist : [],
    falsePositives: Array.isArray(stored.falsePositives) ? stored.falsePositives : [],
    threatIntel: {
      ...DEFAULT_SETTINGS.threatIntel,
      ...(stored.threatIntel ?? {}),
    },
    privacy: {
      ...DEFAULT_SETTINGS.privacy,
      ...(stored.privacy ?? {}),
    },
  };
}

export async function getSettings(): Promise<SessionGuardSettings> {
  const stored = await getLocalItem<Partial<SessionGuardSettings> | null>(
    STORAGE_KEYS.SETTINGS,
    null
  );
  const merged = mergeSettings(stored);
  // Auto-clear expired pause
  if (merged.pauseUntil && merged.pauseUntil <= Date.now()) {
    merged.pauseUntil = null;
    await setLocalItem(STORAGE_KEYS.SETTINGS, merged);
  }
  return merged;
}

export async function updateSettings(
  patch: Partial<SessionGuardSettings>
): Promise<SessionGuardSettings> {
  const current = await getSettings();
  const next = mergeSettings({
    ...current,
    ...patch,
    modules: {
      ...current.modules,
      ...(patch.modules ?? {}),
    },
    thresholds: {
      ...current.thresholds,
      ...(patch.thresholds ?? {}),
    },
    enabledRules: {
      ...current.enabledRules,
      ...(patch.enabledRules ?? {}),
    },
    ruleWeights: {
      ...current.ruleWeights,
      ...(patch.ruleWeights ?? {}),
    },
    threatIntel: {
      ...current.threatIntel,
      ...(patch.threatIntel ?? {}),
    },
    privacy: {
      ...current.privacy,
      ...(patch.privacy ?? {}),
    },
  });

  // Sanitize allowlist & blocklist domains
  next.allowlist = Array.from(
    new Set(next.allowlist.map(normalizeHostname).filter(isValidHostname))
  );
  next.blocklist = Array.from(
    new Set(next.blocklist.map(normalizeHostname).filter(isValidHostname))
  );

  await setLocalItem(STORAGE_KEYS.SETTINGS, next);
  return next;
}

export async function addAllowlistDomain(domain: string): Promise<SessionGuardSettings> {
  const clean = normalizeHostname(domain);
  if (!isValidHostname(clean)) {
    throw new Error(`Invalid domain for allowlist: ${domain}`);
  }
  const current = await getSettings();
  const nextAllowlist = Array.from(new Set([...current.allowlist, clean]));
  const nextBlocklist = current.blocklist.filter((d) => d !== clean);
  return updateSettings({ allowlist: nextAllowlist, blocklist: nextBlocklist });
}

export async function addBlocklistDomain(domain: string): Promise<SessionGuardSettings> {
  const clean = normalizeHostname(domain);
  if (!isValidHostname(clean)) {
    throw new Error(`Invalid domain for blocklist: ${domain}`);
  }
  const current = await getSettings();
  const nextBlocklist = Array.from(new Set([...current.blocklist, clean]));
  const nextAllowlist = current.allowlist.filter((d) => d !== clean);
  return updateSettings({ blocklist: nextBlocklist, allowlist: nextAllowlist });
}

export async function reportFalsePositive(
  hostname: string,
  reason?: string
): Promise<SessionGuardSettings> {
  const clean = normalizeHostname(hostname);
  const current = await getSettings();
  const nextFalsePositives = [
    ...current.falsePositives.slice(-99),
    { hostname: clean, reportedAt: Date.now(), reason },
  ];
  return updateSettings({ falsePositives: nextFalsePositives });
}

export function isProtectionCurrentlyActive(
  settings?: SessionGuardSettings | null
): boolean {
  if (!settings || !settings.globalProtection) return false;
  if (settings.pauseUntil && settings.pauseUntil > Date.now()) return false;
  return true;
}
