import type { SessionGuardSettings } from '../shared/types';
import { getSessionItem, setSessionItem } from '../storage/database';
import { isProtectionCurrentlyActive } from '../storage/settings-storage';
import {
  buildAllowlistSessionRules,
  buildBlocklistDnrRules,
  DYNAMIC_BLOCKLIST_RULE_BASE_ID,
  SESSION_ALLOW_RULE_BASE_ID,
} from './protection-rules';

const OVERRIDE_DNR_HOSTS_KEY = 'sg_dnr_override_hosts';

function hasDnrApi(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.declarativeNetRequest);
}

/**
 * Synchronizes Chrome Declarative Net Request dynamic & session rules
 * with current SessionGuard settings (global pause, allowlist, blocklist, temporary overrides).
 */
export async function syncDnrProtectionRules(
  settings: SessionGuardSettings
): Promise<void> {
  if (!hasDnrApi()) return;

  const active = isProtectionCurrentlyActive(settings);

  // 1. Enable or disable static malicious ruleset based on global protection / pause
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets(
      active
        ? { enableRulesetIds: ['sessionguard_static_malicious_rules'] }
        : { disableRulesetIds: ['sessionguard_static_malicious_rules'] }
    );
  } catch {
    // Ruleset may be unavailable in test environments
  }

  // 2. Sync dynamic blocklist rules
  try {
    const existingDynamic = await chrome.declarativeNetRequest.getDynamicRules();
    const removeIds = existingDynamic
      .filter((r) => r.id >= DYNAMIC_BLOCKLIST_RULE_BASE_ID && r.id < SESSION_ALLOW_RULE_BASE_ID)
      .map((r) => r.id);

    const addRules = active ? buildBlocklistDnrRules(settings.blocklist) : [];
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: removeIds,
      addRules,
    });
  } catch {
    // Graceful degradation if DNR dynamic update fails
  }

  // 3. Sync session allow rules (allowlist + active temporary overrides)
  try {
    const existingSession = await chrome.declarativeNetRequest.getSessionRules();
    const removeIds = existingSession
      .filter((r) => r.id >= SESSION_ALLOW_RULE_BASE_ID)
      .map((r) => r.id);

    const overrides = await getSessionItem<Record<string, number>>(
      OVERRIDE_DNR_HOSTS_KEY,
      {}
    );
    const now = Date.now();
    const validOverrideHosts: string[] = [];
    const cleanedOverrides: Record<string, number> = {};
    for (const [host, exp] of Object.entries(overrides)) {
      if (exp > now) {
        validOverrideHosts.push(host);
        cleanedOverrides[host] = exp;
      }
    }
    await setSessionItem(OVERRIDE_DNR_HOSTS_KEY, cleanedOverrides);

    const allowHosts = Array.from(
      new Set([...settings.allowlist, ...validOverrideHosts])
    );
    const addRules = buildAllowlistSessionRules(allowHosts);

    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: removeIds,
      addRules,
    });
  } catch {
    // Graceful degradation
  }
}

export async function addTemporaryDnrOverride(
  hostname: string,
  settings: SessionGuardSettings,
  durationMs = 10 * 60 * 1000
): Promise<void> {
  const overrides = await getSessionItem<Record<string, number>>(
    OVERRIDE_DNR_HOSTS_KEY,
    {}
  );
  overrides[hostname.toLowerCase()] = Date.now() + durationMs;
  await setSessionItem(OVERRIDE_DNR_HOSTS_KEY, overrides);
  await syncDnrProtectionRules(settings);
}
