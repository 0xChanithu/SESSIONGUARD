import { normalizeHostname } from '../shared/validation';

export const DYNAMIC_BLOCKLIST_RULE_BASE_ID = 10_000;
export const SESSION_ALLOW_RULE_BASE_ID = 20_000;

export function buildBlocklistDnrRules(
  domains: string[]
): chrome.declarativeNetRequest.Rule[] {
  return domains.slice(0, 500).map((domain, index) => {
    const clean = normalizeHostname(domain);
    return {
      id: DYNAMIC_BLOCKLIST_RULE_BASE_ID + index,
      priority: 2,
      action: {
        type: 'redirect' as chrome.declarativeNetRequest.RuleActionType,
        redirect: {
          extensionPath: `/warning.html?reason=user_blocklist&category=malicious_domain&source=dnr&domain=${encodeURIComponent(
            clean
          )}`,
        },
      },
      condition: {
        urlFilter: `||${clean}^`,
        resourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
      },
    };
  });
}

export function buildAllowlistSessionRules(
  domains: string[]
): chrome.declarativeNetRequest.Rule[] {
  return domains.slice(0, 500).map((domain, index) => {
    const clean = normalizeHostname(domain);
    return {
      id: SESSION_ALLOW_RULE_BASE_ID + index,
      priority: 100, // Higher than static (1) and dynamic blocklist (2) so explicit user override/allowlist wins
      action: {
        type: 'allow' as chrome.declarativeNetRequest.RuleActionType,
      },
      condition: {
        urlFilter: `||${clean}^`,
        resourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
      },
    };
  });
}
