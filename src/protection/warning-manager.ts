import type {
  RedirectHop,
  RiskAssessment,
  WarningPendingEntry,
} from '../shared/types';
import { normalizeHostname, sanitizeUrl } from '../shared/validation';
import { savePendingWarning } from '../storage/event-storage';

export async function createWarningForNavigation(params: {
  targetUrl: string;
  sourceUrl?: string;
  hostname: string;
  assessment: RiskAssessment;
  redirectChain?: RedirectHop[];
  redactQueryParams?: boolean;
}): Promise<{ warningId: string; warningUrl: string; entry: WarningPendingEntry }> {
  const warningId = `warn_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const entry: WarningPendingEntry = {
    id: warningId,
    targetUrl: params.targetUrl,
    sanitizedTargetUrl: sanitizeUrl(
      params.targetUrl,
      params.redactQueryParams ?? true
    ),
    sourceUrl: params.sourceUrl ? sanitizeUrl(params.sourceUrl, true) : undefined,
    hostname: normalizeHostname(params.hostname),
    assessment: params.assessment,
    redirectChain: params.redirectChain,
    createdAt: Date.now(),
  };

  await savePendingWarning(entry);

  const relativePath = `warning.html?id=${encodeURIComponent(warningId)}`;
  const warningUrl =
    typeof chrome !== 'undefined' && chrome.runtime?.getURL
      ? chrome.runtime.getURL(relativePath)
      : `/${relativePath}`;

  return { warningId, warningUrl, entry };
}
