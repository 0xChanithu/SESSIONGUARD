import type { SecurityEvent, SessionGuardSettings } from '../shared/types';
import { sanitizeText } from '../shared/validation';

const lastNotificationAt = new Map<string, number>();

export async function dispatchSecurityNotification(
  event: SecurityEvent,
  settings: SessionGuardSettings
): Promise<void> {
  if (!settings.modules.notifications) return;
  if (typeof chrome === 'undefined' || !chrome.notifications) return;

  // Only notify for MEDIUM+ warned/blocked or HIGH/CRITICAL events
  if (event.riskScore < settings.thresholds.warn && event.actionTaken !== 'blocked') {
    return;
  }

  // Throttle identical hostname+category notifications to once per 30s
  const key = `${event.hostname}:${event.category}`;
  const last = lastNotificationAt.get(key) ?? 0;
  if (Date.now() - last < 30_000) {
    return;
  }
  lastNotificationAt.set(key, Date.now());

  const title =
    event.actionTaken === 'blocked'
      ? `SessionGuard Blocked Threat (${event.riskLevel} ${event.riskScore}/100)`
      : `SessionGuard Security Alert (${event.riskLevel} ${event.riskScore}/100)`;

  const message = [
    `Host: ${sanitizeText(event.hostname, 80)}`,
    `Category: ${event.category.replace(/_/g, ' ')}`,
    `Reason: ${sanitizeText(event.reason, 120)}`,
    `Action: ${event.actionTaken} — ${sanitizeText(event.recommendedAction, 100)}`,
  ].join('\n');

  try {
    await chrome.notifications.create(`sg_notif_${event.id}`, {
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icons/icon128.png'),
      title,
      message,
      priority: event.riskLevel === 'CRITICAL' || event.actionTaken === 'blocked' ? 2 : 1,
    });
  } catch {
    // Notifications permission may be disabled at OS/browser level
  }
}
