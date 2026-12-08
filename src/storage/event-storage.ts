import { STORAGE_KEYS } from '../shared/constants';
import type {
  DashboardMetrics,
  PageSecurityReport,
  SecurityEvent,
  SessionGuardSettings,
  WarningPendingEntry,
} from '../shared/types';
import { normalizeHostname, sanitizeText, sanitizeUrl } from '../shared/validation';
import { getLocalItem, getSessionItem, setLocalItem, setSessionItem } from './database';
import { getSettings, isProtectionCurrentlyActive } from './settings-storage';

interface PersistedStats {
  monitoredHostnames: string[];
  totalBlockedCount: number;
}

const DEFAULT_STATS: PersistedStats = {
  monitoredHostnames: [],
  totalBlockedCount: 0,
};

export async function getEvents(): Promise<SecurityEvent[]> {
  const settings = await getSettings();
  const events = await getLocalItem<SecurityEvent[]>(STORAGE_KEYS.EVENTS, []);
  const retentionMs = settings.privacy.eventRetentionDays * 24 * 60 * 60 * 1000;
  const cutoff = Date.now() - retentionMs;
  const filtered = events.filter((ev) => ev.timestamp >= cutoff);
  if (filtered.length !== events.length) {
    await setLocalItem(STORAGE_KEYS.EVENTS, filtered);
  }
  return filtered;
}

export async function appendSecurityEvent(
  eventInput: Omit<SecurityEvent, 'id'>
): Promise<SecurityEvent> {
  const settings = await getSettings();
  const events = await getEvents();

  const sanitizedEvent: SecurityEvent = {
    ...eventInput,
    id: `sg_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
    hostname: normalizeHostname(eventInput.hostname),
    sanitizedUrl: sanitizeUrl(
      eventInput.sanitizedUrl,
      settings.privacy.redactQueryParams
    ),
    reason: sanitizeText(eventInput.reason, 300),
    recommendedAction: sanitizeText(eventInput.recommendedAction, 240),
  };

  // Deduplicate identical hostname + category + reason within 15 seconds
  const recentDuplicate = events.find(
    (ev) =>
      ev.hostname === sanitizedEvent.hostname &&
      ev.category === sanitizedEvent.category &&
      ev.reason === sanitizedEvent.reason &&
      Math.abs(sanitizedEvent.timestamp - ev.timestamp) < 15_000
  );
  if (recentDuplicate) {
    return recentDuplicate;
  }

  const maxEvents = Math.max(50, Math.min(2000, settings.privacy.maxEvents));
  const nextEvents = [sanitizedEvent, ...events].slice(0, maxEvents);
  await setLocalItem(STORAGE_KEYS.EVENTS, nextEvents);

  if (sanitizedEvent.actionTaken === 'blocked') {
    const stats = await getLocalItem<PersistedStats>(STORAGE_KEYS.STATS, DEFAULT_STATS);
    stats.totalBlockedCount += 1;
    await setLocalItem(STORAGE_KEYS.STATS, stats);
  }

  return sanitizedEvent;
}

export async function recordMonitoredWebsite(hostname: string): Promise<void> {
  const clean = normalizeHostname(hostname);
  if (!clean) return;
  const stats = await getLocalItem<PersistedStats>(STORAGE_KEYS.STATS, DEFAULT_STATS);
  if (!stats.monitoredHostnames.includes(clean)) {
    // Keep bounded list of up to 2000 unique hostnames for privacy and storage hygiene
    const nextHosts = [clean, ...stats.monitoredHostnames].slice(0, 2000);
    await setLocalItem(STORAGE_KEYS.STATS, {
      ...stats,
      monitoredHostnames: nextHosts,
    });
  }
}

export async function getPageReports(): Promise<Record<string, PageSecurityReport>> {
  return getSessionItem<Record<string, PageSecurityReport>>(STORAGE_KEYS.PAGE_REPORTS, {});
}

export async function savePageReport(
  tabId: number | undefined,
  report: PageSecurityReport
): Promise<void> {
  const reports = await getPageReports();
  const key = tabId !== undefined ? `tab_${tabId}` : `host_${report.hostname}`;
  reports[key] = report;
  if (report.hostname) {
    reports[`host_${report.hostname}`] = report;
  }
  // Keep at most 100 cached reports in session storage
  const keys = Object.keys(reports);
  if (keys.length > 100) {
    const oldest = keys
      .sort((a, b) => reports[a].timestamp - reports[b].timestamp)
      .slice(0, keys.length - 100);
    for (const k of oldest) {
      delete reports[k];
    }
  }
  await setSessionItem(STORAGE_KEYS.PAGE_REPORTS, reports);
}

export async function getTabReport(tabId?: number, hostname?: string): Promise<PageSecurityReport | null> {
  const reports = await getPageReports();
  if (tabId !== undefined && reports[`tab_${tabId}`]) {
    return reports[`tab_${tabId}`];
  }
  if (hostname && reports[`host_${normalizeHostname(hostname)}`]) {
    return reports[`host_${normalizeHostname(hostname)}`];
  }
  return null;
}

export async function getDashboardMetrics(
  settingsOverride?: SessionGuardSettings
): Promise<DashboardMetrics> {
  const settings = settingsOverride ?? (await getSettings());
  const events = await getEvents();
  const stats = await getLocalItem<PersistedStats>(STORAGE_KEYS.STATS, DEFAULT_STATS);

  const threatsDetected = events.filter(
    (e) => e.riskLevel === 'HIGH' || e.riskLevel === 'CRITICAL'
  ).length;
  const threatsBlocked = events.filter((e) => e.actionTaken === 'blocked').length;
  const suspiciousEvents = events.filter((e) => e.riskLevel === 'MEDIUM').length;

  return {
    websitesMonitored: stats.monitoredHostnames.length,
    threatsDetected,
    threatsBlocked: Math.max(threatsBlocked, stats.totalBlockedCount),
    suspiciousEvents,
    protectionActive: isProtectionCurrentlyActive(settings),
    pausedUntil: settings.pauseUntil,
  };
}

export async function clearAllStoredSecurityData(): Promise<void> {
  await setLocalItem(STORAGE_KEYS.EVENTS, []);
  await setLocalItem(STORAGE_KEYS.STATS, DEFAULT_STATS);
  await setSessionItem(STORAGE_KEYS.PAGE_REPORTS, {});
  await setSessionItem(STORAGE_KEYS.PENDING_WARNINGS, {});
  await setSessionItem(STORAGE_KEYS.ONE_TIME_OVERRIDES, {});
}

export async function savePendingWarning(entry: WarningPendingEntry): Promise<void> {
  const map = await getSessionItem<Record<string, WarningPendingEntry>>(
    STORAGE_KEYS.PENDING_WARNINGS,
    {}
  );
  map[entry.id] = entry;
  // Prune entries older than 30 minutes
  const cutoff = Date.now() - 30 * 60 * 1000;
  for (const [id, item] of Object.entries(map)) {
    if (item.createdAt < cutoff) {
      delete map[id];
    }
  }
  await setSessionItem(STORAGE_KEYS.PENDING_WARNINGS, map);
}

export async function getPendingWarning(id: string): Promise<WarningPendingEntry | null> {
  const map = await getSessionItem<Record<string, WarningPendingEntry>>(
    STORAGE_KEYS.PENDING_WARNINGS,
    {}
  );
  return map[id] ?? null;
}

export async function grantOneTimeOverride(hostname: string): Promise<void> {
  const clean = normalizeHostname(hostname);
  const overrides = await getSessionItem<Record<string, number>>(
    STORAGE_KEYS.ONE_TIME_OVERRIDES,
    {}
  );
  // Valid for 10 minutes
  overrides[clean] = Date.now() + 10 * 60 * 1000;
  await setSessionItem(STORAGE_KEYS.ONE_TIME_OVERRIDES, overrides);
}

export async function consumeOrCheckOneTimeOverride(hostname: string): Promise<boolean> {
  const clean = normalizeHostname(hostname);
  const overrides = await getSessionItem<Record<string, number>>(
    STORAGE_KEYS.ONE_TIME_OVERRIDES,
    {}
  );
  const expiry = overrides[clean];
  if (!expiry || expiry < Date.now()) {
    if (expiry) {
      delete overrides[clean];
      await setSessionItem(STORAGE_KEYS.ONE_TIME_OVERRIDES, overrides);
    }
    return false;
  }
  return true;
}
