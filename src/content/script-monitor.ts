import {
  isOfficialTrustedDomain,
  isRecognizedInfrastructureDomain,
  isTrustedPaymentOrAuthProvider,
} from '../detection/threat-intelligence';
import type { SessionBehaviorSignal } from '../shared/types';
import {
  getRegistrableDomain,
  isValidHostname,
  normalizeHostname,
  parseHttpUrl,
} from '../shared/validation';
import { isExtensionContextValid, safeSendContentMessage } from './content-utils';

export const SESSIONGUARD_BEHAVIOR_EVENT = '__sessionguard_behavior_signal__';

export function initScriptMonitor(): void {
  const pageHost = normalizeHostname(window.location.hostname);
  const pageReg = getRegistrableDomain(pageHost);
  const pendingSignals: SessionBehaviorSignal[] = [];
  let flushTimer: number | null = null;
  let observer: MutationObserver | null = null;

  const scheduleFlush = () => {
    if (!isExtensionContextValid()) {
      observer?.disconnect();
      return;
    }
    if (flushTimer !== null) return;
    flushTimer = window.setTimeout(() => {
      flushTimer = null;
      if (pendingSignals.length === 0) return;
      const batch = pendingSignals.splice(0, 25);
      void safeSendContentMessage({
        type: 'SESSION_BEHAVIOR_SIGNAL',
        payload: {
          url: window.location.origin + window.location.pathname,
          signals: batch,
        },
      });
    }, 800);
  };

  // Skip dynamic script/cookie telemetry noise on verified official brand pages
  if (isOfficialTrustedDomain(pageHost)) {
    return;
  }

  // 1. Listen for sanitized behavior events emitted by optional page-world-hook
  window.addEventListener(SESSIONGUARD_BEHAVIOR_EVENT, (ev: Event) => {
    const custom = ev as CustomEvent<unknown>;
    const data = custom.detail as Partial<SessionBehaviorSignal> | null;
    if (!data || typeof data !== 'object') return;

    const validTypes = new Set<SessionBehaviorSignal['type']>([
      'cookie_read',
      'cookie_like_exfiltration',
      'dynamic_script_injection',
      'suspicious_beacon_or_xhr',
    ]);
    if (!data.type || !validTypes.has(data.type)) return;

    const targetHost =
      typeof data.targetHost === 'string' && isValidHostname(data.targetHost)
        ? normalizeHostname(data.targetHost)
        : undefined;

    pendingSignals.push({
      type: data.type,
      targetHost,
      detail: typeof data.detail === 'string' ? data.detail.slice(0, 140) : data.type,
      timestamp: Date.now(),
    });
    scheduleFlush();
  });

  // 2. Observe dynamic external <script src="..."> injections from isolated content script world
  observer = new MutationObserver((mutations) => {
    if (!isExtensionContextValid()) {
      observer?.disconnect();
      return;
    }
    for (const m of mutations) {
      for (const node of Array.from(m.addedNodes)) {
        if (node instanceof HTMLScriptElement && node.src) {
          const parsed = parseHttpUrl(node.src);
          if (!parsed) continue;
          const scriptHost = normalizeHostname(parsed.hostname);
          if (
            getRegistrableDomain(scriptHost) !== pageReg &&
            !isOfficialTrustedDomain(scriptHost) &&
            !isRecognizedInfrastructureDomain(scriptHost) &&
            !isTrustedPaymentOrAuthProvider(scriptHost)
          ) {
            pendingSignals.push({
              type: 'dynamic_script_injection',
              targetHost: scriptHost,
              detail: `Dynamic external script loaded from ${scriptHost}`,
              timestamp: Date.now(),
            });
            scheduleFlush();
          }
        }
      }
    }
  });

  const attachObserver = () => {
    if (document.documentElement) {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
  };

  if (document.documentElement) {
    attachObserver();
  } else {
    document.addEventListener('DOMContentLoaded', attachObserver, { once: true });
  }
}
