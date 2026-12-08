import type {
  DashboardMetrics,
  FormAnalysisSummary,
  PageSecurityReport,
  PermissionStatus,
  SecurityEvent,
  SessionBehaviorSignal,
  SessionGuardSettings,
  WarningPendingEntry,
} from './types';

export type ExtensionMessage =
  | {
      type: 'CHECK_LINK_BEFORE_NAVIGATE';
      payload: {
        href: string;
        sourceUrl: string;
        linkText?: string;
      };
    }
  | {
      type: 'PAGE_DOM_ANALYSIS';
      payload: {
        url: string;
        title: string;
        formSummary: FormAnalysisSummary;
        visibleBrandText?: string[];
      };
    }
  | {
      type: 'SESSION_BEHAVIOR_SIGNAL';
      payload: {
        url: string;
        signals: SessionBehaviorSignal[];
      };
    }
  | {
      type: 'GET_DASHBOARD_STATE';
    }
  | {
      type: 'GET_TAB_REPORT';
      payload: { tabId?: number };
    }
  | {
      type: 'GET_WARNING_DETAILS';
      payload: { warningId: string };
    }
  | {
      type: 'RESOLVE_WARNING_ACTION';
      payload: {
        warningId: string;
        action: 'back_to_safety' | 'proceed_once' | 'trust_domain' | 'report_false_positive';
        reason?: string;
      };
    }
  | {
      type: 'UPDATE_SETTINGS';
      payload: Partial<SessionGuardSettings>;
    }
  | {
      type: 'CLEAR_ALL_EVENTS';
    }
  | {
      type: 'TOGGLE_PAUSE';
      payload: { minutes: number | null };
    }
  | {
      type: 'RUN_DEEP_COOKIE_AUDIT';
      payload: { url: string; tabId?: number };
    }
  | {
      type: 'CHECK_PERMISSIONS';
    };

export interface DashboardStateResponse {
  settings: SessionGuardSettings;
  metrics: DashboardMetrics;
  events: SecurityEvent[];
  reports: Record<string, PageSecurityReport>;
  permissions: PermissionStatus;
}

export interface LinkCheckResponse {
  action: 'allow' | 'warn' | 'block';
  warningId?: string;
  warningUrl?: string;
  reason?: string;
  score?: number;
}

export interface WarningDetailsResponse {
  found: boolean;
  entry?: WarningPendingEntry;
}

const VALID_MESSAGE_TYPES = new Set<ExtensionMessage['type']>([
  'CHECK_LINK_BEFORE_NAVIGATE',
  'PAGE_DOM_ANALYSIS',
  'SESSION_BEHAVIOR_SIGNAL',
  'GET_DASHBOARD_STATE',
  'GET_TAB_REPORT',
  'GET_WARNING_DETAILS',
  'RESOLVE_WARNING_ACTION',
  'UPDATE_SETTINGS',
  'CLEAR_ALL_EVENTS',
  'TOGGLE_PAUSE',
  'RUN_DEEP_COOKIE_AUDIT',
  'CHECK_PERMISSIONS',
]);

const PRIVILEGED_MESSAGE_TYPES = new Set<ExtensionMessage['type']>([
  'GET_DASHBOARD_STATE',
  'GET_TAB_REPORT',
  'GET_WARNING_DETAILS',
  'RESOLVE_WARNING_ACTION',
  'UPDATE_SETTINGS',
  'CLEAR_ALL_EVENTS',
  'TOGGLE_PAUSE',
  'RUN_DEEP_COOKIE_AUDIT',
  'CHECK_PERMISSIONS',
]);

/**
 * Validates incoming runtime messages against sender identity and origin.
 * Prevents untrusted web pages from calling privileged extension actions.
 */
export function validateRuntimeMessage(
  message: unknown,
  sender: chrome.runtime.MessageSender
): { valid: boolean; reason?: string; msg?: ExtensionMessage } {
  if (!message || typeof message !== 'object') {
    return { valid: false, reason: 'Invalid message object' };
  }

  const candidate = message as { type?: unknown };
  if (typeof candidate.type !== 'string' || !VALID_MESSAGE_TYPES.has(candidate.type as ExtensionMessage['type'])) {
    return { valid: false, reason: 'Unknown message type' };
  }

  // Must come from this extension
  if (typeof chrome !== 'undefined' && chrome.runtime?.id && sender.id && sender.id !== chrome.runtime.id) {
    return { valid: false, reason: 'Untrusted sender extension ID' };
  }

  // Privileged messages must come from an extension page (popup/dashboard/warning), never a web content script
  if (PRIVILEGED_MESSAGE_TYPES.has(candidate.type as ExtensionMessage['type'])) {
    const extId = typeof chrome !== 'undefined' ? chrome.runtime?.id : undefined;
    const extensionOrigin = extId ? `chrome-extension://${extId}` : '';
    const senderUrl = sender.url ?? '';

    // Extension pages opened in a Chrome tab (dashboard.html, warning.html) still have sender.tab set,
    // so we verify the sender's actual URL/origin rather than rejecting sender.tab unconditionally.
    const isExtensionPageUrl = extensionOrigin
      ? senderUrl.startsWith(`${extensionOrigin}/`) ||
        (!sender.tab && sender.origin === extensionOrigin)
      : !sender.tab && !senderUrl.startsWith('http');

    if (!isExtensionPageUrl) {
      return {
        valid: false,
        reason: 'Privileged message rejected: must originate from an extension page',
      };
    }
  }

  return { valid: true, msg: message as ExtensionMessage };
}

export async function sendExtensionMessage<T = unknown>(message: ExtensionMessage): Promise<T> {
  return chrome.runtime.sendMessage(message) as Promise<T>;
}
