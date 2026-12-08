import type { ExtensionMessage } from '../shared/messaging';

export function isExtensionContextValid(): boolean {
  try {
    if (typeof chrome === 'undefined' || !chrome.runtime?.id) {
      return false;
    }
    // Verify extension binding is still active (throws if invalidated)
    return Boolean(chrome.runtime.getURL('manifest.json'));
  } catch {
    return false;
  }
}

/**
 * Safely sends a message from a content script to the background service worker
 * using callback-based lastError handling so invalidated contexts or SW restarts
 * never produce unhandled Promise rejections or uncaught errors.
 */
export function safeSendContentMessage<T = unknown>(
  message: ExtensionMessage
): Promise<T | null> {
  if (!isExtensionContextValid()) {
    return Promise.resolve(null);
  }

  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (response: T | undefined) => {
        try {
          if (chrome.runtime?.lastError) {
            resolve(null);
            return;
          }
          resolve(response ?? null);
        } catch {
          resolve(null);
        }
      });
    } catch {
      resolve(null);
    }
  });
}
