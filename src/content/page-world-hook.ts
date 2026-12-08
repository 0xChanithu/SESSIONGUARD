/**
 * Optional Main-World Best-Effort Instrumentation.
 *
 * Technical limitations disclosed by design:
 * - HttpOnly cookies cannot be read by JavaScript at all.
 * - Main-world hooks can be bypassed or tampered with by page scripts.
 * - Never captures, stores, or transmits actual cookie values or credentials.
 */
(() => {
  const EVENT_NAME = '__sessionguard_behavior_signal__';
  if ((window as unknown as Record<string, boolean>).__sgHookInstalled) return;
  (window as unknown as Record<string, boolean>).__sgHookInstalled = true;

  let lastCookieReadAt = 0;

  function emit(
    type: 'cookie_read' | 'cookie_like_exfiltration' | 'suspicious_beacon_or_xhr',
    detail: string,
    targetHost?: string
  ) {
    try {
      window.dispatchEvent(
        new CustomEvent(EVENT_NAME, {
          detail: { type, detail, targetHost },
        })
      );
    } catch {
      // Ignore dispatch failure
    }
  }

  function extractTargetHost(rawUrl: string): string | null {
    try {
      const parsed = new URL(rawUrl, window.location.href);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      return parsed.hostname.toLowerCase();
    } catch {
      return null;
    }
  }

  function payloadSuggestsCookieExfiltration(bodyText: string, urlStr: string): boolean {
    // Check strictly for structural cookie/session markers WITHOUT inspecting or exporting cookie values
    const lowerUrl = urlStr.toLowerCase();
    const lowerBody = bodyText.toLowerCase();
    return (
      lowerUrl.includes('cookie=') ||
      lowerUrl.includes('session=') ||
      lowerBody.includes('document.cookie') ||
      lowerBody.includes('"cookie"') ||
      lowerBody.includes('cookie=')
    );
  }

  // Wrap document.cookie getter passively without inspecting/logging returned values
  try {
    const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (desc?.get && desc.configurable) {
      let readCount = 0;
      Object.defineProperty(document, 'cookie', {
        configurable: true,
        enumerable: desc.enumerable,
        get() {
          lastCookieReadAt = Date.now();
          readCount += 1;
          if (readCount <= 10) {
            emit('cookie_read', `Script read document.cookie (#${readCount})`);
          }
          return desc.get!.call(this);
        },
        set(val: string) {
          return desc.set?.call(this, val);
        },
      });
    }
  } catch {
    // Non-configurable or restricted
  }

  // Wrap navigator.sendBeacon
  if (typeof navigator.sendBeacon === 'function') {
    const origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url: string | URL, data?: BodyInit | null) {
      const urlStr = typeof url === 'string' ? url : url.toString();
      const targetHost = extractTargetHost(urlStr);
      if (targetHost && targetHost !== window.location.hostname.toLowerCase()) {
        const bodyHint = typeof data === 'string' ? data.slice(0, 256) : '';
        const type = payloadSuggestsCookieExfiltration(bodyHint, urlStr)
          ? 'cookie_like_exfiltration'
          : 'suspicious_beacon_or_xhr';
        emit(type, `navigator.sendBeacon to ${targetHost}`, targetHost);
      }
      return origBeacon(url, data);
    };
  }

  // Wrap window.fetch
  if (typeof window.fetch === 'function') {
    const origFetch = window.fetch.bind(window);
    window.fetch = function (input: RequestInfo | URL, init?: RequestInit) {
      const urlStr =
        typeof input === 'string'
          ? input
          : input instanceof URL
          ? input.toString()
          : input.url;
      const targetHost = extractTargetHost(urlStr);
      if (targetHost && targetHost !== window.location.hostname.toLowerCase()) {
        const bodyHint = typeof init?.body === 'string' ? init.body.slice(0, 256) : '';
        if (payloadSuggestsCookieExfiltration(bodyHint, urlStr)) {
          emit(
            'cookie_like_exfiltration',
            `fetch() to ${targetHost} with cookie/session markers`,
            targetHost
          );
        } else if (lastCookieReadAt > 0 && Date.now() - lastCookieReadAt < 5000) {
          emit(
            'suspicious_beacon_or_xhr',
            `fetch() to ${targetHost} shortly after cookie access`,
            targetHost
          );
        }
      }
      return origFetch(input, init);
    };
  }

  // Wrap XMLHttpRequest
  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  const xhrTargets = new WeakMap<XMLHttpRequest, string>();

  XMLHttpRequest.prototype.open = function (
    method: string,
    url: string | URL,
    ...rest: unknown[]
  ) {
    const urlStr = typeof url === 'string' ? url : url.toString();
    xhrTargets.set(this, urlStr);
    return (origOpen as (...args: unknown[]) => void).apply(this, [method, url, ...rest]);
  };

  XMLHttpRequest.prototype.send = function (body?: Document | XMLHttpRequestBodyInit | null) {
    const urlStr = xhrTargets.get(this) ?? '';
    const targetHost = extractTargetHost(urlStr);
    if (targetHost && targetHost !== window.location.hostname.toLowerCase()) {
      const bodyHint = typeof body === 'string' ? body.slice(0, 256) : '';
      if (payloadSuggestsCookieExfiltration(bodyHint, urlStr)) {
        emit(
          'cookie_like_exfiltration',
          `XMLHttpRequest to ${targetHost} with cookie/session markers`,
          targetHost
        );
      } else if (lastCookieReadAt > 0 && Date.now() - lastCookieReadAt < 5000) {
        emit(
          'suspicious_beacon_or_xhr',
          `XMLHttpRequest to ${targetHost} shortly after cookie access`,
          targetHost
        );
      }
    }
    return origSend.call(this, body);
  };
})();
