import { KNOWN_URL_SHORTENERS, LOCAL_MALICIOUS_DOMAINS } from '../shared/constants';
import type { LinkCheckResponse } from '../shared/messaging';
import {
  getRegistrableDomain,
  isExactOrSubdomain,
  isIpAddress,
  isRestrictedUrl,
  normalizeHostname,
  parseHttpUrl,
} from '../shared/validation';
import { isExtensionContextValid, safeSendContentMessage } from './content-utils';

function shouldPrecheckSynchronously(href: string, currentHost: string): boolean {
  const parsed = parseHttpUrl(href);
  if (!parsed) return false;
  const targetHost = normalizeHostname(parsed.hostname);
  const targetReg = getRegistrableDomain(targetHost);
  const currentReg = getRegistrableDomain(currentHost);

  if (LOCAL_MALICIOUS_DOMAINS.some((d) => isExactOrSubdomain(targetHost, d.domain))) {
    return true;
  }
  if (KNOWN_URL_SHORTENERS.has(targetReg)) return true;
  if (isIpAddress(targetHost) && targetHost !== 'localhost' && targetHost !== '127.0.0.1') {
    return true;
  }
  if (targetHost.includes('xn--') || parsed.username || href.includes('@')) {
    return true;
  }
  if (/[?&](?:url|redirect|redirect_uri|next|return|dest|goto|continue)=/i.test(parsed.search)) {
    return true;
  }
  // Pre-check cross-domain links with brand keywords or lookalike domains
  if (targetReg !== currentReg) {
    if (/(?:insta|google|g00gle|discord|dlscord|facebook|microsoft|paypal|paypa1|whatsapp|login|verify|secure|gift)/i.test(targetHost)) {
      return true;
    }
  }
  return false;
}

export function initLinkMonitor(): void {
  document.addEventListener(
    'click',
    (event) => {
      if (event.defaultPrevented || event.button !== 0) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;

      const target = event.target as Element | null;
      const anchor = target?.closest?.('a[href]') as HTMLAnchorElement | null;
      if (!anchor) return;

      const href = anchor.href;
      if (!href || isRestrictedUrl(href)) return;

      const currentHost = normalizeHostname(window.location.hostname);
      if (!isExtensionContextValid() || !shouldPrecheckSynchronously(href, currentHost)) {
        // Non-suspicious links proceed immediately; background webNavigation + DNR still guard navigation
        return;
      }

      event.preventDefault();
      event.stopPropagation();

      void safeSendContentMessage<LinkCheckResponse>({
        type: 'CHECK_LINK_BEFORE_NAVIGATE',
        payload: {
          href,
          sourceUrl: window.location.origin + window.location.pathname,
          linkText: (anchor.textContent ?? '').trim().slice(0, 100),
        },
      }).then((res) => {
        if (res && (res.action === 'warn' || res.action === 'block') && res.warningUrl) {
          window.location.assign(res.warningUrl);
          return;
        }
        if (anchor.target === '_blank') {
          window.open(href, '_blank', 'noopener,noreferrer');
        } else {
          window.location.assign(href);
        }
      });
    },
    true
  );
}
