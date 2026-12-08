import { isRestrictedUrl } from '../shared/validation';
import { isExtensionContextValid, safeSendContentMessage } from './content-utils';
import { analyzeDocumentForms } from './form-analyzer';

let bannerDismissed = false;

function renderSecurityWarningBanner(score: number, level: string, explanation: string[]): void {
  if (bannerDismissed || document.getElementById('sessionguard-inline-alert')) return;

  const container = document.createElement('div');
  container.id = 'sessionguard-inline-alert';
  container.style.cssText = [
    'position:fixed',
    'top:12px',
    'right:12px',
    'z-index:2147483647',
    'max-width:360px',
    'background:#0b1120',
    'color:#e2e8f0',
    'border:1px solid #ef4444',
    'border-radius:10px',
    'padding:12px 14px',
    'font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif',
    'font-size:12px',
    'line-height:1.45',
    'box-shadow:0 12px 32px rgba(0,0,0,0.55)',
  ].join(';');

  const header = document.createElement('div');
  header.style.cssText = 'display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;';
  const title = document.createElement('strong');
  title.style.color = '#f87171';
  title.textContent = `SessionGuard Warning · ${level} (${score}/100)`;

  const closeBtn = document.createElement('button');
  closeBtn.textContent = 'Dismiss';
  closeBtn.style.cssText =
    'background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;';
  closeBtn.addEventListener('click', () => {
    bannerDismissed = true;
    container.remove();
  });

  header.appendChild(title);
  header.appendChild(closeBtn);

  const summary = document.createElement('div');
  summary.style.color = '#cbd5e1';
  summary.textContent =
    explanation[0] ?? 'Suspicious login or session behavior detected on this page.';

  container.appendChild(header);
  container.appendChild(summary);
  (document.body ?? document.documentElement).appendChild(container);
}

export function initPageMonitor(): void {
  if (isRestrictedUrl(window.location.href)) return;

  let scanTimer: number | null = null;
  let lastSignature = '';
  let observer: MutationObserver | null = null;

  const runDomScan = () => {
    if (!isExtensionContextValid()) {
      observer?.disconnect();
      return;
    }
    const formSummary = analyzeDocumentForms(document, window.location.href);
    const sig = `${formSummary.passwordFieldCount}:${formSummary.externalActionTargets.join(',')}:${formSummary.hiddenOrMisleadingLinks}`;
    if (sig === lastSignature && lastSignature !== '') return;
    lastSignature = sig;

    void safeSendContentMessage<{
      ok?: boolean;
      score?: number;
      level?: string;
      shouldWarn?: boolean;
      autoBlock?: boolean;
      explanation?: string[];
    }>({
      type: 'PAGE_DOM_ANALYSIS',
      payload: {
        url: window.location.origin + window.location.pathname,
        title: (document.title ?? '').slice(0, 120),
        formSummary,
        visibleBrandText: formSummary.suspiciousBrandMentions,
      },
    }).then((res) => {
      if (res?.ok && (res.shouldWarn || res.autoBlock) && typeof res.score === 'number') {
        renderSecurityWarningBanner(
          res.score,
          res.level ?? 'MEDIUM',
          res.explanation ?? []
        );
      }
    });
  };

  const scheduleScan = () => {
    if (!isExtensionContextValid()) {
      observer?.disconnect();
      return;
    }
    if (scanTimer !== null) window.clearTimeout(scanTimer);
    scanTimer = window.setTimeout(runDomScan, 450);
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', runDomScan, { once: true });
  } else {
    runDomScan();
  }

  // Re-scan if an SPA dynamically injects a login modal
  observer = new MutationObserver(() => {
    scheduleScan();
  });

  const startObserver = () => {
    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true });
    }
  };
  if (document.body) startObserver();
  else document.addEventListener('DOMContentLoaded', startObserver, { once: true });
}
