import { TRUSTED_BRANDS } from '../shared/constants';
import type { FormAnalysisSummary } from '../shared/types';
import {
  getRegistrableDomain,
  normalizeHostname,
  parseHttpUrl,
} from '../shared/validation';

/**
 * Inspects forms, password fields, external actions, and misleading links
 * WITHOUT reading or capturing any input values or passwords.
 */
export function analyzeDocumentForms(doc: Document, pageUrl: string): FormAnalysisSummary {
  const pageParsed = parseHttpUrl(pageUrl);
  const pageHost = pageParsed ? normalizeHostname(pageParsed.hostname) : '';
  const pageReg = getRegistrableDomain(pageHost);

  const forms = Array.from(doc.querySelectorAll('form'));
  const passwordInputs = doc.querySelectorAll('input[type="password"]');
  const externalTargets = new Set<string>();
  let insecureHttpAction = false;

  for (const form of forms) {
    const hasPasswordInForm = Boolean(form.querySelector('input[type="password"]'));
    if (!hasPasswordInForm) continue;

    const rawAction = form.getAttribute('action')?.trim();
    if (rawAction) {
      try {
        const resolved = new URL(rawAction, pageUrl);
        if (resolved.protocol === 'http:') {
          insecureHttpAction = true;
        }
        const targetHost = normalizeHostname(resolved.hostname);
        if (targetHost && getRegistrableDomain(targetHost) !== pageReg) {
          externalTargets.add(targetHost);
        }
      } catch {
        // Ignore malformed relative action
      }
    }
  }

  // Detect misleading links where visible text shows a different HTTP(S) domain than href
  let hiddenOrMisleadingLinks = 0;
  const anchors = Array.from(doc.querySelectorAll('a[href]')).slice(0, 200);
  for (const a of anchors) {
    const anchor = a as HTMLAnchorElement;
    const hrefParsed = parseHttpUrl(anchor.href);
    if (!hrefParsed) continue;
    const text = (anchor.textContent ?? '').trim();
    const textUrlMatch = text.match(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/i);
    if (textUrlMatch?.[1]) {
      const claimedHost = normalizeHostname(textUrlMatch[1]);
      const actualHost = normalizeHostname(hrefParsed.hostname);
      if (getRegistrableDomain(claimedHost) !== getRegistrableDomain(actualHost)) {
        hiddenOrMisleadingLinks += 1;
      }
    }
  }

  // Detect brand mentions in page headings/title/buttons without copying user data
  const headingText = Array.from(
    doc.querySelectorAll('h1, h2, h3, title, button[type="submit"], label')
  )
    .slice(0, 40)
    .map((el) => (el.textContent ?? '').trim().toLowerCase())
    .join(' ');

  const suspiciousBrandMentions: string[] = [];
  for (const brand of TRUSTED_BRANDS) {
    if (brand.loginKeywords.some((kw) => headingText.includes(kw))) {
      suspiciousBrandMentions.push(brand.name);
    }
  }

  return {
    totalForms: forms.length,
    passwordFieldCount: passwordInputs.length,
    externalActionTargets: Array.from(externalTargets),
    insecureHttpAction,
    hiddenOrMisleadingLinks,
    suspiciousBrandMentions,
  };
}
