# SessionGuard Security Model, Permissions & Limitations

## 1. Privacy-First Guarantees

1. **Local-First Processing:** All URL analysis, phishing heuristics, redirect correlation, cookie attribute checks, and risk scoring execute locally inside the browser.
2. **Immediate Cookie Value Redaction:** `parseSetCookieMetadata` extracts only the cookie name and attribute flags (`HttpOnly`, `Secure`, `SameSite`, `Domain`, `Path`, `Expires`/`Max-Age`) and discards the value immediately. `auditChromeCookieMetadata` never reads `cookie.value`.
3. **No Credential Capture:** `form-analyzer.ts` inspects `<form action>` targets and counts `<input type="password">` elements without reading `.value` from any input.
4. **Sanitized URL Persistence:** Sensitive query parameters (`token`, `access_token`, `code`, `session`, `password`, `secret`, etc.) and URL credentials are stripped or redacted before storage.
5. **Opt-In External Threat Intelligence:** Google Safe Browsing Lookup v4 is disabled by default. When explicitly enabled by the user with their own API key, only sanitized origins (`scheme://hostname/`) are transmitted—never browsing history or query strings.
6. **Privilege Boundary Enforcement:** `validateRuntimeMessage` rejects privileged actions (`UPDATE_SETTINGS`, `CLEAR_ALL_EVENTS`, `TOGGLE_PAUSE`, `GET_DASHBOARD_STATE`, etc.) if `sender.tab` is present or if `sender.origin` does not match the extension origin.

## 2. Permission Justification

| Permission | Classification | Justification |
|---|---|---|
| `storage` | Required | Stores settings, allowlist/blocklist, sanitized event history, and session warnings locally. |
| `notifications` | Required | Displays desktop alerts for high-risk warnings and blocked threats (user-toggleable). |
| `tabs` | Required | Inspects active tab URL for Website Security Reports and redirects unsafe navigations to `warning.html`. |
| `webNavigation` | Required | Monitors top-level `http`/`https` navigation lifecycle events (`onBeforeNavigate`, `onCommitted`). |
| `webRequest` | Required | Read-only observation of `onBeforeRedirect` hops and `Set-Cookie` response headers (does not block under MV3). |
| `declarativeNetRequest` | Required | Enforces MV3-compliant network-level blocking/redirects for confirmed malicious domains and user blocklists. |
| `scripting` | Required | Registers/unregisters the optional `MAIN`-world session behavior monitor (`page-world-hook.js`). |
| `http://*/*`, `https://*/*` | Host Access | Needed for real-time link protection, form analysis, and header observation across websites. Restricted browser pages (`chrome://`, `edge://`, extension stores) are explicitly excluded. |
| `cookies` | Optional | **Disabled by default.** Requested only if the user explicitly triggers or enables Deep Cookie Metadata Auditing. Reads flags only, never cookie values. |

## 3. Risk Scoring & False-Positive Controls

- Scores range from `0` to `100` (`LOW`: 0–29, `MEDIUM`: 30–59, `HIGH`: 60–79, `CRITICAL`: 80–100).
- Duplicate signals sharing a `dedupeKey` are deduplicated before summation.
- **Anti-False-Positive Policy:** Weak heuristic indicators alone (such as URL shorteners, missing `HttpOnly`, or external scripts) only produce warnings (`shouldWarn: true, autoBlock: false`). Automatic blocking occurs only for independent high-confidence rules (local threat intelligence, user blocklist, DNR rules) or critical scores combining strong brand impersonation with credential-harvesting forms.
- Official brand domains (`instagram.com`, `accounts.google.com`, `discord.com`, `paypal.com`, etc.) and trusted payment/OAuth providers (`checkout.stripe.com`) are explicitly recognized via strict domain-boundary matching (`isExactOrSubdomain`).

## 4. Known Technical Limitations

1. **HttpOnly Visibility:** Page JavaScript cannot read `HttpOnly` cookies; therefore, the main-world script hook only observes non-`HttpOnly` `document.cookie` accesses.
2. **Main-World Instrumentation Bypass:** Scripts running in the page's `MAIN` world before `document_start` hooks or using native prototypes/iframes/WebSockets may evade or tamper with JavaScript wrappers. Session-theft detection is explicitly documented as best-effort behavioral telemetry.
3. **Manifest V3 `webRequest` Constraints:** Under MV3, `webRequest` is non-blocking for consumer extensions; blocking relies on `declarativeNetRequest` rules and `webNavigation` + `tabs.update` redirection.
4. **Local Threat Scope:** Browser extensions cannot inspect or prevent OS-level malware, local disk cookie extraction, or network-layer compromises outside the browser.

## 5. Future Development Recommendations

- Add automated Playwright Chromium E2E tests loading `dist/` with `--load-extension` in CI environments with Chrome installed.
- Support periodic, cryptographically signed local threat-feed updates (bloom filter / hash-prefix list) with zero telemetry.
- Add configurable enterprise policy overrides via `chrome.storage.managed`.
- Expand cookie auditing to track `Partitioned` (CHIPS) and `Cross-Origin-Opener-Policy` headers.
