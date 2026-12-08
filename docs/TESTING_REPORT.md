# SessionGuard Security Testing Report

All automated tests were executed after the final production build using Vitest (`npm test`), TypeScript (`npm run typecheck`), and the local test lab server (`tests/lab/test-server.mjs`).

**Automated Suite Summary:**
- `npm run typecheck` (`tsc --noEmit`): **Passed (0 errors)**
- `npm test` (`vitest run`): **7 test files passed, 29/29 tests passed**
- `npm run build` (`scripts/build-extension.mjs`): **Succeeded (dist/ bundle built)**

---

## Scenario Test Matrix

### Scenario 1: Fake Instagram Login Domain
- **Test Scenario:** User clicks or navigates to `https://instagrarn-login.example/accounts/login` (visual `rn` -> `m` typosquatting).
- **Expected Result:** Detected as strong Instagram impersonation + known malicious test domain, risk score >= 80 (`CRITICAL`), auto-blocked and redirected to `warning.html`.
- **Actual Result:** Passed (`tests/unit/url-analyzer.test.ts` & `tests/integration/scenario-pipeline.test.ts`). Score reached >= 80, `autoBlock: true`, and `public/rules/default_rules.json` rule `1002` blocks via DNR.
- **Detection Explanation:** `url-analyzer.ts` normalizes lookalike sequences (`rn` -> `m`) and compares against official `instagram.com` via Levenshtein distance + checks `LOCAL_MALICIOUS_DOMAINS`.
- **False-Positive Considerations:** `isOfficialTrustedDomain` verifies `instagram.com` and `cdninstagram.com` via `isExactOrSubdomain`, ensuring real Instagram URLs score 0.

### Scenario 2: Fake Google Authentication Domain
- **Test Scenario:** User clicks or navigates to `https://google-security.example/signin`.
- **Expected Result:** Detected as Google brand impersonation + local malicious test entry, blocked with warning screen.
- **Actual Result:** Passed. `impersonatedBrand.brand === 'Google'`, `autoBlock: true`, DNR rule `1004` active.
- **Detection Explanation:** Keyword/domain impersonation check (`google-security`) + local threat intel match (`KNOWN_MALICIOUS_DOMAIN`).
- **False-Positive Considerations:** Official Google hosts (`google.com`, `accounts.google.com`, `gmail.com`, `mail.google.com`) are explicitly whitelisted by exact domain boundary matching.

### Scenario 3: Fake Discord Verification Domain
- **Test Scenario:** User clicks or navigates to `https://discord-gift.example/claim`.
- **Expected Result:** Flagged as Discord phishing impersonation (`CRITICAL`), blocked before navigation.
- **Actual Result:** Passed. Flagged with `STRONG_BRAND_IMPERSONATION` and `KNOWN_MALICIOUS_DOMAIN`, DNR rule `1003` active.
- **Detection Explanation:** Matches deceptive Discord Nitro/gift lure pattern on non-official domain.
- **False-Positive Considerations:** `discord.com`, `discordapp.com`, `discord.gg`, and `discord.media` are verified official domains.

### Scenario 4: Suspicious Redirect Chain
- **Test Scenario:** Navigation traverses `/redirect-hop-1` -> `/redirect-hop-2` -> `/redirect-hop-3?next=https://credential-drop.example/login` (and shortener chain `news.example` -> `bit.ly` -> `google-security.example`).
- **Expected Result:** `redirect-analyzer.ts` flags `SUSPICIOUS_REDIRECT_CHAIN` and surfaces original URL and final destination in Website Report / Warning Page.
- **Actual Result:** Passed (`tests/unit/cookie-redirect-session.test.ts` & `tests/integration/scenario-pipeline.test.ts`).
- **Detection Explanation:** Tracks observable hops (`>= 3` hops or cross-domain shortener hops) and embedded open-redirect parameters without actively fetching unknown URLs from background.
- **False-Positive Considerations:** Chains of `<= 3` hops ending on verified payment/OAuth providers (`checkout.stripe.com`, `accounts.google.com`) without shorteners are exempted.

### Scenario 5: External Credential Submission
- **Test Scenario:** Local `/external-login` page renders a Google-branded `<form>` containing `<input type="password">` posting to `https://credential-drop.example/collect`.
- **Expected Result:** `form-analyzer.ts` and `phishing-detector.ts` emit `EXTERNAL_LOGIN_FORM` + `MODERATE_BRAND_SIMILARITY`, raising a `MEDIUM`/`HIGH` warning.
- **Actual Result:** Passed (`tests/unit/phishing-detector.test.ts`, `tests/integration/scenario-pipeline.test.ts`, `tests/browser/dom-and-ui.test.tsx`).
- **Detection Explanation:** Correlates password field presence, cross-registrable-domain `form.action`, and brand login cues on an unverified host.
- **False-Positive Considerations:** Recognized payment and OAuth targets (`checkout.stripe.com`, `accounts.google.com`, `login.microsoftonline.com`) are excluded from `EXTERNAL_LOGIN_FORM`, and brand text without password forms scores 0.

### Scenario 6: Suspicious `document.cookie` Access
- **Test Scenario:** Page script reads `document.cookie` repeatedly and dispatches a `sendBeacon`/`fetch` call with cookie-like markers to `session-exfil.example`.
- **Expected Result:** `session-detector.ts` correlates `cookie_read` + external transmission into `CORRELATED_SESSION_THEFT` and `UNUSUAL_EXTERNAL_TRANSMISSION` without capturing cookie values.
- **Actual Result:** Passed (`tests/unit/cookie-redirect-session.test.ts` & `tests/integration/scenario-pipeline.test.ts`).
- **Detection Explanation:** Multiple weak behavioral events within a 10-second window are correlated before emitting a high-weight indicator.
- **False-Positive Considerations:** Single `document.cookie` reads (e.g., consent banners) or same-domain analytics calls do not trigger `CORRELATED_SESSION_THEFT`.

### Scenario 7: Insecure Session Cookie Configuration
- **Test Scenario:** Server `/insecure-cookie` responds with `Set-Cookie: session_demo_id=SYNTHETIC_TEST_TOKEN_DO_NOT_LOG; Path=/` (missing `HttpOnly`, `Secure`, `SameSite`).
- **Expected Result:** `cookie-auditor.ts` emits configuration warnings (`INSECURE_AUTH_COOKIE`) and immediately discards the cookie value.
- **Actual Result:** Passed (`tests/integration/scenario-pipeline.test.ts` & `tests/security/privacy-and-validation.test.ts`). Confirmed `JSON.stringify(finding)` does not contain the token value.
- **Detection Explanation:** Parses `Set-Cookie` attributes after splitting at first `=`, auditing flags on auth-named cookies.
- **False-Positive Considerations:** Non-auth cookies without `HttpOnly` do not trigger `INSECURE_AUTH_COOKIE`, and findings are labeled as configuration warnings rather than proof of compromise.

### Scenario 8: Legitimate Website with External Scripts
- **Test Scenario:** `/legit-external-scripts` loads `lodash` from `cdn.jsdelivr.net` with no `document.cookie` reads or password harvesting.
- **Expected Result:** Assessment remains `LOW` and `autoBlock: false`.
- **Actual Result:** Passed (`tests/integration/scenario-pipeline.test.ts`).
- **Detection Explanation:** Uncorrelated third-party `<script>` loading without cookie reads or credential forms stays below warning thresholds.
- **False-Positive Considerations:** Prevents breaking modern websites that rely on CDNs, analytics, or third-party widgets.

### Scenario 9: Legitimate Payment Redirect
- **Test Scenario:** `/legit-payment-redirect` returns `302 Location: https://checkout.stripe.com/`.
- **Expected Result:** Zero redirect or phishing signals triggered; checkout proceeds uninterrupted.
- **Actual Result:** Passed (`tests/unit/cookie-redirect-session.test.ts` & `tests/integration/scenario-pipeline.test.ts`).
- **Detection Explanation:** `isTrustedPaymentOrAuthProvider` recognizes `checkout.stripe.com` as a legitimate payment destination.
- **False-Positive Considerations:** Preserves seamless e-commerce and SSO login flows.

### Scenario 10: Known Malicious Test-Domain Block
- **Test Scenario:** Navigation or link click targets `https://malicious-test.example/payload` or `https://phishing-test.invalid`.
- **Expected Result:** Blocked by `KNOWN_MALICIOUS_DOMAIN` (`autoBlock: true`) and DNR rules (`default_rules.json` / `buildBlocklistDnrRules`), logged in Security History.
- **Actual Result:** Passed (`tests/integration/scenario-pipeline.test.ts`).
- **Detection Explanation:** High-confidence local threat-intel match + Chrome MV3 Declarative Net Request main-frame redirect rule.
- **False-Positive Considerations:** Users can inspect the block screen, report false positives, or manage explicit allowlist/blocklist entries in Settings.
