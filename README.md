<<<<<<< HEAD
<<<<<<< HEAD
<<<<<<< HEAD
# SessionGuard

**SessionGuard** is a privacy-first Chrome Manifest V3 browser security extension designed to protect users against malicious links, phishing websites, fake authentication portals, suspicious redirects, insecure session-cookie configurations, and observable session-theft script indicators.

## Key Capabilities

- **Module A — Real-Time Link Protection (`src/content/link-monitor.ts`, `src/detection/url-analyzer.ts`):**
  Monitors HTTP/HTTPS link clicks and navigations using strict `URL` and domain-boundary parsing (never naive substring matching) to detect typosquatting, Punycode/homoglyphs, IP-based hosts, URL shorteners, `@` authority obfuscation, embedded redirect query targets, and local threat intelligence matches.
- **Module B — Phishing Detection Engine (`src/detection/phishing-detector.ts`, `src/content/form-analyzer.ts`):**
  Detects external credential form submissions, unencrypted HTTP password forms, misleading link text, and correlated brand impersonation (Instagram, Google, Discord, Facebook, Microsoft, PayPal, WhatsApp) without ever classifying sites solely on visual similarity.
- **Module C — Redirect Analyzer (`src/detection/redirect-analyzer.ts`, `src/background/navigation-monitor.ts`):**
  Tracks observable `chrome.webRequest.onBeforeRedirect` hops and open-redirect patterns without making background SSRF-prone requests to arbitrary unknown URLs.
- **Module D — Cookie Security Auditor (`src/detection/cookie-auditor.ts`):**
  Audits observable `Set-Cookie` headers (and optional metadata-only `chrome.cookies` inspection when explicitly enabled) for `HttpOnly`, `Secure`, `SameSite`, and overbroad scope while immediately discarding and never storing cookie values.
- **Module E — Session-Theft Behavior Detection (`src/content/script-monitor.ts`, `src/content/page-world-hook.ts`, `src/detection/session-detector.ts`):**
  Best-effort monitoring of `document.cookie` accesses correlated with unexpected third-party `fetch`/`XMLHttpRequest`/`sendBeacon` transmissions and dynamic external script injections.
- **Module F & G — Threat Blocker & SOC Alerting (`src/protection/`, `src/background/`, `src/dashboard/`, `src/popup/`, `src/warning/`):**
  Uses Chrome Manifest V3 `declarativeNetRequest` static, dynamic, and session rules, an interactive warning page (`Back to safety`, `View destination`, `Proceed once`, `Trust domain`, `Report false positive`), Chrome notifications, a compact popup, and a full SOC dashboard.

## Build & Development

```bash
npm install
npm run typecheck
npm test
npm run build
```

The production Chrome extension bundle is output to `dist/`.

## Chrome Installation (Load Unpacked)

1. Run `npm run build` to generate the `dist/` directory.
2. Open Google Chrome or a Chromium-based browser and navigate to `chrome://extensions`.
3. Enable **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked** and select the `SessionGuard/dist` directory.
5. Pin **SessionGuard** from the Chrome Extensions toolbar to access the Popup Monitor and open the full **SESSIONGUARD SOC Dashboard**.

## Safe Local Security Test Lab & OWASP Juice Shop

Start the built-in safe test lab server (serves synthetic `.example` / `.invalid` and localhost test scenarios):

```bash
npm run test:lab
# Opens http://127.0.0.1:4173/
```

To test alongside OWASP Juice Shop locally:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
# Open http://localhost:3000/ and inspect login forms, cookies, and CSP/redirect behavior in SessionGuard
```

## Documentation

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [Security Model, Permissions & Known Limitations](docs/SECURITY_MODEL.md)
- [Security Testing Report (10 Scenarios)](docs/TESTING_REPORT.md)
=======
# SESSIONGUARD
SessionGuard is a privacy-first Chrome security extension that detects and blocks phishing, malicious redirects, credential theft, and potential session hijacking in real time. Built with TypeScript, React, and Manifest V3, featuring local-first processing and advanced threat monitoring.
>>>>>>> 7e19182aaf89127d3c78517d87e9219bae040e75
=======
# SESSIONGUARD
SessionGuard is a privacy-first Chrome security extension that detects and blocks phishing, malicious redirects, credential theft, and potential session hijacking in real time. Built with TypeScript, React, and Manifest V3, featuring local-first processing and advanced threat monitoring.
>>>>>>> 7e19182aaf89127d3c78517d87e9219bae040e75
=======
# SESSIONGUARD
SessionGuard is a privacy-first Chrome security extension that detects and blocks phishing, malicious redirects, credential theft, and potential session hijacking in real time. Built with TypeScript, React, and Manifest V3, featuring local-first processing and advanced threat monitoring.
>>>>>>> 7e19182aaf89127d3c78517d87e9219bae040e75
