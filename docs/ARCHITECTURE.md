# SessionGuard Architecture

## 1. High-Level Component Diagram

```
+-------------------------------------------------------------------+
|                        Web Page Context                           |
|  - Optional MAIN world hook (page-world-hook.ts via scripting)    |
|  - Isolated Content Script (content-entry.ts)                     |
|    * link-monitor.ts (click pre-screen)                           |
|    * form-analyzer.ts (password & external form action check)     |
|    * script-monitor.ts (MutationObserver + sanitized CustomEvent) |
+----------------------------------+--------------------------------+
                                   | chrome.runtime.sendMessage
                                   v
+-------------------------------------------------------------------+
|               Background Service Worker (MV3 ESM)                 |
|  - service-worker.ts (strict sender/origin message validation)    |
|  - navigation-monitor.ts                                          |
|    * webNavigation.onBeforeNavigate / onCommitted                 |
|    * webRequest.onBeforeRedirect (read-only hop tracking)         |
|    * webRequest.onHeadersReceived (Set-Cookie metadata parser)    |
|  - Detection Engines (src/detection/*)                            |
|    * url-analyzer.ts, phishing-detector.ts, redirect-analyzer.ts  |
|    * cookie-auditor.ts, session-detector.ts, threat-intelligence  |
|    * risk-engine.ts (0-100 score, deduplication, correlation)     |
|  - Protection Engine (src/protection/*)                           |
|    * blocker.ts (DNR static/dynamic/session rules)                |
|    * warning-manager.ts (warning.html pending state)              |
+----------------------------------+--------------------------------+
                                   | chrome.storage.local / session
                                   v
+-------------------------------------------------------------------+
|                     Extension UI Surfaces (React + Tailwind)      |
|  - popup.html (Popup.tsx): Active tab status & quick pause        |
|  - dashboard.html (App.tsx): SOC Dashboard, Live Protection,      |
|    Threat Detection, Security History, Website Report, Settings   |
|  - warning.html (WarningApp.tsx): Interactive block/warn screen   |
+-------------------------------------------------------------------+
```

## 2. Directory Layout

- `manifest.json` — Manifest V3 configuration, DNR static ruleset declaration, permissions, and CSP.
- `public/rules/default_rules.json` — Static `declarativeNetRequest` rules for confirmed test threat domains.
- `src/background/` — MV3 service worker, navigation/header listeners, event & notification managers.
- `src/content/` — Isolated content scripts and optional main-world behavior hook.
- `src/detection/` — Pure TypeScript security analysis engines and risk scorer.
- `src/protection/` — DNR rule synchronization and pending warning lifecycle.
- `src/storage/` — `chrome.storage.local` and `chrome.storage.session` wrappers with test fallback.
- `src/shared/` — Domain validation, URL sanitization, strict message validation, constants, and types.
- `src/popup/`, `src/dashboard/`, `src/warning/` — React + Tailwind CSS interfaces.
- `tests/` — Unit, integration, security, browser DOM/UI tests, and local test lab server.

## 3. Service Worker Restart Resilience

Because MV3 service workers suspend when idle:
- Settings, allowlist/blocklist, security event history, and monitored hostnames persist in `chrome.storage.local`.
- Pending warnings, one-time overrides, and active tab security reports persist in `chrome.storage.session`.
- On service worker startup/wakeup (`initializeServiceWorker`), DNR rules and optional main-world script registrations are re-synchronized from persisted settings.
