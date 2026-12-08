// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor } from '@testing-library/react';
import React from 'react';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { analyzeDocumentForms } from '../../src/content/form-analyzer';
import { App } from '../../src/dashboard/App';
import { Popup } from '../../src/popup/Popup';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import { WarningApp } from '../../src/warning/WarningApp';

describe('DOM Form Analyzer & React SOC UI', () => {
  beforeAll(() => {
    const mockState = {
      settings: DEFAULT_SETTINGS,
      metrics: {
        websitesMonitored: 4,
        threatsDetected: 2,
        threatsBlocked: 1,
        suspiciousEvents: 1,
        protectionActive: true,
        pausedUntil: null,
      },
      events: [
        {
          id: 'ev_1',
          timestamp: Date.now(),
          hostname: 'instagrarn-login.example',
          sanitizedUrl: 'https://instagrarn-login.example/login',
          category: 'phishing',
          riskScore: 95,
          riskLevel: 'CRITICAL',
          reason: 'Simulated Instagram typosquatting test domain',
          signals: [],
          recommendedAction: 'Return to safety',
          actionTaken: 'blocked',
        },
      ],
      reports: {},
      permissions: {
        hostPermissionsGranted: true,
        cookiesPermissionGranted: false,
        notificationsGranted: true,
        declarativeNetRequestReady: true,
      },
    };

    (globalThis as unknown as { chrome: unknown }).chrome = {
      runtime: {
        id: 'test-ext-id',
        getURL: (p: string) => `chrome-extension://test-ext-id/${p}`,
        sendMessage: vi.fn(async (msg: { type: string }) => {
          if (msg.type === 'GET_DASHBOARD_STATE') return mockState;
          if (msg.type === 'GET_TAB_REPORT') {
            return { report: null, tabId: 1, tabUrl: 'https://example.com', redirectHops: [] };
          }
          if (msg.type === 'GET_WARNING_DETAILS') {
            return { found: false };
          }
          return { ok: true };
        }),
      },
      tabs: { create: vi.fn() },
    };
  });

  it('detects external credential forms and misleading link text in DOM', () => {
    document.body.innerHTML = `
      <h1>Sign in with Google</h1>
      <form action="https://credential-drop.example/collect" method="POST">
        <input type="text" name="user" />
        <input type="password" name="pass" />
        <button type="submit">Login</button>
      </form>
      <a href="https://evil-target.example/auth">https://accounts.google.com/login</a>
    `;

    const summary = analyzeDocumentForms(document, 'https://fake-portal.example/auth');
    expect(summary.passwordFieldCount).toBe(1);
    expect(summary.externalActionTargets).toContain('credential-drop.example');
    expect(summary.hiddenOrMisleadingLinks).toBe(1);
    expect(summary.suspiciousBrandMentions).toContain('Google');
  });

  it('renders SOC Dashboard with real metrics and activity table', async () => {
    render(React.createElement(App));
    await waitFor(() => {
      expect(screen.getByText('SESSIONGUARD')).toBeInTheDocument();
      expect(screen.getByText('instagrarn-login.example')).toBeInTheDocument();
      expect(screen.getByText('Websites Monitored')).toBeInTheDocument();
    });
  });

  it('renders Popup and WarningApp cleanly', async () => {
    const { unmount } = render(React.createElement(Popup));
    await waitFor(() => {
      expect(screen.getByText('Real-Time Protection Active')).toBeInTheDocument();
    });
    unmount();

    render(React.createElement(WarningApp));
    await waitFor(() => {
      expect(screen.getByText('Back to Safety')).toBeInTheDocument();
    });
  });
});
