// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthView } from '../src/components/AuthView';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('AuthView OAuth Completion, Fallback Redirect, and Resumption UI', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    window.history.replaceState({}, '', '/login');
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('sends returnTo and appOrigin on OAuth start and falls back to same-window navigation when popup is blocked', async () => {
    const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === '/api/auth/oauth/providers') {
        return jsonResponse({
          providers: [
            { provider: 'google', configured: true, redirectUri: 'https://clareos.acme.org/api/auth/oauth/google/callback' },
            { provider: 'github', configured: true, redirectUri: 'https://clareos.acme.org/api/auth/oauth/github/callback' },
            { provider: 'microsoft', configured: false, redirectUri: null },
          ],
        });
      }
      if (url === '/api/auth/oauth/github/start') {
        expect(init?.method).toBe('POST');
        const body = JSON.parse(String(init?.body || '{}')) as { returnTo?: string; appOrigin?: string };
        expect(body.returnTo).toBe('/');
        expect(body.appOrigin).toBe(window.location.origin);
        return jsonResponse({
          url: 'https://github.com/login/oauth/authorize?state=abc',
          redirectUri: 'https://clareos.acme.org/api/auth/oauth/github/callback',
          callbackOrigin: window.location.origin,
        });
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal('fetch', fetchSpy);

    const openSpy = vi.spyOn(window, 'open').mockReturnValue(null);
    const assignSpy = vi.fn();
    const originalLocation = window.location;
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...originalLocation,
        origin: originalLocation.origin,
        pathname: originalLocation.pathname,
        search: originalLocation.search,
        hash: originalLocation.hash,
        href: originalLocation.href,
        assign: assignSpy,
      },
    });

    try {
      const onAuthenticated = vi.fn();
      render(
        <AuthView
          initialMode="login"
          themePreference="dark"
          onChangeTheme={() => undefined}
          onAuthenticated={onAuthenticated}
        />
      );

      const githubBtn = await screen.findByRole('button', { name: /GitHub/i });
      fireEvent.click(githubBtn);

      await waitFor(() => {
        expect(openSpy).toHaveBeenCalledTimes(1);
        expect(assignSpy).toHaveBeenCalledWith('https://github.com/login/oauth/authorize?state=abc');
      });
    } finally {
      Object.defineProperty(window, 'location', { configurable: true, value: originalLocation });
    }
  });

  it('ignores untrusted postMessage origins and authenticates cleanly on expected callbackOrigin', async () => {
    const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === '/api/auth/oauth/providers') {
        return jsonResponse({
          providers: [
            { provider: 'google', configured: true, redirectUri: 'https://api.split-domain.org/api/auth/oauth/google/callback' },
            { provider: 'github', configured: false, redirectUri: null },
            { provider: 'microsoft', configured: false, redirectUri: null },
          ],
        });
      }
      if (url === '/api/auth/oauth/google/start') {
        return jsonResponse({
          url: 'https://accounts.google.com/o/oauth2/v2/auth?state=xyz',
          redirectUri: 'https://api.split-domain.org/api/auth/oauth/google/callback',
          callbackOrigin: 'https://api.split-domain.org',
        });
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal('fetch', fetchSpy);
    vi.spyOn(window, 'open').mockReturnValue({ closed: false } as Window);

    const onAuthenticated = vi.fn();
    render(
      <AuthView
        initialMode="login"
        themePreference="dark"
        onChangeTheme={() => undefined}
        onAuthenticated={onAuthenticated}
      />
    );

    const googleBtn = await screen.findByRole('button', { name: /Google/i });
    fireEvent.click(googleBtn);

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/auth/oauth/google/start', expect.anything());
    });

    // Untrusted origin is ignored
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: 'https://evil.attacker.com',
        data: {
          type: 'SSO_AUTH_SUCCESS',
          csrfToken: 'csrf-spoof',
          user: { id: 'bad', email: 'bad@evil.com', fullName: 'Bad', role: 'viewer', mfaEnabled: false, mfaVerified: true, emailVerified: true, organizationId: 'o1', organizationName: 'O', organizationSlug: 'o' },
        },
      })
    );
    expect(onAuthenticated).not.toHaveBeenCalled();

    // Valid expected callbackOrigin completes sign-in
    const validUser = {
      id: 'u-1',
      email: 'dev@split-domain.org',
      fullName: 'Dev User',
      role: 'super_admin' as const,
      mfaEnabled: false,
      mfaVerified: true,
      emailVerified: true,
      organizationId: 'org-1',
      organizationName: 'Split Org',
      organizationSlug: 'split-org',
    };
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: 'https://api.split-domain.org',
        data: {
          type: 'SSO_AUTH_SUCCESS',
          csrfToken: 'csrf-valid',
          mfaRequired: false,
          user: validUser,
        },
      })
    );
    await waitFor(() => {
      expect(onAuthenticated).toHaveBeenCalledWith(validUser);
    });
  });

  it('displays sso_error banner, resumes pending org selection via cookie endpoint, and supports initialMfaRequired', async () => {
    window.history.replaceState({}, '', '/login?sso_error=access_denied');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === '/api/auth/oauth/providers') {
          return jsonResponse({ providers: [] });
        }
        return jsonResponse({}, 404);
      })
    );

    const { unmount } = render(
      <AuthView
        initialMode="login"
        themePreference="dark"
        onChangeTheme={() => undefined}
        onAuthenticated={() => undefined}
      />
    );
    await waitFor(() => {
      expect(screen.getByText('access_denied')).toBeTruthy();
      expect(window.location.search).toBe('');
    });
    unmount();

    // Same-window org selection resumption
    window.history.replaceState({}, '', '/login?sso_org_select=1');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === '/api/auth/oauth/providers') return jsonResponse({ providers: [] });
        if (url === '/api/auth/oauth/pending-org-select') {
          return jsonResponse({
            pending: true,
            orgSelectionToken: 'tok-org-1234567890',
            organizations: [
              { organizationId: '11111111-1111-4111-8111-111111111111', organizationName: 'Alpha Workspace', organizationSlug: 'alpha', role: 'super_admin' },
              { organizationId: '22222222-2222-4222-8222-222222222222', organizationName: 'Beta Workspace', organizationSlug: 'beta', role: 'developer' },
            ],
          });
        }
        return jsonResponse({}, 404);
      })
    );

    const { unmount: unmountOrg } = render(
      <AuthView
        initialMode="login"
        themePreference="dark"
        onChangeTheme={() => undefined}
        onAuthenticated={() => undefined}
      />
    );
    await waitFor(() => {
      expect(screen.getByText('Choose Organization')).toBeTruthy();
      expect(screen.getByText('Alpha Workspace')).toBeTruthy();
      expect(screen.getByText('Beta Workspace')).toBeTruthy();
    });
    unmountOrg();

    // Same-window MFA prompt resumption
    render(
      <AuthView
        initialMode="login"
        initialMfaRequired={true}
        themePreference="dark"
        onChangeTheme={() => undefined}
        onAuthenticated={() => undefined}
      />
    );
    await waitFor(() => {
      expect(screen.getByText('Two-Factor Verification')).toBeTruthy();
    });
  });
});
