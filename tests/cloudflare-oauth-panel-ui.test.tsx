// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CloudflareOAuthPanel } from '../src/components/integrations/CloudflareOAuthPanel';
import { ToastProvider } from '../src/components/ui/ToastProvider';
import { CLOUDFLARE_OAUTH_FEATURES } from '../src/integrations/cloudflare/oauth/profiles';
import type { CloudflareIntegrationStatus } from '../src/types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function buildStatus(overrides?: Partial<CloudflareIntegrationStatus>): CloudflareIntegrationStatus {
  return {
    configured: true,
    clientIdConfigured: true,
    authMethod: 'pkce_public',
    tokenEndpointAuthMethod: 'none',
    redirectUri: 'https://clareos.example.com/api/integrations/cloudflare/callback',
    callbackPath: '/api/integrations/cloudflare/callback',
    description: 'Authorize ClareOS via Cloudflare OAuth 2.0 (Authorization Code + PKCE).',
    endpoints: {
      authorization: 'https://dash.cloudflare.com/oauth2/auth',
      token: 'https://dash.cloudflare.com/oauth2/token',
      revoke: 'https://dash.cloudflare.com/oauth2/revoke',
      userinfo: 'https://dash.cloudflare.com/oauth2/userinfo',
      openidConfiguration: 'https://dash.cloudflare.com/.well-known/openid-configuration',
    },
    featureCatalog: CLOUDFLARE_OAUTH_FEATURES.map((f) => ({
      id: f.id,
      label: f.label,
      description: f.description,
      required: f.required,
      defaultSelected: f.defaultSelected,
      scopes: [...f.scopes],
    })),
    defaultFeatures: ['account_identity'],
    defaultScopes: ['account-settings.read', 'memberships.read', 'user-details.read'],
    activePermissionSummary: {
      source: 'default_profile',
      isDefault: true,
      defaultProfileId: 'basic_account_management',
      activeProfileIds: ['basic_account_management'],
      customProfileIds: [],
      selectedGroups: [],
      profileIds: ['basic_account_management'],
      groupIds: [],
      scopeCount: 3,
      scopeBytes: 57,
      estimatedAuthorizeUrlLength: 320,
      maxAuthorizeUrlLength: 16384,
    },
    connections: [],
    activeConnection: null,
    ...(overrides || {}),
  };
}

describe('F-04: CloudflareOAuthPanel Default-Feature Initialization & Saved D1 Preview', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('initializes strictly from backend defaultFeatures without preselecting workers_read, and preserves user toggles across refreshes', async () => {
    const connectCalls: string[] = [];
    const statusPayload = buildStatus({
      defaultFeatures: ['account_identity'],
      defaultScopes: ['account-settings.read', 'memberships.read', 'user-details.read'],
    });

    const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === '/api/integrations/cloudflare/status') {
        return jsonResponse(statusPayload);
      }
      if (url.startsWith('/api/integrations/cloudflare/connect')) {
        connectCalls.push(url);
        return jsonResponse({
          url: 'https://dash.cloudflare.com/oauth2/auth?state=test',
          redirectUri: statusPayload.redirectUri,
          scopes: 'account-settings.read memberships.read user-details.read',
        });
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal('fetch', fetchSpy);

    const openSpy = vi.spyOn(window, 'open').mockReturnValue({ closed: false } as Window);

    render(
      <ToastProvider>
        <CloudflareOAuthPanel canManage={true} />
      </ToastProvider>
    );

    const workersCheckbox = (await screen.findByLabelText(/Workers Inventory & Read/i)) as HTMLInputElement;
    const identityCheckbox = screen.getByLabelText(/Account Discovery & Identity/i) as HTMLInputElement;

    // Only account_identity is checked (workers_read is NOT falsely pre-selected)
    expect(identityCheckbox.checked).toBe(true);
    expect(workersCheckbox.checked).toBe(false);
    expect(screen.getByText('3 scope(s) selected')).toBeTruthy();

    // Connect before user modifies features passes only defaultFeatures ('account_identity')
    fireEvent.click(screen.getByRole('button', { name: /Connect Cloudflare/i }));
    await waitFor(() => {
      expect(connectCalls.length).toBe(1);
    });
    const parsedConnect1 = new URL(connectCalls[0], 'https://clareos.example.com');
    expect(parsedConnect1.searchParams.get('features')).toBe('account_identity');

    // User enables workers_read
    fireEvent.click(workersCheckbox);
    expect(workersCheckbox.checked).toBe(true);
    expect(screen.getByText('5 scope(s) selected')).toBeTruthy();

    // Trigger status reload via postMessage error event -> user selection must remain preserved
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: window.location.origin,
        data: { type: 'CLOUDFLARE_OAUTH_RESULT', success: false, message: 'Cancelled' },
      })
    );

    await waitFor(() => {
      expect(fetchSpy.mock.calls.filter((c) => String(c[0]) === '/api/integrations/cloudflare/status').length).toBeGreaterThanOrEqual(2);
    });
    expect(workersCheckbox.checked).toBe(true);
    expect(screen.getByText('5 scope(s) selected')).toBeTruthy();
    expect(openSpy).toHaveBeenCalledTimes(1);
  });

  it('handles empty defaultFeatures safely without throwing', async () => {
    const statusPayload = buildStatus({
      defaultFeatures: [],
      defaultScopes: [],
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === '/api/integrations/cloudflare/status') {
          return jsonResponse(statusPayload);
        }
        return jsonResponse({}, 404);
      })
    );

    render(
      <ToastProvider>
        <CloudflareOAuthPanel canManage={true} />
      </ToastProvider>
    );

    const workersCheckbox = (await screen.findByLabelText(/Workers Inventory & Read/i)) as HTMLInputElement;
    const dnsCheckbox = screen.getByLabelText(/DNS Records Management/i) as HTMLInputElement;
    expect(workersCheckbox.checked).toBe(false);
    expect(dnsCheckbox.checked).toBe(false);
    expect(screen.getByText('3 scope(s) selected')).toBeTruthy();
  });

  it('reflects saved D1 permission config scope count in preview and omits features override until user edits toggles', async () => {
    const connectCalls: string[] = [];
    const savedScopes = Array.from({ length: 30 }, (_, i) => `dns-scope-${i + 1}.read`);
    const statusPayload = buildStatus({
      defaultFeatures: ['account_identity'],
      defaultScopes: savedScopes,
      activePermissionSummary: {
        source: 'd1_config',
        isDefault: false,
        defaultProfileId: 'basic_account_management',
        activeProfileIds: ['dns_manager'],
        customProfileIds: [],
        selectedGroups: [],
        profileIds: ['dns_manager'],
        groupIds: [],
        scopeCount: 30,
        scopeBytes: 420,
        estimatedAuthorizeUrlLength: 800,
        maxAuthorizeUrlLength: 16384,
      },
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === '/api/integrations/cloudflare/status') {
          return jsonResponse(statusPayload);
        }
        if (url.startsWith('/api/integrations/cloudflare/connect')) {
          connectCalls.push(url);
          return jsonResponse({
            url: 'https://dash.cloudflare.com/oauth2/auth?state=d1cfg',
            redirectUri: statusPayload.redirectUri,
            scopes: savedScopes.join(' '),
          });
        }
        return jsonResponse({}, 404);
      })
    );
    vi.spyOn(window, 'open').mockReturnValue({ closed: false } as Window);

    render(
      <ToastProvider>
        <CloudflareOAuthPanel canManage={true} />
      </ToastProvider>
    );

    // Requested scope preview reflects the saved 30 D1 scopes instead of only the checked Quick Feature boxes
    expect(await screen.findByText('30 scope(s) selected')).toBeTruthy();
    expect(screen.getByText(/Saved D1 config will be used on Connect/i)).toBeTruthy();

    // First Connect omits ?features= so backend uses saved D1 config
    fireEvent.click(screen.getByRole('button', { name: /Connect Cloudflare/i }));
    await waitFor(() => {
      expect(connectCalls.length).toBe(1);
    });
    const firstUrl = new URL(connectCalls[0], 'https://clareos.example.com');
    expect(firstUrl.searchParams.has('features')).toBe(false);

    // Complete/cancel the first popup so Connect button returns from pending state
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: window.location.origin,
        data: { type: 'CLOUDFLARE_OAUTH_RESULT', success: false, message: 'Cancelled' },
      })
    );
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Connect Cloudflare/i })).toBeTruthy();
    });

    // Once user toggles a quick feature, preview & Connect switch to the feature selection
    const dnsCheckbox = screen.getByLabelText(/DNS Records Management/i) as HTMLInputElement;
    fireEvent.click(dnsCheckbox);
    expect(dnsCheckbox.checked).toBe(true);
    expect(screen.getByText('6 scope(s) selected')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Connect Cloudflare/i }));
    await waitFor(() => {
      expect(connectCalls.length).toBe(2);
    });
    const secondUrl = new URL(connectCalls[1], 'https://clareos.example.com');
    expect(secondUrl.searchParams.get('features')).toContain('dns_edit');
  });
});
