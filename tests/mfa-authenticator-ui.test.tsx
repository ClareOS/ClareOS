// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthUser } from '../src/types/api';

const qrRenderPropsSpy = vi.fn<(props: { value: string | string[]; bgColor?: string; fgColor?: string }) => void>();

vi.mock('qrcode.react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('qrcode.react')>();
  return {
    ...actual,
    QRCodeSVG: (props: React.ComponentProps<typeof actual.QRCodeSVG>) => {
      qrRenderPropsSpy({
        value: props.value,
        bgColor: props.bgColor,
        fgColor: props.fgColor,
      });
      return React.createElement(actual.QRCodeSVG, props);
    },
  };
});

import { IdentitySecurityView } from '../src/components/IdentitySecurityView';
import { ToastProvider } from '../src/components/ui/ToastProvider';

const BASE_USER: AuthUser = {
  id: 'user-1',
  email: 'wendoro.desk@gmail.com',
  fullName: 'Wendoro Ops',
  role: 'super_admin',
  mfaEnabled: false,
  mfaVerified: true,
  emailVerified: true,
  organizationId: 'org-1',
  organizationName: 'Wendoro Org',
  organizationSlug: 'wendoro-org',
};

const CORRECT_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const CORRECT_URI =
  `otpauth://totp/ClareOS:wendoro.desk%40gmail.com?secret=${CORRECT_SECRET}&issuer=ClareOS&algorithm=SHA1&digits=6&period=30`;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('IdentitySecurityView Authenticator App QR Enrollment', () => {
  const writeTextSpy = vi.fn<(text: string) => Promise<void>>(async () => undefined);

  beforeEach(() => {
    qrRenderPropsSpy.mockClear();
    writeTextSpy.mockClear();
    localStorage.clear();
    sessionStorage.clear();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextSpy },
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  function mockInitialSecurityReads(
    extraHandler: (url: string, init?: RequestInit) => Promise<Response> | Response
  ) {
    return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/auth/passkeys') return jsonResponse({ passkeys: [] });
      if (url === '/api/auth/sessions') return jsonResponse({ sessions: [] });
      if (url === '/api/auth/login-history') return jsonResponse({ history: [] });
      if (url === '/api/auth/oauth/linked') return jsonResponse({ linkedAccounts: [] });
      return extraHandler(url, init);
    });
  }

  it('renders local QR code with exact corrected provisioning URI, copy actions, and manual secret fallback', async () => {
    const onUserUpdated = vi.fn(async () => undefined);
    mockInitialSecurityReads((url) => {
      if (url === '/api/auth/mfa/setup') {
        return jsonResponse({
          secret: CORRECT_SECRET,
          otpauthUri: CORRECT_URI,
          issuer: 'ClareOS',
          account: 'wendoro.desk@gmail.com',
        });
      }
      if (url === '/api/auth/mfa/enable') {
        return jsonResponse({ enabled: true, recoveryCodes: ['11111-AAAAA', '22222-BBBBB'] });
      }
      return jsonResponse({});
    });

    render(
      <ToastProvider>
        <IdentitySecurityView currentUser={BASE_USER} onUserUpdated={onUserUpdated} />
      </ToastProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: /Enable Authenticator App/i }));

    await waitFor(() => {
      expect(screen.getByTestId('mfa-qr-container')).toBeTruthy();
    });

    // QR component received exact corrected URI (not just secret) with high-contrast colors
    expect(qrRenderPropsSpy).toHaveBeenCalledWith({
      value: CORRECT_URI,
      bgColor: '#FFFFFF',
      fgColor: '#000000',
    });

    const svgEl = screen.getByTestId('mfa-qr-container').querySelector('svg');
    expect(svgEl).not.toBeNull();
    expect(svgEl?.querySelectorAll('path').length).toBeGreaterThan(0);

    // Manual secret fallback is visible
    expect(screen.getByTestId('mfa-manual-secret').textContent).toBe(CORRECT_SECRET);

    // Copy Secret & Copy Provisioning URI copy exact values
    fireEvent.click(screen.getByRole('button', { name: /Copy Secret/i }));
    await waitFor(() => expect(writeTextSpy).toHaveBeenCalledWith(CORRECT_SECRET));

    fireEvent.click(screen.getByRole('button', { name: /Copy Provisioning URI/i }));
    await waitFor(() => expect(writeTextSpy).toHaveBeenCalledWith(CORRECT_URI));

    // Secret/URI must never be persisted to browser storage
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    // Submitting a valid 6-digit code completes activation and clears temporary setup state
    fireEvent.change(screen.getByLabelText(/6-digit authenticator code/i), {
      target: { value: '123456' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Verify & Enable MFA/i }));

    await waitFor(() => {
      expect(onUserUpdated).toHaveBeenCalledTimes(1);
      expect(screen.queryByTestId('mfa-qr-container')).toBeNull();
      expect(screen.getByText(/Single-Use Recovery Codes/i)).toBeTruthy();
    });
  });

  it('rejects malformed or %3A-encoded provisioning URIs safely without rendering QR or exposing secret', async () => {
    const badUri =
      `otpauth://totp/ClareOS%3Awendoro.desk%40gmail.com?secret=${CORRECT_SECRET}&issuer=ClareOS&algorithm=SHA1&digits=6&period=30`;

    mockInitialSecurityReads((url) => {
      if (url === '/api/auth/mfa/setup') {
        return jsonResponse({
          secret: CORRECT_SECRET,
          otpauthUri: badUri,
        });
      }
      return jsonResponse({});
    });

    render(
      <ToastProvider>
        <IdentitySecurityView currentUser={BASE_USER} onUserUpdated={async () => undefined} />
      </ToastProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: /Enable Authenticator App/i }));

    await waitFor(() => {
      expect(screen.getByText(/must separate issuer and account with a literal colon/i)).toBeTruthy();
    });

    expect(screen.queryByTestId('mfa-qr-container')).toBeNull();
    expect(screen.queryByTestId('mfa-manual-secret')).toBeNull();
    expect(qrRenderPropsSpy).not.toHaveBeenCalled();
    expect(document.body.textContent).not.toContain(CORRECT_SECRET);
  });

  it('keeps MFA disabled on invalid TOTP verification code and clears expired setup state', async () => {
    const onUserUpdated = vi.fn(async () => undefined);
    let enableAttempt = 0;

    mockInitialSecurityReads((url) => {
      if (url === '/api/auth/mfa/setup') {
        return jsonResponse({
          secret: CORRECT_SECRET,
          otpauthUri: CORRECT_URI,
        });
      }
      if (url === '/api/auth/mfa/enable') {
        enableAttempt += 1;
        if (enableAttempt === 1) {
          return jsonResponse({ error: 'Invalid TOTP verification code' }, 400);
        }
        return jsonResponse(
          { error: 'Pending MFA setup has expired or was not started. Please start a new Authenticator App setup.' },
          400
        );
      }
      return jsonResponse({});
    });

    render(
      <ToastProvider>
        <IdentitySecurityView currentUser={BASE_USER} onUserUpdated={onUserUpdated} />
      </ToastProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: /Enable Authenticator App/i }));
    await waitFor(() => expect(screen.getByTestId('mfa-qr-container')).toBeTruthy());

    // Invalid code rejects and never marks MFA enabled
    fireEvent.change(screen.getByLabelText(/6-digit authenticator code/i), {
      target: { value: '000000' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Verify & Enable MFA/i }));

    await waitFor(() => {
      expect(screen.getAllByText(/Invalid TOTP verification code/i).length).toBeGreaterThan(0);
    });
    expect(onUserUpdated).not.toHaveBeenCalled();
    expect(screen.getByText('Disabled')).toBeTruthy();
    expect(screen.getByTestId('mfa-qr-container')).toBeTruthy();

    // Expired setup clears temporary state so stale secret cannot be reused
    fireEvent.change(screen.getByLabelText(/6-digit authenticator code/i), {
      target: { value: '654321' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Verify & Enable MFA/i }));

    await waitFor(() => {
      expect(screen.getByText(/setup session has expired/i)).toBeTruthy();
      expect(screen.queryByTestId('mfa-qr-container')).toBeNull();
      expect(screen.queryByTestId('mfa-manual-secret')).toBeNull();
    });
    expect(onUserUpdated).not.toHaveBeenCalled();
  });
});
