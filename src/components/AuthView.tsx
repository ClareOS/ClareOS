import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  BookOpen,
  Building2,
  Eye,
  EyeOff,
  FileText,
  HelpCircle,
  KeyRound,
  Lock,
  MailCheck,
  Menu,
  ShieldCheck,
  Wrench,
  X,
} from 'lucide-react';
import { ApiError, apiFetch, setAuthTokens } from '../lib/api';
import type { PublicRouteName } from '../lib/routes';
import type { ThemePreference } from '../lib/theme';
import type { AuthUser, OrganizationMembership } from '../types/api';
import { BrandWordmark } from './ui/BrandMark';
import { Button } from './ui/Button';
import { Card } from './ui/Card';
import { FeedbackBanner } from './ui/FeedbackBanner';
import { FormField, Input } from './ui/FormControls';
import { ThemeSwitcher } from './ui/ThemeSwitcher';

export type AuthMode = 'login' | 'register' | 'forgot' | 'reset' | 'verify_email' | 'org_select' | 'mfa_verify';

interface AuthViewProps {
  onAuthenticated: (user: AuthUser) => void;
  themePreference: ThemePreference;
  onChangeTheme: (next: ThemePreference) => void;
  initialMode?: 'login' | 'register' | 'forgot' | 'reset' | 'verify_email';
  initialMfaRequired?: boolean;
  onNavigatePublic?: (route: PublicRouteName, docPath?: string, docAnchor?: string | null) => void;
  emailVerificationStatus?: { status: 'verifying' | 'success' | 'error'; message: string } | null;
  onDismissEmailVerification?: () => void;
}

function abToBase64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToUint8Array(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function AuthView({
  onAuthenticated,
  themePreference,
  onChangeTheme,
  initialMode = 'login',
  initialMfaRequired = false,
  onNavigatePublic,
  emailVerificationStatus,
  onDismissEmailVerification,
}: AuthViewProps) {
  const [mode, setMode] = useState<AuthMode>(initialMfaRequired ? 'mfa_verify' : initialMode);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [orgSelectionToken, setOrgSelectionToken] = useState('');
  const [pendingOrgs, setPendingOrgs] = useState<OrganizationMembership[]>([]);
  const [ssoProviders, setSsoProviders] = useState<
    Array<{ provider: 'google' | 'github' | 'microsoft'; configured: boolean; redirectUri: string | null }>
  >([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(
    initialMfaRequired ? 'Two-factor verification required to unlock your session.' : null
  );
  const [loading, setLoading] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const expectedSsoOriginRef = useRef<string | null>(null);
  const activePopupRef = useRef<Window | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const ssoCompletedRef = useRef<boolean>(false);

  const stopSsoPopupAndPolling = useCallback(() => {
    if (pollTimerRef.current !== null && typeof window !== 'undefined') {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (activePopupRef.current) {
      try {
        activePopupRef.current.close();
      } catch {
        // Ignore cross-origin close restrictions
      }
      activePopupRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      stopSsoPopupAndPolling();
    };
  }, [stopSsoPopupAndPolling]);

  useEffect(() => {
    if (initialMfaRequired) {
      setMode('mfa_verify');
      setNotice('Two-factor verification required to unlock your session.');
      return;
    }
    setMode((prev) => {
      if (prev === 'org_select' || prev === 'mfa_verify') return prev;
      return initialMode;
    });
  }, [initialMode, initialMfaRequired]);

  useEffect(() => {
    let shouldFetchPendingOrg = false;
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      let urlChanged = false;

      const tokenFromUrl = params.get('resetToken');
      if (tokenFromUrl && tokenFromUrl.trim()) {
        setResetToken(tokenFromUrl.trim());
        setMode('reset');
        params.delete('resetToken');
        urlChanged = true;
      }

      const ssoError = params.get('sso_error');
      if (ssoError && ssoError.trim()) {
        setError(ssoError.trim());
        params.delete('sso_error');
        urlChanged = true;
      }

      if (params.get('sso_org_select') === '1') {
        shouldFetchPendingOrg = true;
        params.delete('sso_org_select');
        urlChanged = true;
      }

      if (urlChanged) {
        const nextSearch = params.toString();
        window.history.replaceState(
          {},
          '',
          `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash}`
        );
      }
    }

    if (shouldFetchPendingOrg) {
      apiFetch<{
        pending: boolean;
        orgSelectionToken?: string;
        organizations?: OrganizationMembership[];
      }>('/api/auth/oauth/pending-org-select')
        .then((res) => {
          if (res.pending && res.orgSelectionToken && res.organizations?.length) {
            setOrgSelectionToken(res.orgSelectionToken);
            setPendingOrgs(res.organizations);
            setMode('org_select');
          }
        })
        .catch(() => {
          setError('Organization selection session expired. Please sign in again.');
        });
    }

    apiFetch<{
      providers: Array<{ provider: 'google' | 'github' | 'microsoft'; configured: boolean; redirectUri: string | null }>;
    }>('/api/auth/oauth/providers')
      .then((res) => setSsoProviders(res.providers))
      .catch(() => setSsoProviders([]));
  }, []);

  const applySsoExchangePayload = useCallback(
    (payload: {
      kind?: 'session' | 'org_select';
      user?: AuthUser;
      csrfToken?: string;
      mfaRequired?: boolean;
      orgSelectionToken?: string;
      organizations?: OrganizationMembership[];
    }) => {
      if (payload.kind === 'org_select' && payload.orgSelectionToken && payload.organizations) {
        setOrgSelectionToken(payload.orgSelectionToken);
        setPendingOrgs(payload.organizations);
        setMode('org_select');
        return;
      }
      if (payload.user) {
        setAuthTokens(payload.csrfToken);
        if (payload.mfaRequired) {
          setMode('mfa_verify');
          setNotice('Two-factor verification required to unlock your session.');
        } else {
          onAuthenticated(payload.user);
        }
      }
    },
    [onAuthenticated]
  );

  useEffect(() => {
    const onMessage = (ev: MessageEvent) => {
      const allowedOrigin =
        ev.origin === window.location.origin ||
        (expectedSsoOriginRef.current !== null && ev.origin === expectedSsoOriginRef.current);
      if (!allowedOrigin) return;
      const data = ev.data as {
        type?: string;
        exchangeCode?: string;
        user?: AuthUser;
        csrfToken?: string;
        mfaRequired?: boolean;
        orgSelectionToken?: string;
        organizations?: OrganizationMembership[];
        error?: string;
      };
      if (!data?.type) return;

      if (data.type === 'SSO_AUTH_SUCCESS' || data.type === 'SSO_ORG_SELECTION') {
        stopSsoPopupAndPolling();
        if (ssoCompletedRef.current) return;

        if (data.exchangeCode) {
          apiFetch<{
            kind?: 'session' | 'org_select';
            user?: AuthUser;
            csrfToken?: string;
            mfaRequired?: boolean;
            orgSelectionToken?: string;
            organizations?: OrganizationMembership[];
          }>('/api/auth/oauth/exchange-session', {
            method: 'POST',
            body: JSON.stringify({ exchangeCode: data.exchangeCode }),
          })
            .then((res) => {
              if (ssoCompletedRef.current) return;
              ssoCompletedRef.current = true;
              applySsoExchangePayload(res);
            })
            .catch(async (err) => {
              if (ssoCompletedRef.current) return;
              if (err instanceof ApiError && (err.status === 409 || err.status === 410)) {
                try {
                  const me = await apiFetch<{ user: AuthUser; csrfToken?: string; mfaRequired?: boolean }>(
                    '/api/auth/me'
                  );
                  if (me.user && !ssoCompletedRef.current) {
                    ssoCompletedRef.current = true;
                    applySsoExchangePayload({
                      kind: 'session',
                      user: me.user,
                      csrfToken: me.csrfToken,
                      mfaRequired: me.mfaRequired,
                    });
                    return;
                  }
                } catch {
                  // Fall through to error display if not authenticated
                }
              }
              setError(err instanceof Error ? err.message : 'Single sign-on session exchange failed');
            });
          return;
        }

        ssoCompletedRef.current = true;
        if (data.type === 'SSO_AUTH_SUCCESS' && data.user) {
          applySsoExchangePayload({
            kind: 'session',
            user: data.user,
            csrfToken: data.csrfToken,
            mfaRequired: data.mfaRequired,
          });
        } else if (data.type === 'SSO_ORG_SELECTION' && data.orgSelectionToken && data.organizations) {
          applySsoExchangePayload({
            kind: 'org_select',
            orgSelectionToken: data.orgSelectionToken,
            organizations: data.organizations,
          });
        }
      } else if (data.type === 'SSO_AUTH_ERROR') {
        stopSsoPopupAndPolling();
        if (!ssoCompletedRef.current) {
          setError(data.error || 'Single sign-on failed');
        }
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [applySsoExchangePayload, stopSsoPopupAndPolling]);

  const handleLoginResult = (res: {
    user?: AuthUser;
    csrfToken?: string;
    mfaRequired?: boolean;
    requiresOrgSelection?: boolean;
    orgSelectionToken?: string;
    organizations?: OrganizationMembership[];
  }) => {
    if (res.requiresOrgSelection && res.orgSelectionToken && res.organizations) {
      setOrgSelectionToken(res.orgSelectionToken);
      setPendingOrgs(res.organizations);
      setMode('org_select');
      return;
    }
    if (res.mfaRequired) {
      setAuthTokens(res.csrfToken);
      setMode('mfa_verify');
      return;
    }
    if (res.user) {
      setAuthTokens(res.csrfToken);
      onAuthenticated(res.user);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setLoading(true);

    try {
      if (mode === 'login') {
        const res = await apiFetch<{
          user?: AuthUser;
          csrfToken?: string;
          mfaRequired?: boolean;
          requiresOrgSelection?: boolean;
          orgSelectionToken?: string;
          organizations?: OrganizationMembership[];
        }>('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email: email.trim(), password }),
        });
        handleLoginResult(res);
      } else if (mode === 'register') {
        const res = await apiFetch<{ user: AuthUser; csrfToken: string }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            email: email.trim(),
            fullName: fullName.trim(),
            password,
            organizationName: organizationName.trim() || undefined,
          }),
        });
        setAuthTokens(res.csrfToken);
        onAuthenticated(res.user);
      } else if (mode === 'mfa_verify') {
        const res = await apiFetch<{ user: AuthUser; csrfToken: string }>('/api/auth/mfa/verify', {
          method: 'POST',
          body: JSON.stringify({ code: mfaCode.trim() }),
        });
        setAuthTokens(res.csrfToken);
        onAuthenticated(res.user);
      } else if (mode === 'forgot') {
        const res = await apiFetch<{ message: string }>('/api/auth/forgot-password', {
          method: 'POST',
          body: JSON.stringify({ email }),
        });
        setNotice(res.message);
      } else if (mode === 'reset') {
        await apiFetch('/api/auth/reset-password', {
          method: 'POST',
          body: JSON.stringify({ token: resetToken, newPassword: password }),
        });
        setNotice('Password updated. Sign in with your new credentials.');
        setMode('login');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication request failed');
    } finally {
      setLoading(false);
    }
  };

  const handleSelectOrg = async (organizationId: string) => {
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{
        user?: AuthUser;
        csrfToken?: string;
        mfaRequired?: boolean;
      }>('/api/auth/select-organization', {
        method: 'POST',
        body: JSON.stringify({ orgSelectionToken, organizationId }),
      });
      handleLoginResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Organization selection failed');
    } finally {
      setLoading(false);
    }
  };

  const handlePasskeySignIn = async () => {
    if (!window.PublicKeyCredential) {
      setError('Passkeys are not supported by this browser.');
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const opts = await apiFetch<{
        challenge: string;
        rpId: string;
        allowCredentials: Array<{ id: string }>;
        timeout: number;
      }>('/api/auth/passkeys/login-options', {
        method: 'POST',
        body: JSON.stringify({ email: email.trim() || undefined }),
      });

      const cred = (await navigator.credentials.get({
        publicKey: {
          challenge: base64UrlToUint8Array(opts.challenge) as BufferSource,
          rpId: opts.rpId,
          timeout: opts.timeout,
          userVerification: 'preferred',
          allowCredentials: opts.allowCredentials.map((c) => ({
            type: 'public-key' as const,
            id: base64UrlToUint8Array(c.id) as BufferSource,
          })),
        },
      })) as PublicKeyCredential | null;

      if (!cred) {
        setError('Passkey prompt was dismissed.');
        return;
      }

      const assertion = cred.response as AuthenticatorAssertionResponse;
      const res = await apiFetch<{
        user?: AuthUser;
        csrfToken?: string;
        requiresOrgSelection?: boolean;
        orgSelectionToken?: string;
        organizations?: OrganizationMembership[];
      }>('/api/auth/passkeys/login-verify', {
        method: 'POST',
        body: JSON.stringify({
          credentialId: abToBase64Url(cred.rawId),
          clientDataJSON: abToBase64Url(assertion.clientDataJSON),
          authenticatorData: abToBase64Url(assertion.authenticatorData),
          signature: abToBase64Url(assertion.signature),
        }),
      });
      handleLoginResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey authentication failed');
    } finally {
      setLoading(false);
    }
  };

  const handleSsoStart = async (provider: 'google' | 'github' | 'microsoft') => {
    setError(null);
    setNotice(null);
    stopSsoPopupAndPolling();
    ssoCompletedRef.current = false;
    try {
      let returnTo = '/';
      let appOrigin: string | undefined;
      if (typeof window !== 'undefined') {
        appOrigin = window.location.origin;
        const currentPath = (window.location.pathname || '/').replace(/\/+$/, '') || '/';
        const isAuthRoute =
          currentPath === '/login' ||
          currentPath === '/signin' ||
          currentPath === '/register' ||
          currentPath === '/signup' ||
          currentPath === '/get-started' ||
          currentPath === '/forgot-password' ||
          currentPath === '/reset-password' ||
          currentPath === '/verify-email';
        if (!isAuthRoute) {
          returnTo = `${window.location.pathname || '/'}${window.location.search}${window.location.hash}`;
        }
      }

      const res = await apiFetch<{
        url: string;
        redirectUri?: string;
        callbackOrigin?: string;
        pollToken?: string;
      }>(`/api/auth/oauth/${provider}/start`, {
        method: 'POST',
        body: JSON.stringify({ returnTo, appOrigin, responseMode: 'popup' }),
      });

      if (res.callbackOrigin) {
        expectedSsoOriginRef.current = res.callbackOrigin;
      } else if (res.redirectUri) {
        try {
          expectedSsoOriginRef.current = new URL(res.redirectUri).origin;
        } catch {
          expectedSsoOriginRef.current = null;
        }
      }

      const popup = window.open(res.url, `clareos_sso_${provider}`, 'width=540,height=680');
      if (!popup || popup.closed || typeof popup.closed === 'undefined') {
        if (res.pollToken) {
          await Promise.race([
            apiFetch('/api/auth/oauth/same-window', {
              method: 'POST',
              body: JSON.stringify({ pollToken: res.pollToken }),
            }).catch(() => undefined),
            new Promise((resolve) => window.setTimeout(resolve, 250)),
          ]);
        }
        window.location.assign(res.url);
        return;
      }

      activePopupRef.current = popup;
      if (res.pollToken) {
        const pollToken = res.pollToken;
        const startedAt = Date.now();
        let pollInFlight = false;
        pollTimerRef.current = window.setInterval(async () => {
          if (ssoCompletedRef.current || Date.now() - startedAt > 5 * 60 * 1000) {
            stopSsoPopupAndPolling();
            return;
          }
          if (pollInFlight) return;
          pollInFlight = true;
          try {
            const pollRes = await apiFetch<{
              status: 'pending' | 'completed' | 'error' | 'expired' | 'already_exchanged';
              kind?: 'session' | 'org_select';
              user?: AuthUser;
              csrfToken?: string;
              mfaRequired?: boolean;
              orgSelectionToken?: string;
              organizations?: OrganizationMembership[];
              error?: string;
            }>('/api/auth/oauth/poll', {
              method: 'POST',
              body: JSON.stringify({ pollToken }),
            });
            if (pollRes.status === 'completed') {
              if (!ssoCompletedRef.current) {
                ssoCompletedRef.current = true;
                stopSsoPopupAndPolling();
                applySsoExchangePayload(pollRes);
              } else {
                stopSsoPopupAndPolling();
              }
            } else if (pollRes.status === 'error') {
              stopSsoPopupAndPolling();
              if (!ssoCompletedRef.current) {
                setError(pollRes.error || 'Single sign-on failed');
              }
            } else if (pollRes.status === 'expired' || pollRes.status === 'already_exchanged') {
              stopSsoPopupAndPolling();
            }
          } catch {
            // Transient poll error; retry on next tick
          } finally {
            pollInFlight = false;
          }
        }, 1000);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : `${provider} SSO is not configured`);
    }
  };

  const switchAuthMode = (next: 'login' | 'register' | 'forgot' | 'reset' | 'verify_email') => {
    setMode(next);
    setError(null);
    setNotice(null);
    if (!onNavigatePublic) return;
    if (next === 'login') onNavigatePublic('login');
    else if (next === 'register') onNavigatePublic('register');
    else if (next === 'forgot') onNavigatePublic('forgot-password');
    else if (next === 'reset') onNavigatePublic('reset-password');
    else if (next === 'verify_email') onNavigatePublic('verify-email');
  };

  const openDoc = (docPath: string, anchor?: string | null) => {
    if (onNavigatePublic) {
      onNavigatePublic('docs', docPath, anchor ?? null);
    }
  };

  const contextualDocs: Array<{ label: string; desc: string; docPath: string; icon: typeof BookOpen }> =
    mode === 'register'
      ? [
          {
            label: 'First Setup & Admin Bootstrap',
            desc: 'How initial workspace and Super Admin creation works.',
            docPath: 'getting-started/first-setup.md',
            icon: BookOpen,
          },
          {
            label: 'Prerequisites & Requirements',
            desc: 'Node.js, Cloudflare tokens, and optional D1/R2 bindings.',
            docPath: 'getting-started/prerequisites.md',
            icon: FileText,
          },
          {
            label: 'Installation Guide',
            desc: 'Local development vs Cloudflare Worker self-hosting.',
            docPath: 'getting-started/installation.md',
            icon: FileText,
          },
          {
            label: 'Users, Roles & Permissions',
            desc: 'Review the 5 RBAC roles and 24 permission keys.',
            docPath: 'administration/users-and-roles.md',
            icon: ShieldCheck,
          },
          {
            label: 'Frequently Asked Questions',
            desc: 'Plan compatibility, encryption, and multi-org answers.',
            docPath: 'faq.md',
            icon: HelpCircle,
          },
        ]
      : mode === 'forgot' || mode === 'reset'
        ? [
            {
              label: 'Password Recovery Guide',
              desc: 'Token expiration, email delivery requirements, and reset steps.',
              docPath: 'administration/password-recovery.md',
              icon: KeyRound,
            },
            {
              label: 'Authentication Troubleshooting',
              desc: 'Diagnose lockouts, expired links, and email webhook errors.',
              docPath: 'troubleshooting/authentication.md',
              icon: Wrench,
            },
            {
              label: 'Admin Bootstrap & Recovery',
              desc: 'Regaining control of a self-hosted workspace.',
              docPath: 'administration/admin-bootstrap.md',
              icon: ShieldCheck,
            },
          ]
        : mode === 'verify_email'
          ? [
              {
                label: 'Authentication & Verification Help',
                desc: 'Why verification emails expire and how to request a fresh link.',
                docPath: 'troubleshooting/authentication.md',
                icon: MailCheck,
              },
              {
                label: 'Email Environment Variables',
                desc: 'Configuring RESEND_API_KEY, EMAIL_FROM, or EMAIL_WEBHOOK_URL.',
                docPath: 'configuration/environment-variables.md',
                icon: FileText,
              },
              {
                label: 'Security Policy Overview',
                desc: 'When email verification is required for sensitive operations.',
                docPath: 'administration/security-hardening.md',
                icon: ShieldCheck,
              },
            ]
          : [
              {
                label: 'Documentation Home',
                desc: 'Browse all ClareOS guides, settings references, and tutorials.',
                docPath: 'README.md',
                icon: BookOpen,
              },
              {
                label: 'Getting Started & First Login',
                desc: 'Tour the control plane and connect your first account.',
                docPath: 'getting-started/first-login.md',
                icon: FileText,
              },
              {
                label: 'Installation Guide',
                desc: 'Deploy locally or on Cloudflare Workers Free & Paid.',
                docPath: 'getting-started/installation.md',
                icon: FileText,
              },
              {
                label: 'Troubleshooting Sign-In',
                desc: 'Resolve rate limits, MFA challenges, SSO, and passkey issues.',
                docPath: 'troubleshooting/authentication.md',
                icon: Wrench,
              },
              {
                label: 'FAQ & Glossary',
                desc: 'Quick answers about encryption, proxy gateways, and RBAC.',
                docPath: 'faq.md',
                icon: HelpCircle,
              },
            ];

  return (
    <div className="min-h-screen bg-[#fafafa] dark:bg-[#09090b] text-zinc-900 dark:text-zinc-100 flex flex-col overflow-x-clip">
      <header className="border-b border-zinc-200 dark:border-zinc-800 bg-white/90 dark:bg-zinc-950/90 backdrop-blur-md sticky top-0 z-30">
        <div className="px-3 sm:px-6 h-14 flex items-center justify-between gap-2 sm:gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => {
                setMobileNavOpen(false);
                onNavigatePublic?.('landing');
              }}
              aria-label="ClareOS Home"
              className="flex items-center text-left whitespace-nowrap shrink-0"
            >
              <BrandWordmark size="sm" />
            </button>
          </div>

          {/* Desktop & Tablet inline header controls */}
          <div className="hidden sm:flex items-center gap-2.5 shrink-0">
            {onNavigatePublic && (
              <>
                <button
                  type="button"
                  onClick={() => onNavigatePublic('landing')}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-white px-2 py-1.5 rounded-lg transition-colors whitespace-nowrap"
                >
                  <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Home</span>
                </button>
                <button
                  type="button"
                  onClick={() => openDoc('README.md')}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 transition-colors whitespace-nowrap"
                >
                  <BookOpen className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                  <span>Documentation</span>
                </button>
              </>
            )}
            <div className="hidden md:block">
              <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="segmented" />
            </div>
            <div className="md:hidden">
              <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="compact" />
            </div>
          </div>

          {/* Narrow-screen compact header controls (320px–639px) */}
          <div className="flex sm:hidden items-center gap-1.5 shrink-0">
            {onNavigatePublic && (
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  openDoc('README.md');
                }}
                aria-label="Open documentation"
                className="min-h-[36px] inline-flex items-center gap-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 transition-colors whitespace-nowrap"
              >
                <BookOpen className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                <span>Docs</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setMobileNavOpen((prev) => !prev)}
              aria-label={mobileNavOpen ? 'Close menu' : 'Open menu'}
              aria-expanded={mobileNavOpen}
              className="min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
            >
              {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Compact Narrow-Screen Navigation Drawer */}
        {mobileNavOpen && (
          <div className="sm:hidden border-t border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 px-4 py-3.5 space-y-3 shadow-popover">
            {onNavigatePublic && (
              <nav aria-label="Authentication navigation" className="grid grid-cols-1 gap-1 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                    onNavigatePublic('landing');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900 flex items-center gap-2"
                >
                  <ArrowLeft className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                  <span>Home</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                    openDoc('README.md');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-zinc-900 dark:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-900 flex items-center gap-2 font-medium"
                >
                  <BookOpen className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                  <span>Documentation</span>
                </button>
              </nav>
            )}

            <div className="pt-2.5 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-zinc-500 dark:text-zinc-400">Theme</span>
              <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="segmented" />
            </div>
          </div>
        )}
      </header>

      <main className="flex-1 flex items-center justify-center p-3 sm:p-6 lg:p-8">
        <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-10 items-start lg:items-center">
          {/* Primary Side: Authentication Form (Always rendered first on mobile!) */}
          <Card variant="elevated" padding="none" className="order-1 lg:order-2 lg:col-span-7 p-4 sm:p-8 rounded-xl w-full">
            <div className="flex justify-center mb-5">
              <BrandWordmark size="md" />
            </div>

            {mode !== 'org_select' && mode !== 'mfa_verify' && mode !== 'verify_email' && (
              <div
                role="tablist"
                aria-label="Authentication mode"
                className="flex items-stretch gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 rounded-lg mb-6 border border-zinc-200 dark:border-zinc-800"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'login'}
                  onClick={() => switchAuthMode('login')}
                  className={`flex-1 min-h-[34px] py-1.5 px-1.5 sm:px-3 text-[11px] sm:text-xs font-medium leading-tight text-center rounded-md transition-colors whitespace-normal sm:whitespace-nowrap ${
                    mode === 'login'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs border border-zinc-200/80 dark:border-zinc-700'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'register'}
                  onClick={() => switchAuthMode('register')}
                  className={`flex-1 min-h-[34px] py-1.5 px-1.5 sm:px-3 text-[11px] sm:text-xs font-medium leading-tight text-center rounded-md transition-colors whitespace-normal sm:whitespace-nowrap ${
                    mode === 'register'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs border border-zinc-200/80 dark:border-zinc-700'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Create Account
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'forgot' || mode === 'reset'}
                  onClick={() => switchAuthMode('forgot')}
                  className={`flex-1 min-h-[34px] py-1.5 px-1.5 sm:px-3 text-[11px] sm:text-xs font-medium leading-tight text-center rounded-md transition-colors whitespace-normal sm:whitespace-nowrap ${
                    mode === 'forgot' || mode === 'reset'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-950 dark:text-zinc-50 shadow-xs border border-zinc-200/80 dark:border-zinc-700'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Reset Password
                </button>
              </div>
            )}

            <div className="space-y-3 mb-5 empty:hidden">
              {emailVerificationStatus && (
                <FeedbackBanner
                  variant={
                    emailVerificationStatus.status === 'success'
                      ? 'success'
                      : emailVerificationStatus.status === 'error'
                        ? 'error'
                        : 'info'
                  }
                  message={emailVerificationStatus.message}
                  onDismiss={
                    emailVerificationStatus.status !== 'verifying' ? onDismissEmailVerification : undefined
                  }
                />
              )}

              {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}
              {notice && <FeedbackBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
            </div>

            {mode === 'verify_email' ? (
              <div className="space-y-5">
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-orange-600 dark:text-orange-400">
                    <MailCheck className="w-4 h-4" aria-hidden="true" />
                    <span>Email Verification</span>
                  </div>
                  <h2 className="text-lg font-semibold text-zinc-950 dark:text-zinc-50">
                    Confirm your email address
                  </h2>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                    {emailVerificationStatus?.status === 'success'
                      ? 'Your email address is verified. Sign in to unlock sensitive security, team invitation, and organization creation actions.'
                      : emailVerificationStatus?.status === 'error'
                        ? 'Your verification link could not be completed. Sign in to request a fresh verification link from your workspace banner or Security Center.'
                        : 'Verification links arrive via transactional email when RESEND_API_KEY or EMAIL_WEBHOOK_URL is configured. If you opened a link with ?verifyToken=..., status updates automatically above.'}
                  </p>
                </div>

                <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs text-zinc-600 dark:text-zinc-400 space-y-2">
                  <div className="font-semibold text-zinc-950 dark:text-zinc-50">Need a new verification link?</div>
                  <p className="leading-relaxed">
                    Sign in to your account and click <strong>Resend Verification Email</strong> on the top
                    workspace banner or inside <strong>Security &amp; Identity</strong>.
                  </p>
                  {onNavigatePublic && (
                    <button
                      type="button"
                      onClick={() => openDoc('troubleshooting/authentication.md')}
                      className="text-orange-600 dark:text-orange-400 hover:underline font-medium inline-flex items-center gap-1"
                    >
                      <span>Read email verification troubleshooting →</span>
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <Button variant="primary" size="md" onClick={() => switchAuthMode('login')}>
                    <span>Continue to Sign In</span>
                  </Button>
                  <Button variant="outline" size="md" onClick={() => switchAuthMode('register')}>
                    <span>Create New Workspace</span>
                  </Button>
                </div>
              </div>
            ) : mode === 'org_select' ? (
              <div className="space-y-4">
                <div>
                  <h2 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">Choose Organization</h2>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                    Your account belongs to multiple workspaces. Select which organization to enter.
                  </p>
                </div>
                <div className="space-y-2">
                  {pendingOrgs.map((org) => (
                    <button
                      key={org.organizationId}
                      type="button"
                      disabled={loading}
                      onClick={() => handleSelectOrg(org.organizationId)}
                      className="w-full p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700 hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 text-left flex items-center justify-between transition-colors"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <span className="w-8 h-8 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-orange-600 dark:text-orange-400 ring-1 ring-zinc-200/70 dark:ring-zinc-700/70 flex items-center justify-center shrink-0">
                          <Building2 className="w-4 h-4" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                            {org.organizationName}
                          </div>
                          <div className="text-xs font-mono text-zinc-500 dark:text-zinc-400 truncate">{org.organizationSlug}</div>
                        </div>
                      </div>
                      <span className="text-xs font-mono text-zinc-600 dark:text-zinc-300 shrink-0">{org.role}</span>
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => {
                    switchAuthMode('login');
                    setPendingOrgs([]);
                  }}
                  className="text-xs font-medium text-zinc-500 hover:text-zinc-950 dark:hover:text-white"
                >
                  Back to Sign In
                </button>
              </div>
            ) : (
              <form onSubmit={handleSubmit} className="space-y-4">
                {mode === 'mfa_verify' && (
                  <div className="space-y-3">
                    <div>
                      <h2 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                        Two-Factor Verification
                      </h2>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                        Enter the 6-digit code from your authenticator app or a single-use recovery code.
                      </p>
                    </div>
                    <FormField id="auth-mfa-code" label="Verification Code" required>
                      <Input
                        id="auth-mfa-code"
                        type="text"
                        required
                        autoFocus
                        mono
                        value={mfaCode}
                        onChange={(e) => setMfaCode(e.target.value)}
                        placeholder="123456 or A1B2C-D3E4F"
                      />
                    </FormField>
                  </div>
                )}

                {mode === 'register' && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <FormField id="auth-full-name" label="Full Name" required>
                        <Input
                          id="auth-full-name"
                          type="text"
                          required
                          autoComplete="name"
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          placeholder="Alex Rivera"
                        />
                      </FormField>
                      <FormField id="auth-org-name" label="Organization Name (optional)">
                        <Input
                          id="auth-org-name"
                          type="text"
                          value={organizationName}
                          onChange={(e) => setOrganizationName(e.target.value)}
                          placeholder="Acme Edge Platform"
                        />
                      </FormField>
                    </div>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                      Creating an organization provisions an isolated workspace with you as initial Super Admin.{' '}
                      {onNavigatePublic && (
                        <button
                          type="button"
                          onClick={() => openDoc('getting-started/first-setup.md')}
                          className="text-orange-600 dark:text-orange-400 hover:underline font-medium"
                        >
                          Read setup guide
                        </button>
                      )}
                    </p>
                  </div>
                )}

                {mode !== 'reset' && mode !== 'mfa_verify' && (
                  <FormField id="auth-email" label="Work Email" required>
                    <Input
                      id="auth-email"
                      type="email"
                      required
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="engineer@company.com"
                    />
                  </FormField>
                )}

                {mode === 'reset' && (
                  <FormField id="auth-reset-token" label="Reset Token" required>
                    <Input
                      id="auth-reset-token"
                      type="text"
                      required
                      mono
                      value={resetToken}
                      onChange={(e) => setResetToken(e.target.value)}
                      placeholder="Paste password reset token"
                    />
                  </FormField>
                )}

                {mode !== 'forgot' && mode !== 'mfa_verify' && (
                  <FormField
                    id="auth-password"
                    label={mode === 'reset' ? 'New Password (min 8 characters)' : 'Password'}
                    required
                  >
                    <div className="relative">
                      <Input
                        id="auth-password"
                        type={showPassword ? 'text' : 'password'}
                        required
                        autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                        minLength={mode === 'login' ? 1 : 8}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="pr-10"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </FormField>
                )}

                {mode === 'forgot' && (
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                    Enter your registered email to receive a password reset link. Requires server email delivery (
                    <code className="font-mono text-zinc-800 dark:text-zinc-200">RESEND_API_KEY</code> or <code className="font-mono text-zinc-800 dark:text-zinc-200">EMAIL_WEBHOOK_URL</code>
                    ).
                  </div>
                )}

                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  loading={loading}
                  className="w-full"
                >
                  {loading
                    ? 'Processing...'
                    : mode === 'login'
                      ? 'Sign In'
                      : mode === 'register'
                        ? 'Create Organization & Sign In'
                        : mode === 'mfa_verify'
                          ? 'Verify & Continue'
                          : mode === 'forgot'
                            ? 'Request Password Reset'
                            : 'Update Password'}
                </Button>

                {mode === 'login' && (
                  <div className="pt-2 space-y-3">
                    <div className="relative flex items-center py-1">
                      <div className="flex-grow border-t border-zinc-200 dark:border-zinc-800" />
                      <span className="shrink mx-3 text-xs text-zinc-500 dark:text-zinc-400">
                        Or continue with
                      </span>
                      <div className="flex-grow border-t border-zinc-200 dark:border-zinc-800" />
                    </div>

                    <Button
                      type="button"
                      variant="outline"
                      size="md"
                      onClick={handlePasskeySignIn}
                      disabled={loading}
                      className="w-full min-h-[40px]"
                    >
                      <KeyRound className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                      <span>Sign in with Passkey (WebAuthn)</span>
                    </Button>

                    {ssoProviders.some((sp) => sp.provider !== 'microsoft') && (
                      <div className="grid grid-cols-1 min-[360px]:grid-cols-2 gap-2">
                        {ssoProviders
                          .filter((sp) => sp.provider !== 'microsoft')
                          .map((sp) => (
                            <button
                              key={sp.provider}
                              type="button"
                              onClick={() => handleSsoStart(sp.provider)}
                              title={
                                sp.configured
                                  ? `Sign in with ${sp.provider}`
                                  : `${sp.provider} SSO requires AUTH_${sp.provider.toUpperCase()}_CLIENT_ID/SECRET`
                              }
                              className={`min-h-[38px] py-2 px-2 text-xs font-medium rounded-lg border transition-colors capitalize ${
                                sp.configured
                                  ? 'border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/60 text-zinc-800 dark:text-zinc-200'
                                  : 'border-zinc-200/80 dark:border-zinc-800/70 text-zinc-400 dark:text-zinc-500 hover:bg-zinc-50 dark:hover:bg-zinc-900'
                              }`}
                            >
                              {sp.provider}
                            </button>
                          ))}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-zinc-500 dark:text-zinc-400 border-t border-zinc-200/80 dark:border-zinc-800">
                      <button
                        type="button"
                        onClick={() => switchAuthMode('forgot')}
                        className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors"
                      >
                        Forgot password?
                      </button>
                      <button
                        type="button"
                        onClick={() => switchAuthMode('verify_email')}
                        className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors"
                      >
                        Email verification help
                      </button>
                    </div>
                  </div>
                )}

                {mode === 'mfa_verify' && (
                  <button
                    type="button"
                    onClick={() => {
                      switchAuthMode('login');
                      setMfaCode('');
                    }}
                    className="w-full text-xs text-zinc-500 hover:text-zinc-950 dark:hover:text-white"
                  >
                    Cancel and return to sign in
                  </button>
                )}

                {(mode === 'forgot' || mode === 'reset') && (
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs">
                    <button
                      type="button"
                      onClick={() => switchAuthMode(mode === 'forgot' ? 'reset' : 'forgot')}
                      className="text-zinc-600 dark:text-zinc-400 hover:text-zinc-950 dark:hover:text-white underline"
                    >
                      {mode === 'forgot' ? 'Already have a reset token?' : 'Request another reset link'}
                    </button>
                    <button
                      type="button"
                      onClick={() => switchAuthMode('login')}
                      className="text-orange-600 dark:text-orange-400 hover:underline font-medium"
                    >
                      Back to Sign In
                    </button>
                  </div>
                )}
              </form>
            )}
          </Card>

          {/* Secondary Side: Product Info & Contextual Help / Docs Panel */}
          <div className="order-2 lg:order-1 lg:col-span-5 flex flex-col justify-center space-y-5">
            <div className="space-y-2.5">
              <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 text-balance leading-[1.15]">
                ClareOS Control Plane
              </h1>
              <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                Manage connected Cloudflare accounts, Workers, D1, R2, KV, Smart Proxy routes, and Git deployments
                behind tenant RBAC, MFA, and AES-256-GCM encryption.
              </p>
            </div>

            {onNavigatePublic && (
              <Card variant="neutral" padding="md" className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-zinc-950 dark:text-zinc-50">
                    <BookOpen className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                    <span>Helpful Guides</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => openDoc('README.md')}
                    className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline"
                  >
                    All Docs →
                  </button>
                </div>

                <div className="space-y-1.5">
                  {contextualDocs.map((item) => {
                    const DocIcon = item.icon;
                    return (
                      <button
                        key={item.docPath}
                        type="button"
                        onClick={() => openDoc(item.docPath)}
                        className="w-full p-2.5 rounded-lg border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 hover:border-zinc-300 dark:hover:border-zinc-700 hover:bg-zinc-100/70 dark:hover:bg-zinc-900 text-left flex items-start gap-2.5 transition-colors"
                      >
                        <DocIcon className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0 mt-0.5" aria-hidden="true" />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                            {item.label}
                          </div>
                          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 line-clamp-1">
                            {item.desc}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </Card>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-3">
              <Card variant="neutral" padding="sm">
                <div className="flex items-start gap-3">
                  <div className="w-8 h-8 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-orange-600 dark:text-orange-400 ring-1 ring-zinc-200/70 dark:ring-zinc-700/70 flex items-center justify-center shrink-0">
                    <Lock className="w-4 h-4" aria-hidden="true" />
                  </div>
                  <div className="text-xs space-y-0.5">
                    <p className="font-semibold text-zinc-950 dark:text-zinc-50">AES-256-GCM Credential Vault</p>
                    <p className="text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      API tokens and OAuth secrets stay encrypted server-side and are never returned to browsers.
                    </p>
                  </div>
                </div>
              </Card>

              <Card variant="neutral" padding="sm">
                <div className="flex items-start gap-3">
                  <div className="w-8 h-8 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 ring-1 ring-zinc-200/70 dark:ring-zinc-700/70 flex items-center justify-center shrink-0">
                    <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                  </div>
                  <div className="text-xs space-y-0.5">
                    <p className="font-semibold text-zinc-950 dark:text-zinc-50">Hardware Passkeys &amp; TOTP MFA</p>
                    <p className="text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      Protect workspaces with WebAuthn passkeys, TOTP codes, and active session revocation.
                    </p>
                  </div>
                </div>
              </Card>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
