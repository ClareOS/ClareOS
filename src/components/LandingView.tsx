import { useState } from 'react';
import {
  Activity,
  ArrowRight,
  BookOpen,
  ChevronDown,
  Cloud,
  Code2,
  Cpu,
  Database,
  GitBranch,
  Globe,
  HelpCircle,
  KeyRound,
  Layers,
  Lock,
  Menu,
  Rocket,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import { DOC_HUB_CATEGORIES, type DocHubCategory } from '../lib/docs-index';
import type { PublicRouteName } from '../lib/routes';
import type { ThemePreference } from '../lib/theme';
import { BrandWordmark } from './ui/BrandMark';
import { Button } from './ui/Button';
import { Card, ICON_BADGE_CLASSES, type CardVariant } from './ui/Card';
import { ThemeSwitcher } from './ui/ThemeSwitcher';

interface LandingViewProps {
  onNavigatePublic: (route: PublicRouteName, docPath?: string, docAnchor?: string | null) => void;
  themePreference: ThemePreference;
  onChangeTheme: (next: ThemePreference) => void;
}

const HUB_ICONS: Record<DocHubCategory['iconKey'], typeof BookOpen> = {
  rocket: Rocket,
  settings: Wrench,
  cloud: Cloud,
  cpu: Cpu,
  shield: ShieldCheck,
  wrench: Wrench,
  book: BookOpen,
  globe: Globe,
  database: Database,
  help: HelpCircle,
};

const FAQ_ITEMS = [
  {
    q: 'Does ClareOS work on the Cloudflare Workers Free plan?',
    a: 'Yes. ClareOS automatically provisions D1, R2, and KV bindings and executes bulk deployment jobs asynchronously via Worker background tasks (ctx.waitUntil) when dedicated Cloudflare Queues (Workers Paid) are omitted.',
    docPath: 'getting-started/installation.md',
  },
  {
    q: 'Are Cloudflare API tokens or Worker secrets ever exposed to the browser?',
    a: 'No. API tokens, Cloudflare OAuth access/refresh tokens, and Worker environment secrets are encrypted server-side using AES-256-GCM before storage in D1 and are never returned in client API responses.',
    docPath: 'security.md',
  },
  {
    q: 'How does the Centralized Worker Proxy expose Workers across accounts?',
    a: 'You designate one Primary Account to host a wildcard Worker Route (*.sub.example.com/*) and the ClareOS proxy gateway Worker. Custom hostnames resolve to verified *.workers.dev upstream endpoints on secondary accounts with SSRF checks, sanitized headers, and optional gateway policies.',
    docPath: 'user-guide/proxy-management.md',
  },
  {
    q: 'What authentication and access controls are supported?',
    a: 'ClareOS enforces organization-scoped tenant isolation with 5 roles and 24 granular permission keys, Argon2id password hashing, TOTP MFA with recovery codes, WebAuthn FIDO2 passkeys, optional Google/GitHub/Microsoft SSO, session revocation, and lockouts after repeated failures.',
    docPath: 'administration/users-and-roles.md',
  },
  {
    q: 'Can I edit multi-module Workers and connect Git repositories?',
    a: 'Yes. Projects support multi-file JS/TS/JSON/SQL/HTML editing in the built-in CodeMirror workspace, Zip-Slip-safe .zip uploads, GitHub repository imports, and HMAC-SHA256 verified webhook triggers for branch auto-deploys.',
    docPath: 'user-guide/git-integration.md',
  },
];

export function LandingView({
  onNavigatePublic,
  themePreference,
  onChangeTheme,
}: LandingViewProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [openFaqIdx, setOpenFaqIdx] = useState<number | null>(0);

  const scrollToSection = (sectionId: string) => {
    setMobileNavOpen(false);
    const el = document.getElementById(sectionId);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#fafafa] dark:bg-[#09090b] text-zinc-900 dark:text-zinc-100 overflow-x-clip">
      {/* Zone-disciplined 1-row sticky top bar (under 15% mobile height) */}
      <header className="sticky top-0 z-40 h-14 border-b border-zinc-200 dark:border-zinc-800 bg-white/90 dark:bg-zinc-950/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto h-full px-4 sm:px-6 flex items-center justify-between gap-4 sm:gap-8">
          {/* Zone 1: Brand Title */}
          <button
            type="button"
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
            aria-label="ClareOS Home"
            className="inline-flex items-center text-left whitespace-nowrap shrink-0"
          >
            <BrandWordmark size="sm" />
          </button>

          {/* Zone 2: Clean single-line navigation links */}
          <nav
            aria-label="Primary site navigation"
            className="hidden md:flex items-center gap-6 text-sm font-medium text-zinc-600 dark:text-zinc-300"
          >
            <a
              href="#top"
              onClick={(e) => {
                e.preventDefault();
                setMobileNavOpen(false);
                window.scrollTo({ top: 0, behavior: 'smooth' });
              }}
              className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Home
            </a>
            <a
              href="#features"
              onClick={(e) => {
                e.preventDefault();
                scrollToSection('features');
              }}
              className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Features
            </a>
            <button
              type="button"
              onClick={() => onNavigatePublic('docs', 'README.md')}
              className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Documentation
            </button>
            <button
              type="button"
              onClick={() => onNavigatePublic('login')}
              className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Login
            </button>
          </nav>

          {/* Zone 3: Theme Toggle + Single Primary Action + Mobile Menu Trigger */}
          <div className="flex items-center gap-2 shrink-0">
            <div className="hidden md:block">
              <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="compact" />
            </div>
            <Button
              variant="primary"
              size="md"
              onClick={() => onNavigatePublic('register')}
              className="hidden sm:inline-flex"
            >
              <span>Get Started</span>
            </Button>
            <button
              type="button"
              onClick={() => setMobileNavOpen((prev) => !prev)}
              aria-label={mobileNavOpen ? 'Close menu' : 'Open navigation menu'}
              aria-expanded={mobileNavOpen}
              className="md:hidden min-h-[38px] min-w-[38px] inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-50 dark:hover:bg-zinc-800 transition-colors"
            >
              {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Menu Drawer */}
        {mobileNavOpen && (
          <div className="md:hidden border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 px-4 py-4 space-y-3 shadow-popover">
            <nav aria-label="Mobile site navigation" className="grid grid-cols-1 gap-1 text-sm font-medium">
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className="w-full text-left px-3 py-2.5 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900"
              >
                Home
              </button>
              <button
                type="button"
                onClick={() => scrollToSection('features')}
                className="w-full text-left px-3 py-2.5 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900"
              >
                Features
              </button>
              <button
                type="button"
                onClick={() => scrollToSection('getting-started')}
                className="w-full text-left px-3 py-2.5 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900"
              >
                Getting Started
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  onNavigatePublic('docs', 'README.md');
                }}
                className="w-full text-left px-3 py-2.5 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900"
              >
                Documentation
              </button>
              <button
                type="button"
                onClick={() => scrollToSection('security')}
                className="w-full text-left px-3 py-2.5 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900"
              >
                Security
              </button>
              <button
                type="button"
                onClick={() => scrollToSection('faq')}
                className="w-full text-left px-3 py-2.5 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-900"
              >
                FAQ
              </button>
            </nav>

            <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 flex flex-col gap-2">
              <Button
                variant="primary"
                size="md"
                onClick={() => {
                  setMobileNavOpen(false);
                  onNavigatePublic('register');
                }}
                className="w-full"
              >
                <span>Get Started</span>
              </Button>
              <Button
                variant="outline"
                size="md"
                onClick={() => {
                  setMobileNavOpen(false);
                  onNavigatePublic('login');
                }}
                className="w-full"
              >
                <span>Sign In</span>
              </Button>
            </div>

            <div className="pt-2 flex items-center justify-between">
              <span className="text-xs text-zinc-500 dark:text-zinc-400">Theme</span>
              <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="segmented" />
            </div>
          </div>
        )}
      </header>

      <main className="flex-1">
        {/* Hero Section */}
        <section className="relative py-14 sm:py-18 lg:py-22 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950/60">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
            <div className="lg:col-span-6 space-y-6">
              <div>
                <BrandWordmark size="lg" />
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-orange-600 dark:text-orange-400">
                <span>Cloudflare Control Plane</span>
                <span aria-hidden="true" className="text-zinc-400 dark:text-zinc-600">·</span>
                <span>Multi-Account Orchestration</span>
                <span aria-hidden="true" className="text-zinc-400 dark:text-zinc-600">·</span>
                <span>AES-256-GCM Vault</span>
              </div>

              <h1 className="text-[clamp(2.1rem,4vw,3.45rem)] font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 leading-[1.08] text-balance">
                Multi-account Cloudflare control, unified in one desk.
              </h1>

              <p className="text-sm sm:text-base text-zinc-600 dark:text-zinc-400 leading-relaxed max-w-2xl">
                Connect independent Cloudflare accounts via API tokens or OAuth 2.0, synchronize Worker inventories,
                edit multi-module code, deploy in parallel across fleets, and route secondary Workers through a
                centralized custom-hostname proxy gateway.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Button
                  variant="primary"
                  size="lg"
                  onClick={() => onNavigatePublic('register')}
                >
                  <span>Get Started</span>
                  <ArrowRight className="w-4 h-4" aria-hidden="true" />
                </Button>
                <Button
                  variant="outline"
                  size="lg"
                  onClick={() => onNavigatePublic('docs', 'README.md')}
                >
                  <BookOpen className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                  <span>Read Documentation</span>
                </Button>
                <Button
                  variant="ghost"
                  size="lg"
                  onClick={() => onNavigatePublic('login')}
                >
                  <span>Sign In</span>
                </Button>
              </div>

              <div className="pt-3 flex flex-wrap items-center justify-between gap-3 border-t border-zinc-200 dark:border-zinc-800">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-500 dark:text-zinc-400">
                  <span>Runs on Node.js or Cloudflare Workers</span>
                  <span aria-hidden="true">·</span>
                  <span>5-role RBAC &amp; WebAuthn Passkeys</span>
                </div>
                <div className="hidden sm:block">
                  <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="segmented" />
                </div>
              </div>
            </div>

            {/* Honest Architectural Topology Visual */}
            <div className="lg:col-span-6">
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 p-5 sm:p-6 shadow-card space-y-4">
                <div className="flex items-center justify-between gap-2 pb-3 border-b border-zinc-200 dark:border-zinc-800">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="w-8 h-8 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-orange-600 dark:text-orange-400 border border-zinc-200 dark:border-zinc-700 flex items-center justify-center shrink-0">
                      <Layers className="w-4 h-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                        Control Plane Architecture
                      </h2>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 truncate">
                        Tenant-isolated orchestration across connected Cloudflare fleets
                      </p>
                    </div>
                  </div>
                </div>

                {/* Layer 1: Security & Tenant Boundary */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 space-y-1.5">
                    <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                      <ShieldCheck className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                      <span>Identity &amp; RBAC Gate</span>
                    </div>
                    <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      Argon2id, TOTP MFA, WebAuthn Passkeys, SSO, CSRF &amp; 24 permissions.
                    </p>
                  </div>
                  <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 space-y-1.5">
                    <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                      <Lock className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
                      <span>AES-256-GCM Vault</span>
                    </div>
                    <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      Server-encrypted Cloudflare tokens &amp; secrets with versioned key rotation.
                    </p>
                  </div>
                </div>

                {/* Layer 2: Storage & Runtime Bindings */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <div className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">D1</div>
                    <div className="text-zinc-500 dark:text-zinc-400 mt-0.5">State &amp; SQL</div>
                  </div>
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <div className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">R2</div>
                    <div className="text-zinc-500 dark:text-zinc-400 mt-0.5">Source &amp; Revisions</div>
                  </div>
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <div className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">KV</div>
                    <div className="text-zinc-500 dark:text-zinc-400 mt-0.5">Rate Limit &amp; Cache</div>
                  </div>
                  <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60">
                    <div className="font-mono font-semibold text-zinc-950 dark:text-zinc-50">Queues</div>
                    <div className="text-zinc-500 dark:text-zinc-400 mt-0.5">Batch Rollouts</div>
                  </div>
                </div>

                {/* Layer 3: Target Fleet Outputs */}
                <div className="p-3.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                      <Globe className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" aria-hidden="true" />
                      <span>Multi-Account Workers &amp; Primary Wildcard Proxy</span>
                    </div>
                    <p className="text-xs text-zinc-500 dark:text-zinc-400">
                      Account A, Account B … Account N with canary rollouts, R2 rollback &amp; custom domains.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigatePublic('docs', 'getting-started/dashboard-tour.md')}
                    className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline whitespace-nowrap shrink-0 text-left sm:text-right"
                  >
                    Tour Workspace →
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Core Platform Capabilities (Asymmetric Bento Grid grounded in verified features) */}
        <section id="features" className="py-14 sm:py-16 max-w-7xl mx-auto px-4 sm:px-6 space-y-8">
          <div className="max-w-2xl space-y-2">
            <p className="text-xs font-semibold text-orange-600 dark:text-orange-400">Core Capabilities</p>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 text-balance">
              Built for operators managing multiple Cloudflare accounts.
            </h2>
            <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
              Every module in ClareOS maps directly to real Cloudflare APIs, isolated D1 tenant schemas, and
              auditable Worker operations.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-12 gap-4">
            {/* Marquee Card 1 */}
            <Card variant="neutral" padding="md" className="lg:col-span-7 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center gap-3">
                  <span className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES.orange}`}>
                    <Cloud className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                    01. Multi-Account Connectivity &amp; Fleet Sync
                  </h3>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Connect independent Cloudflare accounts with scoped API Tokens or Cloudflare OAuth 2.0 (Authorization
                  Code + PKCE), assign environment groups and labels, bulk import account fleets, and detect remote
                  deletions or external script edits on a 15-minute Cron schedule without overwriting local projects.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-4 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'tutorials/connect-cloudflare.md')}
                  className="text-orange-600 dark:text-orange-400 hover:underline"
                >
                  Connect Cloudflare Guide →
                </button>
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'user-guide/workers.md')}
                  className="text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-white hover:underline"
                >
                  Workers Inventory Docs →
                </button>
              </div>
            </Card>

            {/* Card 2 */}
            <Card variant="neutral" padding="md" className="lg:col-span-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center gap-3">
                  <span className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES.neutral}`}>
                    <Rocket className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                    02. Bulk &amp; Canary Deployments
                  </h3>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Deploy a project to selected or all accounts concurrently with per-account script name overrides,{' '}
                  <code className="font-mono text-xs text-zinc-800 dark:text-zinc-200">create-new</code> / <code className="font-mono text-xs text-zinc-800 dark:text-zinc-200">update-existing</code> modes,
                  idempotency keys, exponential retries, percentage canary splits with auto-rollback, and immutable R2 snapshots.
                </p>
              </div>
              <div className="pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'user-guide/deployments.md')}
                  className="text-orange-600 dark:text-orange-400 hover:underline"
                >
                  Deployment &amp; Canary Guide →
                </button>
              </div>
            </Card>

            {/* Card 3 */}
            <Card variant="neutral" padding="md" className="lg:col-span-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center gap-3">
                  <span className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES.neutral}`}>
                    <Globe className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                    03. Centralized Worker Proxy Gateway
                  </h3>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Expose Workers hosted in secondary Cloudflare accounts behind custom hostnames and one Primary
                  Account wildcard route (<code className="font-mono text-xs text-zinc-800 dark:text-zinc-200">*.sub.example.com/*</code>) with SSRF
                  guards, IP allowlists, CORS, API keys, HS256 JWT validation, and request telemetry.
                </p>
              </div>
              <div className="pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'user-guide/proxy-management.md')}
                  className="text-orange-600 dark:text-orange-400 hover:underline"
                >
                  Worker Proxy Guide →
                </button>
              </div>
            </Card>

            {/* Marquee Card 4 */}
            <Card variant="neutral" padding="md" className="lg:col-span-7 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center gap-3">
                  <span className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES.orange}`}>
                    <Code2 className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                    04. Multi-Module IDE, Git Auto-Deploy &amp; Resource Explorer
                  </h3>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Author multi-file JS/TS/SQL/JSON Workers in CodeMirror, upload Zip-Slip-verified packages or GitHub
                  archives, bind encrypted environment secrets, trigger auto-deploys via HMAC-SHA256 GitHub webhooks,
                  and manage D1 SQL consoles, R2 buckets, KV namespaces, and Queues.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-4 pt-3 border-t border-zinc-200/80 dark:border-zinc-800 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'user-guide/projects.md')}
                  className="text-orange-600 dark:text-orange-400 hover:underline"
                >
                  Projects &amp; Editor →
                </button>
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'user-guide/git-integration.md')}
                  className="text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-white hover:underline"
                >
                  Git Auto-Deploy →
                </button>
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', 'user-guide/resources.md')}
                  className="text-zinc-600 dark:text-zinc-300 hover:text-zinc-950 dark:hover:text-white hover:underline"
                >
                  D1 / R2 / KV Explorer →
                </button>
              </div>
            </Card>

            {/* Card 5 */}
            <Card variant="neutral" padding="md" className="lg:col-span-6 flex flex-col justify-between gap-4">
              <div className="space-y-2.5">
                <div className="flex items-center gap-3">
                  <span className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES.neutral}`}>
                    <Activity className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                    05. Observability, Live Tail &amp; HMAC Alerts
                  </h3>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Query Cloudflare GraphQL Edge Analytics, open Worker live-tail logging sessions, and route signed
                  HMAC-SHA256 webhook alerts on failed batches or threshold breaches.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigatePublic('docs', 'user-guide/monitoring.md')}
                className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline w-fit"
              >
                Monitoring &amp; Logs Guide →
              </button>
            </Card>

            {/* Card 6 */}
            <Card variant="neutral" padding="md" className="lg:col-span-6 flex flex-col justify-between gap-4">
              <div className="space-y-2.5">
                <div className="flex items-center gap-3">
                  <span className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES.neutral}`}>
                    <Users className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
                    06. Multi-Organization RBAC &amp; Audit Logs
                  </h3>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Operate multiple organizations from one user account with 5 built-in roles, 24 customizable permission
                  keys, email invitations, session rotation, and downloadable deployment audit trails.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigatePublic('docs', 'administration/users-and-roles.md')}
                className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline w-fit"
              >
                Roles &amp; Organizations Guide →
              </button>
            </Card>
          </div>
        </section>

        {/* Security Architecture Section */}
        <section
          id="security"
          className="py-14 sm:py-16 border-y border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/30"
        >
          <div className="max-w-7xl mx-auto px-4 sm:px-6 space-y-8">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl space-y-2">
                <p className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">Security Architecture</p>
                <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 text-balance">
                  Defense-in-depth across credentials, sessions, and edge requests.
                </h2>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Designed so browser clients never see raw Cloudflare credentials, and multi-tenant organizations stay
                  strictly isolated at the database and API layers.
                </p>
              </div>
              <Button
                variant="outline"
                size="md"
                onClick={() => onNavigatePublic('docs', 'security.md')}
              >
                <Shield className="w-4 h-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span>Read Security Documentation</span>
              </Button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card variant="neutral" padding="md" className="space-y-2">
                <KeyRound className="w-5 h-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">AES-256-GCM Secret Vault</h3>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Encrypted at rest with versioned key rotation (<code className="font-mono text-zinc-800 dark:text-zinc-200">ENCRYPTION_KEY_PREVIOUS</code>) and
                  strict server-side error redaction.
                </p>
              </Card>

              <Card variant="neutral" padding="md" className="space-y-2">
                <ShieldCheck className="w-5 h-5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">MFA, Passkeys &amp; SSO</h3>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Argon2id hashing, TOTP two-factor codes with single-use recovery keys, WebAuthn ES256 passkeys, and
                  Google/GitHub/Microsoft OAuth.
                </p>
              </Card>

              <Card variant="neutral" padding="md" className="space-y-2">
                <Lock className="w-5 h-5 text-zinc-700 dark:text-zinc-300" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">HttpOnly Cookie &amp; CSRF</h3>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Sessions live in HttpOnly cookies with idle/absolute TTLs, device-level revocation, login anomaly
                  alerts, and mandatory CSRF validation on mutations.
                </p>
              </Card>

              <Card variant="neutral" padding="md" className="space-y-2">
                <Server className="w-5 h-5 text-zinc-700 dark:text-zinc-300" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">SSRF &amp; Zip-Slip Guards</h3>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Blocks private/loopback IP targets in webhooks and proxy upstreams, validates ZIP entry paths, and
                  enforces nonce-based CSP headers.
                </p>
              </Card>
            </div>
          </div>
        </section>

        {/* Getting Started Workflow Section */}
        <section id="getting-started" className="py-14 sm:py-16 max-w-7xl mx-auto px-4 sm:px-6 space-y-8">
          <div className="max-w-2xl space-y-2">
            <p className="text-xs font-semibold text-orange-600 dark:text-orange-400">Getting Started</p>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 text-balance">
              From local startup or edge deploy to your first Worker rollout.
            </h2>
            <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
              Follow the verified setup path—or jump straight to creating an organization workspace.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              {
                step: '01',
                title: 'Install & Configure',
                desc: 'Run locally with Node/npm + SQLite/local R2, or deploy directly to Cloudflare Workers with auto-bootstrapped D1.',
                docLabel: 'Installation Guide',
                docPath: 'getting-started/installation.md',
                variant: 'neutral' as CardVariant,
              },
              {
                step: '02',
                title: 'Create Workspace',
                desc: 'Register your organization and initial Super Admin account, then enable TOTP MFA or WebAuthn passkeys.',
                docLabel: 'First Setup Guide',
                docPath: 'getting-started/first-setup.md',
                variant: 'neutral' as CardVariant,
              },
              {
                step: '03',
                title: 'Connect Accounts',
                desc: 'Add independent Cloudflare accounts via scoped API tokens or OAuth 2.0 to import and sync Workers.',
                docLabel: 'Connect Cloudflare',
                docPath: 'tutorials/connect-cloudflare.md',
                variant: 'neutral' as CardVariant,
              },
              {
                step: '04',
                title: 'Deploy & Proxy',
                desc: 'Author or upload Workers, launch parallel fleet deployments, or route secondary scripts via Worker Proxy.',
                docLabel: 'Deploy Worker Tutorial',
                docPath: 'tutorials/deploy-worker.md',
                variant: 'neutral' as CardVariant,
              },
            ].map((item) => (
              <Card key={item.step} variant={item.variant} padding="md" className="flex flex-col justify-between gap-4">
                <div className="space-y-2">
                  <div className="font-mono text-xs font-semibold text-zinc-400 dark:text-zinc-500 tabular-nums">
                    Step {item.step}
                  </div>
                  <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">{item.title}</h3>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">{item.desc}</p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigatePublic('docs', item.docPath)}
                  className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline text-left w-fit"
                >
                  {item.docLabel} →
                </button>
              </Card>
            ))}
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-950 text-zinc-200 p-4 sm:p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 text-xs font-semibold text-orange-400">
                <Terminal className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Local Development Quick Start (verified commands from README.md)</span>
              </div>
              <pre className="text-xs font-mono text-zinc-300 overflow-x-auto pt-1">
                <code>npm install &amp;&amp; npm run test &amp;&amp; npm run dev</code>
              </pre>
            </div>
            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <Button variant="primary" size="md" onClick={() => onNavigatePublic('register')}>
                <span>Create Workspace</span>
              </Button>
              <Button
                variant="outline"
                size="md"
                onClick={() => onNavigatePublic('docs', 'getting-started/installation.md')}
                className="border-zinc-700 bg-zinc-900 text-zinc-100 hover:bg-zinc-800 hover:border-zinc-600"
              >
                <span>Production Setup</span>
              </Button>
            </div>
          </div>
        </section>

        {/* Public Documentation Previews */}
        <section className="py-14 sm:py-16 border-y border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/30">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 space-y-8">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl space-y-2">
                <p className="text-xs font-semibold text-orange-600 dark:text-orange-400">Public Documentation Center</p>
                <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 text-balance">
                  Explore complete guides without signing in.
                </h2>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Browse setup instructions, environment variable references, RBAC administration, tutorials, and
                  troubleshooting playbooks directly.
                </p>
              </div>
              <Button
                variant="outline"
                size="md"
                onClick={() => onNavigatePublic('docs', 'README.md')}
              >
                <BookOpen className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                <span>Open Full Documentation</span>
              </Button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {DOC_HUB_CATEGORIES.map((cat) => {
                const Icon = HUB_ICONS[cat.iconKey] || BookOpen;
                const variant = cat.accent as CardVariant;
                return (
                  <Card key={cat.id} variant="neutral" padding="md" className="flex flex-col justify-between gap-4">
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES[variant] || ICON_BADGE_CLASSES.neutral}`}
                          aria-hidden="true"
                        >
                          <Icon className="w-4 h-4" />
                        </span>
                        <button
                          type="button"
                          onClick={() => onNavigatePublic('docs', cat.docPath)}
                          className="text-left text-sm font-semibold text-zinc-950 dark:text-zinc-50 hover:text-orange-600 dark:hover:text-orange-400 transition-colors"
                        >
                          {cat.title}
                        </button>
                      </div>
                      <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                        {cat.description}
                      </p>
                    </div>
                    <div className="flex flex-wrap gap-1.5 pt-3 border-t border-zinc-200/80 dark:border-zinc-800">
                      {cat.highlights.map((hl) => (
                        <button
                          key={hl.docPath}
                          type="button"
                          onClick={() => onNavigatePublic('docs', hl.docPath, hl.anchor ?? null)}
                          className="text-xs font-medium px-2.5 py-1 rounded-md bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:border-orange-500/60 hover:text-orange-600 dark:hover:border-orange-400/50 dark:hover:text-orange-400 transition-colors"
                        >
                          {hl.label}
                        </button>
                      ))}
                    </div>
                  </Card>
                );
              })}
            </div>
          </div>
        </section>

        {/* FAQ Section */}
        <section id="faq" className="py-14 sm:py-16 max-w-5xl mx-auto px-4 sm:px-6 space-y-8">
          <div className="text-center max-w-2xl mx-auto space-y-2">
            <p className="text-xs font-semibold text-orange-600 dark:text-orange-400">Frequently Asked Questions</p>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 dark:text-zinc-50 text-balance">
              Practical answers on hosting, security, and operation.
            </h2>
          </div>

          <div className="space-y-3">
            {FAQ_ITEMS.map((item, idx) => {
              const isOpen = openFaqIdx === idx;
              return (
                <div
                  key={item.q}
                  className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/90 overflow-hidden shadow-card"
                >
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => setOpenFaqIdx(isOpen ? null : idx)}
                    className="w-full px-5 py-4 text-left flex items-center justify-between gap-4 hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 transition-colors"
                  >
                    <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">{item.q}</span>
                    <ChevronDown
                      className={`w-4 h-4 text-zinc-400 shrink-0 transition-transform ${isOpen ? 'rotate-180' : ''}`}
                      aria-hidden="true"
                    />
                  </button>
                  {isOpen && (
                    <div className="px-5 pb-4 pt-3 border-t border-zinc-100 dark:border-zinc-800/80 space-y-2.5 text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      <p>{item.a}</p>
                      <button
                        type="button"
                        onClick={() => onNavigatePublic('docs', item.docPath)}
                        className="text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline"
                      >
                        Read full documentation →
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <div className="text-center">
            <Button variant="outline" size="md" onClick={() => onNavigatePublic('docs', 'faq.md')}>
              <HelpCircle className="w-4 h-4 text-orange-600 dark:text-orange-400" aria-hidden="true" />
              <span>View Complete FAQ &amp; Glossary</span>
            </Button>
          </div>
        </section>
      </main>

      {/* Public Footer */}
      <footer className="border-t border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10 space-y-8">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-8 text-xs">
            <div className="space-y-3">
              <div className="flex items-center">
                <BrandWordmark size="sm" />
              </div>
              <p className="text-zinc-500 dark:text-zinc-400 leading-relaxed">
                Centralized multi-account Cloudflare Worker control plane, source workspace, and gateway proxy.
              </p>
              <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="segmented" />
            </div>

            <div className="space-y-2.5">
              <h3 className="font-semibold text-zinc-950 dark:text-zinc-50">Platform</h3>
              <ul className="space-y-2 text-zinc-500 dark:text-zinc-400">
                <li>
                  <button type="button" onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Home
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => scrollToSection('features')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Features
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => scrollToSection('getting-started')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Getting Started
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => scrollToSection('security')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Security Architecture
                  </button>
                </li>
              </ul>
            </div>

            <div className="space-y-2.5">
              <h3 className="font-semibold text-zinc-950 dark:text-zinc-50">Documentation</h3>
              <ul className="space-y-2 text-zinc-500 dark:text-zinc-400">
                <li>
                  <button type="button" onClick={() => onNavigatePublic('docs', 'README.md')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Documentation Home
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('docs', 'getting-started/installation.md')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Installation &amp; Self-Hosting
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('docs', 'configuration/complete-settings-reference.md')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Settings Reference
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('docs', 'troubleshooting/common-problems.md')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Troubleshooting
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('docs', 'faq.md')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    FAQ
                  </button>
                </li>
              </ul>
            </div>

            <div className="space-y-2.5">
              <h3 className="font-semibold text-zinc-950 dark:text-zinc-50">Workspace Access</h3>
              <ul className="space-y-2 text-zinc-500 dark:text-zinc-400">
                <li>
                  <button type="button" onClick={() => onNavigatePublic('login')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Sign In
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('register')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Create Organization
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('forgot-password')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Reset Password
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('verify-email')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Email Verification
                  </button>
                </li>
                <li>
                  <button type="button" onClick={() => onNavigatePublic('docs', 'security.md')} className="hover:text-zinc-950 dark:hover:text-zinc-100 transition-colors">
                    Security Documentation
                  </button>
                </li>
              </ul>
            </div>
          </div>

          <div className="pt-6 border-t border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-zinc-500 dark:text-zinc-400">
            <span>ClareOS — Centralized Cloudflare Worker Control Plane</span>
            <span>Public documentation and workspace routes use current application security controls.</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
