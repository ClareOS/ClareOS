import {
  Activity,
  AppWindow,
  BookOpen,
  Briefcase,
  Building2,
  Cloud,
  Code2,
  Cpu,
  Database,
  GitBranch,
  Globe,
  History,
  Home,
  Layers,
  LayoutDashboard,
  Rocket,
  RotateCcw,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import type { ExperienceMode } from '../../lib/preferences';

export type NavTab =
  | 'overview'
  | 'sites_apps'
  | 'accounts'
  | 'workers'
  | 'cloudflare_ai'
  | 'resources'
  | 'domains'
  | 'projects'
  | 'cicd'
  | 'deployments'
  | 'proxy'
  | 'history'
  | 'versions'
  | 'monitoring'
  | 'agency'
  | 'organizations'
  | 'team'
  | 'security_center'
  | 'security'
  | 'settings'
  | 'docs';

export interface NavSection {
  id: string;
  title: string;
  icon: typeof LayoutDashboard;
  accentClass: string;
  items: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard; keywords: string }>;
}

/**
 * Developer / Module-oriented navigation sections (preserved intact for Developer Mode
 * and existing navigation structure expectations).
 */
export const NAV_SECTIONS: NavSection[] = [
  {
    id: 'control-plane',
    title: 'Control Plane',
    icon: Layers,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard, keywords: 'dashboard home summary metrics charts' },
      {
        id: 'sites_apps',
        label: 'Sites & Apps',
        icon: AppWindow,
        keywords: 'sites apps onboarding readiness health diagnostics unified overview launch',
      },
      { id: 'accounts', label: 'Cloudflare Accounts', icon: Cloud, keywords: 'tokens oauth import health' },
      {
        id: 'agency',
        label: 'Agency & Clients',
        icon: Briefcase,
        keywords: 'agency multi-client delegated access client switcher invitations permissions',
      },
      { id: 'organizations', label: 'Organizations', icon: Building2, keywords: 'workspace tenant switch' },
    ],
  },
  {
    id: 'compute',
    title: 'Compute & Edge Code',
    icon: Cpu,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'workers', label: 'Workers', icon: Cpu, keywords: 'scripts inventory sync' },
      {
        id: 'cloudflare_ai',
        label: 'AI & AI Gateway',
        icon: Sparkles,
        keywords: 'workers ai gateway models inference playground providers analytics',
      },
      { id: 'projects', label: 'Projects', icon: Code2, keywords: 'ide editor codemirror bindings secrets wrangler' },
    ],
  },
  {
    id: 'data',
    title: 'Data & Domains',
    icon: Database,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      {
        id: 'resources',
        label: 'Resources (D1/R2/KV)',
        icon: Database,
        keywords: 'sql console buckets namespaces queues durable objects routes',
      },
      {
        id: 'domains',
        label: 'Domains & DNS',
        icon: Globe,
        keywords: 'dns zones records nameservers ssl custom domains health wizard',
      },
    ],
  },
  {
    id: 'delivery',
    title: 'Delivery & Traffic',
    icon: Rocket,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'deployments', label: 'Deployments & Canary', icon: Rocket, keywords: 'bulk rollout release' },
      { id: 'cicd', label: 'Git Auto-Deploy', icon: GitBranch, keywords: 'github webhook triggers' },
      { id: 'proxy', label: 'Worker Proxy', icon: Globe, keywords: 'hostname routing gateway' },
      { id: 'history', label: 'Deployment History', icon: History, keywords: 'audit batches export' },
      { id: 'versions', label: 'Versions & Rollbacks', icon: RotateCcw, keywords: 'revisions snapshot revert' },
    ],
  },
  {
    id: 'governance',
    title: 'Governance & Security',
    icon: ShieldCheck,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'monitoring', label: 'Monitoring & Alerts', icon: Activity, keywords: 'analytics tail webhooks' },
      {
        id: 'security_center',
        label: 'Security Center',
        icon: ShieldAlert,
        keywords: 'waf firewall access zero trust turnstile events posture rules',
      },
      { id: 'team', label: 'Team & Permissions', icon: Users, keywords: 'members rbac invites roles' },
      { id: 'security', label: 'Security & Identity', icon: Shield, keywords: 'mfa totp passkeys sessions sso' },
      { id: 'settings', label: 'Settings', icon: Settings, keywords: 'preferences profile theme' },
    ],
  },
  {
    id: 'help',
    title: 'Help & Documentation',
    icon: BookOpen,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      {
        id: 'docs',
        label: 'Documentation',
        icon: BookOpen,
        keywords: 'docs guide tutorial reference settings troubleshooting faq',
      },
    ],
  },
];

/**
 * Guided Mode navigation hubs organized around user goals (8 conceptual hubs):
 * Home, Sites & Apps, Domains & Routing, Releases, Monitoring & Logs,
 * Edge Security & AI, Workspace, Help & Docs.
 */
export const GUIDED_NAV_SECTIONS: NavSection[] = [
  {
    id: 'hub-home',
    title: 'Home',
    icon: Home,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'overview', label: 'Home Overview', icon: LayoutDashboard, keywords: 'dashboard home summary metrics charts' },
    ],
  },
  {
    id: 'hub-sites-apps',
    title: 'Sites & Apps',
    icon: AppWindow,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      {
        id: 'sites_apps',
        label: 'Sites & Apps',
        icon: AppWindow,
        keywords: 'sites apps onboarding readiness health diagnostics unified launch',
      },
      { id: 'projects', label: 'App Code & Wrangler', icon: Code2, keywords: 'ide editor bindings secrets wrangler' },
      { id: 'workers', label: 'Cloudflare Workers', icon: Cpu, keywords: 'scripts inventory sync' },
      {
        id: 'resources',
        label: 'Data & Storage',
        icon: Database,
        keywords: 'd1 r2 kv queues sql buckets namespaces',
      },
    ],
  },
  {
    id: 'hub-domains-routing',
    title: 'Domains & Routing',
    icon: Globe,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      {
        id: 'domains',
        label: 'Domains & DNS',
        icon: Globe,
        keywords: 'dns zones records nameservers ssl custom domains wizard',
      },
      { id: 'proxy', label: 'Traffic Proxy', icon: Globe, keywords: 'hostname routing gateway proxy' },
    ],
  },
  {
    id: 'hub-releases',
    title: 'Releases',
    icon: Rocket,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'deployments', label: 'Deploy & Canary', icon: Rocket, keywords: 'bulk rollout release deploy' },
      { id: 'cicd', label: 'Git Auto-Deploy', icon: GitBranch, keywords: 'github webhook triggers' },
      { id: 'versions', label: 'Versions & Rollbacks', icon: RotateCcw, keywords: 'revisions snapshot revert' },
      { id: 'history', label: 'Release History', icon: History, keywords: 'audit batches export history' },
    ],
  },
  {
    id: 'hub-monitoring',
    title: 'Monitoring & Logs',
    icon: Activity,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'monitoring', label: 'Monitoring & Alerts', icon: Activity, keywords: 'analytics tail webhooks alerts' },
    ],
  },
  {
    id: 'hub-security-ai',
    title: 'Edge Security & AI',
    icon: ShieldAlert,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      {
        id: 'security_center',
        label: 'Edge Security',
        icon: ShieldAlert,
        keywords: 'waf firewall access zero trust turnstile events posture rules',
      },
      {
        id: 'cloudflare_ai',
        label: 'AI & AI Gateway',
        icon: Sparkles,
        keywords: 'workers ai gateway models inference playground providers',
      },
    ],
  },
  {
    id: 'hub-workspace',
    title: 'Workspace',
    icon: Building2,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      { id: 'accounts', label: 'Cloudflare Accounts', icon: Cloud, keywords: 'tokens oauth import health' },
      { id: 'team', label: 'Team & Permissions', icon: Users, keywords: 'members rbac invites roles' },
      { id: 'security', label: 'Account Security', icon: Shield, keywords: 'mfa totp passkeys sessions sso' },
      {
        id: 'agency',
        label: 'Agency & Clients',
        icon: Briefcase,
        keywords: 'agency multi-client delegated access client switcher invitations permissions',
      },
      { id: 'organizations', label: 'Organizations', icon: Building2, keywords: 'workspace tenant switch' },
      { id: 'settings', label: 'Settings', icon: Settings, keywords: 'preferences profile theme' },
    ],
  },
  {
    id: 'hub-docs',
    title: 'Help & Docs',
    icon: BookOpen,
    accentClass: 'text-zinc-400 dark:text-zinc-500',
    items: [
      {
        id: 'docs',
        label: 'Documentation',
        icon: BookOpen,
        keywords: 'docs guide tutorial reference settings troubleshooting faq',
      },
    ],
  },
];

export function getNavSectionsForMode(mode: ExperienceMode = 'developer'): NavSection[] {
  return mode === 'guided' ? GUIDED_NAV_SECTIONS : NAV_SECTIONS;
}

export const ALL_NAV_ITEMS = NAV_SECTIONS.flatMap((section) =>
  section.items.map((item) => ({ ...item, sectionTitle: section.title }))
);

export interface PaletteEntry {
  id: string;
  category: 'Favorite' | 'Navigation' | 'Settings' | 'Documentation' | 'Account' | 'Project' | 'Deployment' | 'Action';
  title: string;
  subtitle: string;
  keywords: string;
  onSelect: () => void;
}

export function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'CL';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}
