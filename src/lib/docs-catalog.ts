export interface DocHubCategory {
  id: string;
  title: string;
  description: string;
  docPath: string;
  accent: 'blue' | 'indigo' | 'violet' | 'cyan' | 'teal' | 'emerald' | 'orange' | 'pink';
  iconKey:
    | 'rocket'
    | 'settings'
    | 'cloud'
    | 'cpu'
    | 'shield'
    | 'wrench'
    | 'book'
    | 'globe'
    | 'database'
    | 'help';
  highlights: Array<{ label: string; docPath: string; anchor?: string | null }>;
}

export const SECTION_META: Array<{ id: string; label: string; order: string[] }> = [
  {
    id: 'overview',
    label: 'Overview',
    order: ['README.md'],
  },
  {
    id: 'getting-started',
    label: 'Getting Started',
    order: [
      'getting-started/prerequisites.md',
      'getting-started/installation.md',
      'getting-started/first-setup.md',
      'getting-started/first-login.md',
      'getting-started/dashboard-tour.md',
    ],
  },
  {
    id: 'user-guide',
    label: 'User Guide',
    order: [
      'user-guide/navigation.md',
      'user-guide/workers.md',
      'user-guide/projects.md',
      'user-guide/deployments.md',
      'user-guide/proxy-management.md',
      'user-guide/resources.md',
      'user-guide/monitoring.md',
      'user-guide/logs.md',
      'user-guide/ai-features.md',
      'user-guide/git-integration.md',
    ],
  },
  {
    id: 'configuration',
    label: 'Configuration',
    order: [
      'configuration/settings-overview.md',
      'configuration/complete-settings-reference.md',
      'configuration/environment-variables.md',
      'configuration/cloudflare-bindings.md',
      'configuration/secrets.md',
      'configuration/api-configuration.md',
    ],
  },
  {
    id: 'administration',
    label: 'Administration',
    order: [
      'administration/users-and-roles.md',
      'administration/organizations.md',
      'administration/authentication.md',
      'administration/mfa-and-passkeys.md',
      'administration/admin-bootstrap.md',
      'administration/password-recovery.md',
      'administration/security-hardening.md',
      'administration/backups-and-recovery.md',
      'administration/maintenance.md',
    ],
  },
  {
    id: 'tutorials',
    label: 'Tutorials',
    order: [
      'tutorials/connect-cloudflare.md',
      'tutorials/create-first-worker.md',
      'tutorials/deploy-worker.md',
      'tutorials/configure-proxy.md',
      'tutorials/configure-resources.md',
      'tutorials/manage-secrets.md',
      'tutorials/setup-monitoring.md',
    ],
  },
  {
    id: 'troubleshooting',
    label: 'Troubleshooting',
    order: [
      'troubleshooting/common-problems.md',
      'troubleshooting/authentication.md',
      'troubleshooting/deployment-errors.md',
      'troubleshooting/proxy-errors.md',
      'troubleshooting/cloudflare-errors.md',
      'troubleshooting/configuration-errors.md',
    ],
  },
  {
    id: 'reference',
    label: 'FAQ, Glossary & Security',
    order: ['faq.md', 'glossary.md', 'security.md'],
  },
];

export const DOC_HUB_CATEGORIES: DocHubCategory[] = [
  {
    id: 'getting-started',
    title: 'Getting Started & Setup',
    description: 'Prerequisites, local & edge installation, first admin bootstrap, and workspace tour.',
    docPath: 'getting-started/first-setup.md',
    accent: 'blue',
    iconKey: 'rocket',
    highlights: [
      { label: 'Prerequisites', docPath: 'getting-started/prerequisites.md' },
      { label: 'Installation', docPath: 'getting-started/installation.md' },
      { label: 'Dashboard Tour', docPath: 'getting-started/dashboard-tour.md' },
    ],
  },
  {
    id: 'cloudflare-workers',
    title: 'Cloudflare, Workers & Deployments',
    description: 'Connect multiple Cloudflare accounts, manage projects in the IDE, and run bulk/canary rollouts.',
    docPath: 'tutorials/connect-cloudflare.md',
    accent: 'indigo',
    iconKey: 'cpu',
    highlights: [
      { label: 'Connect Cloudflare', docPath: 'tutorials/connect-cloudflare.md' },
      { label: 'Workers Inventory', docPath: 'user-guide/workers.md' },
      { label: 'Deployments & Canary', docPath: 'user-guide/deployments.md' },
    ],
  },
  {
    id: 'configuration',
    title: 'Configuration & Settings Reference',
    description: 'Every environment variable, encryption key, Cloudflare binding, secret, and API option.',
    docPath: 'configuration/complete-settings-reference.md',
    accent: 'cyan',
    iconKey: 'settings',
    highlights: [
      { label: 'Complete Settings Reference', docPath: 'configuration/complete-settings-reference.md' },
      { label: 'Environment Variables', docPath: 'configuration/environment-variables.md' },
      { label: 'Cloudflare Bindings', docPath: 'configuration/cloudflare-bindings.md' },
    ],
  },
  {
    id: 'proxy-resources',
    title: 'Worker Proxy & Resources',
    description: 'Configure multi-account hostname proxy gateways, custom domains, D1 SQL, R2, and KV.',
    docPath: 'user-guide/proxy-management.md',
    accent: 'teal',
    iconKey: 'globe',
    highlights: [
      { label: 'Proxy Management', docPath: 'user-guide/proxy-management.md' },
      { label: 'Configure Proxy Tutorial', docPath: 'tutorials/configure-proxy.md' },
      { label: 'Resources (D1/R2/KV)', docPath: 'user-guide/resources.md' },
    ],
  },
  {
    id: 'administration',
    title: 'Security & Administration',
    description: 'RBAC permissions, MFA/TOTP & WebAuthn passkeys, admin recovery, and hardening.',
    docPath: 'administration/security-hardening.md',
    accent: 'violet',
    iconKey: 'shield',
    highlights: [
      { label: 'Users & Roles (RBAC)', docPath: 'administration/users-and-roles.md' },
      { label: 'MFA & Passkeys', docPath: 'administration/mfa-and-passkeys.md' },
      { label: 'Admin Bootstrap & Recovery', docPath: 'administration/admin-bootstrap.md' },
    ],
  },
  {
    id: 'troubleshooting',
    title: 'Troubleshooting & FAQ',
    description: 'Diagnose Cloudflare API failures, proxy routing issues, auth lockouts, and config errors.',
    docPath: 'troubleshooting/common-problems.md',
    accent: 'blue',
    iconKey: 'wrench',
    highlights: [
      { label: 'Common Problems', docPath: 'troubleshooting/common-problems.md' },
      { label: 'Deployment Errors', docPath: 'troubleshooting/deployment-errors.md' },
      { label: 'FAQ & Glossary', docPath: 'faq.md' },
    ],
  },
];
