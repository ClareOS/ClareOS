export interface DocHeading {
  level: number;
  text: string;
  slug: string;
}

export interface DocEntry {
  path: string;
  section: string;
  sectionId: string;
  title: string;
  summary: string;
  content: string;
  headings: DocHeading[];
  plainText: string;
}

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

const RAW_DOC_MODULES = import.meta.glob('../../docs/**/*.md', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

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

export function stripInlineMarkdownForSlug(raw: string): string {
  return raw
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/[*~]/g, '')
    .trim();
}

export function slugifyHeading(rawHeading: string): string {
  const cleaned = stripInlineMarkdownForSlug(rawHeading).toLowerCase();
  return cleaned
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .trim()
    .replace(/\s/g, '-');
}

function normalizeDocPath(rawKey: string): string {
  return rawKey.replace(/^.*?docs\//, '').replace(/^\/+/, '');
}

function getSectionMetaForPath(path: string): { id: string; label: string } {
  for (const meta of SECTION_META) {
    if (meta.order.includes(path)) return { id: meta.id, label: meta.label };
  }
  const folder = path.includes('/') ? path.split('/')[0] : 'reference';
  const match = SECTION_META.find((m) => m.id === folder);
  return match ? { id: match.id, label: match.label } : { id: 'more', label: 'Additional Docs' };
}

function extractDocMetadata(path: string, content: string): DocEntry {
  const lines = content.split(/\r?\n/);
  let title = path.split('/').pop()?.replace(/\.md$/i, '') || path;
  let foundH1 = false;
  const headings: DocHeading[] = [];
  const counts = new Map<string, number>();
  let inFence = false;
  let fenceChar = '';

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(```+|~~~+)/);
    if (fenceMatch) {
      const ch = fenceMatch[1][0];
      if (!inFence) {
        inFence = true;
        fenceChar = ch;
      } else if (fenceChar === ch) {
        inFence = false;
        fenceChar = '';
      }
      continue;
    }
    if (inFence) continue;

    const match = line.match(/^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/);
    if (!match) continue;
    const level = match[1].length;
    const rawText = match[2];
    const cleanDisplay = stripInlineMarkdownForSlug(rawText);
    const baseSlug = slugifyHeading(rawText);
    if (!baseSlug) continue;
    const seen = counts.get(baseSlug) ?? 0;
    counts.set(baseSlug, seen + 1);
    const slug = seen === 0 ? baseSlug : `${baseSlug}-${seen}`;

    if (level === 1 && !foundH1) {
      title = cleanDisplay;
      foundH1 = true;
    }
    headings.push({ level, text: cleanDisplay, slug });
  }

  const plainText = content
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[#>*`|~_]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  const summary =
    lines
      .find((l) => {
        const t = l.trim();
        return t.length > 24 && !t.startsWith('#') && !t.startsWith('```') && !t.startsWith('|') && !t.startsWith('-');
      })
      ?.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/[`*_]/g, '')
      .trim() || plainText.slice(0, 140);

  const sec = getSectionMetaForPath(path);
  return {
    path,
    section: sec.label,
    sectionId: sec.id,
    title,
    summary,
    content,
    headings,
    plainText,
  };
}

export const DOCS_MAP: Map<string, DocEntry> = (() => {
  const map = new Map<string, DocEntry>();
  for (const [rawKey, content] of Object.entries(RAW_DOC_MODULES)) {
    const normalizedPath = normalizeDocPath(rawKey);
    map.set(normalizedPath, extractDocMetadata(normalizedPath, content));
  }
  return map;
})();

export const ALL_DOCS: DocEntry[] = Array.from(DOCS_MAP.values());

export const ORDERED_DOC_SECTIONS: Array<{ id: string; label: string; items: DocEntry[] }> = (() => {
  const assigned = new Set<string>();
  const sections = SECTION_META.map((sec) => {
    const items = sec.order
      .map((p) => {
        const entry = DOCS_MAP.get(p);
        if (entry) assigned.add(p);
        return entry;
      })
      .filter((d): d is DocEntry => Boolean(d));
    return { id: sec.id, label: sec.label, items };
  }).filter((s) => s.items.length > 0);

  const extras = ALL_DOCS.filter((d) => !assigned.has(d.path));
  if (extras.length > 0) {
    sections.push({
      id: 'more',
      label: 'Additional Docs',
      items: extras.sort((a, b) => a.title.localeCompare(b.title)),
    });
  }
  return sections;
})();

export interface DocSearchHit {
  doc: DocEntry;
  snippet: string;
  matchedHeading?: DocHeading;
}

export function searchDocsCatalog(query: string, limit = 30): DocSearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const matches: DocSearchHit[] = [];

  for (const doc of DOCS_MAP.values()) {
    const titleHit = doc.title.toLowerCase().includes(q);
    const headingHit = doc.headings.find((h) => h.text.toLowerCase().includes(q));
    const bodyIdx = doc.plainText.toLowerCase().indexOf(q);

    if (titleHit || headingHit || bodyIdx !== -1) {
      let snippet = '';
      if (bodyIdx !== -1) {
        const start = Math.max(0, bodyIdx - 45);
        const end = Math.min(doc.plainText.length, bodyIdx + q.length + 85);
        snippet = `${start > 0 ? '…' : ''}${doc.plainText.slice(start, end)}${end < doc.plainText.length ? '…' : ''}`;
      } else if (headingHit) {
        snippet = `Section: ${headingHit.text}`;
      } else {
        snippet = doc.summary || doc.plainText.slice(0, 120);
      }
      matches.push({ doc, snippet, matchedHeading: headingHit });
    }
  }

  return matches
    .sort((a, b) => {
      const aTitle = a.doc.title.toLowerCase().includes(q) ? 1 : 0;
      const bTitle = b.doc.title.toLowerCase().includes(q) ? 1 : 0;
      return bTitle - aTitle;
    })
    .slice(0, limit);
}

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
