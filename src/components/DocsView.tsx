import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Check,
  ChevronRight,
  Cloud,
  Copy,
  Cpu,
  ExternalLink,
  FileText,
  Gauge,
  Globe,
  HelpCircle,
  List,
  Menu,
  Rocket,
  Search,
  Settings,
  ShieldCheck,
  Star,
  ThumbsDown,
  ThumbsUp,
  Wrench,
  X,
} from 'lucide-react';
import {
  ALL_DOCS,
  DOCS_MAP,
  DOC_HUB_CATEGORIES,
  ORDERED_DOC_SECTIONS,
  searchDocsCatalog,
  slugifyHeading,
  stripInlineMarkdownForSlug,
  type DocHubCategory,
} from '../lib/docs-index';
import type { SavedWorkspaceItem } from '../lib/preferences';
import { safeDecodeURIComponent, type PublicRouteName } from '../lib/routes';
import type { ThemePreference } from '../lib/theme';
import { BrandWordmark } from './ui/BrandMark';
import { Button } from './ui/Button';
import { Card, ICON_BADGE_CLASSES, type CardVariant } from './ui/Card';
import { Input } from './ui/FormControls';
import { PageHeader } from './ui/PageHeader';
import { ThemeSwitcher } from './ui/ThemeSwitcher';

export interface DocsViewProps {
  activeDocPath?: string;
  activeAnchor?: string | null;
  onSelectDoc: (docPath: string, anchor?: string | null) => void;
  favorites?: SavedWorkspaceItem[];
  onToggleFavorite?: (item: Omit<SavedWorkspaceItem, 'timestamp'>) => void;
  publicMode?: boolean;
  onNavigatePublic?: (route: PublicRouteName, docPath?: string, docAnchor?: string | null) => void;
}

const HUB_ICON_MAP: Record<DocHubCategory['iconKey'], typeof BookOpen> = {
  rocket: Rocket,
  settings: Settings,
  cloud: Cloud,
  cpu: Cpu,
  shield: ShieldCheck,
  wrench: Wrench,
  book: BookOpen,
  globe: Globe,
  database: Gauge,
  help: HelpCircle,
};

function resolveRelativeDocPath(
  currentDocPath: string,
  relativeTarget: string
): { path: string; anchor: string | null } {
  const [filePartRaw, anchorPartRaw] = relativeTarget.split('#', 2);
  const anchor = anchorPartRaw ? safeDecodeURIComponent(anchorPartRaw) : null;
  if (!filePartRaw) {
    return { path: currentDocPath, anchor };
  }

  const baseSegments = currentDocPath.split('/').slice(0, -1);
  const decodedFilePart = safeDecodeURIComponent(filePartRaw);
  if (!decodedFilePart) {
    return { path: currentDocPath, anchor };
  }
  const targetSegments = decodedFilePart.split('/');
  const combined = filePartRaw.startsWith('/') ? [] : [...baseSegments];

  for (const seg of targetSegments) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      combined.pop();
    } else {
      combined.push(seg);
    }
  }

  const resolved = combined.join('/').replace(/^docs\//, '');
  return { path: resolved, anchor };
}

type BlockNode =
  | { type: 'heading'; level: number; raw: string; slug: string }
  | { type: 'hr' }
  | { type: 'code'; language: string; code: string }
  | { type: 'blockquote'; lines: string[] }
  | { type: 'table'; headers: string[]; alignments: Array<'left' | 'center' | 'right'>; rows: string[][] }
  | { type: 'list'; ordered: boolean; items: Array<{ text: string; indent: number }> }
  | { type: 'paragraph'; text: string };

function isTableSeparatorLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('|')) return false;
  const cells = trimmed
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((c) => c.trim());
  return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
}

function parseTableRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((c) => c.trim());
}

function parseMarkdownBlocks(content: string): BlockNode[] {
  const lines = content.split(/\r?\n/);
  const blocks: BlockNode[] = [];
  const slugCounts = new Map<string, number>();
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }

    const fenceMatch = line.match(/^\s*(```+|~~~+)(.*)$/);
    if (fenceMatch) {
      const marker = fenceMatch[1];
      const lang = fenceMatch[2].trim();
      const codeLines: string[] = [];
      i++;
      while (i < lines.length) {
        if (
          lines[i].trim().startsWith(marker[0].repeat(3)) &&
          lines[i].trim().replace(new RegExp(`^${marker[0]}+`), '').trim() === ''
        ) {
          i++;
          break;
        }
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push({ type: 'code', language: lang, code: codeLines.join('\n') });
      continue;
    }

    if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      blocks.push({ type: 'hr' });
      i++;
      continue;
    }

    const headingMatch = line.match(/^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const raw = headingMatch[2];
      const baseSlug = slugifyHeading(raw) || `section-${i}`;
      const seen = slugCounts.get(baseSlug) ?? 0;
      slugCounts.set(baseSlug, seen + 1);
      const slug = seen === 0 ? baseSlug : `${baseSlug}-${seen}`;
      blocks.push({ type: 'heading', level, raw, slug });
      i++;
      continue;
    }

    if (/^\s*>\s?/.test(line)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      blocks.push({ type: 'blockquote', lines: quoteLines });
      continue;
    }

    if (line.includes('|') && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1])) {
      const headers = parseTableRow(line);
      const sepCells = parseTableRow(lines[i + 1]);
      const alignments: Array<'left' | 'center' | 'right'> = sepCells.map((c) => {
        if (c.startsWith(':') && c.endsWith(':')) return 'center';
        if (c.endsWith(':')) return 'right';
        return 'left';
      });
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
        rows.push(parseTableRow(lines[i]));
        i++;
      }
      blocks.push({ type: 'table', headers, alignments, rows });
      continue;
    }

    const ulMatch = line.match(/^(\s*)[-*+]\s+(.+)$/);
    const olMatch = line.match(/^(\s*)\d+\.\s+(.+)$/);
    if (ulMatch || olMatch) {
      const ordered = Boolean(olMatch);
      const items: Array<{ text: string; indent: number }> = [];
      while (i < lines.length) {
        const cur = lines[i];
        const m = ordered ? cur.match(/^(\s*)\d+\.\s+(.+)$/) : cur.match(/^(\s*)[-*+]\s+(.+)$/);
        if (m) {
          items.push({ indent: m[1].length, text: m[2] });
          i++;
          continue;
        }
        if (/^\s{2,}\S/.test(cur) && items.length > 0 && !/^\s*(?:```+|~~~+|>\s)/.test(cur)) {
          const subUl = cur.match(/^(\s*)[-*+]\s+(.+)$/);
          const subOl = cur.match(/^(\s*)\d+\.\s+(.+)$/);
          if (subUl) {
            items.push({ indent: subUl[1].length, text: subUl[2] });
          } else if (subOl) {
            items.push({ indent: subOl[1].length, text: subOl[2] });
          } else {
            items[items.length - 1].text += ` ${cur.trim()}`;
          }
          i++;
          continue;
        }
        break;
      }
      blocks.push({ type: 'list', ordered, items });
      continue;
    }

    const paraLines: string[] = [line];
    i++;
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^\s*(?:```+|~~~+|#{1,6}\s|>\s?|[-*+]\s|\d+\.\s|(?:-{3,}|\*{3,}|_{3,})\s*$)/.test(lines[i]) &&
      !(lines[i].includes('|') && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1]))
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    blocks.push({ type: 'paragraph', text: paraLines.join(' ') });
  }

  return blocks;
}

function renderInlineMarkdown(
  text: string,
  currentDocPath: string,
  onNavigateDoc: (path: string, anchor: string | null) => void,
  docExists: (path: string) => boolean
): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const tokenRegex =
    /(`[^`]+`)|(\[[^\]]+\]\([^)]+\))|(\*\*[^*]+\*\*)|(__[^_]+__)|(\*[^*\s][^*]*\*)|(~~[^~]+~~)/g;

  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let keyCounter = 0;

  while ((match = tokenRegex.exec(text)) !== null) {
    if (match.index > lastIdx) {
      nodes.push(text.slice(lastIdx, match.index));
    }
    const token = match[0];
    const key = `inl-${keyCounter++}`;

    if (token.startsWith('`') && token.endsWith('`')) {
      nodes.push(
        <code
          key={key}
          className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800/80 text-zinc-900 dark:text-orange-300 font-mono text-[12px] break-words"
        >
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith('[')) {
      const m = token.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
      if (m) {
        const label = m[1];
        const rawHref = m[2].trim();
        if (/^https?:\/\//i.test(rawHref)) {
          nodes.push(
            <a
              key={key}
              href={rawHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-0.5 text-orange-600 dark:text-orange-400 hover:underline font-medium"
            >
              <span>{renderInlineMarkdown(label, currentDocPath, onNavigateDoc, docExists)}</span>
              <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
            </a>
          );
        } else if (/^(?:javascript|data|vbscript):/i.test(rawHref)) {
          nodes.push(<span key={key}>{label}</span>);
        } else {
          const resolved = resolveRelativeDocPath(currentDocPath, rawHref);
          const knownDoc = docExists(resolved.path);
          if (knownDoc || rawHref.startsWith('#')) {
            nodes.push(
              <button
                key={key}
                type="button"
                onClick={() => onNavigateDoc(resolved.path, resolved.anchor)}
                className="text-orange-600 dark:text-orange-400 hover:underline font-medium text-left inline"
              >
                {renderInlineMarkdown(label, currentDocPath, onNavigateDoc, docExists)}
              </button>
            );
          } else {
            nodes.push(
              <span key={key} className="text-zinc-600 dark:text-zinc-300 font-mono text-[12px]">
                {label}
              </span>
            );
          }
        }
      } else {
        nodes.push(token);
      }
    } else if (
      (token.startsWith('**') && token.endsWith('**')) ||
      (token.startsWith('__') && token.endsWith('__'))
    ) {
      nodes.push(
        <strong key={key} className="font-semibold text-zinc-950 dark:text-zinc-50">
          {renderInlineMarkdown(token.slice(2, -2), currentDocPath, onNavigateDoc, docExists)}
        </strong>
      );
    } else if (token.startsWith('*') && token.endsWith('*')) {
      nodes.push(
        <em key={key} className="italic">
          {renderInlineMarkdown(token.slice(1, -1), currentDocPath, onNavigateDoc, docExists)}
        </em>
      );
    } else if (token.startsWith('~~') && token.endsWith('~~')) {
      nodes.push(
        <del key={key} className="line-through text-zinc-400 dark:text-zinc-500">
          {token.slice(2, -2)}
        </del>
      );
    }

    lastIdx = match.index + token.length;
  }

  if (lastIdx < text.length) {
    nodes.push(text.slice(lastIdx));
  }
  return nodes;
}

function CodeBlock({ language, code }: { language: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard?.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="my-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-950 text-zinc-100 overflow-hidden">
      <div className="px-3.5 py-2 border-b border-zinc-800 flex items-center justify-between text-[11px] text-zinc-400 bg-zinc-900">
        <span className="font-mono uppercase tracking-wider">{language || 'text'}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded hover:bg-zinc-800 text-zinc-300 transition-colors"
        >
          {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <pre className="p-4 text-xs font-mono leading-relaxed overflow-x-auto">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function DocHelpButton({
  label = 'Guide',
  onClick,
}: {
  label?: string;
  onClick?: () => void;
}) {
  if (!onClick) return null;
  return (
    <Button variant="outline" size="md" onClick={onClick}>
      <HelpCircle className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </Button>
  );
}

export function DocsView({
  activeDocPath = 'README.md',
  activeAnchor = null,
  onSelectDoc,
  favorites = [],
  onToggleFavorite,
  publicMode = false,
  onNavigatePublic,
}: DocsViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [compactTocOpen, setCompactTocOpen] = useState(false);
  const [feedbackVote, setFeedbackVote] = useState<'up' | 'down' | null>(null);
  const articleRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      const raw = window.localStorage.getItem('wm_doc_feedback');
      const map = raw ? (JSON.parse(raw) as Record<string, 'up' | 'down'>) : {};
      setFeedbackVote(map[activeDocPath] ?? null);
    } catch {
      setFeedbackVote(null);
    }
  }, [activeDocPath]);

  const recordDocFeedback = (vote: 'up' | 'down') => {
    setFeedbackVote(vote);
    if (typeof window === 'undefined') return;
    try {
      const raw = window.localStorage.getItem('wm_doc_feedback');
      const map = raw ? (JSON.parse(raw) as Record<string, 'up' | 'down'>) : {};
      map[activeDocPath] = vote;
      window.localStorage.setItem('wm_doc_feedback', JSON.stringify(map));
    } catch {
      // Ignore storage quota errors
    }
  };

  const currentDoc = DOCS_MAP.get(activeDocPath) || DOCS_MAP.get('README.md') || Array.from(DOCS_MAP.values())[0];

  const orderedFlatDocs = useMemo(
    () => ORDERED_DOC_SECTIONS.flatMap((sec) => sec.items),
    []
  );

  const { prevDoc, nextDoc, relatedDocs } = useMemo(() => {
    if (!currentDoc) return { prevDoc: null, nextDoc: null, relatedDocs: [] };
    const idx = orderedFlatDocs.findIndex((d) => d.path === currentDoc.path);
    const prev = idx > 0 ? orderedFlatDocs[idx - 1] : null;
    const next = idx >= 0 && idx < orderedFlatDocs.length - 1 ? orderedFlatDocs[idx + 1] : null;
    const sameSection = ALL_DOCS.filter(
      (d) => d.sectionId === currentDoc.sectionId && d.path !== currentDoc.path
    ).slice(0, 3);
    return { prevDoc: prev, nextDoc: next, relatedDocs: sameSection };
  }, [orderedFlatDocs, currentDoc]);

  const searchResults = useMemo(() => {
    if (!searchQuery.trim()) return [];
    return searchDocsCatalog(searchQuery, 46);
  }, [searchQuery]);

  const blocks = useMemo(
    () => (currentDoc ? parseMarkdownBlocks(currentDoc.content) : []),
    [currentDoc]
  );

  useEffect(() => {
    if (!articleRef.current) return;
    if (activeAnchor) {
      const targetEl = articleRef.current.querySelector(`[data-doc-slug="${CSS.escape(activeAnchor)}"]`);
      if (targetEl) {
        targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
      }
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, [currentDoc?.path, activeAnchor]);

  const handleNavigateDoc = (targetPath: string, anchor: string | null) => {
    if (DOCS_MAP.has(targetPath)) {
      onSelectDoc(targetPath, anchor);
      setMobileNavOpen(false);
    }
  };

  if (!currentDoc) {
    return (
      <div className="p-8 text-center text-sm text-zinc-500 dark:text-zinc-400">
        Documentation files could not be loaded.
      </div>
    );
  }

  const tocHeadings = currentDoc.headings.filter((h) => h.level >= 2 && h.level <= 3);
  const currentFavId = `doc:${currentDoc.path}`;
  const isCurrentPinned = favorites.some((f) => f.id === currentFavId);

  const renderSidebarContent = () => (
    <div className="space-y-4">
      <div className="relative">
        <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
        <Input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search all docs & settings..."
          aria-label="Search ClareOS documentation"
          className="pl-9 pr-8"
        />
        {searchQuery && (
          <button
            type="button"
            onClick={() => setSearchQuery('')}
            aria-label="Clear documentation search"
            className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {searchQuery.trim() ? (
        <div className="space-y-1.5">
          <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400 px-1">
            {searchResults.length} matching {searchResults.length === 1 ? 'document' : 'documents'}
          </div>
          {searchResults.length === 0 ? (
            <div className="p-4 text-xs text-zinc-500 dark:text-zinc-400 border border-dashed border-zinc-200 dark:border-zinc-800 rounded-lg">
              No docs matched "{searchQuery}". Try searching a setting key like <code>ENCRYPTION_KEY</code>, <code>D1</code>, or <code>MFA</code>.
            </div>
          ) : (
            <div className="space-y-1.5 max-h-[65vh] overflow-y-auto overscroll-contain no-scrollbar pr-1">
              {searchResults.map(({ doc, snippet, matchedHeading }) => (
                <button
                  key={doc.path}
                  type="button"
                  onClick={() => {
                    handleNavigateDoc(doc.path, matchedHeading?.slug ?? null);
                  }}
                  className={`w-full text-left p-2.5 rounded-lg border text-xs transition-colors ${
                    currentDoc.path === doc.path
                      ? 'border-orange-500/40 bg-orange-50/60 dark:bg-orange-950/20'
                      : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:border-zinc-300 dark:hover:border-zinc-700'
                  }`}
                >
                  <div className="font-medium text-zinc-950 dark:text-zinc-50 truncate">{doc.title}</div>
                  <div className="text-[10px] text-orange-600 dark:text-orange-400 mt-0.5">{doc.section}</div>
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 line-clamp-2">{snippet}</div>
                </button>
              ))}
            </div>
          )}
        </div>
      ) : (
        <nav aria-label="Documentation topics" className="space-y-4">
          {ORDERED_DOC_SECTIONS.map((sec) => (
            <div key={sec.id} className="space-y-1">
              <div className="px-2 text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                {sec.label}
              </div>
              <div className="space-y-0.5">
                {sec.items.map((doc) => {
                  const active = doc.path === currentDoc.path;
                  return (
                    <button
                      key={doc.path}
                      type="button"
                      onClick={() => handleNavigateDoc(doc.path, null)}
                      className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs flex items-center gap-2 transition-colors ${
                        active
                          ? 'bg-zinc-100/90 dark:bg-zinc-800/80 text-zinc-950 dark:text-zinc-50 border-l-2 border-l-orange-600 dark:border-l-orange-500 font-medium'
                          : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100/70 dark:hover:bg-zinc-800/50 hover:text-zinc-950 dark:hover:text-zinc-100'
                      }`}
                    >
                      <FileText
                        className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-orange-600 dark:text-orange-400' : 'opacity-70'}`}
                      />
                      <span className="truncate">{doc.title}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      )}
    </div>
  );

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Help Center"
        title="ClareOS Documentation"
        description="Step-by-step setup guides, complete settings reference, administration policies, and troubleshooting manuals."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="md"
              onClick={() => setMobileNavOpen((prev) => !prev)}
              className="lg:hidden"
            >
              <BookOpen className="w-3.5 h-3.5" />
              <span>{mobileNavOpen ? 'Hide Topics' : 'Browse Topics'}</span>
            </Button>
            {onToggleFavorite && (
              <Button
                variant="outline"
                size="md"
                onClick={() =>
                  onToggleFavorite({
                    id: currentFavId,
                    kind: 'doc',
                    label: currentDoc.title,
                    targetTab: 'docs',
                    docPath: currentDoc.path,
                  })
                }
              >
                <Star
                  className={`w-3.5 h-3.5 ${isCurrentPinned ? 'text-amber-500 fill-current' : 'text-zinc-400'}`}
                />
                <span>{isCurrentPinned ? 'Pinned' : 'Pin Guide'}</span>
              </Button>
            )}
            {currentDoc.path !== 'README.md' && (
              <Button variant="outline" size="md" onClick={() => handleNavigateDoc('README.md', null)}>
                <BookOpen className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" />
                <span>Docs Home</span>
              </Button>
            )}
          </div>
        }
      />

      {mobileNavOpen && (
        <Card className="lg:hidden" padding="sm">
          {renderSidebarContent()}
        </Card>
      )}

      {/* Hub Quick-Start Grid when viewing Docs Home */}
      {currentDoc.path === 'README.md' && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {DOC_HUB_CATEGORIES.map((cat) => {
            const Icon = HUB_ICON_MAP[cat.iconKey] || BookOpen;
            const variant = cat.accent as CardVariant;
            return (
              <Card key={cat.id} variant="neutral" padding="sm" className="flex flex-col justify-between gap-3">
                <div className="space-y-2">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${ICON_BADGE_CLASSES[variant]}`}
                      aria-hidden="true"
                    >
                      <Icon className="w-4 h-4" />
                    </span>
                    <button
                      type="button"
                      onClick={() => handleNavigateDoc(cat.docPath, null)}
                      className="text-left text-xs font-semibold text-zinc-950 dark:text-zinc-50 hover:text-orange-600 dark:hover:text-orange-400 transition-colors"
                    >
                      {cat.title}
                    </button>
                  </div>
                  <p className="text-[11px] text-zinc-600 dark:text-zinc-300 leading-relaxed">
                    {cat.description}
                  </p>
                </div>
                <div className="flex flex-wrap gap-1.5 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                  {cat.highlights.map((hl) => (
                    <button
                      key={hl.docPath}
                      type="button"
                      onClick={() => handleNavigateDoc(hl.docPath, hl.anchor ?? null)}
                      className="text-[11px] font-medium px-2 py-1 rounded-md bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-200 hover:border-orange-500/60 hover:text-orange-600 dark:hover:border-orange-500/60 dark:hover:text-orange-400 transition-colors"
                    >
                      {hl.label}
                    </button>
                  ))}
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Desktop Documentation Navigation */}
        <aside
          className={`hidden lg:block lg:col-span-4 xl:col-span-3 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl shadow-card p-4 sticky overflow-y-auto overscroll-contain no-scrollbar ${
            publicMode ? 'top-20 max-h-[calc(100dvh-7rem)]' : 'top-4 max-h-[calc(100dvh-2rem)]'
          }`}
        >
          {renderSidebarContent()}
        </aside>

        {/* Main Rendered Article */}
        <article
          ref={articleRef}
          className="lg:col-span-8 xl:col-span-7 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl shadow-card p-4 sm:p-6 lg:p-8 min-w-0"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 pb-4 mb-5 border-b border-zinc-200 dark:border-zinc-800">
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-zinc-500 dark:text-zinc-400 min-w-0">
              <button
                type="button"
                onClick={() => handleNavigateDoc('README.md', null)}
                className="hover:text-orange-600 dark:hover:text-orange-400 transition-colors"
              >
                Documentation
              </button>
              <ChevronRight className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">{currentDoc.section}</span>
              <ChevronRight className="w-3.5 h-3.5 shrink-0" />
              <span className="font-mono text-[11px] text-zinc-600 dark:text-zinc-300 truncate">{currentDoc.path}</span>
            </div>

            {tocHeadings.length > 0 && (
              <button
                type="button"
                onClick={() => setCompactTocOpen((prev) => !prev)}
                className="xl:hidden inline-flex items-center gap-1.5 text-xs font-medium text-orange-600 dark:text-orange-400 hover:underline shrink-0"
              >
                <List className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{compactTocOpen ? 'Hide Sections' : 'On This Page'}</span>
              </button>
            )}
          </div>

          {compactTocOpen && tocHeadings.length > 0 && (
            <div className="xl:hidden mb-6 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/60 space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                Sections
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1">
                {tocHeadings.slice(0, 30).map((h) => (
                  <button
                    key={h.slug}
                    type="button"
                    onClick={() => {
                      handleNavigateDoc(currentDoc.path, h.slug);
                      setCompactTocOpen(false);
                    }}
                    className={`text-left text-xs py-1 px-2 rounded hover:bg-white dark:hover:bg-zinc-800/70 hover:text-orange-600 dark:hover:text-orange-400 truncate ${
                      h.level === 3 ? 'pl-4 text-zinc-500 dark:text-zinc-400' : 'font-medium text-zinc-700 dark:text-zinc-200'
                    }`}
                  >
                    {h.text}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="space-y-3 text-sm text-zinc-700 dark:text-zinc-300 leading-relaxed break-words">
            {blocks.map((block, idx) => {
              if (block.type === 'hr') {
                return <hr key={idx} className="my-6 border-zinc-200 dark:border-zinc-800" />;
              }
              if (block.type === 'heading') {
                const sizes: Record<number, string> = {
                  1: 'text-2xl font-semibold text-zinc-950 dark:text-zinc-50 tracking-tight mt-1 mb-4',
                  2: 'text-lg font-semibold text-zinc-950 dark:text-zinc-50 tracking-tight mt-8 mb-3 pb-2 border-b border-zinc-200 dark:border-zinc-800',
                  3: 'text-base font-semibold text-zinc-950 dark:text-zinc-50 mt-6 mb-2',
                  4: 'text-sm font-semibold text-zinc-950 dark:text-zinc-50 mt-4 mb-1.5',
                  5: 'text-xs font-semibold uppercase tracking-wider text-zinc-600 dark:text-zinc-300 mt-4 mb-1',
                  6: 'text-xs font-semibold text-zinc-500 dark:text-zinc-400 mt-3 mb-1',
                };
                const cls = `${sizes[block.level] || sizes[4]} ${publicMode ? 'scroll-mt-24' : 'scroll-mt-6'} group flex items-baseline gap-2`;
                const children = (
                  <>
                    <span>
                      {renderInlineMarkdown(
                        block.raw,
                        currentDoc.path,
                        handleNavigateDoc,
                        (p) => DOCS_MAP.has(p)
                      )}
                    </span>
                    <button
                      type="button"
                      aria-label={`Jump to section ${stripInlineMarkdownForSlug(block.raw)}`}
                      onClick={() => handleNavigateDoc(currentDoc.path, block.slug)}
                      className="opacity-0 group-hover:opacity-100 text-xs font-mono text-zinc-400 hover:text-orange-600 dark:hover:text-orange-400 transition-opacity"
                    >
                      #
                    </button>
                  </>
                );
                if (block.level === 1) return <h1 key={idx} data-doc-slug={block.slug} className={cls}>{children}</h1>;
                if (block.level === 2) return <h2 key={idx} data-doc-slug={block.slug} className={cls}>{children}</h2>;
                if (block.level === 3) return <h3 key={idx} data-doc-slug={block.slug} className={cls}>{children}</h3>;
                if (block.level === 4) return <h4 key={idx} data-doc-slug={block.slug} className={cls}>{children}</h4>;
                if (block.level === 5) return <h5 key={idx} data-doc-slug={block.slug} className={cls}>{children}</h5>;
                return <h6 key={idx} data-doc-slug={block.slug} className={cls}>{children}</h6>;
              }
              if (block.type === 'code') {
                return <CodeBlock key={idx} language={block.language} code={block.code} />;
              }
              if (block.type === 'blockquote') {
                return (
                  <blockquote
                    key={idx}
                    className="my-4 px-4 py-3 rounded-xl border border-zinc-200 dark:border-zinc-800 border-l-2 border-l-orange-600 dark:border-l-orange-500 bg-zinc-50/80 dark:bg-zinc-950/60 text-xs text-zinc-700 dark:text-zinc-200 space-y-1.5"
                  >
                    {block.lines.map((qLine, qIdx) => (
                      <p key={qIdx}>
                        {renderInlineMarkdown(
                          qLine,
                          currentDoc.path,
                          handleNavigateDoc,
                          (p) => DOCS_MAP.has(p)
                        )}
                      </p>
                    ))}
                  </blockquote>
                );
              }
              if (block.type === 'table') {
                return (
                  <div
                    key={idx}
                    className="my-4 overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800"
                  >
                    <table className="w-full text-left border-collapse text-xs">
                      <thead className="bg-zinc-50/80 dark:bg-zinc-950/60 text-zinc-700 dark:text-zinc-200 border-b border-zinc-200 dark:border-zinc-800">
                        <tr>
                          {block.headers.map((header, hIdx) => (
                            <th
                              key={hIdx}
                              className={`px-3.5 py-2.5 font-semibold whitespace-nowrap ${
                                block.alignments[hIdx] === 'center'
                                  ? 'text-center'
                                  : block.alignments[hIdx] === 'right'
                                    ? 'text-right'
                                    : 'text-left'
                              }`}
                            >
                              {renderInlineMarkdown(
                                header,
                                currentDoc.path,
                                handleNavigateDoc,
                                (p) => DOCS_MAP.has(p)
                              )}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                        {block.rows.map((row, rIdx) => (
                          <tr key={rIdx} className="hover:bg-zinc-50/90 dark:hover:bg-zinc-800/40 align-top transition-colors">
                            {row.map((cell, cIdx) => (
                              <td
                                key={cIdx}
                                className={`px-3.5 py-2.5 text-zinc-600 dark:text-zinc-300 ${
                                  block.alignments[cIdx] === 'center'
                                    ? 'text-center'
                                    : block.alignments[cIdx] === 'right'
                                      ? 'text-right'
                                      : 'text-left'
                                }`}
                              >
                                {renderInlineMarkdown(
                                  cell,
                                  currentDoc.path,
                                  handleNavigateDoc,
                                  (p) => DOCS_MAP.has(p)
                                )}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                );
              }
              if (block.type === 'list') {
                const Tag = block.ordered ? 'ol' : 'ul';
                return (
                  <Tag
                    key={idx}
                    className={`my-3 space-y-1.5 pl-5 ${block.ordered ? 'list-decimal' : 'list-disc'}`}
                  >
                    {block.items.map((item, iIdx) => (
                      <li
                        key={iIdx}
                        style={item.indent >= 2 ? { marginLeft: `${Math.min(item.indent, 6) * 8}px` } : undefined}
                      >
                        {renderInlineMarkdown(
                          item.text,
                          currentDoc.path,
                          handleNavigateDoc,
                          (p) => DOCS_MAP.has(p)
                        )}
                      </li>
                    ))}
                  </Tag>
                );
              }
              return (
                <p key={idx}>
                  {renderInlineMarkdown(
                    block.text,
                    currentDoc.path,
                    handleNavigateDoc,
                    (p) => DOCS_MAP.has(p)
                  )}
                </p>
              );
            })}
          </div>

          {/* Lightweight Guide Helpfulness + Related Articles + Previous / Next Navigation + Public CTA */}
          <div className="mt-10 pt-6 border-t border-zinc-200 dark:border-zinc-800 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                {feedbackVote
                  ? 'Thanks for your feedback on this guide.'
                  : 'Was this documentation guide helpful?'}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => recordDocFeedback('up')}
                  aria-pressed={feedbackVote === 'up'}
                  className={`min-h-[30px] inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-medium transition-colors ${
                    feedbackVote === 'up'
                      ? 'border-emerald-300 dark:border-emerald-500/40 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300'
                      : 'border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-600'
                  }`}
                >
                  <ThumbsUp className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Yes</span>
                </button>
                <button
                  type="button"
                  onClick={() => recordDocFeedback('down')}
                  aria-pressed={feedbackVote === 'down'}
                  className={`min-h-[30px] inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-medium transition-colors ${
                    feedbackVote === 'down'
                      ? 'border-amber-300 dark:border-amber-500/40 bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300'
                      : 'border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-600'
                  }`}
                >
                  <ThumbsDown className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Needs detail</span>
                </button>
              </div>
            </div>

            {relatedDocs.length > 0 && (
              <div className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Related in {currentDoc.section}
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  {relatedDocs.map((rel) => (
                    <button
                      key={rel.path}
                      type="button"
                      onClick={() => handleNavigateDoc(rel.path, null)}
                      className="p-3 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 hover:border-orange-500/50 dark:hover:border-orange-500/50 text-left transition-colors space-y-1"
                    >
                      <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                        {rel.title}
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400 line-clamp-2">
                        {rel.summary}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {(prevDoc || nextDoc) && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {prevDoc ? (
                  <button
                    type="button"
                    onClick={() => handleNavigateDoc(prevDoc.path, null)}
                    className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:border-orange-500/50 dark:hover:border-orange-500/50 text-left transition-colors flex items-center gap-3 min-w-0"
                  >
                    <ArrowLeft className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Previous</div>
                      <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                        {prevDoc.title}
                      </div>
                    </div>
                  </button>
                ) : (
                  <div className="hidden sm:block" />
                )}
                {nextDoc && (
                  <button
                    type="button"
                    onClick={() => handleNavigateDoc(nextDoc.path, null)}
                    className="p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:border-orange-500/50 dark:hover:border-orange-500/50 text-right transition-colors flex items-center justify-end gap-3 min-w-0"
                  >
                    <div className="min-w-0">
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Next</div>
                      <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                        {nextDoc.title}
                      </div>
                    </div>
                    <ArrowRight className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                  </button>
                )}
              </div>
            )}

            {publicMode && onNavigatePublic && (
              <div className="p-4 sm:p-5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/90 dark:bg-zinc-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                    Ready to manage your Cloudflare Workers?
                  </div>
                  <p className="text-xs text-zinc-600 dark:text-zinc-300">
                    Create an isolated organization workspace or sign in to an existing ClareOS instance.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Button variant="primary" size="md" onClick={() => onNavigatePublic('register')}>
                    <span>Get Started</span>
                  </Button>
                  <Button variant="outline" size="md" onClick={() => onNavigatePublic('login')}>
                    <span>Sign In</span>
                  </Button>
                </div>
              </div>
            )}
          </div>
        </article>

        {/* Right Sticky Table of Contents */}
        <aside
          className={`hidden xl:block xl:col-span-2 sticky overflow-y-auto ${
            publicMode ? 'top-20 max-h-[calc(100vh-7rem)]' : 'top-4 max-h-[calc(100vh-2rem)]'
          }`}
        >
          {tocHeadings.length > 0 && (
            <Card padding="sm" className="space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                <List className="w-3.5 h-3.5" />
                <span>On This Page</span>
              </div>
              <nav aria-label="On this page" className="space-y-1">
                {tocHeadings.slice(0, 45).map((h) => (
                  <button
                    key={h.slug}
                    type="button"
                    onClick={() => handleNavigateDoc(currentDoc.path, h.slug)}
                    className={`w-full text-left text-[11px] py-1 rounded hover:text-orange-600 dark:hover:text-orange-400 transition-colors block truncate ${
                      h.level === 3
                        ? 'pl-3 text-zinc-500 dark:text-zinc-400'
                        : 'font-medium text-zinc-700 dark:text-zinc-300'
                    }`}
                    title={h.text}
                  >
                    {h.text}
                  </button>
                ))}
              </nav>
            </Card>
          )}
        </aside>
      </div>
    </div>
  );
}

interface PublicDocsPageProps {
  activeDocPath: string;
  activeAnchor: string | null;
  onSelectDoc: (docPath: string, anchor?: string | null) => void;
  onNavigatePublic: (route: PublicRouteName, docPath?: string, docAnchor?: string | null) => void;
  themePreference: ThemePreference;
  onChangeTheme: (next: ThemePreference) => void;
}

export function PublicDocsPage({
  activeDocPath,
  activeAnchor,
  onSelectDoc,
  onNavigatePublic,
  themePreference,
  onChangeTheme,
}: PublicDocsPageProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen flex flex-col text-zinc-950 dark:text-zinc-100 overflow-x-clip">
      <header className="sticky top-0 z-40 h-14 border-b border-zinc-200 dark:border-zinc-800 bg-white/90 dark:bg-zinc-950/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto h-full px-4 sm:px-6 flex items-center justify-between gap-4 sm:gap-8">
          <button
            type="button"
            onClick={() => onNavigatePublic('landing')}
            aria-label="ClareOS Home"
            className="inline-flex items-center text-left whitespace-nowrap shrink-0"
          >
            <BrandWordmark size="sm" />
          </button>

          <nav
            aria-label="Public documentation navigation"
            className="hidden md:flex items-center gap-6 text-sm font-medium text-zinc-600 dark:text-zinc-300"
          >
            <button
              type="button"
              onClick={() => onNavigatePublic('landing')}
              className="hover:text-zinc-950 dark:hover:text-zinc-50 transition-colors whitespace-nowrap shrink-0"
            >
              Home
            </button>
            <button
              type="button"
              onClick={() => onSelectDoc('README.md', null)}
              className="text-orange-600 dark:text-orange-400 font-semibold whitespace-nowrap shrink-0"
            >
              Documentation
            </button>
            <button
              type="button"
              onClick={() => onSelectDoc('getting-started/first-setup.md', null)}
              className="hover:text-zinc-950 dark:hover:text-zinc-50 transition-colors whitespace-nowrap shrink-0"
            >
              Getting Started
            </button>
            <button
              type="button"
              onClick={() => onSelectDoc('troubleshooting/common-problems.md', null)}
              className="hover:text-zinc-950 dark:hover:text-zinc-50 transition-colors whitespace-nowrap shrink-0"
            >
              Troubleshooting
            </button>
            <button
              type="button"
              onClick={() => onNavigatePublic('login')}
              className="hover:text-zinc-950 dark:hover:text-zinc-50 transition-colors whitespace-nowrap shrink-0"
            >
              Sign In
            </button>
          </nav>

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
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              aria-expanded={mobileMenuOpen}
              className="md:hidden min-h-[38px] min-w-[38px] inline-flex items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-200"
            >
              {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="md:hidden border-b border-zinc-200 dark:border-zinc-800 bg-white/98 dark:bg-zinc-950/98 backdrop-blur-md px-4 py-4 space-y-3 shadow-popover">
            <div className="grid grid-cols-1 gap-1 text-sm font-medium">
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  onNavigatePublic('landing');
                }}
                className="w-full text-left px-3 py-2 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                Home
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  onSelectDoc('getting-started/installation.md', null);
                }}
                className="w-full text-left px-3 py-2 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                Installation Guide
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  onSelectDoc('faq.md', null);
                }}
                className="w-full text-left px-3 py-2 rounded-lg text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                FAQ
              </button>
            </div>
            <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 flex flex-col gap-2">
              <Button variant="primary" size="md" onClick={() => onNavigatePublic('register')} className="w-full">
                <span>Get Started</span>
              </Button>
              <Button variant="outline" size="md" onClick={() => onNavigatePublic('login')} className="w-full">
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

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 sm:py-8">
        <DocsView
          activeDocPath={activeDocPath}
          activeAnchor={activeAnchor}
          onSelectDoc={onSelectDoc}
          publicMode
          onNavigatePublic={onNavigatePublic}
        />
      </main>

      <footer className="border-t border-zinc-200 dark:border-zinc-800 bg-white/90 dark:bg-zinc-950/95 mt-12">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs text-zinc-500 dark:text-zinc-400">
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={() => onNavigatePublic('landing')}
              aria-label="ClareOS Home"
              className="inline-flex items-center shrink-0 mr-1"
            >
              <BrandWordmark size="xs" />
            </button>
            <button type="button" onClick={() => onNavigatePublic('landing')} className="hover:text-zinc-950 dark:hover:text-zinc-100 font-medium">
              Home
            </button>
            <button type="button" onClick={() => onSelectDoc('security.md', null)} className="hover:text-zinc-950 dark:hover:text-zinc-100">
              Security
            </button>
            <button type="button" onClick={() => onSelectDoc('faq.md', null)} className="hover:text-zinc-950 dark:hover:text-zinc-100">
              FAQ
            </button>
            <button type="button" onClick={() => onNavigatePublic('login')} className="hover:text-zinc-950 dark:hover:text-zinc-100">
              Sign In
            </button>
            <button type="button" onClick={() => onNavigatePublic('register')} className="hover:text-zinc-950 dark:hover:text-zinc-100">
              Create Account
            </button>
          </div>
          <ThemeSwitcher preference={themePreference} onChange={onChangeTheme} variant="segmented" />
        </div>
      </footer>
    </div>
  );
}

