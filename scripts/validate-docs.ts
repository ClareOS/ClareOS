import fs from 'node:fs';
import path from 'node:path';

interface ValidationError {
  file: string;
  line?: number;
  message: string;
}

function collectMarkdownFiles(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectMarkdownFiles(full));
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.md')) {
      results.push(full);
    }
  }
  return results.sort();
}

function stripInlineMarkdownForSlug(raw: string): string {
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

function extractHeadings(content: string): Set<string> {
  const slugs = new Set<string>();
  const counts = new Map<string, number>();
  const lines = content.split(/\r?\n/);
  let inFence = false;
  let fenceChar = '';

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(```+|~~~+)/);
    if (fenceMatch) {
      const markerChar = fenceMatch[1][0];
      if (!inFence) {
        inFence = true;
        fenceChar = markerChar;
      } else if (fenceChar === markerChar) {
        inFence = false;
        fenceChar = '';
      }
      continue;
    }
    if (inFence) continue;

    const headingMatch = line.match(/^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/);
    if (!headingMatch) continue;
    const baseSlug = slugifyHeading(headingMatch[1]);
    if (!baseSlug) continue;
    const seen = counts.get(baseSlug) ?? 0;
    counts.set(baseSlug, seen + 1);
    const finalSlug = seen === 0 ? baseSlug : `${baseSlug}-${seen}`;
    slugs.add(finalSlug);
  }
  return slugs;
}

function stripCodeFromLine(line: string): string {
  // Replace inline code spans `...` with blank spaces of equal semantic safety so links in backticks aren't checked
  return line.replace(/`[^`]*`/g, '');
}

interface ExtractedLink {
  line: number;
  target: string;
}

function extractLinks(content: string): ExtractedLink[] {
  const links: ExtractedLink[] = [];
  const lines = content.split(/\r?\n/);
  let inFence = false;
  let fenceChar = '';

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const fenceMatch = line.match(/^\s*(```+|~~~+)/);
    if (fenceMatch) {
      const markerChar = fenceMatch[1][0];
      if (!inFence) {
        inFence = true;
        fenceChar = markerChar;
      } else if (fenceChar === markerChar) {
        inFence = false;
        fenceChar = '';
      }
      continue;
    }
    if (inFence) continue;

    const scrubbed = stripCodeFromLine(line);
    const linkRegex = /(?<!!)\[[^\]]*\]\(([^)]+)\)/g;
    let match: RegExpExecArray | null;
    while ((match = linkRegex.exec(scrubbed)) !== null) {
      let rawTarget = match[1].trim();
      // Support optional Markdown link title: (path.md "title")
      const spaceTitleIdx = rawTarget.search(/\s+["']/);
      if (spaceTitleIdx > 0) {
        rawTarget = rawTarget.slice(0, spaceTitleIdx).trim();
      }
      if (rawTarget.startsWith('<') && rawTarget.endsWith('>')) {
        rawTarget = rawTarget.slice(1, -1).trim();
      }
      if (!rawTarget) continue;
      links.push({ line: i + 1, target: rawTarget });
    }
  }

  return links;
}

function main(): void {
  const repoRoot = process.cwd();
  const docsDir = path.join(repoRoot, 'docs');
  const docsIndex = path.join(docsDir, 'README.md');
  const rootReadme = path.join(repoRoot, 'README.md');

  const docsFiles = collectMarkdownFiles(docsDir);
  const allCheckedFiles = fs.existsSync(rootReadme) ? [rootReadme, ...docsFiles] : docsFiles;

  const headingCache = new Map<string, Set<string>>();
  const errors: ValidationError[] = [];
  const adjacency = new Map<string, Set<string>>();

  for (const absPath of allCheckedFiles) {
    const content = fs.readFileSync(absPath, 'utf8');
    headingCache.set(absPath, extractHeadings(content));
    adjacency.set(absPath, new Set<string>());
  }

  for (const absPath of allCheckedFiles) {
    const relFile = path.relative(repoRoot, absPath);
    const content = fs.readFileSync(absPath, 'utf8');
    const links = extractLinks(content);

    for (const link of links) {
      if (
        /^(https?:|mailto:|tel:|data:|javascript:)/i.test(link.target)
      ) {
        continue;
      }

      const [filePartRaw, anchorPartRaw] = link.target.split('#', 2);
      const filePart = decodeURIComponent(filePartRaw || '');
      const anchorPart = anchorPartRaw ? decodeURIComponent(anchorPartRaw) : '';

      let targetAbs = absPath;
      if (filePart) {
        targetAbs = filePart.startsWith('/')
          ? path.join(repoRoot, filePart.slice(1))
          : path.resolve(path.dirname(absPath), filePart);
      }

      if (!fs.existsSync(targetAbs)) {
        errors.push({
          file: relFile,
          line: link.line,
          message: `Broken relative link "${link.target}" (resolved to ${path.relative(repoRoot, targetAbs)})`,
        });
        continue;
      }

      const stat = fs.statSync(targetAbs);
      if (stat.isDirectory()) {
        const dirReadme = path.join(targetAbs, 'README.md');
        if (!fs.existsSync(dirReadme)) {
          errors.push({
            file: relFile,
            line: link.line,
            message: `Directory link "${link.target}" has no README.md`,
          });
          continue;
        }
        targetAbs = dirReadme;
      }

      adjacency.get(absPath)?.add(targetAbs);

      if (anchorPart && targetAbs.toLowerCase().endsWith('.md')) {
        let headings = headingCache.get(targetAbs);
        if (!headings) {
          headings = extractHeadings(fs.readFileSync(targetAbs, 'utf8'));
          headingCache.set(targetAbs, headings);
        }
        if (!headings.has(anchorPart)) {
          errors.push({
            file: relFile,
            line: link.line,
            message: `Broken anchor "#${anchorPart}" in link "${link.target}"`,
          });
        }
      }
    }
  }

  // BFS reachability check from docs/README.md (and root README.md) to ensure zero orphan files inside docs/
  const reachable = new Set<string>();
  const queue: string[] = [];
  if (fs.existsSync(docsIndex)) {
    reachable.add(docsIndex);
    queue.push(docsIndex);
  }
  while (queue.length > 0) {
    const curr = queue.shift()!;
    for (const next of adjacency.get(curr) ?? []) {
      if (!reachable.has(next)) {
        reachable.add(next);
        queue.push(next);
      }
    }
  }

  for (const docAbs of docsFiles) {
    if (!reachable.has(docAbs)) {
      errors.push({
        file: path.relative(repoRoot, docAbs),
        message: 'Orphan documentation file: not reachable via links from docs/README.md',
      });
    }
  }

  if (errors.length > 0) {
    console.error(`[validate-docs] FAILED with ${errors.length} error(s):`);
    for (const err of errors) {
      const loc = err.line ? `${err.file}:${err.line}` : err.file;
      console.error(`  - ${loc}: ${err.message}`);
    }
    process.exit(1);
  }

  console.log(
    `[validate-docs] PASSED: verified ${allCheckedFiles.length} Markdown file(s) (${docsFiles.length} in docs/), 0 broken links/anchors, and 0 orphan docs.`
  );
}

main();
