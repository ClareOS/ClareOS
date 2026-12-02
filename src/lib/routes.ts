export type PublicRouteName =
  | 'landing'
  | 'docs'
  | 'login'
  | 'register'
  | 'forgot-password'
  | 'reset-password'
  | 'verify-email';

export interface ParsedPublicLocation {
  route: PublicRouteName;
  docPath: string;
  docAnchor: string | null;
}

export function safeDecodeURIComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function sanitizeDocPath(rawPath: string | null): string {
  if (!rawPath) return 'README.md';
  const normalizedSlashes = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalizedSlashes) return 'README.md';
  const segments = normalizedSlashes.split('/');
  const cleanSegments: string[] = [];
  for (const seg of segments) {
    if (!seg || seg === '.') continue;
    if (seg === '..') return 'README.md';
    cleanSegments.push(seg);
  }
  return cleanSegments.length > 0 ? cleanSegments.join('/') : 'README.md';
}

function parseSafeSearchParams(search: string): URLSearchParams {
  try {
    return new URLSearchParams(search || '');
  } catch {
    return new URLSearchParams();
  }
}

export function parsePublicLocation(
  pathname: string,
  search = '',
  hash = ''
): ParsedPublicLocation {
  const rawPath = (pathname || '/').trim() || '/';
  const cleanPath = rawPath.replace(/\/+$/, '') || '/';
  const params = parseSafeSearchParams(search);
  const rawHash = hash && hash.startsWith('#') ? hash.slice(1) : '';
  const decodedHash = rawHash ? safeDecodeURIComponent(rawHash) : null;
  const anchor = decodedHash && decodedHash.trim() ? decodedHash.trim() : null;

  if (params.has('resetToken')) {
    return { route: 'reset-password', docPath: 'README.md', docAnchor: null };
  }
  if (params.has('verifyToken')) {
    return { route: 'verify-email', docPath: 'README.md', docAnchor: null };
  }

  if (cleanPath === '/docs' || cleanPath.startsWith('/docs/')) {
    const rawSubPath = cleanPath === '/docs' ? '' : cleanPath.slice('/docs/'.length);
    const decodedSubPath = rawSubPath ? safeDecodeURIComponent(rawSubPath) : null;
    const rawQueryDoc = params.get('doc');
    const decodedQueryDoc = rawQueryDoc ? safeDecodeURIComponent(rawQueryDoc) : null;

    const candidateDoc = rawSubPath
      ? decodedSubPath
      : rawQueryDoc
        ? decodedQueryDoc
        : 'README.md';
    const docPath = sanitizeDocPath(candidateDoc);

    const rawSection = params.get('section');
    const sectionAnchor =
      rawSection && rawSection.trim()
        ? (safeDecodeURIComponent(rawSection) ?? rawSection).trim() || null
        : null;

    return {
      route: 'docs',
      docPath,
      docAnchor: anchor || sectionAnchor || null,
    };
  }

  if (cleanPath === '/login' || cleanPath === '/signin') {
    return { route: 'login', docPath: 'README.md', docAnchor: null };
  }
  if (cleanPath === '/register' || cleanPath === '/signup' || cleanPath === '/get-started') {
    return { route: 'register', docPath: 'README.md', docAnchor: null };
  }
  if (cleanPath === '/forgot-password') {
    return { route: 'forgot-password', docPath: 'README.md', docAnchor: null };
  }
  if (cleanPath === '/reset-password') {
    return { route: 'reset-password', docPath: 'README.md', docAnchor: null };
  }
  if (cleanPath === '/verify-email') {
    return { route: 'verify-email', docPath: 'README.md', docAnchor: null };
  }

  return { route: 'landing', docPath: 'README.md', docAnchor: null };
}

export function buildPublicPath(
  route: PublicRouteName,
  docPath?: string,
  docAnchor?: string | null
): string {
  switch (route) {
    case 'docs': {
      const normalized = (docPath || 'README.md').replace(/^\/+/, '');
      const base = normalized === 'README.md' ? '/docs' : `/docs/${normalized}`;
      return docAnchor ? `${base}#${encodeURIComponent(docAnchor)}` : base;
    }
    case 'login':
      return '/login';
    case 'register':
      return '/register';
    case 'forgot-password':
      return '/forgot-password';
    case 'reset-password':
      return '/reset-password';
    case 'verify-email':
      return '/verify-email';
    case 'landing':
    default:
      return '/';
  }
}
