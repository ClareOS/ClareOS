import { describe, expect, it } from 'vitest';
import { buildPublicPath, parsePublicLocation, safeDecodeURIComponent } from '../src/lib/routes';

describe('safeDecodeURIComponent & parsePublicLocation', () => {
  it('safely decodes valid strings and returns null on malformed percent-encoding', () => {
    expect(safeDecodeURIComponent('getting-started%2Ffirst-setup.md')).toBe('getting-started/first-setup.md');
    expect(safeDecodeURIComponent('%E0%A4%A')).toBeNull();
    expect(safeDecodeURIComponent('%ZZ')).toBeNull();
    expect(safeDecodeURIComponent('bad%20string%')).toBeNull();
  });

  it('never throws on malformed percent-encoding in pathname, query, or hash', () => {
    expect(() => parsePublicLocation('/docs/%E0%A4%A', '', '#%ZZ')).not.toThrow();
    expect(parsePublicLocation('/docs/%E0%A4%A', '', '#%ZZ')).toEqual({
      route: 'docs',
      docPath: 'README.md',
      docAnchor: null,
    });

    expect(() => parsePublicLocation('/docs', '?doc=%E0%A4%A&section=%ZZ', '#bad%')).not.toThrow();
    expect(parsePublicLocation('/docs', '?doc=%E0%A4%A&section=%ZZ', '#bad%')).toEqual({
      route: 'docs',
      docPath: 'README.md',
      docAnchor: '%ZZ',
    });

    expect(() => parsePublicLocation('/%ZZ', '?foo=%E0%A4%A', '#%E0%A4%A')).not.toThrow();
    expect(parsePublicLocation('/%ZZ', '?foo=%E0%A4%A', '#%E0%A4%A')).toEqual({
      route: 'landing',
      docPath: 'README.md',
      docAnchor: null,
    });
  });

  it('falls back safely when docPath contains traversal segments', () => {
    expect(parsePublicLocation('/docs/../../etc/passwd')).toEqual({
      route: 'docs',
      docPath: 'README.md',
      docAnchor: null,
    });
    expect(parsePublicLocation('/docs', '?doc=../secrets.md')).toEqual({
      route: 'docs',
      docPath: 'README.md',
      docAnchor: null,
    });
  });

  it('preserves valid public routes, encoded doc paths, and anchors', () => {
    expect(parsePublicLocation('/docs/getting-started/first-setup.md', '', '#quick-start')).toEqual({
      route: 'docs',
      docPath: 'getting-started/first-setup.md',
      docAnchor: 'quick-start',
    });

    expect(parsePublicLocation('/docs', '?doc=user-guide%2Fworkers.md&section=limits')).toEqual({
      route: 'docs',
      docPath: 'user-guide/workers.md',
      docAnchor: 'limits',
    });

    expect(parsePublicLocation('/login')).toEqual({ route: 'login', docPath: 'README.md', docAnchor: null });
    expect(parsePublicLocation('/register')).toEqual({ route: 'register', docPath: 'README.md', docAnchor: null });
    expect(parsePublicLocation('/forgot-password')).toEqual({
      route: 'forgot-password',
      docPath: 'README.md',
      docAnchor: null,
    });
    expect(parsePublicLocation('/', '?verifyToken=abc123')).toEqual({
      route: 'verify-email',
      docPath: 'README.md',
      docAnchor: null,
    });
    expect(parsePublicLocation('/', '?resetToken=xyz789')).toEqual({
      route: 'reset-password',
      docPath: 'README.md',
      docAnchor: null,
    });
    expect(buildPublicPath('docs', 'user-guide/workers.md', 'overview')).toBe('/docs/user-guide/workers.md#overview');
  });
});
