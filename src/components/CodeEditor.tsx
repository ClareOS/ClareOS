import { useEffect, useRef } from 'react';
import { EditorState } from '@codemirror/state';
import { EditorView, keymap, lineNumbers, highlightActiveLine, highlightActiveLineGutter } from '@codemirror/view';
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands';
import { syntaxHighlighting, defaultHighlightStyle, bracketMatching } from '@codemirror/language';
import { javascript } from '@codemirror/lang-javascript';
import { json } from '@codemirror/lang-json';
import { html } from '@codemirror/lang-html';
import { css } from '@codemirror/lang-css';
import { sql } from '@codemirror/lang-sql';
import { oneDark } from '@codemirror/theme-one-dark';

interface CodeEditorProps {
  value: string;
  onChange?: (val: string) => void;
  language?: 'typescript' | 'javascript' | 'json' | 'html' | 'css' | 'sql' | 'text';
  fileName?: string;
  readOnly?: boolean;
  minHeight?: string;
  onSaveShortcut?: () => void;
}

function inferLanguage(fileName?: string, explicit?: CodeEditorProps['language']): NonNullable<CodeEditorProps['language']> {
  if (explicit) return explicit;
  const lower = (fileName || '').toLowerCase();
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'typescript';
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs') || lower.endsWith('.jsx')) return 'javascript';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'html';
  if (lower.endsWith('.css')) return 'css';
  if (lower.endsWith('.sql')) return 'sql';
  return 'typescript';
}

function getLangExtension(lang: NonNullable<CodeEditorProps['language']>) {
  switch (lang) {
    case 'typescript':
      return javascript({ typescript: true, jsx: true });
    case 'javascript':
      return javascript({ typescript: false, jsx: true });
    case 'json':
      return json();
    case 'html':
      return html();
    case 'css':
      return css();
    case 'sql':
      return sql();
    default:
      return [];
  }
}

export function CodeEditor({
  value,
  onChange,
  language,
  fileName,
  readOnly = false,
  minHeight = '360px',
  onSaveShortcut,
}: CodeEditorProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  const onSaveRef = useRef(onSaveShortcut);
  onChangeRef.current = onChange;
  onSaveRef.current = onSaveShortcut;

  const resolvedLang = inferLanguage(fileName, language);

  useEffect(() => {
    const parent = containerRef.current;
    if (!parent) return;

    const isDark = document.documentElement.classList.contains('dark');
    const cspNonce =
      typeof document !== 'undefined'
        ? document.querySelector('meta[name="csp-nonce"]')?.getAttribute('content')?.trim() || ''
        : '';

    const baseTheme = EditorView.theme({
      '&': {
        minHeight,
        fontSize: '13px',
        lineHeight: '1.6',
        fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
        backgroundColor: isDark ? '#09090b' : '#ffffff',
      },
      '.cm-scroller': {
        overflow: 'auto',
        minHeight,
        maxHeight: '560px',
      },
      '.cm-gutters': {
        backgroundColor: isDark ? '#111113' : '#fafafa',
        borderRight: isDark ? '1px solid #27272a' : '1px solid #e4e4e7',
        color: isDark ? '#71717a' : '#a1a1aa',
      },
      '.cm-content': {
        padding: '12px 0',
      },
    });

    const saveKeyBinding = keymap.of([
      {
        key: 'Mod-s',
        run: () => {
          onSaveRef.current?.();
          return true;
        },
      },
    ]);

    const extensions = [
      lineNumbers(),
      highlightActiveLineGutter(),
      highlightActiveLine(),
      history(),
      bracketMatching(),
      syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
      keymap.of([indentWithTab, ...defaultKeymap, ...historyKeymap]),
      saveKeyBinding,
      getLangExtension(resolvedLang),
      baseTheme,
      EditorState.readOnly.of(readOnly),
      EditorView.updateListener.of((update) => {
        if (update.docChanged) {
          onChangeRef.current?.(update.state.doc.toString());
        }
      }),
    ];

    if (cspNonce) {
      extensions.push(EditorView.cspNonce.of(cspNonce));
    }

    if (isDark) {
      extensions.push(oneDark);
    }

    const state = EditorState.create({
      doc: value,
      extensions,
    });

    const view = new EditorView({ state, parent });
    viewRef.current = view;

    const observer = new MutationObserver(() => {
      // Recreate editor cleanly when theme class toggles
      const nowDark = document.documentElement.classList.contains('dark');
      if (nowDark !== isDark && viewRef.current) {
        const currentDoc = viewRef.current.state.doc.toString();
        viewRef.current.destroy();
        viewRef.current = null;
        // Force re-init by letting state effect stay minimal; reload on next prop/lang change or recreate inline:
        const nextExtensions = [
          lineNumbers(),
          highlightActiveLineGutter(),
          highlightActiveLine(),
          history(),
          bracketMatching(),
          syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
          keymap.of([indentWithTab, ...defaultKeymap, ...historyKeymap]),
          saveKeyBinding,
          getLangExtension(resolvedLang),
          EditorView.theme({
            '&': {
              minHeight,
              fontSize: '13px',
              lineHeight: '1.6',
              fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
              backgroundColor: nowDark ? '#09090b' : '#ffffff',
            },
            '.cm-scroller': { overflow: 'auto', minHeight, maxHeight: '560px' },
            '.cm-gutters': {
              backgroundColor: nowDark ? '#111113' : '#fafafa',
              borderRight: nowDark ? '1px solid #27272a' : '1px solid #e4e4e7',
              color: nowDark ? '#71717a' : '#a1a1aa',
            },
            '.cm-content': { padding: '12px 0' },
          }),
          EditorState.readOnly.of(readOnly),
          EditorView.updateListener.of((update) => {
            if (update.docChanged) {
              onChangeRef.current?.(update.state.doc.toString());
            }
          }),
          ...(cspNonce ? [EditorView.cspNonce.of(cspNonce)] : []),
          ...(nowDark ? [oneDark] : []),
        ];
        if (containerRef.current) {
          viewRef.current = new EditorView({
            state: EditorState.create({ doc: currentDoc, extensions: nextExtensions }),
            parent: containerRef.current,
          });
        }
      }
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });

    return () => {
      observer.disconnect();
      viewRef.current?.destroy();
      viewRef.current = null;
    };
  }, [resolvedLang, readOnly, minHeight]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (value !== current) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    }
  }, [value]);

  return (
    <div
      ref={containerRef}
      className="w-full overflow-hidden rounded-b-xl border-t border-zinc-200 dark:border-zinc-800"
    />
  );
}
