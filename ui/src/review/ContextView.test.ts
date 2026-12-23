import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { MapReport, type WorkspaceContext } from '../ael/schema';
import { analyzeAelLines } from '../document/aelHighlight';
import { ContextView, hasMapContext } from './ContextView';

const render = (context: WorkspaceContext | null | undefined, showSystemTitle = true) =>
  renderToStaticMarkup(createElement(ContextView, { context, showSystemTitle })).replaceAll(
    /<[^>]+>/g,
    ' ',
  );

it('returns empty output when context is absent or empty', () => {
  expect(hasMapContext(undefined)).toBe(false);
  expect(hasMapContext(null)).toBe(false);
  expect(hasMapContext({})).toBe(false);
  expect(render(undefined)).toBe('');
  expect(render({})).toBe('');
});

it('renders System framing and canonical Terms with avoid guidance', () => {
  const ctx: WorkspaceContext = {
    system: {
      title: 'Gorilla Mux',
      statement: 'HTTP request router and URL matcher for Go net/http services.',
      description: 'First paragraph.\n\nSecond paragraph.',
      rationale: 'Preserves standard net/http handler composition.',
      loc: { file: '.ael/context.k', line: 3 },
    },
    terms: [
      {
        title: 'Reverse routing',
        statement: 'Building a concrete URL path from a named route.',
        avoid: ['URL formatting', 'link generation'],
        loc: { file: '.ael/context.k', line: 12 },
      },
    ],
  };

  expect(hasMapContext(ctx)).toBe(true);
  const text = render(ctx);
  for (const snippet of [
    'Context',
    'Gorilla Mux',
    'HTTP request router and URL matcher for Go net/http services.',
    'First paragraph.',
    'Second paragraph.',
    'Rationale',
    'Preserves standard net/http handler composition.',
    'Terms',
    'Reverse routing',
    'Building a concrete URL path from a named route.',
    'Avoid',
    'URL formatting',
    'link generation',
  ]) {
    expect(text).toContain(snippet);
  }

  const withoutHeading = render(ctx, false);
  expect(withoutHeading).not.toContain('Gorilla Mux');
  expect(withoutHeading).toContain('HTTP request router');
});

it('parses MapReport payloads with and without Context and highlights anonymous Context blocks', () => {
  const withContext = MapReport.parse({
    system: 'Gorilla Mux',
    context: {
      system: {
        title: 'Gorilla Mux',
        statement: 'HTTP request router.',
      },
      terms: [
        {
          title: 'Route',
          statement: 'Matcher paired with an HTTP handler.',
          avoid: ['endpoint'],
        },
      ],
    },
    corpus_status: 'complete',
    total_entities: 0,
    facets: {
      intent: 0,
      architecture: 0,
      behavior: 0,
      reasoning: 0,
      requirements: { ids: [], omitted: 0 },
      decisions: { ids: [], omitted: 0 },
      flows: { ids: [], omitted: 0 },
    },
    unverified_gaps: 0,
    pin_status: 'missing',
    components: [],
    local_invariants: 0,
  });
  expect(withContext.context?.system?.title).toBe('Gorilla Mux');
  expect(withContext.context?.terms?.[0]?.avoid).toEqual(['endpoint']);

  const meta = analyzeAelLines([
    'import ael',
    'ael.System {',
    '    title = "Gorilla Mux"',
    '}',
    'ael.Term {',
    '    title = "Route"',
    '}',
  ]);
  expect(meta[1]?.blockStart).toBe(false);
  expect(meta[4]?.blockStart).toBe(true);
});

it('renders a partial-spec warning alongside surviving context when compilation is partial', () => {
  const ctx: WorkspaceContext = {
    system: {
      title: 'Primary System',
      statement: 'Surviving system declaration from a partial compile.',
    },
  };
  const completeHtml = renderToStaticMarkup(
    createElement(ContextView, { context: ctx, partial: false }),
  );
  expect(completeHtml).not.toContain('data-testid="partial-spec-warning"');

  const partialHtml = renderToStaticMarkup(
    createElement(ContextView, { context: ctx, partial: true }),
  );
  expect(partialHtml).toContain('data-testid="partial-spec-warning"');
  expect(partialHtml).toContain('role="status"');
  expect(partialHtml).toContain('Spec incomplete');
  expect(partialHtml).toContain('Primary System');
});
