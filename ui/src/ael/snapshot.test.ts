import { QueryClient } from '@tanstack/react-query';
import { afterEach, expect, it, vi } from 'vitest';
import { pagesSnapshot, wasmBundleChunks } from './chunks';
import { NO_SNAPSHOT_SOURCE } from './errors';
import { formatGithubWorkspace } from './github';
import { EntitySnapshot, FileSnapshot, SnapshotIndex } from './snapshot';
import { readLiveQuery, resolveFromChunks, type WorkbenchQuery } from './transport';
import { WasmBundle } from './wasm';

const entry = { index: 0, hasSource: true };
const index = { entities: { 'component.queue': 0 }, files: { 'queue.rs': entry } };
const entity = {
  context: {
    markdown: '',
    envelope: {
      entities: [],
      resolved_anchors: [],
      roots: [],
      scope: 'full',
      unresolved_anchors: [],
    },
  },
  essential: [],
  history: {
    entity: { kind: 'component', id: 'queue' },
    git: { status: 'disabled' },
    title: 'Queue',
  },
};
const file = { contract: { corpus_status: 'complete', items: [] } };
const empty = { items: [], total: 0 };
const bundle = {
  graph: { matches: [], query: '', view: 'query' },
  map: {
    components: [],
    corpus_status: 'complete',
    facets: {
      architecture: 0,
      behavior: 0,
      decisions: { ids: [], omitted: 0 },
      flows: { ids: [], omitted: 0 },
      intent: 0,
      reasoning: 0,
      requirements: { ids: [], omitted: 0 },
    },
    local_invariants: 0,
    pin_status: 'missing',
    system: 'Queue',
    total_entities: 0,
    unverified_gaps: 0,
  },
  check: { status: 'readonly_spec_blocked', strict: false, diagnostics: [] },
  scan: {
    build_units: empty,
    cochanges: empty,
    external_imports: empty,
    file_count: 0,
    git: { commits_scanned: 0, disabled: true, git_available: false, shallow: false },
    group_by: 'dir',
    groups: empty,
    has_c_files: false,
    hotspots: empty,
    languages: [],
    manifests: {},
    one_way_edges: empty,
    public_fn_count: 0,
    public_type_count: 0,
    total_lines: 0,
  },
  revisions: { branches: [], commits: [], tags: [] },
  git: { branch: null, dirty: false, head: null },
  anchors: [],
  index,
  entities: [entity],
  files: [file],
  sources: { 'queue.rs': [''] },
};
for (const [name, schema, valid] of [
  ['index', SnapshotIndex, index],
  ['entity', EntitySnapshot, entity],
  ['file', FileSnapshot, file],
  ['bundle', WasmBundle, bundle],
] as const) {
  it(`accepts only known ${name} fields`, () => {
    expect(schema.parse(valid)).toEqual(valid);
    expect(schema.safeParse({ ...valid, extraneous: 42 }).success).toBe(false);
  });
}
it('rejects unknown fields inside file entries', () => {
  expect(
    SnapshotIndex.safeParse({ ...index, files: { 'queue.rs': { ...entry, extraneous: 42 } } })
      .success,
  ).toBe(false);
});

it('keeps a __proto__ key as an own entry of every keyed record', () => {
  const entities = JSON.parse('{"__proto__": 3, "component.queue": 0}');
  const files = JSON.parse('{"__proto__": {"index": 1, "hasSource": false}}');
  const parsed = SnapshotIndex.parse({ entities, files });
  expect(Object.hasOwn(parsed.entities, '__proto__')).toBe(true);
  expect(Object.getOwnPropertyDescriptor(parsed.entities, '__proto__')?.value).toBe(3);
  expect(Object.getPrototypeOf(parsed.entities)).toBe(Object.prototype);
  expect(Object.hasOwn(parsed.files, '__proto__')).toBe(true);
  const sources = WasmBundle.parse({
    ...bundle,
    sources: JSON.parse('{"__proto__": ["x"]}'),
  }).sources;
  expect(Object.getOwnPropertyDescriptor(sources, '__proto__')?.value).toEqual(['x']);
});

it('refuses a keyed record that is not a plain object', () => {
  expect(SnapshotIndex.safeParse({ ...index, entities: [0] }).success).toBe(false);
  expect(SnapshotIndex.safeParse({ ...index, entities: new Map() }).success).toBe(false);
});

const key = 'component.queue';
const path = 'queue.rs';
const lines = Array.from({ length: 401 }, (_, i) => String(i));
const body = { Component: { external: false, visibility: 'public' } };
const component = { body, key: entity.history.entity, title: 'Queue', statement: 'Queues jobs.' };
const entities = [component, { ...component, key: { kind: 'component', id: 'worker' } }];
const envelope = { ...entity.context.envelope, entities };
const context = { markdown: '# Queue', envelope };
const carried = [key, 'component.worker'];
const location = { anchor: path, file: path, start_line: 1, end_line: 1 };
const anchor = { ...location, qualified: 'q', dirty: false };
const anchors = [{ ...anchor, entity: entity.history.entity }];
const hidden = { index: 0, hasSource: false };
const ghost = { ...entry, index: 7 };
const fixture = WasmBundle.parse({
  ...bundle,
  sources: { 0: lines },
  entities: [{ ...entity, context, essential: [key] }],
  index: {
    entities: { ...index.entities, ghost: 7 },
    files: { ...index.files, hidden, ghost },
  },
  anchors,
});
const chunks: Record<string, unknown> = {
  ...fixture,
  'file/0': file,
  'entity/0': fixture.entities[0],
  'source/0': lines,
};
const pages = pagesSnapshot(async (p) =>
  p === 'workspaces'
    ? { workspaces: ['a b'] }
    : structuredClone(chunks[p.replace(/^w\/a%20b\//, '')]),
);
const slice = (start: number, end: number, file = path) =>
  ({ kind: 'sourceSlice', file, start, end }) as const;
const matches = (resolved: typeof anchors) => ({ resolved, unresolved: [] });
const full = (file: string) => ({ kind: 'fullSource', file }) as const;
const queries: [WorkbenchQuery, unknown][] = [
  [{ kind: 'history', key }, entity.history],
  [{ kind: 'context', key, scope: 'essential', snippets: false }, context.envelope],
  [{ kind: 'renderedContext', key, scope: 'full', snippets: true }, context],
  [{ kind: 'carried', key, scope: 'essential' }, [key]],
  [{ kind: 'carried', key, scope: 'full' }, carried],
  [{ kind: 'anchors', keys: [key, 'missing'] }, matches(anchors)],
  [{ kind: 'anchors', keys: [] }, matches([])],
  [{ kind: 'snapshotFiles' }, [path, 'hidden', 'ghost']],
  [{ kind: 'contract', file: 'hidden' }, file.contract],
  [{ kind: 'contract', file: './queue.rs' }, file.contract],
  [full('./queue.rs'), { file: path, lines }],
];
for (const kind of ['graph', 'map', 'git', 'scan', 'revisions', 'check'] as const)
  queries.push([{ kind }, fixture[kind]]);
for (const [start, end, last] of [
  [2, 4, 4],
  [1, 401, 400],
  [401, 500, 401],
  [402, 500, 401],
] as const)
  queries.push([
    slice(start, end),
    { file: path, start, end: last, total: 401, lines: lines.slice(start - 1, last) },
  ]);

const absent = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'missing', 'ghost'];
const invalid = [slice(0, 1), slice(5, 4), slice(NaN, 2), slice(1.5, 2), slice(1, Infinity)];
const rejected: WorkbenchQuery[] = [...invalid, slice(1, 2, 'hidden'), full('hidden')];
rejected.push({ kind: 'diff' }, { kind: 'renderedDiff' });
for (const [query] of queries) {
  for (const name of absent) {
    if ('key' in query) rejected.push({ ...query, key: name });
    if ('file' in query) rejected.push({ ...query, file: name });
  }
}
it.each([...queries, ...rejected.map((q) => [q, undefined] as const)])(
  'snapshot %j',
  async (query, expected) => {
    for (const backend of [await pages.workspace('a b'), wasmBundleChunks(fixture)]) {
      const result = resolveFromChunks(backend, query);
      if (expected !== undefined) await expect(result).resolves.toEqual(expected);
      else if (query.kind === 'fullSource')
        await expect(result).rejects.toMatchObject({ status: 404, code: NO_SNAPSHOT_SOURCE });
      else
        await expect(result).rejects.toMatchObject({
          status: 400,
          code: 'snapshot_unavailable',
          message: backend.unavailableMessage,
        });
    }
  },
);

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});
it.each(['messageerror', 'error', 'send', 'compile', 'github'])(
  'retries after %s',
  async (failure) => {
    vi.resetModules();
    const { loadGithubWasmBundle: load } = await import('./wasm');
    const ws = formatGithubWorkspace({ owner: 'team', repo: 'demo', sha: 'a'.repeat(40) });
    const fetch = vi.fn(async (url: string) =>
      url.includes('/git/trees/')
        ? Response.json({ truncated: false, tree: [{ path: '.ael/kcl.mod', type: 'blob' }] })
        : new Response('[package]'),
    );
    vi.stubGlobal('fetch', fetch);
    const terminate = vi.fn();
    let workers = 0;
    let fail = true;
    class Worker extends EventTarget {
      terminate = terminate;
      constructor() {
        super();
        workers++;
      }
      postMessage({ id }: { id: number }) {
        if (fail && failure === 'send') throw new DOMException();
        if (fail && failure !== 'compile') return this.dispatchEvent(new Event(failure));
        const data = { id, ok: !fail, error: 'syntax', bundle: fixture };
        this.dispatchEvent(new MessageEvent('message', { data }));
      }
    }
    vi.stubGlobal('Worker', Worker);
    await expect(load('self')).rejects.toMatchObject({ status: 400, code: 'invalid_workspace' });
    if (failure === 'github') fetch.mockResolvedValueOnce(new Response('', { status: 404 }));
    const expected =
      failure === 'github'
        ? { status: 404, code: 'github_not_found' }
        : failure === 'compile'
          ? { status: 422, code: 'wasm_compile_error' }
          : { status: 500, code: 'wasm_worker_error' };
    await expect(load(ws)).rejects.toMatchObject(expected);
    const retired = Number(['error', 'messageerror'].includes(failure));
    expect(terminate).toHaveBeenCalledTimes(retired);
    fail = false;
    fetch.mockClear();
    const [a, b] = await Promise.all([load(ws), load(ws)]);
    expect(a).toEqual(fixture);
    expect(b).toBe(a);
    expect(await load(ws)).toBe(a);
    expect(workers).toBe(1 + retired);
    expect(fetch).toHaveBeenCalledTimes(2);
  },
);

it('requests snippet-free carried context', async () => {
  const get = vi.fn(async () => context.envelope);
  const query = { kind: 'carried', key, scope: 'essential' } as const;
  expect(await readLiveQuery(get, 'demo', query)).toEqual(carried);
  expect(get).toHaveBeenCalledWith(
    '/api/w/demo/context/component.queue?scope=essential&snippets=false',
  );
});
it.each([0, 120])('batches %i anchors in order without duplicate neighbours', async (n) => {
  const keys = Array.from({ length: n }, (_, i) => `component.c${i}`);
  const batches: string[][] = [];
  const get = async (url: string) => {
    const params = new URL(url, 'http://x').searchParams;
    expect(params.get('snippets')).toBe('false');
    const batch = params.getAll('key');
    batches.push(batch);
    const entities = [...batch, ...batch, key].map((k) => ({ kind: 'component', id: k.slice(10) }));
    return {
      ...context.envelope,
      resolved_anchors: entities.map((entity) => ({ ...anchor, entity })),
      unresolved_anchors: entities.map((entity) => ({ entity, anchor: 'missing' })),
    };
  };
  const result = await readLiveQuery(get, 'demo', { kind: 'anchors', keys });
  expect(batches).toEqual(n ? [keys.slice(0, 50), keys.slice(50, 100), keys.slice(100)] : []);
  for (const group of [result.resolved, result.unresolved])
    expect(group.map((a) => `component.${a.entity.id}`)).toEqual(keys);
});

it.each(['0', '1'])('propagates HTTP errors in static mode %s', async (mode) => {
  vi.resetModules();
  vi.stubEnv('VITE_STATIC_DEMO', mode);
  const api = await import('./api');
  const client = new QueryClient();
  const fetch = vi.fn(async (url: string) => {
    const p = url.slice(api.snapshotRoot.length, -5);
    if (p === 'workspaces') return Response.json({ workspaces: ['demo', 'other'] });
    if (p === 'w/other/index') return Response.json({ entities: {}, files: {} });
    return Response.json(chunks[p.slice(7)]);
  });
  vi.stubGlobal('fetch', fetch);
  const graph = () => new QueryClient().fetchQuery(api.graphQuery('demo'));
  const cause = new TypeError('offline');
  fetch.mockRejectedValueOnce(cause);
  await expect(graph()).rejects.toMatchObject({ cause });
  for (const [status, statusText, body] of [
    [502, 'Bad Gateway', '<html>'],
    [403, 'Forbidden', 'no'],
    [504, '', ''],
    [500, 'Error', '{}'],
  ] as const) {
    fetch.mockResolvedValueOnce(new Response(body, { status, statusText }));
    await expect(graph()).rejects.toMatchObject({
      status,
      code: 'http_error',
      message: statusText || `HTTP ${status}`,
    });
  }
  const error = { code: 'busy', message: 'retry' };
  const status = mode === '1' ? 503 : 404;
  fetch.mockResolvedValueOnce(Response.json({ error }, { status }));
  await expect(graph()).rejects.toMatchObject({ ...error, status });
  for (const body of ['<html>', '{']) {
    fetch.mockResolvedValueOnce(new Response(body));
    await expect(graph()).rejects.toMatchObject({
      status: 502,
      code: 'invalid_response',
      cause: expect.any(SyntaxError),
    });
  }
  fetch.mockResolvedValueOnce(new Response(new ReadableStream({ start: (c) => c.error(cause) })));
  await expect(graph()).rejects.toBeInstanceOf(api.NetworkError);
  const files = () => client.fetchQuery(api.snapshotFilesQuery('demo'));
  if (mode === '0') {
    fetch.mockClear();
    await expect(files()).rejects.toMatchObject({ code: 'live_unavailable', status: 400 });
    expect(fetch).not.toHaveBeenCalled();
    fetch.mockResolvedValueOnce(Response.json({}));
    await expect(graph()).rejects.toThrow();
    return;
  }
  const source = () => new QueryClient().fetchQuery(api.fullSourceQuery('demo', path));
  const list = () => client.fetchQuery(api.workspacesQuery());
  for (const read of [list, files, graph, source]) {
    for (const body of ['<html>', '{"error":{}}']) {
      const response = new Response(body, { status: 404 });
      fetch.mockResolvedValueOnce(response);
      const code = read === source ? NO_SNAPSHOT_SOURCE : 'snapshot_unavailable';
      await expect(read()).rejects.toMatchObject({ code });
      expect(response.bodyUsed).toBe(false);
    }
    fetch.mockResolvedValueOnce(Response.json({}));
    await expect(read()).rejects.toMatchObject({ name: 'ZodError' });
    fetch.mockClear();
    const [first, second] = await Promise.all([read(), read()]);
    expect(second).toEqual(first);
    expect(fetch).toHaveBeenCalledOnce();
  }
  expect(await source()).toEqual({ file: path, lines });
  expect(await graph()).toBe(await graph());
  expect(fetch).toHaveBeenCalledOnce();
  expect(await client.fetchQuery(api.snapshotFilesQuery('other'))).toEqual([]);
});
it.each(['..', '.', '', 'a/b', 'a\\b', '__proto__', 'other'])(
  'rejects workspace %j',
  async (ws) => {
    const fetch = vi.fn(async () => ({ workspaces: ['..', '.', '', 'a/b', 'a\\b'] }));
    await expect(pagesSnapshot(fetch).workspace(ws)).rejects.toMatchObject({
      code: 'snapshot_unavailable',
    });
    expect(fetch).toHaveBeenCalledOnce();
  },
);
