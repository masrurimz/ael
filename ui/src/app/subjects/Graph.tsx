// `/w/$ws?view=graph`: the System Map, the atlas, full bleed. The system's components and
// interfaces (C4-style: containers closed into cards until opened, or, scoped, one component's
// interior) laid out by ELK, its controls floating over it: the level, the overlays, the
// interfaces, show all, the Agent Spotlight and the cross-cutting entities. Hover or selection
// brings up the node's card, which reads it in the document, opens its page, or opens it up.
import { Toggle } from '@base-ui/react/toggle';
import { ToggleGroup } from '@base-ui/react/toggle-group';
import { XIcon } from '@phosphor-icons/react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { type ReactNode, type RefObject, useEffect, useMemo, useRef, useState } from 'react';
import { carriedQuery, mapQuery, useGraph } from '../../ael/api';
import type { Graph } from '../../ael/graph';
import { keyOf } from '../../ael/keys';
import type { ContextScope } from '../../ael/schema';
import {
  atDocument,
  atMap,
  carried,
  OVERLAY_LABEL,
  OVERLAYS,
  type Overlay,
  overlaysOf,
  type ShellSearch,
  shellSearch,
  withOverlay,
} from '../../ael/search';
import { titleOf } from '../../ael/title';
import { Canvas, EdgeLine, Glyphs, REL_LABEL, TRUST_ICON } from '../../atlas/Canvas';
import {
  hasTrust,
  highlightOf,
  markWords,
  NO_HIGHLIGHT,
  rollMarks,
  type SpotClass,
  type Spotlight,
  spotClass,
  spotlightOf,
  type TrustMark,
  trustCrossings,
  trustOf,
  visibleEdges,
} from '../../atlas/focus';
import { nodeTitle, partsText, useAtlasDrawing } from '../../atlas/geometry';
import {
  type AtlasNode,
  type AtlasRel,
  containersOf,
  levelOf,
  openParam,
  type Projection,
  project,
  systemView,
} from '../../atlas/projection';
import { HazardSwatch, KindIcon, kindLabel, layerText, Ref, RefHandlerProvider } from '../../atoms';
import { SEGMENT, SEGMENTS, SWITCH, SWITCH_NAME } from '../../chrome/controls';
import { kindPlural } from '../../reading/order';
import { ContextView, hasMapContext } from '../../review';
import { useShellLayout } from '../document';
import { oneColumn } from '../frame';
import { useMarks } from '../marks';
import { DelayedReading } from '../states';
import { ScopeSelect } from './Context';

/** The floating column on the right: the node's card and the cross-cutting entities. */
const SIDE_W = 320;
const GUTTER = 12;
/** Room the zoom controls take at the top band's right end. */
const ZOOM_W = 200;
/** A hover's card waits this long, so sweeping across the map does not flicker it. */
const CARD_DELAY = 140;

export function GraphView({ ws, search }: { ws: string; search: ShellSearch }) {
  const graph = useGraph(ws);
  const map = useQuery(mapQuery(ws)).data;
  const navigate = useNavigate();
  const layout = useShellLayout();
  const stacked = oneColumn(layout);
  const level = levelOf(graph, search.scope);
  const component = level.kind === 'scope' ? level.component : undefined;
  const view = useMemo(
    () => systemView(graph, search.open, search.ports),
    [graph, search.open, search.ports],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: the level is its component
  const projection = useMemo(() => project(graph, level, view), [graph, component, view]);
  const drawing = useAtlasDrawing(projection, graph);
  // What is on screen: the last drawing's projection until the next one is laid out.
  const shown = drawing?.projection ?? projection;

  const set = (patch: (prev: ShellSearch) => ShellSearch, replace = true) =>
    void navigate({
      to: '.',
      search: (prev) => patch(shellSearch.parse(prev)),
      replace,
      resetScroll: false,
    });

  const overlays = overlaysOf(search);
  const trustable = useMemo(() => hasTrust(graph), [graph]);
  const edges = useMemo(() => visibleEdges(shown.edges, overlays), [shown, overlays]);
  const trust = useMemo(() => {
    if (!trustable || !overlays.has('trust')) return undefined;
    const glyphs = new Map<string, TrustMark[]>();
    for (const key of shown.standsFor.values()) {
      const t = trustOf(graph, key);
      if (t.length > 0) glyphs.set(key, t);
    }
    return { glyphs, crossings: trustCrossings(graph, edges) };
  }, [trustable, overlays, shown, graph, edges]);

  const [hover, setHover] = useState<string>();
  const at = search.at !== undefined && graph.get(search.at) !== undefined ? search.at : undefined;
  const focus = hover ?? at;
  const highlight = useMemo(
    () => (focus === undefined ? NO_HIGHLIGHT : highlightOf(graph, shown, focus)),
    [graph, shown, focus],
  );
  const markData = useMarks();
  const marks = useMemo(() => rollMarks(shown, markData), [shown, markData]);
  const hovered = useSettled(hover, CARD_DELAY);

  const [picking, setPicking] = useState(false);
  useEffect(() => {
    if (!picking) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setPicking(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [picking]);
  const spot = search.spot !== undefined && graph.get(search.spot) ? search.spot : undefined;
  const pick = (key: string) => {
    setPicking(false);
    set((prev) => ({ ...atMap(prev, key), spot: key }), false);
  };
  const spotlight = useSpotlight(ws, shown, spot, search.contextScope ?? 'essential');

  const [railOpen, setRailOpen] = useState(false);
  const [contextOpen, setContextOpen] = useState(false);
  const hasContext = hasMapContext(map?.context);
  const systemTitle = map?.context?.system?.title ?? undefined;
  const selectedNode = at === undefined ? undefined : shown.standsFor.get(at);
  const label =
    component === undefined ? 'System graph' : `${nodeTitle(graph, component).text} interior`;

  const toggle = (container: string, open: boolean) => {
    const next = new Set(view.open);
    if (open) next.add(container);
    else next.delete(container);
    setHover(undefined);
    set((prev) => ({ ...prev, open: openParam(graph, next) }), false);
  };
  const drill = (key: string) => {
    setHover(undefined);
    set((prev) => ({ ...prev, scope: key }), false);
  };

  const toolbar = useRef<HTMLDivElement>(null);
  const toolbarH = useHeight(toolbar);
  const sheet = useRef<HTMLDivElement>(null);
  const sheetH = useHeight(sheet);
  // When the docked `.ael` pane is open on desktop (default), it hosts the unified `.ael | Summary`
  // panel so the System map never shows two competing right-hand sidebars.
  const dockedSpec = !stacked && search.spec !== false;
  // The card stays for the selection; a hover only previews over it.
  const cardKey = dockedSpec ? undefined : (hovered ?? at);
  const side = !stacked && ((!dockedSpec && at !== undefined) || railOpen);
  const inset = {
    top: toolbarH + GUTTER + 8,
    right: side ? SIDE_W + GUTTER * 2 : 0,
    bottom: stacked ? sheetH : 0,
    left: 0,
  };

  const canvas =
    drawing === null ? (
      <DelayedReading />
    ) : (
      <Canvas
        graph={graph}
        drawing={drawing}
        edges={edges}
        // Under the spotlight its classes fade the drawing; the focus only inks its edges.
        highlight={spotlight === undefined ? highlight : { ...highlight, keys: new Set() }}
        steps={overlays.has('flows')}
        spotlight={spotlight}
        marks={marks}
        trust={trust}
        selected={selectedNode}
        onPick={picking ? pick : undefined}
        onHover={setHover}
        onSelect={(key) => {
          if (key === undefined && search.at !== undefined) {
            set((prev) => ({ ...prev, at: undefined }));
          }
        }}
        onDrill={drill}
        onToggle={toggle}
        label={label}
        inset={inset}
        controls={stacked ? 'bottom' : 'top'}
      />
    );

  const rail = railOpen && shown.rail.length > 0 && (
    <CrossCutting
      graph={graph}
      projection={shown}
      highlight={spotlight === undefined ? highlight.keys : new Set()}
      spotlight={spotlight}
      marks={marks}
      selected={at}
      onPick={picking ? pick : undefined}
      onHover={setHover}
    />
  );

  const systemLevel = component === undefined;
  const containers = systemLevel ? containersOf(graph) : [];
  // A phone has no room for three rows of controls: they scroll sideways as one strip instead.
  const row = stacked
    ? 'flex min-w-0 flex-nowrap items-center gap-x-3 overflow-x-auto'
    : 'flex flex-wrap items-center gap-x-5 gap-y-2';
  const group = stacked ? 'flex shrink-0 flex-nowrap items-center' : 'flex items-center';
  const switches = stacked
    ? 'flex shrink-0 flex-nowrap items-center gap-2'
    : 'flex flex-wrap items-center gap-2';
  const controls = (
    <div
      ref={toolbar}
      data-testid="map-toolbar"
      className="pointer-events-auto flex min-w-0 max-w-full flex-col gap-2 border border-resting bg-ground/95 px-3 py-2"
    >
      <div data-testid="map-toolbar-row" className={row}>
        <h1 className="sr-only">System map</h1>
        <div className={stacked ? 'flex min-w-0 shrink-0' : 'contents'}>
          <Levels ws={ws} graph={graph} component={component} systemTitle={systemTitle} />
        </div>
        <span className={group}>
          <span className={SWITCH_NAME}>Overlays</span>
          <ToggleGroup
            aria-label="Overlays"
            multiple
            value={OVERLAYS.filter((o) => overlays.has(o))}
            onValueChange={(value) => {
              for (const o of OVERLAYS) {
                const on = value.includes(o);
                if (on !== overlays.has(o)) set((prev) => withOverlay(prev, o, on));
              }
            }}
            className={`${SEGMENTS} ${stacked ? 'shrink-0 flex-nowrap' : 'flex-wrap'}`}
          >
            {OVERLAYS.filter((o) => o !== 'trust' || trustable).map((o: Overlay) => (
              <Toggle key={o} value={o} className={SEGMENT}>
                {OVERLAY_LABEL[o]}
              </Toggle>
            ))}
          </ToggleGroup>
        </span>
        <div className={switches}>
          {systemLevel && graph.byKind('interface').length > 0 && (
            <Toggle
              pressed={view.ports}
              onPressedChange={(on) => set((prev) => ({ ...prev, ports: on }))}
              className={SWITCH}
            >
              Interfaces
            </Toggle>
          )}
          {containers.length > 0 && (
            <Toggle
              pressed={search.open === 'all'}
              onPressedChange={(on) =>
                set((prev) => ({ ...prev, open: on ? 'all' : undefined, ports: undefined }), false)
              }
              className={SWITCH}
            >
              Show all
            </Toggle>
          )}
          <Toggle
            pressed={spot !== undefined || picking}
            onPressedChange={(on) => {
              if (!on) {
                setPicking(false);
                set((prev) => ({ ...prev, spot: undefined }));
              } else if (at !== undefined) {
                set((prev) => ({ ...prev, spot: at }));
              } else {
                setPicking(true);
              }
            }}
            className={SWITCH}
          >
            Spotlight
          </Toggle>
          {hasContext && (
            <Toggle pressed={contextOpen} onPressedChange={setContextOpen} className={SWITCH}>
              Context
            </Toggle>
          )}
          {shown.rail.length > 0 && (
            <Toggle pressed={railOpen} onPressedChange={setRailOpen} className={SWITCH}>
              Cross-cutting
            </Toggle>
          )}
        </div>
      </div>
      {/* The canvas's dashed outline and crosshair show it; a screen reader hears it. */}
      <p className="sr-only" aria-live="polite">
        {picking && spot === undefined ? 'Pick an entity for the spotlight' : ''}
      </p>
      {spot !== undefined && (
        <SpotlightBar
          root={spot}
          scope={search.contextScope ?? 'essential'}
          onScope={(contextScope) => set((prev) => ({ ...prev, contextScope }))}
          onClose={() => set((prev) => ({ ...prev, spot: undefined }))}
        />
      )}
    </div>
  );

  const key = (
    <Key
      rels={[...new Set(edges.map((e) => e.rel))]}
      hasForbids={shown.edges.some((e) => e.rel === 'forbids')}
      spotlight={spotlight !== undefined}
      trust={trust === undefined ? [] : [...new Set([...trust.glyphs.values()].flat())]}
      crossings={trust !== undefined && trust.crossings.size > 0}
      findings={[...marks.values()].some((m) => m.findings > 0)}
    />
  );

  const card =
    cardKey === undefined ? null : (
      <MapCard
        ws={ws}
        graph={graph}
        projection={shown}
        entity={cardKey}
        pinned={cardKey === at}
        onToggle={toggle}
        onDrill={drill}
        onClose={() => set((prev) => ({ ...prev, at: undefined }))}
        onKeep={() => setHover(cardKey)}
      />
    );

  if (graph.all.length === 0 && hasContext) {
    return (
      <main
        aria-label="System map"
        data-testid="graph"
        className="h-full min-h-[420px] overflow-y-auto px-5 py-6"
      >
        <div className="mx-auto flex max-w-[640px] flex-col gap-6">
          <ContextView context={map?.context} partial={map?.corpus_status === 'partial'} />
        </div>
      </main>
    );
  }

  return (
    <main
      aria-label="System map"
      data-testid="graph"
      className="relative h-full min-h-[420px] overflow-hidden"
    >
      <div className="absolute inset-0">{canvas}</div>
      <div
        className="pointer-events-none absolute flex flex-col gap-2"
        style={{
          top: GUTTER,
          left: GUTTER,
          right: (side ? SIDE_W + GUTTER * 2 : GUTTER) + (stacked ? 0 : ZOOM_W),
        }}
      >
        <div className="max-w-full min-w-0 self-start">{controls}</div>
        {contextOpen && hasContext && (
          <aside
            aria-label="Workspace context"
            data-testid="graph-context-panel"
            className="pointer-events-auto relative max-h-[60vh] w-full max-w-[520px] overflow-y-auto border border-resting bg-ground/98 px-4 py-3"
          >
            <button
              type="button"
              aria-label="Close context"
              title="Close context"
              onClick={() => setContextOpen(false)}
              className="touch-hit absolute top-2 right-2 flex size-6 items-center justify-center text-secondary hover:text-ink"
            >
              <XIcon size={14} aria-hidden />
            </button>
            <ContextView context={map?.context} partial={map?.corpus_status === 'partial'} />
          </aside>
        )}
      </div>
      {!stacked && (
        <div
          className="pointer-events-none absolute flex max-w-[50%] justify-end"
          style={{ right: side ? SIDE_W + GUTTER * 2 : GUTTER, bottom: GUTTER }}
        >
          <div className="pointer-events-auto border border-resting bg-ground/95 px-2.5 py-1">
            {key}
          </div>
        </div>
      )}
      {stacked
        ? (card !== null || rail !== false) && (
            <div
              ref={sheet}
              className="absolute inset-x-0 bottom-0 flex max-h-[50%] flex-col gap-4 overflow-y-auto border-resting border-t bg-ground px-5 pt-4 pb-[calc(1rem+env(safe-area-inset-bottom,0px))]"
            >
              {card}
              {rail}
            </div>
          )
        : (card !== null || rail !== false) && (
            <div
              className="pointer-events-none absolute flex flex-col gap-3"
              style={{ top: GUTTER, right: GUTTER, bottom: GUTTER, width: SIDE_W }}
            >
              {card !== null && (
                <div className="pointer-events-auto max-h-[60%] shrink-0 overflow-y-auto border border-resting bg-ground px-4 py-3">
                  {card}
                </div>
              )}
              {rail !== false && (
                <aside
                  aria-label="Cross-cutting"
                  className="pointer-events-auto min-h-0 flex-1 overflow-y-auto border border-resting bg-ground px-4 py-3"
                >
                  {rail}
                </aside>
              )}
            </div>
          )}
    </main>
  );
}

/** `value`, once it has held still for `ms`. */
function useSettled<T>(value: T | undefined, ms: number): T | undefined {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setSettled(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return settled;
}

/** An element's border-box height, kept current. */
function useHeight(ref: RefObject<HTMLElement | null>): number {
  const [h, setH] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (el === null) {
      setH(0);
      return;
    }
    const read = () => setH(el.offsetHeight);
    read();
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  });
  return h;
}

// ---------------------------------------------------------------- card

/** The hovered or selected node, calmly: what it is, what it uses and forbids, ways onward. */
function MapCard({
  ws,
  graph,
  projection,
  entity,
  pinned,
  onToggle,
  onDrill,
  onClose,
  onKeep,
}: {
  ws: string;
  graph: Graph;
  projection: Projection;
  entity: string;
  pinned: boolean;
  onToggle: (container: string, open: boolean) => void;
  onDrill: (component: string) => void;
  onClose: () => void;
  onKeep: () => void;
}) {
  const navigate = useNavigate();
  const d = graph.get(entity);
  const node = useMemo(() => findNode(projection.nodes, entity), [projection, entity]);
  if (d === undefined) return null;
  const title = titleOf(d.entity);
  const related = (rel: string, incoming = false) =>
    (incoming ? graph.incoming(entity, rel) : graph.outgoing(entity, rel)).map((e) =>
      keyOf(incoming ? e.src : e.dst),
    );
  const groups: { label: string; keys: string[]; tone?: 'forbid' }[] = [
    { label: 'Uses', keys: related('uses') },
    { label: 'Forbids', keys: related('forbids'), tone: 'forbid' as const },
    { label: 'Used by', keys: related('uses', true) },
  ].filter((g) => g.keys.length > 0);
  const action =
    't-label inline-flex items-center border border-resting px-1.5 py-px text-ink hover:bg-selection focus-visible:outline-2 focus-visible:outline-accent pointer-coarse:h-9 pointer-coarse:px-2.5';
  return (
    <RefHandlerProvider
      value={{
        // A reference in the card moves the map's selection; its page stays a cmd-click away.
        open: (key) => {
          void navigate({
            to: '/w/$ws',
            params: { ws },
            search: (prev: unknown) => atMap(shellSearch.parse(prev), key),
            resetScroll: false,
          });
          return true;
        },
        peek: false,
      }}
    >
      <section
        aria-label={`${title.text} on the map`}
        data-map-card={entity}
        onPointerEnter={pinned ? undefined : onKeep}
        className="flex flex-col gap-2.5"
      >
        <header className="flex items-start gap-2">
          <KindIcon kind={d.entity.key.kind} size={18} className="mt-[14px] shrink-0" />
          <div className="flex min-w-0 flex-1 flex-col gap-0.5">
            <span className={`t-note leading-none ${layerText(d.entity.key.kind)}`}>
              {kindLabel(d.entity.key.kind)}
            </span>
            <h2 className={`${title.mono ? 't-mono' : 't-strong'} break-words`}>{title.text}</h2>
            <span className="t-mono-s break-all text-tertiary">{entity}</span>
          </div>
          {pinned && (
            <button
              type="button"
              aria-label="Clear selection"
              title="Clear selection"
              onClick={onClose}
              className="touch-hit flex size-6 shrink-0 items-center justify-center text-secondary hover:text-ink transition-transform duration-100 ease-out active:scale-[0.97]"
            >
              <XIcon size={14} aria-hidden />
            </button>
          )}
        </header>
        {d.entity.statement !== '' && (
          <p className="t-body line-clamp-4 text-pretty">{d.entity.statement}</p>
        )}
        {node?.parts !== undefined && <p className="t-label">{partsText(node.parts)}</p>}
        {groups.map((g) => (
          <div key={g.label} className="flex flex-col gap-1">
            <span className={`t-label ${g.tone === 'forbid' ? 'text-forbid' : ''}`}>{g.label}</span>
            <ul className="flex flex-wrap gap-x-3 gap-y-1.5">
              {g.keys.map((k) => (
                <li key={k} className="min-w-0">
                  <Ref entityKey={k} tone={g.tone} />
                </li>
              ))}
            </ul>
          </div>
        ))}
        <div className="flex flex-wrap gap-1.5 pt-0.5">
          <Link
            to="/w/$ws"
            params={{ ws }}
            search={(prev: unknown) => atDocument(shellSearch.parse(prev), entity)}
            className={action}
          >
            Read in document
          </Link>
          <Link
            to="/w/$ws/e/$key"
            params={{ ws, key: entity }}
            search={(prev: unknown) => carried(shellSearch.parse(prev))}
            className={action}
          >
            Open page
          </Link>
          {node !== undefined && (node.parts !== undefined || node.open === true) && (
            <button
              type="button"
              onClick={() => onToggle(entity, node.open !== true)}
              className={action}
            >
              {node.open === true ? 'Collapse' : 'Expand'}
            </button>
          )}
          {node?.interior === true && (
            <button type="button" onClick={() => onDrill(entity)} className={action}>
              Inside
            </button>
          )}
        </div>
      </section>
    </RefHandlerProvider>
  );
}

function findNode(nodes: readonly AtlasNode[], key: string): AtlasNode | undefined {
  for (const n of nodes) {
    if (n.key === key) return n;
    const inner = findNode(n.members, key);
    if (inner !== undefined) return inner;
  }
  return undefined;
}

// ---------------------------------------------------------------- levels

/** `component` and the components it is nested in, outermost first. */
function chainOf(graph: Graph, component: string): string[] {
  const out = [component];
  for (let at = component; ; ) {
    const parent = graph.outgoing(at, 'parent')[0];
    if (parent === undefined) break;
    at = keyOf(parent.dst);
    if (out.includes(at)) break;
    out.unshift(at);
  }
  return out;
}

/** System, then each component down to the scoped one: links up, the last one current. */
function Levels({
  ws,
  graph,
  component,
  systemTitle,
}: {
  ws: string;
  graph: Graph;
  component?: string;
  systemTitle?: string;
}) {
  const rootLabel = systemTitle ?? 'System';
  const chain = component === undefined ? [] : chainOf(graph, component);
  const link = 't-body underline decoration-accent decoration-[1.5px] underline-offset-[3px]';
  const to = (scope: string | undefined) => (prev: unknown) => ({
    ...carried(shellSearch.parse(prev)),
    ...pick(shellSearch.parse(prev)),
    view: 'graph' as const,
    scope,
  });
  return (
    <nav aria-label="Level" className="flex min-w-0 flex-wrap items-baseline gap-x-1.5">
      {chain.length === 0 ? (
        <span className="t-strong" aria-current="page">
          {rootLabel}
        </span>
      ) : (
        <Link to="/w/$ws" params={{ ws }} search={to(undefined)} className={link}>
          {rootLabel}
        </Link>
      )}
      {chain.map((c, i) => {
        const title = nodeTitle(graph, c);
        const cls = title.mono ? 't-mono' : 't-body';
        return (
          <span key={c} className="flex min-w-0 items-baseline gap-x-1.5">
            <span aria-hidden className="t-body text-tertiary">
              /
            </span>
            {i === chain.length - 1 ? (
              <span className={`${cls} min-w-0 break-words font-medium`} aria-current="page">
                {title.text}
              </span>
            ) : (
              <Link
                to="/w/$ws"
                params={{ ws }}
                search={to(c)}
                className={`${link} ${cls} min-w-0 break-words`}
              >
                {title.text}
              </Link>
            )}
          </span>
        );
      })}
    </nav>
  );
}

/** The graph's own controls, which a move between its levels keeps. */
const pick = (s: ShellSearch): Partial<ShellSearch> => ({
  overlays: s.overlays,
  open: s.open,
  ports: s.ports,
  spot: s.spot,
  contextScope: s.contextScope,
  snippets: s.snippets,
});

// ---------------------------------------------------------------- spotlight

function useSpotlight(
  ws: string,
  projection: Projection,
  root: string | undefined,
  scope: ContextScope,
) {
  const enabled = root !== undefined;
  const full = useQuery({ ...carriedQuery(ws, root ?? '', 'full'), enabled }).data;
  const essential = useQuery({ ...carriedQuery(ws, root ?? '', 'essential'), enabled }).data;
  return useMemo(
    () =>
      root === undefined || full === undefined || essential === undefined
        ? undefined
        : spotlightOf(projection, root, { full, essential, scope }),
    [projection, root, full, essential, scope],
  );
}

function SpotlightBar({
  root,
  scope,
  onScope,
  onClose,
}: {
  root: string;
  scope: ContextScope;
  onScope: (scope: ContextScope) => void;
  onClose: () => void;
}) {
  return (
    <section
      aria-label="Agent spotlight"
      className="flex flex-col gap-2 border-resting border-l-[3px] pl-3 sm:flex-row sm:flex-wrap sm:items-center sm:gap-x-4"
    >
      <div className="flex min-w-0 items-center gap-2">
        <span className={SWITCH_NAME}>Spotlight</span>
        <span className="min-w-0 truncate">
          <Ref entityKey={root} />
        </span>
        <button
          type="button"
          aria-label="Close spotlight"
          title="Close spotlight"
          onClick={onClose}
          className="touch-hit flex size-6 shrink-0 items-center justify-center text-secondary hover:text-ink"
        >
          <XIcon size={14} aria-hidden />
        </button>
      </div>
      <ScopeSelect value={scope} onChange={onScope} />
    </section>
  );
}

// ---------------------------------------------------------------- key

const SPOT_SWATCH: Record<Exclude<SpotClass, 'out'>, string> = {
  root: 'bg-invert',
  kept: 'bg-yellow',
  related: 'border-[1.5px] border-dashed border-rail bg-ground',
};

const SPOT_LABEL: Record<Exclude<SpotClass, 'out'>, string> = {
  root: 'root',
  kept: 'in scope',
  related: 'full only',
};

/** What the drawing's strokes and fills mean, for what is on screen. */
function Key({
  rels,
  hasForbids,
  spotlight,
  trust,
  crossings,
  findings,
}: {
  rels: readonly AtlasRel[];
  hasForbids: boolean;
  spotlight: boolean;
  trust: readonly TrustMark[];
  crossings: boolean;
  findings: boolean;
}) {
  const items: ReactNode[] = rels.map((rel) => (
    <KeyItem key={rel} label={REL_LABEL[rel]} tone={rel === 'forbids' ? 'forbid' : undefined}>
      <svg aria-hidden width={32} height={12} className="overflow-visible">
        <EdgeLine
          points={[
            { x: 1, y: 6 },
            { x: 31, y: 6 },
          ]}
          rel={rel}
          paint={rel === 'forbids' ? 'forbid' : 'rail'}
        />
      </svg>
    </KeyItem>
  ));
  if (hasForbids && !rels.includes('forbids')) {
    items.push(
      <KeyItem key="forbids-card" label="forbids" tone="forbid">
        <svg aria-hidden width={32} height={12} className="overflow-visible">
          <EdgeLine
            points={[
              { x: 1, y: 6 },
              { x: 31, y: 6 },
            ]}
            rel="forbids"
            paint="forbid"
          />
        </svg>
      </KeyItem>,
    );
  }
  if (spotlight) {
    for (const cls of ['root', 'kept', 'related'] as const) {
      items.push(
        <KeyItem key={cls} label={SPOT_LABEL[cls]}>
          <span aria-hidden className={`inline-block h-3 w-5 ${SPOT_SWATCH[cls]}`} />
        </KeyItem>,
      );
    }
    items.push(
      <KeyItem key="essential" label="essential">
        <span aria-hidden className="inline-block h-3 w-5 border-[1.5px] border-ink p-px">
          <span className="block h-full w-full border border-rail" />
        </span>
      </KeyItem>,
    );
  }
  if (findings) {
    items.push(
      <KeyItem key="findings" label="findings">
        <HazardSwatch />
      </KeyItem>,
    );
  }
  for (const t of trust) {
    items.push(
      <KeyItem key={t} label={t}>
        <TrustGlyph mark={t} />
      </KeyItem>,
    );
  }
  if (crossings) {
    items.push(
      <KeyItem key="crossing" label="crosses privilege">
        <svg aria-hidden width={28} height={12}>
          <line x1={1} y1={6} x2={27} y2={6} className="stroke-ink" strokeWidth={3} />
        </svg>
      </KeyItem>,
    );
  }
  if (items.length === 0) return null;
  return (
    <ul aria-label="Key" className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
      {items}
    </ul>
  );
}

function KeyItem({
  label,
  tone,
  children,
}: {
  label: string;
  tone?: 'forbid';
  children: ReactNode;
}) {
  return (
    <li className="flex items-center gap-1.5">
      {children}
      <span className={`t-label ${tone === 'forbid' ? 'text-forbid' : 'text-secondary'}`}>
        {label}
      </span>
    </li>
  );
}

function TrustGlyph({ mark }: { mark: TrustMark }) {
  return <span className="inline-flex">{TRUST_ICON[mark]}</span>;
}

// ---------------------------------------------------------------- cross-cutting

function CrossCutting({
  graph,
  projection,
  highlight,
  spotlight,
  marks,
  selected,
  onPick,
  onHover,
}: {
  graph: Graph;
  projection: Projection;
  highlight: ReadonlySet<string>;
  spotlight?: Spotlight;
  marks: ReturnType<typeof rollMarks>;
  selected?: string;
  onPick?: (key: string) => void;
  onHover: (key: string | undefined) => void;
}) {
  const highlighting = highlight.size > 0;
  return (
    <div className="flex flex-col gap-4">
      {projection.rail.map((group) => (
        <section key={group.kind} className="flex flex-col gap-1">
          <h2 className="t-caps text-secondary">{kindPlural(group.kind)}</h2>
          <ul className="flex flex-col">
            {group.keys.map((key) => {
              const d = graph.get(key);
              if (d === undefined) return null;
              const title = nodeTitle(graph, key);
              const spot = spotlight === undefined ? undefined : spotClass(spotlight, key);
              const essential = spotlight?.essential.has(key) ?? false;
              const faded =
                (highlighting && !highlight.has(key)) || spot === 'out' ? 'opacity-35' : '';
              const fill =
                spot === 'root'
                  ? 'bg-invert text-on-invert'
                  : spot === 'kept'
                    ? 'bg-yellow text-bar'
                    : spot === 'related'
                      ? 'text-secondary'
                      : '';
              const m = marks.get(key);
              return (
                <li key={key} className={`relative ${faded}`}>
                  {essential && (
                    <span
                      aria-hidden
                      className="pointer-events-none absolute inset-0 border-[1.5px] border-ink"
                    />
                  )}
                  <Link
                    to="."
                    search={(prev: unknown) => atMap(shellSearch.parse(prev), key)}
                    resetScroll={false}
                    onClick={(e) => {
                      if (onPick === undefined) return;
                      e.preventDefault();
                      onPick(key);
                    }}
                    onPointerEnter={(e) => {
                      if (e.pointerType !== 'touch') onHover(key);
                    }}
                    onPointerLeave={(e) => {
                      if (e.pointerType !== 'touch') onHover(undefined);
                    }}
                    onFocus={() => onHover(key)}
                    onBlur={() => onHover(undefined)}
                    aria-current={selected === key ? 'true' : undefined}
                    aria-label={[
                      title.text,
                      d.entity.key.kind,
                      spot === undefined || spot === 'out'
                        ? undefined
                        : spot === 'kept'
                          ? 'in scope'
                          : spot,
                      essential ? 'essential' : undefined,
                      ...markWords(m),
                    ]
                      .filter((w) => w !== undefined)
                      .join(',')}
                    title={title.text}
                    className={`flex h-7 min-w-0 items-center gap-1.5 px-1.5 outline-offset-[-2px] focus-visible:outline-2 focus-visible:outline-accent pointer-coarse:h-10 ${fill} ${selected === key ? 'underline decoration-accent decoration-[1.5px] underline-offset-[3px]' : ''}`}
                  >
                    <KindIcon
                      kind={d.entity.key.kind}
                      className={
                        spot === 'root'
                          ? 'text-on-invert'
                          : spot === 'kept'
                            ? 'text-bar'
                            : undefined
                      }
                    />
                    <span className={`min-w-0 flex-1 truncate ${title.mono ? 't-mono' : 't-body'}`}>
                      {title.text}
                    </span>
                    <Glyphs marks={m} trust={[]} />
                  </Link>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </div>
  );
}
