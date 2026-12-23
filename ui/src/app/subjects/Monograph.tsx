// `/w/$ws?view=read`: the Document. The whole spec as one continuous editorial document, in the
// navigator's order, at a density (`passage` presets: headline, prose, full), optionally scoped
// to one component and what it owns. Its prose sets in Inter Variable at a reading measure; a
// reference opens its entity in place, below (`reading/Inline`). Beside it, on a wide page, the
// Tufte margin: quiet at rest, it shows the grounding of whatever entity, reference or anchor is
// under the pointer or the focus, level with it; a title click, cmd/ctrl-click or the pin keeps
// one there until unpinned (the same click again, the pin, or Esc). Narrower, a title opens that
// grounding in a sheet. `at` is the reader's place: the document scrolls to it unless the reader
// just put it there.
import { Toggle } from '@base-ui/react/toggle';
import { ToggleGroup } from '@base-ui/react/toggle-group';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import {
  type FocusEvent,
  type MouseEvent,
  type PointerEvent,
  type RefObject,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { mapQuery, useCheckReport, useGraph } from '../../ael/api';
import { keyOf } from '../../ael/keys';
import { atDocument, type ShellSearch, shellSearch } from '../../ael/search';
import { titleOf } from '../../ael/title';
import { RefHandlerProvider } from '../../atoms';
import { Choice } from '../../chrome/Choice';
import { SEGMENT, SEGMENTS, SWITCH_NAME } from '../../chrome/controls';
import { Sheet } from '../../chrome/Sheet';
import { DENSITIES, type Density } from '../../document/fields';
import { GroundingCard } from '../../document/Grounding';
import { type ItemStyle, itemId } from '../../reading/DocItem';
import { orderDocument } from '../../reading/order';
import { ReadingDocument } from '../../reading/ReadingDocument';
import { ContextView } from '../../review';
import { Document, SubjectHeader, useSetSearch, useShellLayout } from '../document';
import { oneColumn } from '../frame';

const DENSITY_LABEL: Record<Density, string> = {
  headline: 'Headline',
  prose: 'Prose',
  full: 'Full',
};

/** The reading measure of 15px Inter Variable: a generous 640, never under 504 beside the margin. */
const TEXT = { min: 504, max: 640 };
const MARGIN_W = { min: 280, max: 360 };
/** Between the text and the margin: the gutter the connector runs down. */
const GAP = 32;
/** The least air left of the text (its hanging icons and hover band) and right of the margin. */
const AIR = { left: 36, right: 12 };
/** The margin shows once the page holds it beside the text: from a 1200 window, Explorer at rest. */
const MARGIN_AT = AIR.left + TEXT.min + GAP + MARGIN_W.min + AIR.right;

/**
 * The spread for a page `width`: text and margin widths, and the air left of the text that sets
 * the whole spread (text, gutter, margin) centred. As the page narrows the air goes first, then
 * the margin, then the measure.
 */
export function spreadOf(
  width: number,
  margin: boolean,
): { text: number; margin: number; left: number } {
  if (width <= 0) return { text: TEXT.max, margin: MARGIN_W.max, left: AIR.left };
  const room = width - AIR.left - AIR.right;
  const centre = (spread: number) => Math.max(AIR.left, Math.floor((width - spread) / 2));
  if (!margin) {
    const text = Math.max(0, Math.min(TEXT.max, room - 12));
    return { text, margin: 0, left: centre(text) };
  }
  const side = Math.round(Math.min(MARGIN_W.max, Math.max(MARGIN_W.min, room - GAP - TEXT.max)));
  const text = Math.round(Math.min(TEXT.max, Math.max(TEXT.min, room - GAP - side)));
  return { text, margin: side, left: centre(text + GAP + side) };
}
/** A hover waits this long before the margin follows it, so a sweep does not flicker it. */
const HOVER_DELAY = 90;
const LEAVE_DELAY = 260;

/** What the margin shows, and the element in the text it was found at (null: find it by key). */
interface Shown {
  key: string;
  el: HTMLElement | null;
}

/** Clear of the column's scroll fades: a connector to a passage under one would point at mist. */
const FADE = 48;

/**
 * The connector's path, in `host` coordinates: from the end of the shown entity's title (or the
 * reference) into the gutter, down or up it, and into the margin level with the card's title.
 * Empty when either end is out of sight.
 */
function connectorPath(
  host: HTMLElement,
  column: HTMLElement,
  pane: HTMLElement,
  shown: Shown,
  view: DOMRect,
): string {
  let el = shown.el;
  if (el === null || !el.isConnected) {
    el = host.querySelector<HTMLElement>(`article[data-entity-key="${CSS.escape(shown.key)}"]`);
  }
  const card = pane.querySelector('[data-grounding] h2');
  if (el === null || card === null) return '';
  // A passage connects from its title's first line; a reference from itself.
  const title = el.tagName === 'ARTICLE' ? (el.querySelector('button span') ?? el) : el;
  const from = title.getClientRects()[0];
  const to = card.getClientRects()[0];
  if (from === undefined || to === undefined) return '';
  const origin = host.getBoundingClientRect();
  const y1 = from.top + from.height / 2;
  const y2 = Math.max(to.top + Math.min(to.height, 26) / 2, pane.getBoundingClientRect().top);
  if (y1 < view.top + FADE || y1 > view.bottom - FADE) return '';
  const edge = column.getBoundingClientRect().right;
  const gutter = edge + GAP / 2;
  const x1 = Math.min(from.right + 8, edge - 4);
  const x2 = pane.getBoundingClientRect().left + 12;
  // Half-pixel coordinates: a 1px line on whole pixels, crisp.
  const px = (v: number, o: number) => Math.round(v - o) + 0.5;
  const [ax, bx, cx] = [px(x1, origin.left), px(gutter, origin.left), px(x2, origin.left)];
  const [ay, by] = [px(y1, origin.top), px(y2, origin.top)];
  return `M${ax} ${ay}H${bx}V${by}H${cx}`;
}

/** What the margin can show for an element under the pointer or the focus. */
function entityAt(target: EventTarget | null): { key: string; el: HTMLElement } | undefined {
  if (!(target instanceof Element)) return undefined;
  const hit = target.closest<HTMLElement>('[data-ref], [data-inline-entity], [data-entity-key]');
  if (hit === null) return undefined;
  const key = hit.dataset.ref ?? hit.dataset.inlineEntity ?? hit.dataset.entityKey;
  return key === undefined ? undefined : { key, el: hit };
}

export function Monograph({ ws, search }: { ws: string; search: ShellSearch }) {
  const graph = useGraph(ws);
  const map = useQuery(mapQuery(ws)).data;
  const navigate = useNavigate();
  const order = search.order ?? 'layer';
  const density = search.density ?? 'prose';
  const single = oneColumn(useShellLayout());
  const item: ItemStyle = single ? 'bullet' : 'hang';
  const check = useCheckReport(ws);
  // Ordered once per graph and setting: a new array here re-renders every passage.
  const scope = search.scope;
  const components = useMemo(
    () => orderDocument(graph, 'component').filter((s) => s.lead !== undefined),
    [graph],
  );
  const scoped = components.find((s) => s.lead !== undefined && keyOf(s.lead.entity.key) === scope);
  const sections = useMemo(
    () => (scoped === undefined ? orderDocument(graph, order) : [scoped]),
    [graph, order, scoped],
  );
  const set = useSetSearch();

  const root = useRef<HTMLDivElement>(null);
  const width = useWidth(root);
  const dockedSpec = !single && search.spec !== false;
  const margin = !single && !dockedSpec && width >= MARGIN_AT;
  const spread = spreadOf(width, margin);
  const column = useRef<HTMLDivElement>(null);
  const pane = useRef<HTMLDivElement>(null);
  const wire = useRef<SVGPathElement>(null);

  // The reader's place: scrolled to when it arrives from elsewhere (the map, the Explorer, a
  // jump), left alone when the reader set it here.
  const placedHere = useRef<string>(undefined);
  const arrived = useRef(false);
  useEffect(() => {
    const at = search.at;
    if (at === undefined) return;
    if (placedHere.current === at) {
      placedHere.current = undefined;
      return;
    }
    // Arriving with a place, the document opens there at once; after the router has restored
    // the column's scroll, which would otherwise put it back at the top.
    const first = !arrived.current;
    arrived.current = true;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() =>
        document
          .getElementById(itemId(at))
          ?.scrollIntoView({ behavior: first || reduce ? 'instant' : 'smooth', block: 'start' }),
      );
    });
    return () => cancelAnimationFrame(frame);
  }, [search.at]);
  const place = (key: string) => {
    placedHere.current = key;
    void navigate({
      to: '.',
      search: (prev) => ({
        ...atDocument(shellSearch.parse(prev), key),
        ...(!single ? { spec: undefined } : {}),
      }),
      replace: true,
      resetScroll: false,
    });
  };

  // The margin: the pinned entity, else the one under the pointer or the focus. Each keeps the
  // element it was found at, where the connector leaves the text.
  const [hover, setHover] = useState<Shown>();
  const [pin, setPin] = useState<Shown>();
  const [sheet, setSheet] = useState<string>();
  const timer = useRef<number>(undefined);
  const follow = (target: EventTarget | null, delay: number) => {
    window.clearTimeout(timer.current);
    const hit = entityAt(target);
    if (hit === undefined) return;
    const next = () => setHover((h) => (h?.key === hit.key && h.el === hit.el ? h : hit));
    if (delay === 0) next();
    else timer.current = window.setTimeout(next, delay);
  };
  const leave = () => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setHover(undefined), LEAVE_DELAY);
  };
  const pinAt = (key: string, el: HTMLElement | null) => {
    if (single) {
      setSheet(key);
      return;
    }
    if (!margin) return;
    // A second click on what is pinned lets it go.
    setPin((p) => (p?.key === key ? undefined : { key, el }));
  };
  useEffect(() => {
    if (pin === undefined) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setPin(undefined);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [pin]);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const onPointerOver = (e: PointerEvent) => {
    if (!margin || e.pointerType === 'touch') return;
    if (e.target instanceof Element && e.target.closest('[data-margin]') !== null) {
      window.clearTimeout(timer.current);
      return;
    }
    follow(e.target, HOVER_DELAY);
  };
  const onFocus = (e: FocusEvent) => {
    if (!margin) return;
    if (e.target instanceof Element && e.target.closest('[data-margin]') !== null) return;
    follow(e.target, 0);
  };
  // Cmd/ctrl-click on a reference pins it in the margin instead of opening a tab.
  const onClickCapture = (e: MouseEvent) => {
    if (!(e.metaKey || e.ctrlKey) || !(e.target instanceof Element)) return;
    if (e.target.closest('[data-margin]') !== null) return;
    const hit = entityAt(e.target);
    if (hit === undefined) return;
    e.preventDefault();
    e.stopPropagation();
    pinAt(hit.key, hit.el);
  };

  const shown = pin ?? hover;
  const shownDetail = shown === undefined ? undefined : graph.get(shown.key);
  const sheetDetail = sheet === undefined ? undefined : graph.get(sheet);

  // The connector follows the scroll, the margin's own scroll and any reflow, a frame at a
  // time, straight onto the path: no render per frame.
  useLayoutEffect(() => {
    const [host, path, col, side] = [root.current, wire.current, column.current, pane.current];
    if (host === null || path === null || col === null || side === null) return;
    if (!margin || shown === undefined) {
      path.setAttribute('d', '');
      return;
    }
    const scroller = host.closest<HTMLElement>('#page');
    let frame = 0;
    const draw = () => {
      frame = 0;
      const view = (scroller ?? document.documentElement).getBoundingClientRect();
      path.setAttribute('d', connectorPath(host, col, side, shown, view));
    };
    const schedule = () => {
      if (frame === 0) frame = requestAnimationFrame(draw);
    };
    draw();
    // The card lays out after this commit (its code loads): once more when it settles.
    schedule();
    scroller?.addEventListener('scroll', schedule, { passive: true });
    side.addEventListener('scroll', schedule, { passive: true });
    const resize = new ResizeObserver(schedule);
    resize.observe(host);
    resize.observe(side);
    return () => {
      cancelAnimationFrame(frame);
      scroller?.removeEventListener('scroll', schedule);
      side.removeEventListener('scroll', schedule);
      resize.disconnect();
    };
  }, [shown, margin]);
  // A reference in the margin or the sheet moves the reader's place to it.
  const moveTo = {
    open: (key: string) => {
      setSheet(undefined);
      setPin(undefined);
      void navigate({
        to: '.',
        search: (prev) => atDocument(shellSearch.parse(prev), key),
        resetScroll: false,
      });
      return true;
    },
    peek: false,
  };

  return (
    <Document label="Document">
      {/* biome-ignore lint/a11y/noStaticElementInteractions: delegated hover and focus tracking; every control inside is its own button or link */}
      <div
        ref={root}
        className="relative flex min-w-0"
        style={single ? undefined : { paddingLeft: spread.left }}
        onPointerOver={onPointerOver}
        onPointerLeave={leave}
        onFocus={onFocus}
        onClickCapture={onClickCapture}
      >
        <div
          className={single ? 'min-w-0 flex-1 px-5' : 'min-w-0 max-w-full shrink-0'}
          style={
            single
              ? undefined
              : { width: spread.text + (margin ? GAP : 0), paddingRight: margin ? GAP : 0 }
          }
        >
          <div
            ref={column}
            className="reading mx-auto flex flex-col gap-8"
            style={{ maxWidth: single ? TEXT.max : spread.text }}
          >
            <SubjectHeader
              quiet
              title={
                scoped?.lead === undefined
                  ? 'Document'
                  : `${titleOf(scoped.lead.entity).text} document`
              }
            >
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
                <span className="flex items-center">
                  <span className={SWITCH_NAME}>Density</span>
                  <ToggleGroup
                    aria-label="Density"
                    value={[density]}
                    onValueChange={(value) => {
                      const next = DENSITIES.find((d) => d === value[0]);
                      if (next !== undefined) set({ density: next === 'prose' ? undefined : next });
                    }}
                    className={SEGMENTS}
                  >
                    {DENSITIES.map((d) => (
                      <Toggle key={d} value={d} className={SEGMENT}>
                        {DENSITY_LABEL[d]}
                      </Toggle>
                    ))}
                  </ToggleGroup>
                </span>
                <Choice
                  label="Scope"
                  value={search.scope ?? ''}
                  width="w-[240px]"
                  items={[
                    { value: '', label: 'Every component' },
                    ...components.flatMap((s) =>
                      s.lead === undefined
                        ? []
                        : [{ value: keyOf(s.lead.entity.key), label: titleOf(s.lead.entity).text }],
                    ),
                  ]}
                  onChange={(v) => set({ scope: v === '' ? undefined : v })}
                />
                {search.scope !== undefined && (
                  <Link
                    to="."
                    search={(prev) => ({ ...shellSearch.parse(prev), scope: undefined })}
                    className="t-label text-secondary hover:text-ink"
                  >
                    Clear scope
                  </Link>
                )}
              </div>
            </SubjectHeader>
            {scoped === undefined && <ContextView context={map?.context} />}
            <ReadingDocument
              graph={graph}
              sections={sections}
              density={density}
              item={item}
              check={check}
              selected={search.at}
              incoming={!margin}
              onOpen={(key) => {
                place(key);
                pinAt(key, document.getElementById(itemId(key)));
              }}
            />
          </div>
        </div>
        {margin && (
          <aside
            aria-label="Margin"
            data-margin
            className="relative shrink-0 border-resting border-l"
            style={{ width: spread.margin }}
          >
            {/* Top-anchored: the grounding reads from the top of the view, clear of the
                column's fade, and the connector carries the eye from the passage to it. */}
            <div
              ref={pane}
              className="sticky top-12 max-h-[calc(100dvh-172px)] overflow-y-auto px-5 pb-6"
            >
              {shownDetail !== undefined && shown !== undefined && (
                <RefHandlerProvider value={moveTo}>
                  <GroundingCard
                    key={shown.key}
                    detail={shownDetail}
                    pinned={pin !== undefined}
                    onPin={(on) => (on ? setPin(shown) : setPin(undefined))}
                  />
                </RefHandlerProvider>
              )}
            </div>
          </aside>
        )}
        {margin && (
          <svg
            aria-hidden
            className="pointer-events-none absolute inset-0 size-full overflow-visible"
          >
            <path
              ref={wire}
              data-connector
              fill="none"
              stroke="var(--ael-tertiary)"
              strokeOpacity={0.55}
              strokeWidth={1}
              shapeRendering="crispEdges"
              vectorEffect="non-scaling-stroke"
            />
          </svg>
        )}
      </div>
      <Sheet
        kind="bottom"
        open={sheetDetail !== undefined}
        onClose={() => setSheet(undefined)}
        label={
          sheetDetail === undefined ? 'Grounding' : `${titleOf(sheetDetail.entity).text} grounding`
        }
      >
        {sheetDetail !== undefined && (
          <div className="flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain px-5 py-4">
            <RefHandlerProvider value={moveTo}>
              <GroundingCard
                detail={sheetDetail}
                pinned
                onPin={() => setSheet(undefined)}
                onClose={() => setSheet(undefined)}
              />
            </RefHandlerProvider>
          </div>
        )}
      </Sheet>
    </Document>
  );
}

/** An element's content width, kept current. */
function useWidth(ref: RefObject<HTMLElement | null>): number {
  const [w, setW] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current;
    if (el === null) return;
    const read = () => setW(el.clientWidth);
    read();
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  }, [ref]);
  return w;
}
