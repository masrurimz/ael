// `/w/$ws` with no view: the system at a glance. The check and its coverage, root components with
// the code they own, then the boundary matrix. The system map below it carries the rules.
import { Link } from '@tanstack/react-router';
import type { Graph } from '../ael/graph';
import { keyOf, LAYER_ORDER, type Layer, layerOf } from '../ael/keys';
import type { CheckReport, MapComponent, MapReport } from '../ael/schema';
import { atDocument, carried, shellSearch } from '../ael/search';
import { CapsLabel, FileLink, useScope } from '../atoms';
import { BoundaryMatrix } from '../diagrams';
import { TONE } from '../reading/tone';
import { ContextView, CoverageMeter, StatusPlate } from '../review';
import { StubRow } from './StubRow';

const FACET_LABEL: Record<Layer, string> = {
  intent: 'Intent',
  architecture: 'Architecture',
  behavior: 'Behavior',
  reasoning: 'Reasoning',
};

export function Overview({
  graph,
  map,
  check,
}: {
  graph: Graph;
  map: MapReport;
  /** Absent while loading. */
  check?: CheckReport;
}) {
  const roots = map.components.filter((c) => c.parent == null);
  const stubs = (components: readonly MapComponent[]) =>
    components.flatMap((c) => {
      const key = `component.${c.id}`;
      const detail = graph.get(key);
      if (detail === undefined) return [];
      const owns = c.owns ?? [];
      return [
        <StubRow key={key} detail={detail}>
          {owns.length > 0 && (
            <span className="flex min-w-0 flex-wrap gap-x-3 pl-6 sm:pl-0">
              {owns.map((glob) => (
                <FileLink key={glob} path={glob} />
              ))}
            </span>
          )}
        </StubRow>,
      ];
    });
  return (
    <div className="flex flex-col gap-6">
      <ContextView context={map.context} showSystemTitle={false} />
      {check !== undefined && (
        <div className="flex flex-col gap-3">
          <StatusPlate check={check} />
          {check.status === 'evaluated' && (
            <CoverageMeter coverage={check.coverage} label={check.coverage_label} />
          )}
        </div>
      )}
      <FacetLegend graph={graph} />
      {roots.length > 0 && (
        <section>
          <h2 className="mb-1.5">
            <CapsLabel>Root components</CapsLabel>
          </h2>
          {stubs(roots)}
        </section>
      )}
      <BoundaryMatrix graph={graph} action={<GraphLink />} />
    </div>
  );
}

/** The four facets with their counts and colour swatches: teaches the palette at a glance. */
function FacetLegend({ graph }: { graph: Graph }) {
  const { ws } = useScope();
  const counts = new Map<Layer, { count: number; first?: string }>();
  for (const layer of LAYER_ORDER) counts.set(layer, { count: 0 });
  for (const d of graph.all) {
    const layer = layerOf(d.entity.key.kind);
    const entry = counts.get(layer);
    if (entry === undefined) continue;
    entry.count++;
    if (entry.first === undefined) entry.first = keyOf(d.entity.key);
  }
  const active = LAYER_ORDER.map((layer) => ({
    layer,
    ...(counts.get(layer) ?? { count: 0 }),
  })).filter((item) => item.count > 0);
  if (active.length === 0) return null;
  return (
    <nav aria-label="Spec facets" className="flex flex-wrap items-center gap-x-5 gap-y-2">
      {active.map(({ layer, count, first }) =>
        first !== undefined ? (
          <Link
            key={layer}
            to="/w/$ws"
            params={{ ws }}
            search={(prev) => atDocument(shellSearch.parse(prev), first)}
            className="inline-flex items-center gap-1.5 text-ink hover:underline hover:underline-offset-2"
          >
            <span aria-hidden className={`size-[7px] shrink-0 ${TONE[layer].bg}`} />
            <span className="t-label text-ink">{FACET_LABEL[layer]}</span>
            <span className="t-note tabular-nums text-secondary">{count}</span>
          </Link>
        ) : null,
      )}
    </nav>
  );
}

/** To the atlas, where the same boundaries are drawn as edges. */
function GraphLink() {
  const { ws } = useScope();
  return (
    <Link
      to="/w/$ws"
      params={{ ws }}
      search={(prev) => ({ ...carried(shellSearch.parse(prev)), view: 'graph' as const })}
      className="t-label underline decoration-accent decoration-[1.5px] underline-offset-[3px]"
    >
      Graph
    </Link>
  );
}
