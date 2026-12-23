// `/w/$ws`: the system. It opens on `?view=graph`, the atlas (Graph). `?view=overview` is the
// verdict, root components with what they own, the boundary matrix and the system map's rules;
// `?view=read` the whole spec as one document (Monograph); `?view=spec` the `.ael` source.
import { useQuery, useSuspenseQuery } from '@tanstack/react-query';
import { Suspense, useState } from 'react';
import { mapQuery, scanQuery, useCheckReport, useGraph } from '../../ael/api';
import type { ShellSearch } from '../../ael/search';
import { Overview } from '../../chrome/Overview';
import { SpecPane } from '../../chrome/SpecPane';
import { MapView } from '../../review/MapView';
import { RepoScanView } from '../../review/RepoScanView';
import { findPerspective, useWorkbenchPerspectives } from '../../Workbench';
import { Document, DocumentRow, SubjectHeader } from '../document';
import { DelayedReading, ErrorMessage } from '../states';
import { GraphView } from './Graph';
import { Monograph } from './Monograph';

export function SystemSubject({ ws, search }: { ws: string; search: ShellSearch }) {
  const extraPerspectives = useWorkbenchPerspectives();
  const custom = findPerspective(extraPerspectives, search.view);
  if (custom !== undefined) return <>{custom.render({ ws, search })}</>;
  if (search.view === 'read') return <Monograph ws={ws} search={search} />;
  if (search.view === 'graph') return <GraphView ws={ws} search={search} />;
  if (search.view === 'spec') return <SpecView ws={ws} search={search} />;
  return (
    <Document label="System">
      <DocumentRow
        main={
          <Suspense fallback={<DelayedReading />}>
            <SystemBody ws={ws} />
          </Suspense>
        }
      />
    </Document>
  );
}

function SpecView({ ws, search }: { ws: string; search: ShellSearch }) {
  const graph = useGraph(ws);
  return (
    <main
      aria-label=".ael source"
      data-testid="spec-view"
      className="flex h-full min-h-[420px] flex-col overflow-hidden"
    >
      <SpecPane
        ws={ws}
        graph={graph}
        current={search.at}
        mapView={false}
        documentView={false}
        fullPage
        onClose={() => {}}
      />
    </main>
  );
}

function SystemBody({ ws }: { ws: string }) {
  const graph = useGraph(ws);
  const map = useSuspenseQuery(mapQuery(ws)).data;
  const check = useCheckReport(ws);
  return (
    <div className="flex min-w-0 flex-col gap-8">
      <SubjectHeader title={map.context?.system?.title ?? 'System'} />
      <div className="flex min-w-0 flex-col gap-6">
        <Overview graph={graph} map={map} check={check} />
        <MapView map={map} />
        <RepoScanPanel ws={ws} />
      </div>
    </div>
  );
}

function RepoScanPanel({ ws }: { ws: string }) {
  const [open, setOpen] = useState(false);
  const scan = useQuery({ ...scanQuery(ws), enabled: open });
  return (
    <details
      className="min-w-0 border-t border-rail pt-4"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary className="t-subtitle cursor-pointer">Repository scan</summary>
      {open && (
        <div className="pt-4">
          {scan.isPending && <DelayedReading />}
          {scan.data && <RepoScanView scan={scan.data} />}
          {scan.isError && <ErrorMessage error={scan.error} />}
        </div>
      )}
    </details>
  );
}
