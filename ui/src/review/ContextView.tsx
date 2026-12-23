// Workspace Context (`ael.System` and `ael.Term`): shown ahead of the four specification facets.
import type { MapContext } from '../ael/schema';
import { CapsLabel, Stamp } from '../atoms';

/** True when `context` carries a `System` framing or at least one canonical `Term`. */
export function hasMapContext(context: MapContext | null | undefined): context is MapContext {
  if (context == null) return false;
  return context.system != null || (context.terms?.length ?? 0) > 0;
}

function paragraphs(text: string): string[] {
  return text
    .split(/\n\s*\n/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

export function ContextView({
  context,
  showSystemTitle = true,
}: {
  context: MapContext | null | undefined;
  /** Hide the system title when an enclosing `SubjectHeader` already displays it. */
  showSystemTitle?: boolean;
}) {
  if (!hasMapContext(context)) return null;
  const system = context.system ?? undefined;
  const terms = context.terms ?? [];

  return (
    <section
      aria-label="Context"
      data-testid="context-view"
      className="flex min-w-0 flex-col gap-4"
    >
      <h2 className="leading-none">
        <CapsLabel>Context</CapsLabel>
      </h2>

      {system !== undefined && (
        <div className="flex min-w-0 flex-col gap-2">
          {showSystemTitle && <h3 className="t-subtitle break-words">{system.title}</h3>}
          <p className="t-body text-pretty break-words">{system.statement}</p>
          {system.description != null &&
            paragraphs(system.description).map((para) => (
              <p
                key={para}
                className="t-body whitespace-pre-line text-pretty break-words text-secondary"
              >
                {para}
              </p>
            ))}
          {system.rationale != null && (
            <div className="flex min-w-0 flex-col gap-1 pt-1">
              <span className="t-label">Rationale</span>
              <p className="t-body whitespace-pre-line text-pretty break-words text-secondary">
                {system.rationale}
              </p>
            </div>
          )}
        </div>
      )}

      {terms.length > 0 && (
        <div className="flex min-w-0 flex-col gap-2.5">
          <h3 className="t-label">Terms</h3>
          <dl className="flex min-w-0 flex-col gap-3">
            {terms.map((term) => (
              <div
                key={term.title}
                className="flex min-w-0 flex-col gap-1 border-resting border-l-2 pl-3"
              >
                <dt className="t-strong break-words">{term.title}</dt>
                <dd className="flex min-w-0 flex-col gap-1.5">
                  <p className="t-body text-pretty break-words">{term.statement}</p>
                  {term.description != null && (
                    <p className="t-body whitespace-pre-line text-pretty break-words text-secondary">
                      {term.description}
                    </p>
                  )}
                  {term.rationale != null && (
                    <div className="flex min-w-0 flex-col gap-0.5">
                      <span className="t-note text-secondary">Rationale</span>
                      <p className="t-body whitespace-pre-line text-pretty break-words text-secondary">
                        {term.rationale}
                      </p>
                    </div>
                  )}
                  {term.avoid !== undefined && term.avoid.length > 0 && (
                    <div className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1.5">
                      <span className="t-note text-secondary">Avoid</span>
                      {term.avoid.map((entry) => (
                        <Stamp key={entry} tone="inherited">
                          {entry}
                        </Stamp>
                      ))}
                    </div>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </section>
  );
}
