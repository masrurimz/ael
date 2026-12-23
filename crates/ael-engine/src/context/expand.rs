//! Semantic neighborhood expansion and memoized transitive operation footprints on
//! [`ContextBuilder`].

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use ael_ast::{SymbolSpan, normalize_repo_path};
use ael_model::views::context::ContextNeighborhood;
use ael_model::{Effect, Entity, EntityKey, EntityKind, Graph, VerifierRef};

use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::context::{ContextBuilder, ContextEnvelope};
use crate::target::TargetSpec;

impl ContextBuilder<'_> {
    fn query_path_exists(&self, path: &str) -> bool {
        let normalized = normalize_repo_path(path);
        self.bound.repo_files().contains(normalized.as_ref())
            || self.bound.index().contains_file(normalized.as_ref())
            || self.bound.index().role(normalized.as_ref()).is_some()
            || self
                .bound
                .repo_root()
                .is_some_and(|root| root.join(normalized.as_ref()).exists())
    }

    fn resolve_query_roots(&self, query: &str) -> Vec<EntityKey> {
        let graph = self.bound.graph();
        if let Some(entity) = graph.resolve_exact(query) {
            return vec![entity.key.clone()];
        }
        let searched: Vec<EntityKey> = graph
            .search(query)
            .into_iter()
            .map(|hit| hit.key.clone())
            .collect();
        if !searched.is_empty() {
            return searched;
        }
        if EntityKey::from_str(query.trim()).is_ok() {
            return Vec::new();
        }
        let index = self.bound.index();
        let spec =
            TargetSpec::parse_with_index(query, |path| self.query_path_exists(path), Some(index));
        match &spec {
            TargetSpec::Symbol(_) => match spec.resolve(index) {
                Ok(target) => target
                    .symbol
                    .map(|span| entities_for_symbol_span(self.bound, span))
                    .unwrap_or_default(),
                Err(error) if error.code == ael_model::views::ItemErrorCode::AmbiguousTarget => {
                    let mut keys = BTreeSet::new();
                    for span in index.exact_name_candidates(query) {
                        if span.as_decl().is_some() {
                            keys.extend(entities_for_symbol_span(self.bound, span));
                        }
                    }
                    keys.into_iter().collect()
                }
                Err(_) => Vec::new(),
            },
            TargetSpec::File(path) | TargetSpec::FileSymbol { file: path, .. } => {
                if !self.query_path_exists(path) {
                    return Vec::new();
                }
                match spec.resolve(index) {
                    Ok(target) => {
                        if let Some(span) = target.symbol {
                            entities_for_symbol_span(self.bound, span)
                        } else {
                            let normalized = normalize_repo_path(&target.file);
                            entities_for_file(self.bound, normalized.as_ref())
                        }
                    }
                    Err(_) => Vec::new(),
                }
            }
        }
    }

    pub(crate) fn expand_neighborhood(
        &self,
        queries: &[String],
    ) -> (BTreeSet<EntityKey>, ContextEnvelope) {
        let graph = self.bound.graph();
        let root_keys: BTreeSet<_> = queries
            .iter()
            .flat_map(|query| self.resolve_query_roots(query))
            .collect();
        let mut neighborhood = ContextNeighborhood::new(graph, root_keys.clone());
        let inner = neighborhood.project(
            graph,
            &graph.forbidden_component_origins(),
            self.options.scope,
            Entity::clone,
        );
        let full_neighbor_count = neighborhood
            .keys(ael_model::views::ContextScope::Full)
            .filter(|key| !root_keys.contains(key) && graph.entities.contains_key(*key))
            .count();
        let root_edges = root_keys
            .iter()
            .flat_map(|key| graph.outgoing(key).iter().chain(graph.incoming(key)))
            .cloned()
            .collect();
        let direct_invariants = neighborhood.direct_invariants;
        let entity_distance = neighborhood.entity_distance;

        // Retain compact forbidden-effect obligations for any `Flow` whose governed execution path
        // reaches a locus operation (matching `arch/forbidden-effect`), even when the flow entity
        // itself lies outside the selected scope.
        let locus_ops: BTreeSet<EntityKey> = entity_distance
            .keys()
            .filter(|k| {
                k.kind == EntityKind::Operation
                    && (root_keys.contains(*k)
                        || graph
                            .owning_component(k)
                            .is_some_and(|owner| root_keys.contains(&owner)))
            })
            .cloned()
            .collect();
        let enforced_flow_forbids: BTreeMap<EntityKey, Vec<Effect>> =
            enforced_flow_forbids(graph, &locus_ops);

        let envelope = ContextEnvelope {
            inner,
            root_edges,
            full_neighbor_count,
            direct_invariants,
            entity_distance,
            enforced_flow_forbids,
        };

        (root_keys, envelope)
    }
}

/// Collect entities whose code anchors or verifier bindings resolve to `span`.
fn entities_for_symbol_span(bound: &BoundWorkspace<'_>, span: &SymbolSpan) -> Vec<EntityKey> {
    let graph = bound.graph();
    let mut keys = BTreeSet::new();
    if let Some(bindings) = bound.concrete_bindings(span) {
        keys.extend(bindings.owners().cloned());
    }
    for (entity_key, binding) in &graph.impl_bindings {
        let symbol_hit = binding.symbol_refs().any(|symbol| {
            matches!(
                bound.resolve_symbol_for(entity_key, symbol).0,
                AnchorResolution::Unique(found)
                    if found.file == span.file && found.bytes == span.bytes
            )
        });
        let verifier_hit = binding.verifiers.iter().any(|verifier| {
            matches!(verifier, VerifierRef::Symbol(symbol)
                if bound.verifier_symbol_hits_span(symbol, span))
        });
        if symbol_hit || verifier_hit {
            keys.insert(entity_key.clone());
        }
    }
    if keys.is_empty() {
        keys.extend(
            bound
                .primary_file_components(span.file.as_str())
                .into_iter()
                .cloned(),
        );
        keys.extend(
            entities_bound_to_file(bound, span.file.as_str())
                .into_iter()
                .filter(|key| key.kind == EntityKind::Operation),
        );
    }
    keys.into_iter().collect()
}

/// Collect entities directly bound to `file`, plus its owning component(s).
fn entities_for_file(bound: &BoundWorkspace<'_>, file: &str) -> Vec<EntityKey> {
    let normalized = normalize_repo_path(file);
    let mut keys = entities_bound_to_file(bound, normalized.as_ref());
    keys.extend(
        bound
            .file_components(normalized.as_ref())
            .into_iter()
            .cloned(),
    );
    keys.extend(
        bound
            .entities_for_verifier_path(normalized.as_ref(), bound.index())
            .into_iter()
            .map(|entity| entity.key.clone()),
    );
    keys.into_iter().collect()
}

fn entities_bound_to_file(bound: &BoundWorkspace<'_>, file: &str) -> BTreeSet<EntityKey> {
    let graph = bound.graph();
    let normalized = normalize_repo_path(file);
    let file = normalized.as_ref();
    graph
        .impl_bindings
        .iter()
        .filter(|(entity_key, binding)| {
            binding.symbol_refs().any(|symbol| {
                symbol
                    .file
                    .as_deref()
                    .is_some_and(|path| normalize_repo_path(path).as_ref() == file)
                    || matches!(
                        bound.resolve_symbol_for(entity_key, symbol).0,
                        AnchorResolution::Unique(span) if span.file.as_str() == file
                    )
            }) || binding
                .file_refs()
                .any(|file_ref| normalize_repo_path(&file_ref.path).as_ref() == file)
                || binding.verifiers.iter().any(|verifier| match verifier {
                    VerifierRef::File(file_ref) => {
                        normalize_repo_path(&file_ref.path).as_ref() == file
                    }
                    VerifierRef::Symbol(symbol) => bound.verifier_symbol_hits_file(symbol, file),
                    VerifierRef::Label(label) => {
                        bound.verifier_label_hits_file(entity_key, label, file)
                    }
                })
        })
        .map(|(entity_key, _)| entity_key.clone())
        .collect()
}

/// Flows whose governed execution path reaches any operation in `locus_ops` and that forbid effects.
fn enforced_flow_forbids(
    graph: &Graph,
    locus_ops: &BTreeSet<EntityKey>,
) -> BTreeMap<EntityKey, Vec<Effect>> {
    let mut out = BTreeMap::new();
    if locus_ops.is_empty() {
        return out;
    }
    let mut closure_cache: BTreeMap<EntityKey, ael_model::OpTransitiveClosure> = BTreeMap::new();
    for (flow_key, flow_entity) in &graph.entities {
        let Some(flow) = flow_entity.as_flow() else {
            continue;
        };
        if flow.effects.forbids.is_empty() {
            continue;
        }
        let traversal = ael_model::FlowTraversal::from_flow(graph, flow_key);
        let touches_locus = traversal
            .targets
            .iter()
            .filter(|target| target.kind == EntityKind::Operation)
            .any(|op_key| {
                if locus_ops.contains(op_key) {
                    return true;
                }
                let closure = closure_cache
                    .entry(op_key.clone())
                    .or_insert_with(|| graph.transitive_closure_for_op(op_key));
                closure
                    .called_ops
                    .iter()
                    .any(|called| locus_ops.contains(called))
            });
        if touches_locus {
            out.insert(
                flow_key.clone(),
                flow.effects.forbids.iter().copied().collect(),
            );
        }
    }
    out
}
