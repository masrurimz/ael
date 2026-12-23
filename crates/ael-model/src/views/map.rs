//! Pure-Rust system map projection shared between `ael-engine` and `ael-wasm`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::reference_ids;
use crate::context::WorkspaceContext;
use crate::entity::{
    CodeRef, ComponentSpec, ConfigGate, Effect, EffectSpec, Entity, EntityBody, EntityKey,
    EntityKind, EntityLayer,
};
use crate::graph::{Graph, ParsedBound};
use crate::workspace::Workspace;

/// Whether all available spec directories compiled successfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CorpusStatus {
    Complete,
    Partial,
}

/// Whether `.ael/ael.pins` could be read. The map does not compare it with the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MapPinStatus {
    Present,
    Missing,
    Unreadable,
}

impl MapPinStatus {
    /// Human-readable status label rendered in the system map header.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
        }
    }
}

/// A component with local details: its place in the tree, its boundaries, and its statement.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapComponent {
    /// Component ID, without `component.`.
    pub id: String,
    /// Parent component ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Globs of the files the component owns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owns: Vec<String>,
    /// IDs of the components it declares forbidden.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbids: Vec<String>,
    /// The statement on one line.
    pub statement: String,
}

/// A constraint or a system-wide invariant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapRule {
    pub entity: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    /// The statement on one line.
    pub statement: String,
    /// Component IDs, and qualified keys of other kinds. Empty when the rule covers the system.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<String>,
    /// A description can qualify the statement with runtime exceptions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ConfigGate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bounds: Vec<ParsedBound>,
}

/// Effects an operation or flow forbids.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapEffectForbid {
    pub entity: String,
    pub effects: Vec<Effect>,
}

/// A matched entity that is not already rendered as a component, constraint, or invariant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapMatchedEntity {
    pub entity: String,
    pub kind: EntityKind,
    pub title: String,
    /// The statement on one line.
    pub statement: String,
    /// Owning component ID, without `component.`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Declaration source location formatted as `file:line`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<String>,
}

/// Counts cover all compiled entities, independent of the navigation limit.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapFacets {
    pub intent: usize,
    pub architecture: usize,
    pub behavior: usize,
    pub reasoning: usize,
    pub requirements: MapIds,
    pub decisions: MapIds,
    pub flows: MapIds,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapIds {
    pub ids: Vec<String>,
    pub omitted: usize,
}

impl MapFacets {
    fn record(&mut self, key: &EntityKey) {
        match key.kind.layer() {
            EntityLayer::Intent => self.intent += 1,
            EntityLayer::Architecture => self.architecture += 1,
            EntityLayer::Behavior => self.behavior += 1,
            EntityLayer::Reasoning => self.reasoning += 1,
        }
        let list = match key.kind {
            EntityKind::Requirement => &mut self.requirements,
            EntityKind::Decision => &mut self.decisions,
            EntityKind::Flow => &mut self.flows,
            _ => return,
        };
        // The graph iterates in key order.
        if list.ids.len() < 12 {
            list.ids.push(key.id.to_string());
        } else {
            list.omitted += 1;
        }
    }
}

/// The system map: workspace Context, components with what they own and forbid, then rules across them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapReport {
    /// `ael.System.title` when declared; otherwise the single root component's ID or `Repository`.
    pub system: String,
    /// Optional workspace Context (`ael.System` and `ael.Term`), omitted when empty.
    #[serde(default, skip_serializing_if = "WorkspaceContext::is_empty")]
    pub context: WorkspaceContext,
    pub corpus_status: CorpusStatus,
    pub total_entities: usize,
    pub facets: MapFacets,
    pub unverified_gaps: usize,
    pub pin_status: MapPinStatus,
    /// Detailed components, each subtree after its parent.
    pub components: Vec<MapComponent>,
    /// External components without declared forbids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_components: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<MapRule>,
    /// System-wide and cross-cutting invariants: unscoped, spanning multiple components, or scoped
    /// to a single root component.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<MapRule>,
    /// How many invariants are scoped below the system and left out of `invariants`.
    pub local_invariants: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden_effects: Vec<MapEffectForbid>,
    /// The trimmed keyword filter, when the map is filtered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Matched entities not already rendered as components, constraints, or invariants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_entities: Vec<MapMatchedEntity>,
}

impl MapReport {
    /// Project the compiled spec, including the healthy entities of a partial workspace.
    #[must_use]
    pub fn from_workspace(ws: &Workspace, pin_status: MapPinStatus) -> Self {
        Self::from_workspace_filtered(ws, pin_status, None)
    }

    /// Project the compiled spec, optionally keeping only entities matching `query`.
    #[must_use]
    pub fn from_workspace_filtered(
        ws: &Workspace,
        pin_status: MapPinStatus,
        query: Option<&str>,
    ) -> Self {
        let graph = &ws.graph;
        let roots = graph.root_components();
        let trimmed = query.map(str::trim).filter(|q| !q.is_empty());
        let tokens: Vec<String> = trimmed
            .map(|q| q.split_ascii_whitespace().map(str::to_lowercase).collect())
            .unwrap_or_default();
        let filtered = !tokens.is_empty();
        let (match_counts, context_matches) = if filtered {
            let mut match_counts = match_entities(graph, &tokens);
            let mut context_matches = match_context(&ws.context, &tokens);
            let all_tokens = tokens.len();
            let has_all = match_counts
                .values()
                .copied()
                .chain(context_matches.counts())
                .any(|count| count == all_tokens);
            let keep = |count: usize| !has_all || count == all_tokens;
            match_counts.retain(|_, count| keep(*count));
            context_matches.retain(keep);
            (match_counts, context_matches)
        } else {
            (BTreeMap::new(), ContextMatchCounts::default())
        };
        let matched_keys: BTreeSet<EntityKey> = match_counts.keys().cloned().collect();
        let kept_components = if filtered {
            kept_components(graph, &matched_keys)
        } else {
            BTreeSet::new()
        };
        let system = ws
            .context
            .system
            .as_ref()
            .map(|sys| sys.title.clone())
            .unwrap_or_else(|| match roots.as_slice() {
                [root] => root.key.id.to_string(),
                _ => "Repository".to_owned(),
            });
        let context = if filtered {
            context_matches.filtered_context(&ws.context)
        } else {
            ws.context.clone()
        };
        let mut map = Self {
            system,
            context,
            corpus_status: if ws.compile_errors().is_empty() {
                CorpusStatus::Complete
            } else {
                CorpusStatus::Partial
            },
            total_entities: graph.entities.len(),
            facets: MapFacets::default(),
            unverified_gaps: graph.impl_bindings.values().map(|b| b.gaps.len()).sum(),
            pin_status,
            components: Vec::new(),
            external_components: Vec::new(),
            constraints: Vec::new(),
            invariants: Vec::new(),
            local_invariants: 0,
            forbidden_effects: Vec::new(),
            query: if filtered {
                trimmed.map(str::to_owned)
            } else {
                None
            },
            matched_entities: Vec::new(),
        };

        for (key, entity) in &graph.entities {
            map.facets.record(key);
            let included = !filtered || matched_keys.contains(key);
            match &entity.body {
                EntityBody::Component(spec) if spec.is_external() && spec.forbids.is_empty() => {
                    if included {
                        map.external_components.push(key.id.to_string());
                    }
                }
                EntityBody::Component(spec) => {
                    if !filtered || kept_components.contains(key) {
                        map.components
                            .push(MapComponent::from_spec(graph, entity, spec));
                    }
                }
                EntityBody::Constraint(spec) if included => {
                    map.constraints.push(MapRule::from_entity(
                        graph,
                        entity,
                        spec.category.as_ref(),
                        compact_scope(&spec.scope, &roots),
                    ));
                }
                EntityBody::Invariant(spec) => {
                    if !filtered
                        && !(spec.scope.is_empty()
                            || spec.scope.len() >= 2
                            || (roots.len() == 1 && spec.scope.contains(&roots[0].key)))
                    {
                        map.local_invariants += 1;
                    } else if included {
                        map.invariants.push(MapRule::from_entity(
                            graph,
                            entity,
                            spec.category.as_ref(),
                            compact_scope(&spec.scope, &roots),
                        ));
                    }
                }
                EntityBody::Operation(spec) if included => {
                    map.record_forbidden_effects(entity, &spec.effects);
                }
                EntityBody::Flow(spec) if included => {
                    map.record_forbidden_effects(entity, &spec.effects);
                }
                _ => {}
            }
        }

        if filtered {
            map.matched_entities = matched_entities(graph, &matched_keys, &match_counts);
        }
        order_components(&mut map.components);
        map
    }

    fn record_forbidden_effects(&mut self, entity: &Entity, spec: &EffectSpec) {
        if !spec.forbids.is_empty() {
            self.forbidden_effects.push(MapEffectForbid {
                entity: entity.key.to_string(),
                effects: spec.forbids.iter().copied().collect(),
            });
        }
    }
}

impl MapComponent {
    fn from_spec(graph: &Graph, entity: &Entity, spec: &ComponentSpec) -> Self {
        Self {
            id: entity.key.id.to_string(),
            parent: spec
                .parent
                .as_ref()
                .map(|parent| parent.key().id.to_string()),
            owns: graph
                .owned_globs(&entity.key)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            forbids: spec
                .forbids
                .iter()
                .map(|forbid| forbid.key().id.to_string())
                .collect(),
            statement: one_line(&entity.statement),
        }
    }
}

impl MapRule {
    fn from_entity(graph: &Graph, entity: &Entity, category: &str, scope: &[EntityKey]) -> Self {
        Self {
            entity: entity.key.to_string(),
            category: category.to_owned(),
            statement: one_line(&entity.statement),
            description: entity.description.as_deref().map(one_line),
            when: entity.config_gates().to_vec(),
            assumes: entity
                .as_invariant()
                .map(|inv| reference_ids(&inv.assumes))
                .unwrap_or_default(),
            bounds: graph.bounds_for_entity(&entity.key),
            scope: scope
                .iter()
                .map(|key| {
                    if key.kind == EntityKind::Component {
                        key.id.to_string()
                    } else {
                        key.to_string()
                    }
                })
                .collect(),
        }
    }
}

const MAX_MATCHED_ENTITIES: usize = 40;

#[derive(Debug, Default)]
struct ContextMatchCounts {
    system: Option<usize>,
    terms: BTreeMap<usize, usize>,
}

impl ContextMatchCounts {
    fn counts(&self) -> impl Iterator<Item = usize> + '_ {
        self.system.into_iter().chain(self.terms.values().copied())
    }

    fn retain(&mut self, keep: impl Fn(usize) -> bool) {
        if self.system.is_some_and(|count| !keep(count)) {
            self.system = None;
        }
        self.terms.retain(|_, count| keep(*count));
    }

    fn filtered_context(&self, context: &WorkspaceContext) -> WorkspaceContext {
        WorkspaceContext {
            system: if self.system.is_some() {
                context.system.clone()
            } else {
                None
            },
            terms: self
                .terms
                .keys()
                .filter_map(|&index| context.terms.get(index).cloned())
                .collect(),
        }
    }
}

fn match_entities(graph: &Graph, tokens: &[String]) -> BTreeMap<EntityKey, usize> {
    let mut counts = BTreeMap::new();
    for (key, entity) in &graph.entities {
        let haystack = search_haystack(graph, entity);
        let count = token_match_count(&haystack, tokens);
        if count > 0 {
            counts.insert(key.clone(), count);
        }
    }
    counts
}

fn match_context(context: &WorkspaceContext, tokens: &[String]) -> ContextMatchCounts {
    let system = context.system.as_ref().and_then(|system| {
        let mut haystack = String::new();
        push_haystack(&mut haystack, &system.title);
        push_haystack(&mut haystack, &system.statement);
        push_opt(&mut haystack, system.description.as_deref());
        push_opt(&mut haystack, system.rationale.as_deref());
        let count = token_match_count(&haystack.to_lowercase(), tokens);
        (count > 0).then_some(count)
    });
    let terms = context
        .terms
        .iter()
        .enumerate()
        .filter_map(|(index, term)| {
            let mut haystack = String::new();
            push_haystack(&mut haystack, &term.title);
            push_haystack(&mut haystack, &term.statement);
            for entry in &term.avoid {
                push_haystack(&mut haystack, entry);
            }
            let count = token_match_count(&haystack.to_lowercase(), tokens);
            (count > 0).then_some((index, count))
        })
        .collect();
    ContextMatchCounts { system, terms }
}

fn token_match_count(haystack: &str, tokens: &[String]) -> usize {
    tokens
        .iter()
        .filter(|token| haystack.contains(token.as_str()))
        .count()
}

fn kept_components(graph: &Graph, matched: &BTreeSet<EntityKey>) -> BTreeSet<EntityKey> {
    let mut kept = BTreeSet::new();
    for key in matched {
        if let Some(owner) = graph.owning_component(key) {
            kept.insert(owner);
        }
    }
    let owners: Vec<EntityKey> = kept.iter().cloned().collect();
    for key in owners {
        kept.extend(graph.component_ancestors(&key));
    }
    kept
}

fn matched_entities(
    graph: &Graph,
    matched: &BTreeSet<EntityKey>,
    counts: &BTreeMap<EntityKey, usize>,
) -> Vec<MapMatchedEntity> {
    let mut candidates: Vec<&Entity> = matched
        .iter()
        .filter(|key| {
            !matches!(
                key.kind,
                EntityKind::Component | EntityKind::Constraint | EntityKind::Invariant
            )
        })
        .filter_map(|key| graph.entities.get(key))
        .collect();
    if candidates.len() > MAX_MATCHED_ENTITIES {
        // Candidates arrive in key order, so a stable count sort keeps key order within ties.
        candidates.sort_by(|a, b| counts.get(&b.key).cmp(&counts.get(&a.key)));
        candidates.truncate(MAX_MATCHED_ENTITIES);
        candidates.sort_by(|a, b| a.key.cmp(&b.key));
    }
    candidates
        .into_iter()
        .map(|entity| MapMatchedEntity {
            entity: entity.key.to_string(),
            kind: entity.key.kind,
            title: entity.title.clone(),
            statement: one_line(&entity.statement),
            owner: graph
                .owning_component(&entity.key)
                .map(|owner| owner.id.to_string()),
            loc: entity
                .loc
                .as_ref()
                .map(|loc| format!("{}:{}", loc.file.display(), loc.line)),
        })
        .collect()
}

fn search_haystack(graph: &Graph, entity: &Entity) -> String {
    let mut haystack = String::new();
    push_haystack(&mut haystack, &entity.key.to_string());
    push_haystack(&mut haystack, entity.key.id.as_str());
    push_haystack(&mut haystack, &entity.title);
    push_haystack(&mut haystack, &entity.statement);
    push_opt(&mut haystack, entity.description.as_deref());
    push_opt(&mut haystack, entity.rationale.as_deref());
    match &entity.body {
        EntityBody::Component(spec) => {
            for forbid in &spec.forbids {
                push_haystack(&mut haystack, &forbid.key().to_string());
                push_opt(&mut haystack, forbid.reason.as_deref());
            }
        }
        EntityBody::Operation(spec) => {
            for condition in spec.pre.iter().chain(&spec.post) {
                push_haystack(&mut haystack, condition);
            }
            for (name, description) in &spec.errors {
                push_haystack(&mut haystack, name);
                push_haystack(&mut haystack, description);
            }
        }
        EntityBody::Decision(spec) => {
            for (alternative, reason) in &spec.rejected_alternatives {
                push_haystack(&mut haystack, alternative);
                push_haystack(&mut haystack, reason);
            }
        }
        EntityBody::Assumption(spec) => push_haystack(&mut haystack, &spec.if_broken),
        _ => {}
    }
    if let Some(binding) = graph.impl_bindings.get(&entity.key) {
        for code in &binding.code {
            match code {
                CodeRef::Package(_) => continue,
                CodeRef::Symbol(symbol) => push_haystack(&mut haystack, &symbol.name),
                CodeRef::Label(label) => push_haystack(&mut haystack, &label.tag),
                CodeRef::File(file) => push_haystack(&mut haystack, &file.path),
                CodeRef::Glob(glob) => push_haystack(&mut haystack, &glob.pattern),
            }
            push_opt(&mut haystack, code.file_path());
            push_opt(&mut haystack, code.purpose());
        }
        for gap in &binding.gaps {
            push_haystack(&mut haystack, &gap.reason);
        }
        for verifier in &binding.verifiers {
            push_haystack(&mut haystack, &verifier.display_target());
            push_opt(&mut haystack, verifier.file_path());
            push_opt(&mut haystack, verifier.purpose());
        }
    }
    haystack.to_lowercase()
}

fn push_haystack(haystack: &mut String, text: &str) {
    haystack.push_str(text);
    haystack.push('\n');
}

fn push_opt(haystack: &mut String, text: Option<&str>) {
    if let Some(text) = text {
        push_haystack(haystack, text);
    }
}

fn order_components(components: &mut [MapComponent]) {
    let parents: BTreeMap<_, _> = components
        .iter()
        .map(|component| (component.id.clone(), component.parent.clone()))
        .collect();
    components.sort_by_cached_key(|component| {
        let mut path = vec![component.id.clone()];
        while let Some(Some(parent)) = parents.get(path.last().expect("starts with component ID")) {
            if path.contains(parent) || !parents.contains_key(parent) {
                break;
            }
            path.push(parent.clone());
        }
        path.reverse();
        path
    });
}

fn compact_scope<'a>(scope: &'a [EntityKey], roots: &[&Entity]) -> &'a [EntityKey] {
    if scope.len() == roots.len() && roots.iter().all(|root| scope.contains(&root.key)) {
        &[]
    } else {
        scope
    }
}

/// Collapse runs of ASCII/Unicode whitespace into single spaces for one-line summaries.
#[must_use]
pub fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}
