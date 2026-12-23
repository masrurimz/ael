//! Pure-Rust system map projection shared between `ael-engine` and `ael-wasm`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::reference_ids;
use crate::context::{SystemContext, Term, WorkspaceContext};
use crate::diagnostics::SourceLoc;
use crate::entity::{
    ComponentSpec, ConfigGate, Effect, EffectSpec, Entity, EntityBody, EntityKey, EntityKind,
    EntityLayer,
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

/// System framing (`ael.System`) projected into [`MapReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapSystem {
    pub title: String,
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

impl MapSystem {
    fn from_context(system: &SystemContext) -> Self {
        Self {
            title: one_line(&system.title),
            statement: one_line(&system.statement),
            description: system
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            rationale: system
                .rationale
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            loc: system.loc.clone(),
        }
    }
}

/// Canonical domain concept (`ael.Term`) projected into [`MapReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapTerm {
    pub title: String,
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub avoid: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

impl MapTerm {
    fn from_context(term: &Term) -> Self {
        Self {
            title: one_line(&term.title),
            statement: one_line(&term.statement),
            description: term
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            rationale: term
                .rationale
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            avoid: term.avoid.iter().map(|entry| one_line(entry)).collect(),
            loc: term.loc.clone(),
        }
    }
}

/// Optional workspace Context (`ael.System` and `ael.Term`) preceding the four facets.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<MapSystem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms: Vec<MapTerm>,
}

impl MapContext {
    /// True when neither `system` nor any `terms` are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.system.is_none() && self.terms.is_empty()
    }

    fn from_workspace_context(ctx: &WorkspaceContext) -> Self {
        Self {
            system: ctx.system.as_ref().map(MapSystem::from_context),
            terms: ctx.terms.iter().map(MapTerm::from_context).collect(),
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
    #[serde(default, skip_serializing_if = "MapContext::is_empty")]
    pub context: MapContext,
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
}

impl MapReport {
    /// Project the compiled spec, including the healthy entities of a partial workspace.
    #[must_use]
    pub fn from_workspace(ws: &Workspace, pin_status: MapPinStatus) -> Self {
        let graph = &ws.graph;
        let roots = graph.root_components();
        let context = MapContext::from_workspace_context(&ws.context);
        let mut map = Self {
            system: context
                .system
                .as_ref()
                .map(|sys| sys.title.clone())
                .unwrap_or_else(|| match roots.as_slice() {
                    [root] => root.key.id.to_string(),
                    _ => "Repository".to_owned(),
                }),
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
        };

        for (key, entity) in &graph.entities {
            map.facets.record(key);
            match &entity.body {
                EntityBody::Component(spec) if spec.is_external() && spec.forbids.is_empty() => {
                    map.external_components.push(key.id.to_string());
                }
                EntityBody::Component(spec) => {
                    map.components
                        .push(MapComponent::from_spec(graph, entity, spec));
                }
                EntityBody::Constraint(spec) => {
                    map.constraints.push(MapRule::from_entity(
                        graph,
                        entity,
                        spec.category.as_ref(),
                        compact_scope(&spec.scope, &roots),
                    ));
                }
                EntityBody::Invariant(spec) => {
                    if spec.scope.is_empty()
                        || spec.scope.len() >= 2
                        || (roots.len() == 1 && spec.scope.contains(&roots[0].key))
                    {
                        map.invariants.push(MapRule::from_entity(
                            graph,
                            entity,
                            spec.category.as_ref(),
                            compact_scope(&spec.scope, &roots),
                        ));
                    } else {
                        map.local_invariants += 1;
                    }
                }
                EntityBody::Operation(spec) => map.record_forbidden_effects(entity, &spec.effects),
                EntityBody::Flow(spec) => map.record_forbidden_effects(entity, &spec.effects),
                _ => {}
            }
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
