//! Pure-Rust, WASM-safe Workbench wire DTOs and graph-only projections shared between
//! `ael-engine` (native CLI/daemon) and `ael-wasm` (browser WASI compiler).

pub mod context;
pub mod contract;
pub mod dependency;
pub mod git;
pub mod history;
pub mod map;

use serde::{Deserialize, Serialize};

use crate::entity::{Entity, MergedImplBinding, MergedSecurityBinding};
use crate::graph::{Edge, Graph, ParsedBound, ParsedTradeoff};

pub use context::{
    AnchorPinKind, CodeSnippet, ComponentDeps, ContextEnvelope, ContextScope, EffectiveForbid,
    EntityConfigGate, OperationFootprint, RenderedContext, ResolvedAnchor, UnresolvedAnchor,
};
pub use contract::{
    AlsoInScopeDto, AnchoredSymbolDto, BoundVerifierDto, ContractNoteCode, ContractNoteDto,
    DecisionRefDto, EditContract, EditContractBatch, EditContractItem, EffectForbidDto, FileKind,
    ForbidRuleDto, ItemError, ItemErrorCode, ObservedImportersSummaryDto, OperationContractDto,
    OwnerClaim, OwnerRef, OwnershipOutcome, PinState, ScopeLevel, ScopedRuleDto,
    SymbolContractFocusDto, SymbolOwnerDto, TestFileProtectionDto,
};
pub use dependency::{DependencyDto, DependencyUsage, PartOrigin};
pub use git::{
    GitCommitSummary, GitHistoryStatus, GitRefSummary, GitRevisions, GitState, MIN_SHALLOW_COMMITS,
};
pub use history::{
    ChangeRelation, DEFAULT_HISTORY_COMMIT_LIMIT, HistoryAssumption, HistoryBatch,
    HistoryBatchItem, HistoryChange, HistoryGitProvenance, HistoryReport, ProvenanceCommit,
    ProvenanceEvent,
};
pub use map::{
    CorpusStatus, MapComponent, MapEffectForbid, MapMatchedEntity, MapPinStatus, MapReport,
    MapRule, one_line,
};

fn reference_ids(values: &[impl ToString]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Execution state before baseline diagnostics are subtracted. Ran says nothing about success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PhaseState {
    Ran,
    Inapplicable,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CheckPhases {
    pub spec_compile: PhaseState,
    pub static_graph: PhaseState,
    pub code_boundaries: PhaseState,
    pub drift_and_pins: PhaseState,
}

impl CheckPhases {
    #[must_use]
    pub fn blocked(self) -> bool {
        [
            self.spec_compile,
            self.static_graph,
            self.code_boundaries,
            self.drift_and_pins,
        ]
        .contains(&PhaseState::Blocked)
    }
}

/// Coverage of public declarations in the indexed production source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoverageSummary {
    pub modeled_public_symbols: usize,
    pub total_public_symbols: usize,
}

/// Detailed entity projection returned inside `ShowReport::Query` and Workbench graph bundles.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ShowEntityDetail {
    pub entity: Entity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub impl_binding: Option<MergedImplBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub security_binding: Option<MergedSecurityBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bounds: Vec<ParsedBound>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tradeoffs: Vec<ParsedTradeoff>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outgoing: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incoming: Vec<Edge>,
}

impl ShowEntityDetail {
    /// Project a single entity with its bindings, bounds, tradeoffs, and incident edges from `graph`.
    #[must_use]
    pub fn from_graph(graph: &Graph, entity: &Entity) -> Self {
        Self {
            entity: entity.clone(),
            impl_binding: graph.impl_bindings.get(&entity.key).cloned(),
            security_binding: graph.security_bindings.get(&entity.key).cloned(),
            bounds: graph.bounds_for(&entity.key),
            tradeoffs: graph.tradeoffs_for(&entity.key),
            outgoing: graph.outgoing(&entity.key).to_vec(),
            incoming: graph.incoming(&entity.key).to_vec(),
        }
    }
}
