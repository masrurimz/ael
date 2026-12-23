//! KCL-agnostic domain model, typed entities, semantic graph, and static rules for AEL.

pub mod change;
pub mod context;
pub mod diagnostics;
pub mod diff;
pub mod entity;
mod features;
pub use features::{
    FeatureGate, FeatureKind, FeatureSpec, ImportPrecisionKind, LanguageCapabilitySummary,
    Maturity, TestEntryDetectionKind,
};
pub mod graph;
pub mod paths;
pub mod pin;
pub mod rule;
mod rules;
pub mod views;
pub mod workspace;

#[cfg(test)]
mod tests;

pub use change::{ChangeReport, UnusedWaiver, WaivedDiagnostic};
pub use context::{SystemContext, Term, WorkspaceContext, normalize_context_key};
pub use diagnostics::{AgentDiagnostic, Diagnostic, GoverningDecision, Severity, SourceLoc};
pub use diff::{BreakingChange, ContractTextChange, EntityChange, FieldChange, GraphDiff};
pub use entity::{
    AssumptionStatus, Bound, BoundOp, CodeRef, ComponentForbid, ComponentRef, ComponentSpec,
    ComponentUse, ConcurrencyModel, Confidentiality, ConfigGate, ConfigTiming, ConstraintCategory,
    DataIntegrity, Effect, EffectSpec, Entity, EntityBody, EntityId, EntityKey, EntityKind,
    FileRef, FlowMode, FlowRef, ForbidRule, GlobRef, ImplBinding, InvariantCategory, InvariantRef,
    LabelRef, Mechanism, MergedImplBinding, MergedSecurityBinding, OperationRef, PackId,
    PackageRef, Persistence, Privilege, SecurityBinding, SourceAnchor, StateAccess, StateForm,
    Step, StepTarget, SymbolRef, TradeoffDirection, TradeoffSide, Transition, VerifierAnchor,
    VerifierKind, VerifierRef, Visibility, entity_key_map,
};
pub use graph::{
    ConfigGateSpec, Edge, EdgeRel, ForbiddenOrigin, Graph, OpTransitiveClosure, ParsedBound,
    ParsedTradeoff, ResolveEntityError,
};
pub use pin::{
    CURRENT_PIN_SCHEME, LEGACY_PIN_SCHEME, PinScheme, Pinfile, PinnedEntity, PinnedFile,
    PinnedLabel, PinnedSignature, PinnedSymbol,
};
pub use rule::{Rule, RuleCategory};
pub use rules::FlowTraversal;
pub use strum::VariantArray;
pub use views::{
    AlsoInScopeDto, AnchorPinKind, AnchoredSymbolDto, BoundVerifierDto, ChangeRelation,
    CheckPhases, CodeSnippet, ComponentDeps, ContextEnvelope, ContextScope, ContractNoteCode,
    ContractNoteDto, CorpusStatus, CoverageSummary, DEFAULT_HISTORY_COMMIT_LIMIT, DecisionRefDto,
    EditContract, EditContractBatch, EditContractItem, EffectForbidDto, EffectiveForbid,
    EntityConfigGate, FileKind, ForbidRuleDto, GitCommitSummary, GitHistoryStatus, GitRefSummary,
    GitRevisions, GitState, HistoryAssumption, HistoryBatch, HistoryBatchItem, HistoryChange,
    HistoryGitProvenance, HistoryReport, ItemError, ItemErrorCode, MIN_SHALLOW_COMMITS,
    MapComponent, MapEffectForbid, MapMatchedEntity, MapPinStatus, MapReport, MapRule,
    ObservedImportersSummaryDto, OperationContractDto, OperationFootprint, OwnerClaim, OwnerRef,
    OwnershipOutcome, PhaseState, PinState, ProvenanceCommit, ProvenanceEvent, RenderedContext,
    ResolvedAnchor, ScopeLevel, ScopedRuleDto, ShowEntityDetail, SymbolContractFocusDto,
    SymbolOwnerDto, TestFileProtectionDto, UnresolvedAnchor,
};
pub use workspace::{Change, IndexSettings, Waiver, WaiverRule, Workspace};
