//! Stateful, synchronous, in-process AEL query, check, drift, diff, and spec-mutation engine.
//!
//! Combines [`ael_model`], [`ael_ast`], and [`ael_kcl`] behind a single [`Engine`] session API
//! with split spec/source/git cache invalidation, shared by the CLI and worktree daemon.

pub(crate) use ael_ast::{PARALLEL_THRESHOLD, maybe_par_map};

#[inline]
pub(crate) fn maybe_par_map_indexed<T: Sync, U: Send>(
    items: &[T],
    f: impl Fn(usize, &T) -> U + Sync + Send,
) -> Vec<U> {
    use rayon::prelude::*;
    if items.len() < PARALLEL_THRESHOLD {
        items.iter().enumerate().map(|(i, x)| f(i, x)).collect()
    } else {
        items.par_iter().enumerate().map(|(i, x)| f(i, x)).collect()
    }
}

#[inline]
pub(crate) fn maybe_par_try_for_each<C, E>(
    items: C,
    len: usize,
    f: impl Fn(<C as IntoIterator>::Item) -> Result<(), E> + Sync + Send,
) -> Result<(), E>
where
    C: IntoIterator + rayon::iter::IntoParallelIterator<Item = <C as IntoIterator>::Item>,
    E: Send,
{
    use rayon::prelude::*;
    if len < PARALLEL_THRESHOLD {
        items.into_iter().try_for_each(f)
    } else {
        items.into_par_iter().try_for_each(f)
    }
}

pub(crate) mod anchor_recipe;
pub(crate) mod bound;
pub(crate) mod change;
pub(crate) mod context;
pub(crate) mod contract;
pub(crate) mod diff;
pub(crate) mod drift;
pub(crate) mod error;
mod features;
pub use features::{list_features, validate_experimental_languages, workspace_features};
pub(crate) mod fidelity;
pub use fidelity::{
    ActiveLanguageLimit, DisabledLanguageRow, FidelitySample, IndexFidelity, ResolutionIssueCounts,
    SyntaxRecoverySample,
};
pub(crate) mod git;
pub(crate) mod history;
pub(crate) mod ignore;
pub(crate) mod impact;
pub(crate) mod manifests;
pub(crate) mod map;
pub(crate) mod reference;
pub(crate) mod refs;
pub mod render;
pub mod review;
pub(crate) mod scan;
pub mod schema;
pub(crate) mod session;
pub(crate) mod shell;
pub mod spec_fs;
mod target;
pub(crate) mod vet;

pub use crate::anchor_recipe::{
    AnchorBindingKind, AnchorDeclRow, AnchorLabelRow, AnchorPinStatus, AnchorResolutionStatus,
    AnchorScanOptions, AnchorScanReport, AnchorTargetResult, AnchorTargetStatus, BoundByEntry,
    MacroTestSuiteRow, render_anchor_scan_markdown,
};
pub use crate::bound::{AnchorResolution, BoundWorkspace, ImportPrecedence};
pub use crate::context::{
    AnchorPinKind, ContextBuilder, ContextEnvelope, ContextOptions, ContextScope, SnippetOptions,
    UnresolvedAnchor,
};
pub use crate::contract::{EditContract, EditContractBatch, EditContractItem};
pub use crate::diff::{
    BreakingChange, ContractTextChange, DiffReport, EntityChange, FieldChange, GraphDiff,
};
pub use crate::drift::{
    CodeDriftComparer, DriftBase, PinnedChange, PinnedChangeKind, PinnedChangeStatus,
};
pub use crate::error::{EngineError, EngineResult, ErrorCode};
pub use crate::git::{
    CoChangePair, DEFAULT_GIT_WINDOW, DiffTarget, GitBehaviorReport, GitHistoryStatus, GitRepo,
    GitRev, GitState,
};
pub use crate::history::{
    DEFAULT_HISTORY_COMMIT_LIMIT, HistoryBatch, HistoryBatchItem, HistoryGitProvenance,
    HistoryReport, ProvenanceEvent,
};
pub use crate::ignore::{collect_auto_ignores, init_workspace_with_auto_ignores};
pub use crate::impact::{
    DiffImpactReport, EvidencePrecision, ImpactChangeStatus, ImpactEdgeOrigin, ImpactEvidenceChain,
    ImpactEvidenceEdge, ImpactFileClass, ImpactFileRow, ImpactHonesty, ImpactObligation,
    ImpactObligationsSummary, ImpactSpecState, ImpactSymbolChange, ImpactSymbolChangeKind,
    ImportEdgeChangeKind, ImportEdgeDeclaredStatus, ImportEdgeDelta, ObligationStatus,
    UnmodeledChangeKind, UnmodeledChangeRow, render_diff_impact_markdown,
};
pub use crate::manifests::{BuildUnit, CodeOwnerRule, ManifestFacts};
pub use crate::map::MapReport;
pub use crate::reference::{
    CompactTemplateState, DepthAdvisoryDoc, DocReport, DocSection, FieldDoc, FieldRequirement,
    FunctionDoc, InheritedFieldDoc, ModuleDoc, OntologyReference, RulesReference, SchemaDoc,
    TypeAliasDoc, manifest, ontology, render_languages, rules_reference,
};
pub use crate::refs::{
    RefFirstHop, RefPrecision, RefRouteKind, RefSiteRow, RefTargetInfo, RefTargetKind,
    RefsDirection, RefsHonesty, RefsScanOptions, RefsScanReport, render_refs_markdown,
};
pub use crate::review::{
    CheckReview, ReviewedGap, ReviewedOperation, VerifierFanout, build_check_review,
    readonly_check_review, render_check_review_markdown,
};
pub use crate::scan::{
    RepoScan, ScanFileRow, ScanGroupBy, ScanOptions, ScanSummary, render_scan_jsonl, scan_summary,
};
pub use crate::session::{
    CheckOptions, CheckOutcome, CheckReport, Engine, EngineConfig, EvaluatedCheck, FindingId,
    KnownFindings, PinReport, SharedEngineCache, ShowEntityDetail, ShowQuery, ShowReport,
    SourceSlice, binding_guidance, split_reexport_location,
};
pub use crate::spec_fs::{PINS_REL_PATH, SpecDir, SpecPath};
pub use crate::vet::{
    DEFAULT_VET_LIMIT, DepthAdvisory, EdgePrecision, PagedSection, Question, VetEdgeRow,
    VetOptions, VetReport,
};
pub use ael_ast::{IgnoreFilter, RepoPath};
pub use ael_kcl::{InitReport, KclError, has_authored_files, init_workspace_with_ignores};
pub use target::{ResolvedTarget, TargetSpec, lexical_path_key};

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[schemars(rename = "Findings_{T}")]
pub struct Findings<T> {
    pub total: usize,
    pub items: Vec<T>,
}

impl<T> From<Vec<T>> for Findings<T> {
    fn from(items: Vec<T>) -> Self {
        Self {
            total: items.len(),
            items,
        }
    }
}

impl<T> Default for Findings<T> {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl<T> FromIterator<T> for Findings<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Vec::from_iter(iter).into()
    }
}

/// Directory names always excluded from repository walking, file watching, and indexing.
pub const EXCLUDED_DIRS: [&str; 6] = ael_ast::EXCLUDED_DIRS;

/// Resolve a Markdown fenced-code language tag from a repository file path using built-in adapters.
#[must_use]
pub fn code_fence_tag(path: &std::path::Path) -> Option<&'static str> {
    ael_langs::builtins()
        .language_for_path(path)
        .map(|meta| meta.code_fence_tag)
}
