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

mod anchor_recipe;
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
pub(crate) mod manifests;
pub(crate) mod map;
pub(crate) mod reference;
pub mod render;
pub(crate) mod scan;
pub mod schema;
pub(crate) mod session;
pub(crate) mod shell;
pub mod spec_fs;
pub(crate) mod vet;

pub use crate::bound::{AnchorResolution, BoundWorkspace, ImportPrecedence};
pub use crate::context::{
    AnchorPinKind, ContextBuilder, ContextEnvelope, ContextOptions, ContextScope, SnippetOptions,
    UnresolvedAnchor,
};
pub use crate::contract::{EditContract, EditContractBatch, EditContractItem, lexical_path_key};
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
pub use crate::manifests::{BuildUnit, CodeOwnerRule, ManifestFacts};
pub use crate::map::MapReport;
pub use crate::reference::{
    CompactTemplateState, DepthAdvisoryDoc, DocReport, DocSection, FieldDoc, FieldRequirement,
    FunctionDoc, InheritedFieldDoc, ModuleDoc, OntologyReference, RulesReference, SchemaDoc,
    TypeAliasDoc, manifest, ontology, render_languages, rules_reference,
};
pub use crate::scan::{
    DEFAULT_SCAN_LIMIT, RepoScan, ScanGroupBy, ScanOptions, ScanSummary, render_scan_jsonl,
    scan_summary,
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

/// Directory names always excluded from repository walking, file watching, and indexing.
pub const EXCLUDED_DIRS: [&str; 6] = ael_ast::EXCLUDED_DIRS;

/// Resolve a Markdown fenced-code language tag from a repository file path using built-in adapters.
#[must_use]
pub fn code_fence_tag(path: &std::path::Path) -> Option<&'static str> {
    ael_langs::builtins()
        .language_for_path(path)
        .map(|meta| meta.code_fence_tag)
}
