//! Shared raw-Git diff + dual-snapshot impact analysis for `ael diff --impact`.
//!
//! Operates from raw Git changes and both `before`/`after` snapshots so deleted declarations
//! and verifier-only test edits remain visible even when the production-only drift pipeline
//! cannot see them.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;

use ael_ast::{IndexConfig, Role, SymbolIndex, SymbolSpan, normalize_repo_path};
use ael_model::views::ObservedImportersSummaryDto;
use ael_model::{
    CURRENT_PIN_SCHEME, CodeRef, Diagnostic, EdgeRel, EntityKey, EntityKind, Graph, PinState,
    Pinfile, Rule, SourceLoc, VerifierRef, Workspace,
};
use itertools::Itertools;
use serde::{Deserialize, Serialize};

use crate::anchor_recipe::AnchorPinStatus;
use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::error::{EngineError, EngineResult};
use crate::fidelity::IndexFidelity;
use crate::git::{ChangedLines, diff_text_lines};
use crate::git::{
    DiffTarget, GitRepo, GitRev, SourceSnapshot, join_repo_prefix, lookup_subtree,
    read_tree_blob_bytes, resolve_commit_tree,
};
use crate::refs::ImporterIndex;
use crate::spec_fs::SpecDir;

/// Spec compilation state observed across the two compared snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ImpactSpecState {
    BothCompiled,
    Added,
    Removed,
    None,
    PartialCompile {
        base_errors: Vec<String>,
        head_errors: Vec<String>,
    },
}

impl ImpactSpecState {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::BothCompiled => "both_compiled",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::None => "none",
            Self::PartialCompile { .. } => "partial_compile",
        }
    }
}

/// Classification of one changed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImpactFileClass {
    Owned,
    Unmodeled,
    Test,
    Ignored,
    Spec,
    NonSource,
}

/// Raw Git status of one changed file.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ImpactChangeStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

/// Origin label for one edge in a changed symbol's evidence chain.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ImpactEdgeOrigin {
    DeclaredCode,
    DeclaredPreserves,
    DeclaredSatisfies,
    DeclaredVerifier,
    DeclaredGap,
    DeclaredDecision,
    ObservedImporters,
    Pin,
    ComponentScope,
}

impl ImpactEdgeOrigin {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DeclaredCode => "[declared code]",
            Self::DeclaredPreserves => "[declared preserves]",
            Self::DeclaredSatisfies => "[declared satisfies]",
            Self::DeclaredVerifier => "[declared verifier]",
            Self::DeclaredGap => "[declared gap]",
            Self::DeclaredDecision => "[declared decision]",
            Self::ObservedImporters => "[observed importers]",
            Self::Pin => "[pin]",
            Self::ComponentScope => "[component scope]",
        }
    }
}

/// One origin-labeled edge in a changed symbol's evidence chain.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct ImpactEvidenceEdge {
    pub origin: ImpactEdgeOrigin,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Deduplicated evidence chain leading from a changed symbol to one obligation or scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImpactEvidenceChain {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    pub edges: Vec<ImpactEvidenceEdge>,
}

/// Classification of a changed symbol declaration.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ImpactSymbolChangeKind {
    Added,
    Deleted,
    SignatureChanged,
    BodyChanged,
    Ambiguous,
}

/// One changed symbol with evidence chains and import-level consumer summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImpactSymbolChange {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub symbol: String,
    pub kind: String,
    pub change: ImpactSymbolChangeKind,
    pub signature_changed: bool,
    pub body_changed: bool,
    pub lines: [usize; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_lines: Option<[usize; 2]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_obligations: Vec<ImpactEvidenceChain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub component_scope_obligations: Vec<ImpactEvidenceChain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ImpactEvidenceEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_importers: Option<ObservedImportersSummaryDto>,
}

/// File-level change classification row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImpactFileRow {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub status: ImpactChangeStatus,
    pub class: ImpactFileClass,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_owners: Vec<String>,
}

/// Whether an observed import edge was added or removed in the diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportEdgeChangeKind {
    Added,
    Removed,
}

/// How an observed import edge relates to declared `uses`/`forbids`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportEdgeDeclaredStatus {
    AllowedUses,
    Forbidden,
    Waived,
    Undeclared,
    NoSpec,
}

/// Added or removed observed import edge checked against declared `uses`/`forbids`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImportEdgeDelta {
    pub from: String,
    pub to: String,
    pub change: ImportEdgeChangeKind,
    pub declared_status: ImportEdgeDeclaredStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<String>,
}

/// Reason a changed file or symbol has no spec ownership or direct anchor.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum UnmodeledChangeKind {
    UnownedFile,
    UnanchoredSymbol,
    NoSpec,
    ModelUnavailable,
}

/// Advisory row for changes without spec ownership or direct anchors ("unanchored ≠ unaffected").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnmodeledChangeRow {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub kind: UnmodeledChangeKind,
    pub reason: String,
}

/// Honesty and degradation notes attached to a [`DiffImpactReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImpactHonesty {
    pub spec_state: ImpactSpecState,
    pub signature_method: String,
    pub importers_note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<IndexFidelity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_notes: Vec<String>,
}

/// Exhaustive evidence-linkage status for a touched obligation.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    strum::Display,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum ObligationStatus {
    Broken,
    Missing,
    GapDeclared,
    Partial,
    Indirect,
    BroadOnly,
    Linked,
}

/// Orthogonal precision of direct verifier evidence, independent of declared gaps.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    strum::Display,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum EvidencePrecision {
    #[default]
    None,
    BroadOnly,
    Targeted,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObligationVerifierKind {
    TestEntry,
    Helper,
    Label,
    File,
    Unknown,
}

#[derive(Clone)]
struct CodeAnchorEvidence {
    resolved: bool,
    non_callable_type: bool,
    pin_state: Option<AnchorPinStatus>,
}

struct VerifierEvidence {
    kind: ObligationVerifierKind,
    resolved: bool,
    pin_state: Option<AnchorPinStatus>,
}

fn realizing_entities(graph: &Graph, key: &EntityKey) -> Vec<EntityKey> {
    let mut set = BTreeSet::new();
    match key.kind {
        EntityKind::Operation => {
            set.insert(key.clone());
        }
        EntityKind::Requirement | EntityKind::Invariant => {
            let relation = if key.kind == EntityKind::Requirement {
                EdgeRel::Satisfies
            } else {
                EdgeRel::Preserves
            };
            for edge in graph.incoming(key) {
                if edge.rel == relation {
                    set.insert(edge.src.clone());
                }
            }
        }
        EntityKind::Constraint => {
            for edge in graph.outgoing(key) {
                if edge.rel == EdgeRel::Scope {
                    set.insert(edge.dst.clone());
                }
            }
        }
        _ => {}
    }
    set.into_iter().collect()
}

fn collect_code_anchor_evidence(
    bound: &BoundWorkspace<'_>,
    pin: Option<&Pinfile>,
    owner: &EntityKey,
) -> Vec<CodeAnchorEvidence> {
    let Some(binding) = bound.graph().impl_bindings.get(owner) else {
        return Vec::new();
    };
    let index = bound.index();
    let scoped_files = bound.owned_files_for_entity(owner);
    binding
        .code
        .iter()
        .map(|code| match code {
            CodeRef::Symbol(sym) => {
                match AnchorResolution::resolve_scoped_ref(index, scoped_files, sym).0 {
                    AnchorResolution::Unique(span) => CodeAnchorEvidence {
                        resolved: true,
                        non_callable_type: !span.kind().is_callable(),
                        pin_state: crate::drift::pin::compare_code_symbol_pin(pin, owner, span),
                    },
                    _ => CodeAnchorEvidence {
                        resolved: false,
                        non_callable_type: false,
                        pin_state: None,
                    },
                }
            }
            CodeRef::Label(label) => {
                let matches = index.resolve_label(scoped_files, &label.tag);
                match matches.first() {
                    Some(_) => CodeAnchorEvidence {
                        resolved: true,
                        non_callable_type: false,
                        pin_state: if owner.kind == EntityKind::Component {
                            None
                        } else {
                            crate::drift::pin::compare_label_pin(pin, owner, &label.tag, &matches)
                        },
                    },
                    None => CodeAnchorEvidence {
                        resolved: false,
                        non_callable_type: false,
                        pin_state: None,
                    },
                }
            }
            CodeRef::File(file) => {
                let path = normalize_repo_path(&file.path);
                CodeAnchorEvidence {
                    resolved: bound.repo_files().contains(path.as_ref()),
                    non_callable_type: false,
                    pin_state: None,
                }
            }
            CodeRef::Glob(glob) => CodeAnchorEvidence {
                resolved: bound.repo_files().any_match(&glob.pattern),
                non_callable_type: false,
                pin_state: None,
            },
            CodeRef::Package(_) => CodeAnchorEvidence {
                resolved: true,
                non_callable_type: false,
                pin_state: None,
            },
        })
        .collect()
}

fn collect_verifier_evidence(
    bound: &BoundWorkspace<'_>,
    pin: Option<&Pinfile>,
    entity: &EntityKey,
) -> Vec<VerifierEvidence> {
    let graph = bound.graph();
    let index = bound.index();
    let scoped_files = bound.verifier_scoped_files(entity);
    let unresolved = |kind| VerifierEvidence {
        kind,
        resolved: false,
        pin_state: None,
    };
    graph
        .verifier_refs(entity)
        .iter()
        .map(|verifier| match verifier {
            VerifierRef::Symbol(sym) => {
                match AnchorResolution::resolve_verification(index, sym).0 {
                    AnchorResolution::Unique(span) => VerifierEvidence {
                        kind: if span.is_test_entry() {
                            ObligationVerifierKind::TestEntry
                        } else {
                            ObligationVerifierKind::Helper
                        },
                        resolved: true,
                        pin_state: crate::drift::pin::compare_verifier_symbol_pin(
                            pin, entity, span,
                        ),
                    },
                    _ => unresolved(ObligationVerifierKind::Unknown),
                }
            }
            VerifierRef::Label(label) => {
                let matches = index.resolve_label(&scoped_files, label.as_str());
                match matches.first() {
                    Some(_) => VerifierEvidence {
                        kind: ObligationVerifierKind::Label,
                        resolved: true,
                        pin_state: crate::drift::pin::compare_label_pin(
                            pin,
                            entity,
                            label.as_str(),
                            &matches,
                        ),
                    },
                    None => unresolved(ObligationVerifierKind::Label),
                }
            }
            VerifierRef::File(file_ref) => {
                let path = normalize_repo_path(&file_ref.path);
                let resolved = bound.repo_files().contains(path.as_ref());
                VerifierEvidence {
                    kind: ObligationVerifierKind::File,
                    resolved,
                    pin_state: if resolved {
                        crate::drift::pin::compare_verifier_file_pin(bound, pin, entity, &path)
                    } else {
                        None
                    },
                }
            }
        })
        .collect()
}

fn compute_evidence_precision(
    kind: EntityKind,
    code_anchors: &[CodeAnchorEvidence],
    verifiers: &[VerifierEvidence],
) -> EvidencePrecision {
    if verifiers.is_empty() {
        return EvidencePrecision::None;
    }
    let targeted = |v: &VerifierEvidence| {
        matches!(
            v.kind,
            ObligationVerifierKind::TestEntry | ObligationVerifierKind::Label
        )
    };
    let has_targeted_verifier = verifiers.iter().any(targeted);
    let has_broad_verifier = !verifiers.iter().all(targeted);
    let op_code_all_non_callable = kind == EntityKind::Operation
        && !code_anchors.is_empty()
        && code_anchors.iter().all(|c| c.non_callable_type);
    match (has_broad_verifier, has_targeted_verifier) {
        (true, true) => EvidencePrecision::Mixed,
        (true, false) => EvidencePrecision::BroadOnly,
        (false, true) if !op_code_all_non_callable => EvidencePrecision::Targeted,
        _ => EvidencePrecision::BroadOnly,
    }
}

#[derive(Default)]
struct Realizers {
    covered: bool,
    broken: bool,
}

fn classify_obligation(
    kind: EntityKind,
    code_anchors: &[CodeAnchorEvidence],
    verifiers: &[VerifierEvidence],
    gap_count: usize,
    realizers: &Realizers,
) -> ObligationStatus {
    let has_unresolved =
        code_anchors.iter().any(|c| !c.resolved) || verifiers.iter().any(|v| !v.resolved);
    let has_drifted = code_anchors
        .iter()
        .any(|c| c.pin_state == Some(AnchorPinStatus::Drifted))
        || verifiers
            .iter()
            .any(|v| v.pin_state == Some(AnchorPinStatus::Drifted));
    if has_unresolved || has_drifted {
        return ObligationStatus::Broken;
    }

    let missing = verifiers.is_empty() && gap_count == 0;
    if missing && !realizers.covered && realizers.broken {
        return ObligationStatus::Broken;
    }
    if code_anchors.is_empty() {
        return ObligationStatus::Missing;
    }
    if missing {
        return if realizers.covered {
            ObligationStatus::Indirect
        } else {
            ObligationStatus::Missing
        };
    }
    if gap_count > 0 {
        return if verifiers.is_empty() {
            ObligationStatus::GapDeclared
        } else {
            ObligationStatus::Partial
        };
    }
    let verifiers_all_broad = verifiers.iter().all(|v| {
        matches!(
            v.kind,
            ObligationVerifierKind::File | ObligationVerifierKind::Helper
        )
    });
    let op_code_all_non_callable = kind == EntityKind::Operation
        && !code_anchors.is_empty()
        && code_anchors.iter().all(|c| c.non_callable_type);
    if verifiers_all_broad || op_code_all_non_callable {
        return ObligationStatus::BroadOnly;
    }
    ObligationStatus::Linked
}

struct CachedEvidence {
    code_anchors: Vec<CodeAnchorEvidence>,
    verifiers: Vec<VerifierEvidence>,
    gap_count: usize,
}

fn collect_obligations(
    bound: &BoundWorkspace<'_>,
    pin: Option<&Pinfile>,
    touched: Option<&BTreeSet<EntityKey>>,
) -> Vec<ImpactObligation> {
    let graph = bound.graph();
    let mut rows = Vec::new();
    let mut cache: BTreeMap<EntityKey, CachedEvidence> = BTreeMap::new();
    const LEDGER_KINDS: [EntityKind; 4] = [
        EntityKind::Requirement,
        EntityKind::Constraint,
        EntityKind::Invariant,
        EntityKind::Operation,
    ];
    for key in graph.entities.keys() {
        if !LEDGER_KINDS.contains(&key.kind) {
            continue;
        }
        if let Some(touched) = touched
            && !touched.contains(key)
        {
            continue;
        }
        let realized_by = realizing_entities(graph, key);
        for owner in realized_by.iter().chain([key]) {
            cache
                .entry(owner.clone())
                .or_insert_with(|| CachedEvidence {
                    code_anchors: collect_code_anchor_evidence(bound, pin, owner),
                    verifiers: collect_verifier_evidence(bound, pin, owner),
                    gap_count: graph.impl_bindings.get(owner).map_or(0, |b| b.gaps.len()),
                });
        }
        let mut code_anchors = Vec::new();
        let verifiers = &cache[key].verifiers;
        let gap_count = cache[key].gap_count;
        let mut realizers = Realizers::default();
        for realizer in realized_by {
            let evidence = &cache[&realizer];
            code_anchors.extend_from_slice(&evidence.code_anchors);
            if key.kind == EntityKind::Requirement
                && matches!(realizer.kind, EntityKind::Operation | EntityKind::Flow)
            {
                match classify_obligation(
                    realizer.kind,
                    &evidence.code_anchors,
                    &evidence.verifiers,
                    evidence.gap_count,
                    &Realizers::default(),
                ) {
                    ObligationStatus::Broken => realizers.broken = true,
                    ObligationStatus::Missing => {}
                    _ => realizers.covered = true,
                }
            }
        }
        let evidence_precision = compute_evidence_precision(key.kind, &code_anchors, verifiers);
        let status = classify_obligation(key.kind, &code_anchors, verifiers, gap_count, &realizers);
        rows.push(ImpactObligation {
            entity: key.clone(),
            status,
            evidence_precision,
            verifier_count: verifiers.len(),
            gap_count,
        });
    }
    rows.sort_by(|a, b| {
        a.status
            .cmp(&b.status)
            .then_with(|| a.entity.cmp(&b.entity))
    });
    rows
}

/// Head evidence for a claim touched on either side of the diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImpactObligation {
    pub entity: EntityKey,
    pub status: ObligationStatus,
    pub evidence_precision: EvidencePrecision,
    pub verifier_count: usize,
    pub gap_count: usize,
}

/// Advisory evidence only. None of these counts participate in the breaking-change verdict.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ImpactObligationsSummary {
    pub touched: Vec<ImpactObligation>,
    pub status_counts: BTreeMap<ObligationStatus, usize>,
    pub precision_counts: BTreeMap<EvidencePrecision, usize>,
    /// Changed production files without owners or paths with a changed, unanchored symbol.
    pub uncovered_paths: BTreeSet<String>,
}

impl ImpactObligationsSummary {
    fn build(
        head: &ImpactSide<'_, '_, '_>,
        touched: &BTreeSet<EntityKey>,
        unmodeled: &[UnmodeledChangeRow],
    ) -> Self {
        let mut summary = Self {
            uncovered_paths: unmodeled.iter().map(|row| row.file.clone()).collect(),
            ..Self::default()
        };
        if touched.is_empty() {
            return summary;
        }
        for row in collect_obligations(head.bound, head.pin, Some(touched)) {
            *summary.status_counts.entry(row.status).or_default() += 1;
            *summary
                .precision_counts
                .entry(row.evidence_precision)
                .or_default() += 1;
            summary.touched.push(row);
        }
        summary
    }
}

/// Structured `ael diff --impact` report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DiffImpactReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_obligations: Option<ImpactObligationsSummary>,
    pub base: GitRev,
    pub head: DiffTarget,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ImpactFileRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<ImpactSymbolChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_import_edges: Vec<ImportEdgeDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_import_edges: Vec<ImportEdgeDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmodeled_changes: Vec<UnmodeledChangeRow>,
    #[serde(default)]
    pub has_forbidden_edge_additions: bool,
    #[serde(default)]
    pub has_broken_anchors: bool,
    #[serde(default)]
    pub has_breaking_changes: bool,
    pub honesty: ImpactHonesty,
}

/// One raw Git change with rename provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawFileChange {
    pub path: String,
    pub old_path: Option<String>,
    pub status: ImpactChangeStatus,
}

fn is_spec_path(path: &str) -> bool {
    path == ".ael" || path.starts_with(".ael/")
}

impl RawFileChange {
    fn matches_path_filter(&self, filters: &[String]) -> bool {
        if filters.is_empty() {
            return true;
        }
        filters.iter().any(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "." {
                return true;
            }
            let norm = normalize_repo_path(trimmed.trim_end_matches('/'));
            if norm.is_empty() {
                return true;
            }
            std::iter::once(self.path.as_str())
                .chain(self.old_path.as_deref())
                .any(|path| ael_ast::paths::slash_prefix_matches(path, &norm))
        })
    }

    fn is_spec(&self) -> bool {
        is_spec_path(&self.path) || self.old_path.as_deref().is_some_and(is_spec_path)
    }

    fn paths(&self) -> (Option<&str>, Option<&str>) {
        let path = self.path.as_str();
        match self.status {
            ImpactChangeStatus::Added => (None, Some(path)),
            ImpactChangeStatus::Deleted => (Some(path), None),
            ImpactChangeStatus::Modified | ImpactChangeStatus::Renamed => {
                (Some(self.old_path.as_deref().unwrap_or(path)), Some(path))
            }
        }
    }

    fn changed_lines(
        &self,
        before: &BTreeMap<String, Vec<u8>>,
        after: &BTreeMap<String, Vec<u8>>,
    ) -> ChangedLines {
        let (old, new) = self.paths();
        diff_text_lines(
            old.and_then(|path| before.get(path))
                .map_or(&[], Vec::as_slice),
            new.and_then(|path| after.get(path))
                .map_or(&[], Vec::as_slice),
        )
    }
}

/// One side (`before` or `after`) of the dual-snapshot impact analysis.
pub(crate) struct ImpactSide<'g, 'b, 'p> {
    pub workspace: &'g Workspace,
    pub index: &'g SymbolIndex,
    pub bound: &'b BoundWorkspace<'g>,
    pub pin: Option<&'p Pinfile>,
    pub config: &'p IndexConfig,
    pub has_spec: bool,
    pub compile_errors: Vec<String>,
    pub revision_oid: Option<String>,
    pub repo_root: &'g Path,
}

fn change_is_pure_tree(change: &gix::object::tree::diff::ChangeDetached) -> bool {
    use gix::object::tree::diff::ChangeDetached;
    match change {
        ChangeDetached::Addition { entry_mode, .. }
        | ChangeDetached::Deletion { entry_mode, .. } => entry_mode.is_tree(),
        ChangeDetached::Modification {
            previous_entry_mode,
            entry_mode,
            ..
        } => previous_entry_mode.is_tree() && entry_mode.is_tree(),
        ChangeDetached::Rewrite {
            source_entry_mode,
            entry_mode,
            ..
        } => source_entry_mode.is_tree() && entry_mode.is_tree(),
    }
}

impl RawFileChange {
    fn new(path: String, status: ImpactChangeStatus) -> Self {
        Self {
            path,
            old_path: None,
            status,
        }
    }

    /// Pair identical text files in lexical path order when several share the same bytes.
    fn pair_renames(
        added: &mut [Self],
        deleted: &mut BTreeMap<String, Vec<u8>>,
        snapshot: &SourceSnapshot,
    ) {
        added.sort_by(|a, b| a.path.cmp(&b.path));
        let mut destinations: HashMap<&[u8], Vec<&mut Self>> = HashMap::new();
        for file in added.iter_mut().rev() {
            if let Some(bytes) = snapshot.bytes.get(&file.path)
                && !bytes.contains(&0)
            {
                destinations.entry(bytes).or_default().push(file);
            }
        }
        deleted.retain(|path, bytes| {
            let Some(file) = destinations.get_mut(bytes.as_slice()).and_then(Vec::pop) else {
                return true;
            };
            file.old_path = Some(path.clone());
            file.status = ImpactChangeStatus::Renamed;
            false
        });
    }
}

/// Enumerate raw Git changes between `base` and `head`, with rename detection and
/// captured-snapshot working-tree reads (never raw `std::fs::read`).
pub(crate) fn raw_file_changes(
    git: &GitRepo<'_>,
    base: &GitRev,
    head: &DiffTarget,
    before_index: Option<&SymbolIndex>,
    after_bound: Option<&BoundWorkspace>,
) -> EngineResult<Vec<RawFileChange>> {
    let repo = git.open_repo().map_err(EngineError::Git)?;
    let prefix = git.repo_prefix(&repo);
    let base_root_tree = resolve_commit_tree(&repo, base.as_str()).map_err(EngineError::Git)?;

    let mut out = match head {
        DiffTarget::Revision(rev) => {
            let head_root_tree =
                resolve_commit_tree(&repo, rev.as_str()).map_err(EngineError::Git)?;
            let empty = repo.empty_tree();
            let base_sub = match prefix.as_deref() {
                Some(p) => lookup_subtree(&base_root_tree, p).map_err(EngineError::Git)?,
                None => Some(base_root_tree.clone()),
            };
            let head_sub = match prefix.as_deref() {
                Some(p) => lookup_subtree(&head_root_tree, p).map_err(EngineError::Git)?,
                None => Some(head_root_tree),
            };
            let changes = repo
                .diff_tree_to_tree(
                    Some(base_sub.as_ref().unwrap_or(&empty)),
                    Some(head_sub.as_ref().unwrap_or(&empty)),
                    Some(
                        gix::diff::Options::default().with_rewrites(Some(gix::diff::Rewrites {
                            percentage: None,
                            ..Default::default()
                        })),
                    ),
                )
                .map_err(|err| EngineError::Git(anyhow::Error::new(err)))?;
            let mut out = Vec::new();
            let mut push_change = |loc: &[u8], old: Option<&[u8]>, status: ImpactChangeStatus| {
                let Ok(path) = std::str::from_utf8(loc) else {
                    return;
                };
                let old_path = match old {
                    Some(bytes) => {
                        let Ok(s) = std::str::from_utf8(bytes) else {
                            return;
                        };
                        Some(normalize_repo_path(s).into_owned())
                    }
                    None => None,
                };
                out.push(RawFileChange {
                    path: normalize_repo_path(path).into_owned(),
                    old_path,
                    status,
                });
            };
            for change in changes {
                if change_is_pure_tree(&change) {
                    continue;
                }
                use gix::object::tree::diff::ChangeDetached;
                match change {
                    ChangeDetached::Addition { location, .. } => {
                        push_change(location.as_ref(), None, ImpactChangeStatus::Added);
                    }
                    ChangeDetached::Deletion { location, .. } => {
                        push_change(location.as_ref(), None, ImpactChangeStatus::Deleted);
                    }
                    ChangeDetached::Modification { location, .. } => {
                        push_change(location.as_ref(), None, ImpactChangeStatus::Modified);
                    }
                    ChangeDetached::Rewrite {
                        source_location,
                        location,
                        copy,
                        ..
                    } => {
                        if copy {
                            push_change(location.as_ref(), None, ImpactChangeStatus::Added);
                        } else {
                            push_change(
                                location.as_ref(),
                                Some(source_location.as_ref()),
                                ImpactChangeStatus::Renamed,
                            );
                        }
                    }
                }
            }
            out
        }
        DiffTarget::Worktree => {
            let Some(after_bound) = after_bound else {
                return Err(EngineError::InvalidInput(
                    "worktree impact requires a captured after snapshot".to_owned(),
                ));
            };
            let generation = before_index.map(|index| (index, after_bound));
            let changed = git
                .changed_files_in(base, head, generation)
                .map_err(EngineError::Git)?;
            let mut modified = Vec::new();
            let mut deleted = BTreeMap::new();
            let mut added = Vec::new();
            for path in changed {
                let norm = normalize_repo_path(&path).into_owned();
                let repo_path = join_repo_prefix(prefix.as_deref(), &norm);
                let old =
                    read_tree_blob_bytes(&base_root_tree, &repo_path).map_err(EngineError::Git)?;
                let new_exists = after_bound.repo_files().contains(norm.as_str())
                    || (is_excluded_dir_path(&norm)
                        && excluded_worktree_file_exists(after_bound.repo_root(), &norm));
                match (old, new_exists) {
                    (Some(_), true) => {
                        modified.push(RawFileChange::new(norm, ImpactChangeStatus::Modified))
                    }
                    (Some(old), false) => {
                        deleted.insert(norm, old);
                    }
                    (None, true) => added.push(RawFileChange::new(norm, ImpactChangeStatus::Added)),
                    (None, false) => {}
                }
            }
            RawFileChange::pair_renames(&mut added, &mut deleted, &after_bound.snapshot);
            modified.extend(added);
            modified.extend(
                deleted
                    .into_keys()
                    .map(|path| RawFileChange::new(path, ImpactChangeStatus::Deleted)),
            );
            modified
        }
    };
    out.sort_by(|a, b| (&a.path, &a.old_path, a.status).cmp(&(&b.path, &b.old_path, b.status)));
    out.dedup();
    Ok(out)
}

fn decl_spans<'a>(index: &'a SymbolIndex, file: &str) -> Vec<&'a SymbolSpan> {
    let mut seen = BTreeSet::new();
    index
        .file(file)
        .iter()
        .chain(index.file_verification_spans(file))
        .filter(|span| span.as_decl().is_some() && seen.insert((&span.file, span.bytes)))
        .collect()
}

fn signature_changed(before: &SymbolSpan, after: &SymbolSpan) -> bool {
    let before_sig = crate::drift::signature_hash(before, CURRENT_PIN_SCHEME);
    let after_sig = crate::drift::signature_hash(after, CURRENT_PIN_SCHEME);
    match (before_sig, after_sig) {
        (Some(a), Some(b)) => a != b,
        (None, None) => before.signature() != after.signature(),
        _ => true,
    }
}

fn is_excluded_dir_path(rel: &str) -> bool {
    rel.split('/')
        .any(|seg| ael_ast::EXCLUDED_DIRS.contains(&seg))
}

fn excluded_worktree_file_exists(repo_root: Option<&Path>, rel: &str) -> bool {
    let Some(root) = repo_root else {
        return false;
    };
    let Ok(canon_root) = root.canonicalize() else {
        return false;
    };
    let candidate = canon_root.join(rel);
    let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    candidate
        .parent()
        .and_then(|parent| parent.canonicalize().ok())
        .is_some_and(|parent| parent.starts_with(&canon_root))
}

fn declaration_body_bytes<'a>(span: &SymbolSpan, bytes: &'a [u8]) -> Option<&'a [u8]> {
    let body = span.as_decl()?.body?;
    bytes.get(body.start..body.end)
}

fn compare_declaration_bodies(
    before: &SymbolSpan,
    after: &SymbolSpan,
    before_bytes: Option<&[u8]>,
    after_bytes: Option<&[u8]>,
    sig_changed: bool,
) -> bool {
    let before_body = before_bytes.and_then(|bytes| declaration_body_bytes(before, bytes));
    let after_body = after_bytes.and_then(|bytes| declaration_body_bytes(after, bytes));
    if let (Some(before_body), Some(after_body)) = (before_body, after_body) {
        return before_body != after_body;
    }
    if !sig_changed {
        return before.body_hash() != after.body_hash()
            || before.signature() != after.signature()
            || before.end_line().saturating_sub(before.start_line())
                != after.end_line().saturating_sub(after.start_line());
    }
    false
}

impl ImpactSide<'_, '_, '_> {
    fn preload_bytes(&self, paths: &BTreeSet<String>) -> Cow<'_, BTreeMap<String, Vec<u8>>> {
        let Some(oid) = self.revision_oid.as_deref() else {
            return Cow::Borrowed(&self.bound.snapshot.bytes);
        };
        let mut out = BTreeMap::new();
        let git = GitRepo::new(self.repo_root);
        let Ok(repo) = git.open_repo() else {
            return Cow::Owned(out);
        };
        let prefix = git.repo_prefix(&repo);
        let Ok(tree) = resolve_commit_tree(&repo, oid) else {
            return Cow::Owned(out);
        };
        for path in paths {
            let repo_path = join_repo_prefix(prefix.as_deref(), path);
            if let Ok(Some(bytes)) = read_tree_blob_bytes(&tree, &repo_path) {
                out.insert(path.clone(), bytes);
            }
        }
        Cow::Owned(out)
    }
}

/// Reverse verifier lookup maps built once per snapshot.
#[derive(Default)]
struct VerifierIndex {
    symbol: BTreeMap<(String, ael_ast::ByteSpan), BTreeSet<EntityKey>>,
    file: BTreeMap<String, BTreeSet<EntityKey>>,
    label: BTreeMap<(String, String), BTreeSet<EntityKey>>,
}

impl VerifierIndex {
    fn build(side: &ImpactSide<'_, '_, '_>) -> Self {
        let graph = side.bound.graph();
        let index = side.bound.index();
        let mut result = Self::default();
        for (entity_key, binding) in &graph.impl_bindings {
            for verifier in &binding.verifiers {
                match verifier {
                    VerifierRef::Symbol(sym) => {
                        let (resolution, _) = AnchorResolution::resolve_verification(index, sym);
                        if let AnchorResolution::Unique(span) = resolution {
                            result
                                .symbol
                                .entry((span.file.to_string(), span.bytes))
                                .or_default()
                                .insert(entity_key.clone());
                        }
                    }
                    VerifierRef::File(file_ref) => {
                        result
                            .file
                            .entry(normalize_repo_path(&file_ref.path).into_owned())
                            .or_default()
                            .insert(entity_key.clone());
                    }
                    VerifierRef::Label(label_ref) => {
                        let scoped = side.bound.verifier_scoped_files(entity_key);
                        for found in index.resolve_label(&scoped, label_ref.as_str()) {
                            result
                                .label
                                .entry((found.file.as_str().to_owned(), found.tag.clone()))
                                .or_default()
                                .insert(entity_key.clone());
                        }
                    }
                }
            }
        }
        result
    }

    fn for_span(&self, span: &SymbolSpan) -> Option<&BTreeSet<EntityKey>> {
        self.symbol.get(&(span.file.to_string(), span.bytes))
    }

    fn for_file(&self, file: &str, tag: Option<&str>) -> Option<&BTreeSet<EntityKey>> {
        match tag {
            Some(tag) => self.label.get(&(file.to_owned(), tag.to_owned())),
            None => self.file.get(file),
        }
    }
}

impl RawFileChange {
    fn classify(
        &self,
        before: &ImpactSide<'_, '_, '_>,
        after: &ImpactSide<'_, '_, '_>,
    ) -> (ImpactFileClass, Vec<String>, Vec<String>) {
        let old_path = self.old_path.as_deref();
        let primary = if self.status == ImpactChangeStatus::Deleted {
            old_path.unwrap_or(&self.path)
        } else {
            &self.path
        };
        if self.is_spec() {
            return (ImpactFileClass::Spec, Vec::new(), Vec::new());
        }
        if ael_langs::builtins()
            .language_for_path(Path::new(primary))
            .is_none()
            && old_path
                .and_then(|path| ael_langs::builtins().language_for_path(Path::new(path)))
                .is_none()
        {
            return (ImpactFileClass::NonSource, Vec::new(), Vec::new());
        }
        let ignored = after.config.exclude.is_ignored(primary)
            || before.config.exclude.is_ignored(primary)
            || after.index.role(primary) == Some(Role::Irrelevant)
            || old_path.is_some_and(|path| before.index.role(path) == Some(Role::Irrelevant));
        if ignored {
            return (ImpactFileClass::Ignored, Vec::new(), Vec::new());
        }
        let test = after.index.role(primary) == Some(Role::Test)
            || before.index.role(primary) == Some(Role::Test)
            || old_path.is_some_and(|path| before.index.role(path) == Some(Role::Test))
            || after.index.is_test_file(primary);
        if test {
            return (ImpactFileClass::Test, Vec::new(), Vec::new());
        }
        let owners: Vec<String> = if after.has_spec {
            after
                .bound
                .file_components(primary)
                .into_iter()
                .map(ToString::to_string)
                .collect()
        } else {
            Vec::new()
        };
        let previous_owners: Vec<String> = if before.has_spec {
            let path = old_path.unwrap_or(primary);
            before
                .bound
                .file_components(path)
                .into_iter()
                .map(ToString::to_string)
                .collect()
        } else {
            Vec::new()
        };
        let class = if after.has_spec && !owners.is_empty() {
            ImpactFileClass::Owned
        } else {
            ImpactFileClass::Unmodeled
        };
        (class, owners, previous_owners)
    }
}

fn pin_edge_state(
    pin: Option<&Pinfile>,
    entity: &EntityKey,
    span: &SymbolSpan,
    verifier: bool,
) -> PinState {
    let status = if verifier {
        crate::drift::pin::compare_verifier_symbol_pin(pin, entity, span)
    } else {
        crate::drift::pin::compare_code_symbol_pin(pin, entity, span)
    };
    status.map_or(
        PinState::Unavailable,
        crate::anchor_recipe::AnchorPinStatus::into_pin_state,
    )
}

impl ImpactEvidenceEdge {
    fn new(origin: ImpactEdgeOrigin, target: impl ToString, detail: Option<String>) -> Self {
        Self {
            origin,
            target: target.to_string(),
            detail,
        }
    }
}

impl ImpactEvidenceChain {
    /// Keep the binding that led here first, followed by declared facts and pin evidence.
    fn for_entity(
        graph: &Graph,
        entity: &EntityKey,
        mut edges: Vec<ImpactEvidenceEdge>,
        pin: Option<PinState>,
    ) -> Self {
        use ImpactEdgeOrigin::*;
        let mut decisions = BTreeSet::new();
        for edge in graph.outgoing(entity) {
            let origin = match edge.rel {
                EdgeRel::Preserves => DeclaredPreserves,
                EdgeRel::Satisfies => DeclaredSatisfies,
                _ => continue,
            };
            edges.push(ImpactEvidenceEdge::new(
                origin,
                &edge.dst,
                graph.entities.get(&edge.dst).map(|e| e.title.clone()),
            ));
            for decision in graph.incoming(&edge.dst) {
                if decision.rel == EdgeRel::MotivatedBy && decision.src.kind == EntityKind::Decision
                {
                    decisions.insert(&decision.src);
                }
            }
        }
        for verifier in graph.verifier_refs(entity) {
            edges.push(ImpactEvidenceEdge::new(
                DeclaredVerifier,
                verifier.display_target(),
                verifier.purpose().map(str::to_owned),
            ));
        }
        if let Some(binding) = graph.impl_bindings.get(entity) {
            for gap in &binding.gaps {
                edges.push(ImpactEvidenceEdge::new(
                    DeclaredGap,
                    entity,
                    Some(gap.reason.clone()),
                ));
            }
        }
        for edge in graph.incoming(entity) {
            if edge.rel == EdgeRel::Affects && edge.src.kind == EntityKind::Decision {
                decisions.insert(&edge.src);
            }
        }
        for decision in decisions {
            edges.push(ImpactEvidenceEdge::new(
                DeclaredDecision,
                decision,
                graph.entities.get(decision).map(|e| e.title.clone()),
            ));
        }
        if let Some(state) = pin {
            edges.push(ImpactEvidenceEdge::new(
                Pin,
                entity,
                Some(state.to_string()),
            ));
        }
        let meta = graph.entities.get(entity);
        Self {
            target: entity.to_string(),
            title: meta.map(|e| e.title.clone()),
            statement: meta.map(|e| e.statement.clone()),
            edges: edges.into_iter().unique().collect(),
        }
    }

    fn scoped(graph: &Graph, entity: &EntityKey, detail: Option<String>) -> Self {
        let scope = ImpactEvidenceEdge::new(ImpactEdgeOrigin::ComponentScope, entity, detail);
        Self::for_entity(graph, entity, vec![scope], None)
    }
}

/// Source bytes and reverse lookups for the same side of a diff.
struct ImpactSnapshot<'a> {
    side: &'a ImpactSide<'a, 'a, 'a>,
    bytes: Cow<'a, BTreeMap<String, Vec<u8>>>,
    verifiers: VerifierIndex,
    importers: ImporterIndex,
}

impl<'a> ImpactSnapshot<'a> {
    fn new(side: &'a ImpactSide<'a, 'a, 'a>, paths: &BTreeSet<String>) -> Self {
        Self {
            side,
            bytes: side.preload_bytes(paths),
            verifiers: VerifierIndex::build(side),
            importers: ImporterIndex::build(side.index),
        }
    }

    fn symbol_change(
        &self,
        change: &RawFileChange,
        file: &str,
        span: &SymbolSpan,
        change_kind: ImpactSymbolChangeKind,
        body_changed: bool,
        old_lines: Option<[usize; 2]>,
    ) -> ImpactSymbolChange {
        let side = self.side;
        let bound = side.bound;
        let graph = bound.graph();
        let is_test = span.is_test() || side.index.role(file) == Some(Role::Test);
        let code_entities: BTreeSet<_> = bound.concrete_owners(span).collect();
        let empty = BTreeSet::new();
        let symbol_verifiers = self.verifiers.for_span(span).unwrap_or(&empty);
        let file_verifiers = self.verifiers.file.get(file).unwrap_or(&empty);
        let direct_entities: BTreeSet<_> = code_entities
            .iter()
            .copied()
            .chain(symbol_verifiers)
            .chain(file_verifiers)
            .collect();
        let mut direct_chains = Vec::new();
        for &entity in &direct_entities {
            let mut edges = Vec::new();
            let code = code_entities.contains(entity);
            let verifier = symbol_verifiers.contains(entity);
            if code {
                edges.push(ImpactEvidenceEdge::new(
                    ImpactEdgeOrigin::DeclaredCode,
                    entity,
                    Some(format!("code anchor `{file}#{}`", span.qualified)),
                ));
            }
            if verifier {
                edges.push(ImpactEvidenceEdge::new(
                    ImpactEdgeOrigin::DeclaredVerifier,
                    entity,
                    Some(format!("verified by `{file}#{}`", span.qualified)),
                ));
            }
            if file_verifiers.contains(entity) {
                edges.push(ImpactEvidenceEdge::new(
                    ImpactEdgeOrigin::DeclaredVerifier,
                    entity,
                    Some(format!("whole-file verifier (kind: file) `{file}`")),
                ));
            }
            let pin = (code || verifier).then(|| pin_edge_state(side.pin, entity, span, !code));
            direct_chains.push(ImpactEvidenceChain::for_entity(graph, entity, edges, pin));
        }

        let mut components = BTreeSet::new();
        if !is_test {
            components.extend(bound.file_components(file).into_iter().cloned());
        }
        for entity in &direct_entities {
            if let Some(component) = graph.owning_component(entity) {
                components.insert(component);
            }
        }
        let mut component_chains = Vec::new();
        for component in &components {
            component_chains.push(ImpactEvidenceChain::scoped(graph, component, None));
            for rule in graph.incoming(component) {
                if rule.rel != EdgeRel::Scope
                    || !matches!(
                        rule.src.kind,
                        EntityKind::Invariant | EntityKind::Constraint
                    )
                {
                    continue;
                }
                component_chains.push(ImpactEvidenceChain::scoped(
                    graph,
                    &rule.src,
                    Some(format!("scoped to `{component}`")),
                ));
            }
        }
        let observed_importers = self.importers.summary(side.index, file, Some(span));
        let observed_detail = if observed_importers.samples.is_empty() {
            observed_importers.note.clone()
        } else {
            format!(
                "{}; samples: {}",
                observed_importers.note,
                observed_importers.samples.join(", ")
            )
        };
        let observed = ImpactEvidenceEdge::new(
            ImpactEdgeOrigin::ObservedImporters,
            format!(
                "{} production, {} test",
                observed_importers.production_count, observed_importers.test_count
            ),
            Some(observed_detail),
        );
        let evidence = std::iter::once(&observed)
            .chain(
                direct_chains
                    .iter()
                    .chain(&component_chains)
                    .flat_map(|chain| &chain.edges),
            )
            .unique()
            .cloned()
            .collect();
        for chains in [&mut direct_chains, &mut component_chains] {
            chains.sort_by(|a, b| (&a.target, &a.edges).cmp(&(&b.target, &b.edges)));
            chains.dedup();
        }
        ImpactSymbolChange {
            file: change.path.clone(),
            old_path: change.old_path.clone(),
            symbol: span.canonical_name().into_owned(),
            kind: span.kind().as_str().to_owned(),
            change: change_kind,
            signature_changed: change_kind == ImpactSymbolChangeKind::SignatureChanged,
            body_changed,
            lines: [span.start_line(), span.end_line()],
            old_lines,
            direct_obligations: direct_chains,
            component_scope_obligations: component_chains,
            evidence,
            observed_importers: Some(observed_importers),
        }
    }
}

impl RawFileChange {
    fn changed_symbols(
        &self,
        class: ImpactFileClass,
        before: &ImpactSnapshot<'_>,
        after: &ImpactSnapshot<'_>,
    ) -> Vec<ImpactSymbolChange> {
        if matches!(
            class,
            ImpactFileClass::Spec | ImpactFileClass::NonSource | ImpactFileClass::Ignored
        ) {
            return Vec::new();
        }
        let (old_file, new_file) = self.paths();
        let mut groups: BTreeMap<_, [Vec<&SymbolSpan>; 2]> = BTreeMap::new();
        for (side, (index, file)) in [(before.side.index, old_file), (after.side.index, new_file)]
            .into_iter()
            .enumerate()
        {
            let Some(file) = file else { continue };
            for span in decl_spans(index, file) {
                groups.entry(span.canonical_name()).or_default()[side].push(span);
            }
        }
        let old_path = old_file.unwrap_or(&self.path);
        let new_path = new_file.unwrap_or(&self.path);
        let old_bytes = old_file
            .and_then(|file| before.bytes.get(file))
            .map(Vec::as_slice);
        let new_bytes = new_file
            .and_then(|file| after.bytes.get(file))
            .map(Vec::as_slice);
        let signature = |span: &SymbolSpan| {
            crate::drift::signature_hash(span, CURRENT_PIN_SCHEME)
                .unwrap_or_else(|| span.signature().unwrap_or_default().to_owned())
        };
        let mut rows = Vec::new();
        for [mut before_list, mut after_list] in groups.into_values() {
            for spans in [&mut before_list, &mut after_list] {
                spans.sort_by_key(|span| (span.start_line(), span.end_line()));
            }
            let mut pairs = Vec::new();
            let mut before_rem = Vec::new();
            let mut after_used = vec![false; after_list.len()];
            let mut after_by_sig: BTreeMap<_, Vec<usize>> = BTreeMap::new();
            // Pop equal signatures in source order.
            for (idx, span) in after_list.iter().enumerate().rev() {
                after_by_sig.entry(signature(span)).or_default().push(idx);
            }
            for old in before_list {
                if let Some(idx) = after_by_sig.get_mut(&signature(old)).and_then(Vec::pop) {
                    after_used[idx] = true;
                    pairs.push((old, after_list[idx]));
                } else {
                    before_rem.push(old);
                }
            }
            let mut after_rem: Vec<_> = after_list
                .into_iter()
                .zip(after_used)
                .filter_map(|(span, used)| (!used).then_some(span))
                .collect();
            if before_rem.len() == 1 && after_rem.len() == 1 {
                pairs.push((before_rem.pop().unwrap(), after_rem.pop().unwrap()));
            }
            let ambiguous = !before_rem.is_empty() && !after_rem.is_empty();
            for (old, new) in pairs {
                let sig_changed = signature_changed(old, new);
                let body_changed =
                    compare_declaration_bodies(old, new, old_bytes, new_bytes, sig_changed);
                if !sig_changed && !body_changed {
                    continue;
                }
                let change_kind = if sig_changed {
                    ImpactSymbolChangeKind::SignatureChanged
                } else {
                    ImpactSymbolChangeKind::BodyChanged
                };
                rows.push(after.symbol_change(
                    self,
                    new_path,
                    new,
                    change_kind,
                    body_changed,
                    Some([old.start_line(), old.end_line()]),
                ));
            }

            for old in before_rem {
                rows.push(before.symbol_change(
                    self,
                    old_path,
                    old,
                    if ambiguous {
                        ImpactSymbolChangeKind::Ambiguous
                    } else {
                        ImpactSymbolChangeKind::Deleted
                    },
                    false,
                    Some([old.start_line(), old.end_line()]),
                ));
            }
            for new in after_rem {
                rows.push(after.symbol_change(
                    self,
                    new_path,
                    new,
                    if ambiguous {
                        ImpactSymbolChangeKind::Ambiguous
                    } else {
                        ImpactSymbolChangeKind::Added
                    },
                    false,
                    None,
                ));
            }
        }
        rows
    }
}

fn label_multisets(
    index: &SymbolIndex,
    file: Option<&str>,
) -> BTreeMap<String, Vec<Option<String>>> {
    let Some(file) = file else {
        return BTreeMap::new();
    };
    let mut out: BTreeMap<String, Vec<Option<String>>> = BTreeMap::new();
    for label in index.file_labels(file) {
        out.entry(label.tag.clone())
            .or_default()
            .push(label.scope_hash.clone());
    }
    for hashes in out.values_mut() {
        hashes.sort();
    }
    out
}

fn changed_label_tags(
    before_index: &SymbolIndex,
    old_file: Option<&str>,
    after_index: &SymbolIndex,
    new_file: Option<&str>,
) -> BTreeSet<String> {
    let before = label_multisets(before_index, old_file);
    let after = label_multisets(after_index, new_file);
    before
        .keys()
        .chain(after.keys())
        .filter(|&tag| before.get(tag) != after.get(tag))
        .cloned()
        .collect()
}

impl RawFileChange {
    // Labels and whole-file proofs can change without a declaration hash changing.
    fn verifier_change(
        &self,
        before: &ImpactSnapshot<'_>,
        after: &ImpactSnapshot<'_>,
        tag: Option<&str>,
    ) -> Option<ImpactSymbolChange> {
        let (old, new) = self.paths();
        let mut entities: BTreeSet<&EntityKey> = BTreeSet::new();
        for (snapshot, path) in [(before, old), (after, new)] {
            if let Some(found) = path.and_then(|file| snapshot.verifiers.for_file(file, tag)) {
                entities.extend(found);
            }
        }
        if entities.is_empty() {
            return None;
        }
        let side = if new.is_some() {
            after.side
        } else {
            before.side
        };
        let graph = side.bound.graph();
        let file = &self.path;
        let (kind, symbol, detail) = match tag {
            Some(tag) => (
                "label",
                format!("@ael-label {tag}"),
                format!("verifier label `@ael-label {tag}`"),
            ),
            None => (
                "file",
                file.clone(),
                format!("whole-file verifier (kind: file) `{file}`"),
            ),
        };
        let change_kind = match self.status {
            ImpactChangeStatus::Added => ImpactSymbolChangeKind::Added,
            ImpactChangeStatus::Deleted => ImpactSymbolChangeKind::Deleted,
            _ => ImpactSymbolChangeKind::BodyChanged,
        };
        let direct: Vec<_> = entities
            .into_iter()
            .map(|entity| {
                let edge = ImpactEvidenceEdge::new(
                    ImpactEdgeOrigin::DeclaredVerifier,
                    entity,
                    Some(detail.clone()),
                );
                ImpactEvidenceChain::for_entity(graph, entity, vec![edge], None)
            })
            .collect();
        let evidence = direct
            .iter()
            .flat_map(|chain| &chain.edges)
            .unique()
            .cloned()
            .collect();
        Some(ImpactSymbolChange {
            file: file.to_owned(),
            old_path: None,
            symbol,
            kind: kind.to_owned(),
            change: change_kind,
            signature_changed: false,
            body_changed: false,
            lines: [1, 1],
            old_lines: None,
            direct_obligations: direct,
            component_scope_obligations: Vec::new(),
            evidence,
            observed_importers: None,
        })
    }
}

fn is_missing_repo_file(bound: &BoundWorkspace<'_>, path: &str) -> bool {
    let norm = normalize_repo_path(path);
    !SpecDir::is_safe_relative_path(norm.as_ref()) || !bound.repo_files().contains(norm.as_ref())
}

impl ImpactSide<'_, '_, '_> {
    fn broken_anchors(&self) -> BTreeSet<(EntityKey, String)> {
        let mut broken = BTreeSet::new();
        if !self.has_spec {
            return broken;
        }
        let bound = self.bound;
        let graph = bound.graph();
        for (key, binding) in &graph.impl_bindings {
            let owned = bound.owned_files_for_entity(key);
            for code in &binding.code {
                let is_broken = match code {
                    CodeRef::Symbol(sym) => {
                        let (resolution, _) = if key.kind == EntityKind::Component {
                            bound.resolve_component_symbol(sym)
                        } else {
                            bound.resolve_scoped_symbol_ref(owned, sym)
                        };
                        !matches!(resolution, AnchorResolution::Unique(_))
                    }
                    CodeRef::File(file_ref) => is_missing_repo_file(bound, &file_ref.path),
                    CodeRef::Label(label_ref) => bound
                        .index()
                        .resolve_label(owned, label_ref.as_str())
                        .is_empty(),
                    CodeRef::Glob(_) | CodeRef::Package(_) => false,
                };
                if is_broken {
                    broken.insert((key.clone(), format!("code:{code}")));
                }
            }
            for verifier in &binding.verifiers {
                let is_broken = match verifier {
                    VerifierRef::Symbol(sym) => {
                        let (resolution, _) =
                            AnchorResolution::resolve_verification(bound.index(), sym);
                        !matches!(resolution, AnchorResolution::Unique(_))
                    }
                    VerifierRef::File(file_ref) => is_missing_repo_file(bound, &file_ref.path),
                    VerifierRef::Label(label_ref) => {
                        let scoped = bound.verifier_scoped_files(key);
                        bound
                            .index()
                            .resolve_label(&scoped, label_ref.as_str())
                            .is_empty()
                    }
                };
                if is_broken {
                    broken.insert((key.clone(), format!("verifier:{verifier:?}")));
                }
            }
        }
        broken
    }
}

type ImportEdges = BTreeMap<(String, String), BTreeSet<SourceLoc>>;

impl ImpactSnapshot<'_> {
    fn import_edges(&self, file: Option<&str>) -> ImportEdges {
        let mut edges = ImportEdges::new();
        let Some(file) = file.filter(|path| self.side.index.contains_file(path)) else {
            return edges;
        };
        let source_bytes = self.bytes.get(file).map(Vec::as_slice);
        let all_owners = if self.side.has_spec {
            self.side.bound.primary_file_components(file)
        } else {
            BTreeSet::new()
        };
        let is_mixed_file = self.side.has_spec
            && all_owners.len() > 1
            && !self.side.bound.file_all_symbol_owners(file).is_empty();
        let mut mixed_cache = crate::drift::MixedFileCache::default();
        for imp in self.side.index.file_imports(file) {
            let sample = SourceLoc {
                file: file.into(),
                line: imp.start_line() as u64,
            };
            if self.side.has_spec {
                let sources = if is_mixed_file {
                    self.side
                        .bound
                        .attribute_mixed_import_with_bytes(
                            file,
                            imp,
                            &all_owners,
                            source_bytes,
                            &mut mixed_cache,
                        )
                        .0
                } else {
                    all_owners.clone()
                };
                let targets = self.side.bound.import_components(imp);
                for source in sources {
                    for target in targets.keys() {
                        if source == *target {
                            continue;
                        }
                        edges
                            .entry((source.to_string(), target.to_string()))
                            .or_default()
                            .insert(sample.clone());
                    }
                }
            } else {
                let outcome = self.side.index.resolve_import_for_scan_outcome(imp);
                for (dest, _route) in outcome.resolution.reachable_files(imp) {
                    let dest_file = normalize_repo_path(&dest.file).into_owned();
                    edges
                        .entry((file.to_owned(), dest_file))
                        .or_default()
                        .insert(sample.clone());
                }
            }
        }
        edges
    }
}

fn declared_status(
    samples: &BTreeSet<SourceLoc>,
    workspace: Option<&Workspace>,
    from: &str,
    to: &str,
) -> ImportEdgeDeclaredStatus {
    let Some(workspace) = workspace else {
        return ImportEdgeDeclaredStatus::NoSpec;
    };
    let graph = &workspace.graph;
    let (Ok(from_key), Ok(to_key)) = (from.parse::<EntityKey>(), to.parse::<EntityKey>()) else {
        return ImportEdgeDeclaredStatus::NoSpec;
    };
    if from_key.kind != EntityKind::Component || to_key.kind != EntityKind::Component {
        return ImportEdgeDeclaredStatus::NoSpec;
    }
    if graph.component_forbids(&from_key).origin(&to_key).is_some() {
        let diagnostic = Diagnostic::new(Rule::ArchForbiddenDep, "forbidden import edge")
            .with_entity(from_key)
            .with_loc(samples.first().cloned());
        let mut diagnostics = vec![diagnostic];
        let report = workspace.apply_waivers(&mut diagnostics);
        if !report.waived.is_empty() {
            return ImportEdgeDeclaredStatus::Waived;
        }
        return ImportEdgeDeclaredStatus::Forbidden;
    }
    let ancestors = graph.component_ancestors(&to_key);
    if graph.outgoing(&from_key).iter().any(|edge| {
        edge.rel == EdgeRel::Uses && (edge.dst == to_key || ancestors.contains(&edge.dst))
    }) {
        ImportEdgeDeclaredStatus::AllowedUses
    } else {
        ImportEdgeDeclaredStatus::Undeclared
    }
}

type ImportPair = (Option<String>, Option<String>);

/// Include unchanged importers whose routing or ownership may have changed.
fn import_pairs(
    changes: &[RawFileChange],
    file_classes: &BTreeMap<String, ImpactFileClass>,
    before: &ImpactSide<'_, '_, '_>,
    after: &ImpactSide<'_, '_, '_>,
    raw_paths: &[String],
) -> BTreeSet<ImportPair> {
    let mut edge_pairs = BTreeSet::new();
    let mut changed_paths = BTreeSet::new();
    for change in changes {
        if !matches!(
            file_classes[&change.path],
            ImpactFileClass::Owned | ImpactFileClass::Unmodeled
        ) {
            continue;
        }
        let (old, new) = change.paths();
        changed_paths.extend(old);
        changed_paths.extend(new);
        edge_pairs.insert((old.map(str::to_owned), new.map(str::to_owned)));
    }
    let mut routing_files: BTreeSet<String> = after
        .index
        .routing_affected(before.index, raw_paths)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let spec_changed = raw_paths.iter().any(|path| path.starts_with(".ael/"));
    let mut changed_owners: BTreeSet<String> = BTreeSet::new();
    if before.has_spec && after.has_spec {
        for file in after.index.parsed_files() {
            if before.bound.file_components(file) != after.bound.file_components(file)
                || before.bound.primary_file_components(file)
                    != after.bound.primary_file_components(file)
            {
                changed_owners.insert(file.to_owned());
            }
        }
    }
    if spec_changed && !changed_owners.is_empty() {
        for file in after.index.parsed_files() {
            if changed_paths.contains(file)
                || routing_files.contains(file)
                || changed_owners.contains(file)
            {
                continue;
            }
            if after.index.file_imports(file).any(|imp| {
                after.index.resolve_import(imp).files.iter().any(|target| {
                    changed_owners.contains(normalize_repo_path(&target.file).as_ref())
                })
            }) {
                routing_files.insert(file.to_owned());
            }
        }
    }
    routing_files.extend(changed_owners);
    for file in routing_files {
        if after.index.contains_file(&file) && !changed_paths.contains(file.as_str()) {
            edge_pairs.insert((Some(file.clone()), Some(file)));
        }
    }
    edge_pairs
}

fn analyze_import_edges(
    edge_pairs: BTreeSet<ImportPair>,
    before: &ImpactSnapshot<'_>,
    after: &ImpactSnapshot<'_>,
) -> (Vec<ImportEdgeDelta>, Vec<ImportEdgeDelta>) {
    let mut added = ImportEdges::new();
    let mut removed = ImportEdges::new();
    let workspace = if after.side.has_spec {
        Some(after.side.workspace)
    } else if before.side.has_spec {
        Some(before.side.workspace)
    } else {
        None
    };

    for (old_path, new_path) in edge_pairs {
        let old = before.import_edges(old_path.as_deref());
        let new = after.import_edges(new_path.as_deref());
        for (out, present, other) in [(&mut added, &new, &old), (&mut removed, &old, &new)] {
            for (key, samples) in present {
                if !other.contains_key(key) {
                    out.entry(key.clone())
                        .or_default()
                        .extend(samples.iter().cloned());
                }
            }
        }
    }
    let to_rows = |map: ImportEdges, change| {
        map.into_iter()
            .map(|((from, to), samples)| ImportEdgeDelta {
                declared_status: declared_status(&samples, workspace, &from, &to),
                from,
                to,
                change,
                samples: samples
                    .into_iter()
                    .map(|loc| format!("{}:{}", loc.file.display(), loc.line))
                    .collect(),
            })
            .collect()
    };
    (
        to_rows(added, ImportEdgeChangeKind::Added),
        to_rows(removed, ImportEdgeChangeKind::Removed),
    )
}

fn spec_state(before: &ImpactSide<'_, '_, '_>, after: &ImpactSide<'_, '_, '_>) -> ImpactSpecState {
    if before.compile_errors.is_empty() && after.compile_errors.is_empty() {
        match (before.has_spec, after.has_spec) {
            (true, true) => ImpactSpecState::BothCompiled,
            (false, true) => ImpactSpecState::Added,
            (true, false) => ImpactSpecState::Removed,
            (false, false) => ImpactSpecState::None,
        }
    } else {
        ImpactSpecState::PartialCompile {
            base_errors: before.compile_errors.clone(),
            head_errors: after.compile_errors.clone(),
        }
    }
}

/// Assemble a complete [`DiffImpactReport`] from raw changes and both snapshots.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_diff_impact_report(
    base: &GitRev,
    head: &DiffTarget,
    paths: &[String],
    raw_changes: Vec<RawFileChange>,
    before: &ImpactSide<'_, '_, '_>,
    after: &ImpactSide<'_, '_, '_>,
    fidelity: Option<IndexFidelity>,
    degraded_notes: Vec<String>,
) -> DiffImpactReport {
    let state = spec_state(before, after);
    let partial = matches!(state, ImpactSpecState::PartialCompile { .. });
    let raw_paths: Vec<String> = raw_changes
        .iter()
        .flat_map(|change| std::iter::once(change.path.clone()).chain(change.old_path.clone()))
        .collect();
    let changes: Vec<RawFileChange> = raw_changes
        .into_iter()
        .filter(|change| change.matches_path_filter(paths))
        .collect();
    let mut file_rows = Vec::new();
    let mut file_classes = BTreeMap::new();
    for change in &changes {
        let (class, owners, previous_owners) = change.classify(before, after);
        file_classes.insert(change.path.clone(), class);
        file_rows.push(ImpactFileRow {
            path: change.path.clone(),
            old_path: change.old_path.clone(),
            status: change.status,
            class,
            owners,
            previous_owners,
        });
    }
    let mut before_paths = BTreeSet::new();
    let mut after_paths = BTreeSet::new();
    for change in &changes {
        let (old, new) = change.paths();
        before_paths.extend(old.map(str::to_owned));
        after_paths.extend(new.map(str::to_owned));
    }
    let pairs = import_pairs(&changes, &file_classes, before, after, &raw_paths);
    for (old, new) in &pairs {
        before_paths.extend(old.iter().cloned());
        after_paths.extend(new.iter().cloned());
    }
    let base_snapshot = ImpactSnapshot::new(before, &before_paths);
    let head_snapshot = ImpactSnapshot::new(after, &after_paths);

    let mut symbols = Vec::new();
    for change in &changes {
        let class = file_classes[&change.path];
        let mut rows = change.changed_symbols(class, &base_snapshot, &head_snapshot);
        let (old_file, new_file) = change.paths();
        for tag in changed_label_tags(before.index, old_file, after.index, new_file) {
            rows.extend(change.verifier_change(&base_snapshot, &head_snapshot, Some(&tag)));
        }
        if rows.is_empty() {
            rows.extend(change.verifier_change(&base_snapshot, &head_snapshot, None));
        }
        symbols.extend(rows);
    }
    symbols.sort_by(|a, b| {
        (&a.file, &a.symbol, a.lines, a.change).cmp(&(&b.file, &b.symbol, b.lines, b.change))
    });
    symbols.dedup();
    let (added_import_edges, removed_import_edges) =
        analyze_import_edges(pairs, &base_snapshot, &head_snapshot);
    let has_forbidden_edge_additions = added_import_edges
        .iter()
        .any(|edge| edge.declared_status == ImportEdgeDeclaredStatus::Forbidden);
    let has_broken_anchors = !after.broken_anchors().is_subset(&before.broken_anchors());
    let has_breaking_changes = has_forbidden_edge_additions || has_broken_anchors;

    let mut unmodeled = Vec::new();
    let mut unmodeled_keys = BTreeSet::new();
    let mut push_unmodeled = |row: UnmodeledChangeRow| {
        let key = (row.file.clone(), row.symbol.clone(), row.kind);
        if unmodeled_keys.insert(key) {
            unmodeled.push(row);
        }
    };
    let head_model_available = after.has_spec && (!partial || after.compile_errors.is_empty());
    for row in &file_rows {
        if matches!(
            row.class,
            ImpactFileClass::Spec | ImpactFileClass::NonSource | ImpactFileClass::Ignored
        ) {
            continue;
        }
        if !partial && !after.has_spec {
            push_unmodeled(UnmodeledChangeRow {
                file: row.path.clone(),
                symbol: None,
                kind: UnmodeledChangeKind::NoSpec,
                reason: "no compiled spec on head; source/import/test impact only".to_owned(),
            });
        } else if partial && (!head_model_available || row.status == ImpactChangeStatus::Deleted) {
            push_unmodeled(UnmodeledChangeRow {
                file: row.path.clone(),
                symbol: None,
                kind: UnmodeledChangeKind::ModelUnavailable,
                reason: "partial spec compilation; ownership and obligation evidence is incomplete"
                    .to_owned(),
            });
        } else if row.class == ImpactFileClass::Unmodeled {
            push_unmodeled(UnmodeledChangeRow {
                file: row.path.clone(),
                symbol: None,
                kind: UnmodeledChangeKind::UnownedFile,
                reason: "production source has no owning component on head".to_owned(),
            });
        }
    }
    if head_model_available {
        for symbol in &symbols {
            if partial && symbol.change == ImpactSymbolChangeKind::Deleted {
                continue;
            }
            let class = file_classes
                .get(&symbol.file)
                .copied()
                .unwrap_or(ImpactFileClass::Unmodeled);
            if matches!(class, ImpactFileClass::Owned | ImpactFileClass::Test)
                && symbol.direct_obligations.is_empty()
            {
                push_unmodeled(UnmodeledChangeRow {
                    file: symbol.file.clone(),
                    symbol: Some(symbol.symbol.clone()),
                    kind: UnmodeledChangeKind::UnanchoredSymbol,
                    reason: "changed symbol has no direct spec anchor; file/component obligations may still apply".to_owned(),
                });
            }
        }
    }

    // Use the same path filter, pinned snapshots and verifier indexes as symbol impact.
    let changed_obligations = if after.has_spec && !partial {
        let touched = collect_touched_entities(
            &changes,
            before,
            after,
            &base_snapshot.verifiers,
            &head_snapshot.verifiers,
            |change| change.changed_lines(&base_snapshot.bytes, &head_snapshot.bytes),
        );
        Some(ImpactObligationsSummary::build(after, &touched, &unmodeled))
    } else {
        None
    };

    DiffImpactReport {
        changed_obligations,
        base: base.clone(),
        head: head.clone(),
        paths: paths.to_vec(),
        files: file_rows,
        symbols,
        added_import_edges,
        removed_import_edges,
        unmodeled_changes: unmodeled,
        has_forbidden_edge_additions,
        has_broken_anchors,
        has_breaking_changes,
        honesty: ImpactHonesty {
            spec_state: state,
            signature_method: "AST-normalized signature comparison (same normalization as pins); macro-generated signatures may be missed".to_owned(),
            importers_note: "import-level only; does not prove runtime invocation".to_owned(),
            fidelity,
            degraded_notes,
        },
    }
}

fn span_intersects_lines(span: &SymbolSpan, lines: &BTreeSet<usize>) -> bool {
    if lines.is_empty() {
        return false;
    }
    let start = span.start_line();
    let end = span.end_line();
    lines.iter().any(|&line| line >= start && line <= end)
}

fn collect_touched_entities(
    raw_changes: &[RawFileChange],
    before: &ImpactSide<'_, '_, '_>,
    after: &ImpactSide<'_, '_, '_>,
    before_verifiers: &VerifierIndex,
    after_verifiers: &VerifierIndex,
    mut changed_lines: impl FnMut(&RawFileChange) -> ChangedLines,
) -> BTreeSet<EntityKey> {
    let mut seeds: BTreeSet<EntityKey> = BTreeSet::new();
    let spec_changed = raw_changes.iter().any(RawFileChange::is_spec);
    if spec_changed {
        let before_graph = &before.workspace.graph;
        let after_graph = &after.workspace.graph;
        let keys: BTreeSet<EntityKey> = before_graph
            .entities
            .keys()
            .chain(after_graph.entities.keys())
            .cloned()
            .collect();
        for key in keys {
            let before_entity = before_graph.entities.get(&key);
            let after_entity = after_graph.entities.get(&key);
            // Source coordinates can move when a different declaration is edited.
            let changed = match (before_entity, after_entity) {
                (Some(old), Some(new)) if old.loc != new.loc => {
                    let mut comparable = old.clone();
                    comparable.loc.clone_from(&new.loc);
                    comparable != *new
                }
                _ => before_entity != after_entity,
            };
            if changed {
                seeds.insert(key.clone());
                continue;
            }
            // Binding declaration lines shift with unrelated spec edits; compare semantics only.
            let bindings_changed = match (
                before_graph.impl_bindings.get(&key),
                after_graph.impl_bindings.get(&key),
            ) {
                (Some(old), Some(new)) => {
                    let mut old = old.clone();
                    let mut new = new.clone();
                    old.locs.clear();
                    new.locs.clear();
                    old != new
                }
                (old, new) => old != new,
            };
            if bindings_changed {
                seeds.insert(key.clone());
                continue;
            }
            let before_edges = (before_graph.outgoing(&key), before_graph.incoming(&key));
            let after_edges = (after_graph.outgoing(&key), after_graph.incoming(&key));
            if before_edges != after_edges {
                seeds.insert(key);
            }
        }
    }

    for change in raw_changes {
        if change.is_spec() {
            continue;
        }
        let (before_file, after_file) = change.paths();
        let lines = changed_lines(change);
        let tags = changed_label_tags(before.index, before_file, after.index, after_file);
        for (side, file, verifiers, edited) in [
            (before, before_file, before_verifiers, &lines.old),
            (after, after_file, after_verifiers, &lines.new),
        ] {
            let Some(file) = file else { continue };
            for span in decl_spans(side.index, file) {
                if !span_intersects_lines(span, edited) {
                    continue;
                }
                seeds.extend(side.bound.concrete_owners(span).cloned());
                seeds.extend(side.bound.symbol_owners(span).into_iter().cloned());
                if let Some(found) = verifiers.for_span(span) {
                    seeds.extend(found.iter().cloned());
                }
            }
            // Resolved sites constrain repeated label names to the binding's ownership scope.
            if let Some(bindings) = side.bound.file_bindings(file) {
                for site in &bindings.sites {
                    if site.label.as_ref().is_none_or(|label| {
                        edited.contains(&label.line) || tags.contains(&label.tag)
                    }) {
                        seeds.insert(site.entity.parse().expect("binding site has an entity key"));
                    }
                }
            }
            if let Some(found) = verifiers.file.get(file) {
                seeds.extend(found.iter().cloned());
            }
            for tag in &tags {
                if let Some(found) = verifiers.for_file(file, Some(tag)) {
                    seeds.extend(found.iter().cloned());
                }
            }
        }
    }

    // Expand anchored seeds through applicable obligations (satisfies/preserves/scope).
    let mut touched = BTreeSet::new();
    let mut queue: Vec<EntityKey> = seeds.into_iter().collect();
    while let Some(key) = queue.pop() {
        if !touched.insert(key.clone()) {
            continue;
        }
        let graph = if after.workspace.graph.entities.contains_key(&key) {
            &after.workspace.graph
        } else {
            &before.workspace.graph
        };
        if !graph.entities.contains_key(&key) {
            continue;
        }
        for edge in graph.outgoing(&key) {
            if matches!(
                edge.rel,
                EdgeRel::Parent
                    | EdgeRel::Satisfies
                    | EdgeRel::Preserves
                    | EdgeRel::Sanitizes
                    | EdgeRel::Component
            ) {
                queue.push(edge.dst.clone());
            }
        }
        for edge in graph.incoming(&key) {
            if edge.rel == EdgeRel::Scope {
                queue.push(edge.src.clone());
            }
        }
    }
    touched
}

/// Load manifest-only `[ael]` settings from a revision's `.ael/kcl.mod`, when present.
pub(crate) fn revision_manifest_workspace(git: &GitRepo<'_>, rev: &GitRev) -> Option<Workspace> {
    let repo = git.open_repo().ok()?;
    let tree = git.ael_tree(&repo, rev.as_str()).ok()??;
    let entry = tree.lookup_entry_by_path("kcl.mod").ok()??;
    if !entry.mode().is_blob() {
        return None;
    }
    let blob = entry.object().ok()?;
    let text = std::str::from_utf8(&blob.data).ok()?;
    let dir = tempfile::tempdir().ok()?;
    let ael_dir = dir.path().join(".ael");
    std::fs::create_dir_all(&ael_dir).ok()?;
    std::fs::write(ael_dir.join("kcl.mod"), text).ok()?;
    let mut manifest = ael_kcl::KclManifest::load(&ael_dir).ok()?;
    let settings = manifest.take_index_settings().ok()?;
    Some(Workspace {
        settings,
        ..Workspace::default()
    })
}

/// Whether a revision tree contains at least one authored `.k` file under `.ael/`.
pub(crate) fn revision_has_authored_spec(git: &GitRepo<'_>, rev: &GitRev) -> EngineResult<bool> {
    let repo = git.open_repo().map_err(EngineError::Git)?;
    let Some(tree) = git
        .ael_tree(&repo, rev.as_str())
        .map_err(EngineError::Git)?
    else {
        return Ok(false);
    };
    let entries = tree
        .traverse()
        .breadthfirst
        .files()
        .map_err(|err| EngineError::Git(anyhow::Error::new(err)))?;
    for entry in entries {
        let Ok(path) = std::str::from_utf8(entry.filepath.as_ref()) else {
            continue;
        };
        if !path.ends_with(".k") {
            continue;
        }
        if path.starts_with(".gen/") || path.starts_with(".git/") {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

fn rename_suffix(old: Option<&str>) -> String {
    old.map(|old| format!(" (from `{old}`)"))
        .unwrap_or_default()
}

fn lower_debug(value: &impl std::fmt::Debug) -> String {
    format!("{value:?}").to_ascii_lowercase()
}

/// Render a [`DiffImpactReport`] as concise Markdown.
#[must_use]
pub fn render_diff_impact_markdown(report: &DiffImpactReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Diff impact: {}..{}", report.base, report.head);
    let _ = writeln!(
        out,
        "\nSpec state: `{}` | Breaking: {} | Forbidden edge additions: {} | Broken anchors: {}",
        report.honesty.spec_state.label(),
        report.has_breaking_changes,
        report.has_forbidden_edge_additions,
        report.has_broken_anchors
    );
    if let ImpactSpecState::PartialCompile {
        base_errors,
        head_errors,
    } = &report.honesty.spec_state
    {
        if !base_errors.is_empty() {
            let _ = writeln!(out, "- Base compile errors: {}", base_errors.join("; "));
        }
        if !head_errors.is_empty() {
            let _ = writeln!(out, "- Head compile errors: {}", head_errors.join("; "));
        }
    }
    let _ = writeln!(out, "- Signatures: {}", report.honesty.signature_method);
    let partial_availability = report
        .symbols
        .iter()
        .filter_map(|symbol| symbol.observed_importers.as_ref()?.availability.as_deref())
        .next();
    if let Some(availability) = partial_availability {
        let _ = writeln!(
            out,
            "- Importers: {} (availability: {availability})",
            report.honesty.importers_note
        );
    } else {
        let _ = writeln!(out, "- Importers: {}", report.honesty.importers_note);
    }
    for note in &report.honesty.degraded_notes {
        let _ = writeln!(out, "- Degraded: {note}");
    }

    let _ = writeln!(out, "\n## Changed files ({})", report.files.len());
    if report.files.is_empty() {
        out.push_str("- None.\n");
    }
    for row in &report.files {
        let rename = rename_suffix(row.old_path.as_deref());
        let owners = if row.owners.is_empty() {
            String::new()
        } else {
            format!(" — owners: {}", row.owners.join(", "))
        };
        let previous = if row.previous_owners.is_empty() || row.previous_owners == row.owners {
            String::new()
        } else {
            format!(" — previous owners: {}", row.previous_owners.join(", "))
        };
        let _ = writeln!(
            out,
            "- `{}`{rename} [{}] {}{owners}{previous}",
            row.path,
            lower_debug(&row.status),
            lower_debug(&row.class)
        );
    }

    if let Some(summary) = &report.changed_obligations {
        let _ = writeln!(
            out,
            "\n## Changed obligations ({} at head, advisory)",
            summary.touched.len()
        );
        for (status, count) in &summary.status_counts {
            let _ = write!(out, " {status} {count}");
        }
        if !summary.touched.is_empty() {
            out.push_str(" | precision");
            for (precision, count) in &summary.precision_counts {
                let _ = write!(out, " {precision} {count}");
            }
            out.push('\n');
        }
        for row in &summary.touched {
            let _ = writeln!(
                out,
                "- `{}` — {}, {} ({} verifiers, {} gaps)",
                row.entity, row.status, row.evidence_precision, row.verifier_count, row.gap_count
            );
        }
        if !summary.uncovered_paths.is_empty() {
            let _ = writeln!(
                out,
                "Uncovered paths: {}",
                crate::render::code_list(summary.uncovered_paths.iter())
            );
        }
    }

    let mut unique_direct_obligations: BTreeSet<(String, String)> = BTreeSet::new();
    let mut unique_component_obligations: BTreeSet<(String, String)> = BTreeSet::new();
    let _ = writeln!(out, "\n## Changed symbols ({})", report.symbols.len());
    if report.symbols.is_empty() {
        out.push_str("- None.\n");
    }
    for symbol in &report.symbols {
        let rename = rename_suffix(symbol.old_path.as_deref());
        let _ = writeln!(
            out,
            "\n### `{}` ({}, {}){rename}",
            symbol.symbol,
            symbol.kind,
            lower_debug(&symbol.change)
        );
        let _ = writeln!(
            out,
            "- `{}`:{} (signature_changed={}, body_changed={})",
            symbol.file, symbol.lines[0], symbol.signature_changed, symbol.body_changed
        );
        if !symbol.direct_obligations.is_empty() {
            let mut seen_targets = BTreeSet::new();
            let mut targets = Vec::new();
            for chain in &symbol.direct_obligations {
                unique_direct_obligations
                    .insert((chain.target.clone(), render_chain_edges(&chain.edges)));
                if seen_targets.insert(chain.target.as_str()) {
                    targets.push(format!("`{}`", chain.target));
                }
            }
            let _ = writeln!(out, "- Direct obligations: {}", targets.join(", "));
        }
        for chain in &symbol.component_scope_obligations {
            unique_component_obligations
                .insert((chain.target.clone(), render_chain_edges(&chain.edges)));
        }
        if let Some(importers) = &symbol.observed_importers {
            let _ = writeln!(
                out,
                "- Observed importers: {} production, {} test",
                importers.production_count, importers.test_count
            );
        }
    }

    for (title, obligations) in [
        ("Direct obligations", &unique_direct_obligations),
        ("Component scope obligations", &unique_component_obligations),
    ] {
        if obligations.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n## {title} ({} unique)", obligations.len());
        for (target, chain) in obligations {
            let _ = writeln!(out, "- `{target}`: {chain}");
        }
    }

    for (title, edges) in [
        ("Added import edges", &report.added_import_edges),
        ("Removed import edges", &report.removed_import_edges),
    ] {
        let _ = writeln!(out, "\n## {title} ({})", edges.len());
        if edges.is_empty() {
            out.push_str("- None.\n");
        }
        for edge in edges {
            let samples = if edge.samples.is_empty() {
                String::new()
            } else {
                format!(" — {}", edge.samples.join(", "))
            };
            let _ = writeln!(
                out,
                "- `{}` → `{}` [{}]{samples}",
                edge.from,
                edge.to,
                lower_debug(&edge.declared_status)
            );
        }
    }

    let _ = writeln!(
        out,
        "\n## Unmodeled changes ({}) (advisory; unanchored ≠ unaffected)",
        report.unmodeled_changes.len()
    );
    if report.unmodeled_changes.is_empty() {
        out.push_str("- None.\n");
    }
    let mut unanchored_by_file: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for row in &report.unmodeled_changes {
        if row.kind == UnmodeledChangeKind::UnanchoredSymbol
            && let Some(symbol) = row.symbol.as_deref()
        {
            unanchored_by_file
                .entry(row.file.as_str())
                .or_default()
                .push(symbol);
            continue;
        }
        let kind = lower_debug(&row.kind);
        let symbol = row
            .symbol
            .as_deref()
            .map(|symbol| format!(" `{symbol}`"))
            .unwrap_or_default();
        let _ = writeln!(out, "- `{}`{symbol} [{kind}] — {}", row.file, row.reason);
    }
    for (file, symbols) in unanchored_by_file {
        let joined = symbols
            .iter()
            .map(|s| format!("`{s}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "- `{file}` [unanchoredsymbol] ({} symbols: {joined} — file/component obligations may still apply)",
            symbols.len()
        );
    }
    out
}

fn render_chain_edges(edges: &[ImpactEvidenceEdge]) -> String {
    edges
        .iter()
        .map(|edge| {
            let omit_detail = matches!(
                edge.origin,
                ImpactEdgeOrigin::DeclaredGap | ImpactEdgeOrigin::DeclaredCode
            );
            let detail = if omit_detail {
                String::new()
            } else {
                edge.detail
                    .as_deref()
                    .map(|detail| format!(" ({detail})"))
                    .unwrap_or_default()
            };
            format!("{} `{}`{detail}", edge.origin.label(), edge.target)
        })
        .collect::<Vec<_>>()
        .join(" → ")
}
