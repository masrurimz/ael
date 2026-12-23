//! Pure-Rust file-local edit contract wire DTOs shared between `ael-engine` and `ael-wasm`.

mod obligations;
mod scope;

pub use obligations::{
    ContractEvidence, ContractObligations, EditContractFrame, FileObligationInputs,
};
pub use scope::{OwnerScope, ScopedRules};
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::reference_ids;
use crate::entity::{ConfigGate, Effect, EntityKey, EntityKind};
use crate::graph::{EdgeRel, Graph, ParsedBound};
use crate::views::dependency::DependencyDto;
use crate::views::history::HistoryAssumption;
use crate::views::map::CorpusStatus;

/// Edit contracts and per-file errors in request order.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EditContractBatch {
    pub corpus_status: CorpusStatus,
    pub items: Vec<EditContractItem>,
}

/// Single item in an [`EditContractBatch`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EditContractItem {
    Ok {
        file: String,
        contract: Box<EditContract>,
    },
    Error {
        file: String,
        error: ItemError,
    },
}

/// Per-item error payload shared by batch contract and history reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ItemError {
    pub code: ItemErrorCode,
    pub message: String,
}

impl ItemError {
    #[must_use]
    pub fn new(code: ItemErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn workspace(error: impl std::fmt::Display) -> Self {
        Self::new(ItemErrorCode::WorkspaceError, error.to_string())
    }
}

/// Machine-readable error code for a failed item in a batch report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ItemErrorCode {
    OutsideRepo,
    InvalidPath,
    UnknownTarget,
    AmbiguousTarget,
    WorkspaceError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UnverifiedGap {
    pub entity: String,
    pub reason: String,
    pub partial: bool,
}

impl UnverifiedGap {
    pub fn collect<'a>(
        graph: &Graph,
        subjects: impl IntoIterator<Item = &'a EntityKey>,
    ) -> Vec<Self> {
        let mut gaps = Vec::new();
        for key in subjects {
            if let Some(binding) = graph.impl_bindings.get(key) {
                gaps.extend(binding.gaps.iter().map(|gap| Self {
                    entity: key.to_string(),
                    reason: gap.reason.clone(),
                    partial: binding.has_verifiers(),
                }));
            }
        }
        gaps
    }
}

/// Production ownership eligibility is independent of which globs match a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OwnershipOutcome {
    Owned,
    UnownedWillFail,
    Ignored,
    Test,
    Irrelevant,
    NonSource,
    Directory,
    SourceUnavailable,
}

/// Local obligations for a repository file or directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EditContract {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<ScopedRuleDto>,
    pub canonical: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    pub kind: FileKind,
    pub ownership: OwnershipOutcome,
    pub exists: bool,
    pub owners: Vec<OwnerRef>,
    /// Per-symbol ownership for files with explicit `impl.symbol(...)` claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_owners: Vec<SymbolOwnerDto>,
    pub boundaries_enforced: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbids: Vec<ForbidRuleDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden_effects: Vec<EffectForbidDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<DependencyDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<AnchoredSymbolDto>,
    /// Code attached to the whole file or a labeled section, independent of symbol ownership.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_bindings: Vec<CodeBindingDto>,
    /// One body per operation, keyed by the IDs in `anchors` and `code_bindings`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operations: BTreeMap<String, OperationContractDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<ScopedRuleDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<ScopedRuleDto>,
    /// One definition for each resolved assumption referenced by the file's invariants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<HistoryAssumption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifiers: Vec<BoundVerifierDto>,
    /// Verifiers of the owning components and of the rules scoped to them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub component_verifiers: Vec<BoundVerifierDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_gaps: Vec<UnverifiedGap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub under_test: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<DecisionRefDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<ContractNoteDto>,
    /// Other entities in scope that the contract does not list, for `ael inspect`.
    #[serde(default, skip_serializing_if = "AlsoInScopeDto::is_empty")]
    pub also_in_scope: AlsoInScopeDto,
    /// Focused symbol details when queried via `FILE#SYMBOL` or `--symbol NAME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_symbol: Option<SymbolContractFocusDto>,
    /// Test-file verifier protection summary when this file is a test/verifier or has claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_protection: Option<TestFileProtectionDto>,
}

/// Protection summary for a test or verifier file projected onto an edit contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestFileProtectionDto {
    /// One of: `whole_file`, `symbol_pinned`, `unpinned`.
    pub protection: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub whole_file_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_symbols: Vec<String>,
}

/// Observed import-level consumers of a queried symbol or file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObservedImportersSummaryDto {
    pub production_count: usize,
    pub test_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<String>,
    pub note: String,
    /// Import-resolution availability for the target language: `available`, `partial`, or `unsupported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<String>,
}

/// Focused details for a single symbol queried through `ael contract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SymbolContractFocusDto {
    /// Clean repo-relative path without `#symbol`.
    pub file: String,
    /// Canonical qualified symbol name.
    pub symbol: String,
    /// AST symbol kind.
    pub kind: String,
    /// Inclusive source line range.
    pub lines: [usize; 2],
    pub is_test_entry: bool,
    /// Resolved symbol owners (`BoundWorkspace::symbol_owners`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    /// Entities binding this symbol via `code` or `verifiers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_entities: Vec<String>,
    /// Verifiers for entities anchored on this symbol, or for claims verified by a test symbol.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_verifiers: Vec<BoundVerifierDto>,
    pub observed_importers: ObservedImportersSummaryDto,
}

/// IDs of entities in scope beyond the contract's own sections, by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AlsoInScopeDto {
    /// Operations of the owning components, and operations that local operations call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<String>,
    /// Invariants that scope, or are preserved by, anything in scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<String>,
    /// Constraints that scope, or are preserved by, anything in scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<String>,
    /// Decisions that govern anything in scope or are motivated by its rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<String>,
}

impl AlsoInScopeDto {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups().iter().all(|(_, ids)| ids.is_empty())
    }

    #[must_use]
    pub fn groups(&self) -> [(&'static str, &[String]); 4] {
        [
            ("Operations", &self.operations),
            ("Invariants", &self.invariants),
            ("Constraints", &self.constraints),
            ("Decisions", &self.decisions),
        ]
    }
}

/// Classification of a file or directory target in an [`EditContract`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, strum::Display)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FileKind {
    Directory,
    Source,
    Test,
    Irrelevant,
    Other,
}

/// How a component claims a file in an [`EditContract`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OwnerClaim {
    #[default]
    Glob,
    File,
    Symbol,
}

impl OwnerClaim {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_glob(&self) -> bool {
        matches!(self, Self::Glob)
    }
}

/// Owning component metadata for a file in an [`EditContract`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OwnerRef {
    pub entity: String,
    /// The most specific matching glob. Empty for exact file or symbol ownership.
    pub glob: String,
    /// Explicit claim precedence when it is not a matching glob.
    #[serde(default, skip_serializing_if = "OwnerClaim::is_glob")]
    pub claim: OwnerClaim,
    /// Exact `impl.file(...)` path when this component claims the file directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Declarations in this file explicitly claimed via `impl.symbol(...)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    pub primary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl OwnerRef {
    /// Compact Markdown label describing the component's ownership claim.
    #[must_use]
    pub fn claim_label(&self) -> String {
        match self.claim {
            OwnerClaim::Glob if self.glob.is_empty() => "anchor binding".to_owned(),
            OwnerClaim::Glob => format!("`{}`", self.glob),
            OwnerClaim::File => {
                let path = self.file.as_deref().unwrap_or(&self.glob);
                format!("file `{path}`")
            }
            OwnerClaim::Symbol => {
                let symbols = self
                    .symbols
                    .iter()
                    .map(|symbol| format!("`{symbol}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("symbols {symbols}")
            }
        }
    }
}

/// Ownership of one declaration in a file with explicit `impl.symbol(...)` claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SymbolOwnerDto {
    pub symbol: String,
    pub lines: [usize; 2],
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

/// Forbidden dependency rule projected onto a file's edit contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ForbidRuleDto {
    pub target: String,
    pub declared_by: String,
    pub reason: Option<String>,
    pub per: Vec<String>,
}

/// Forbidden runtime effects projected onto a file's edit contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EffectForbidDto {
    pub entity: String,
    pub title: String,
    pub effects: Vec<Effect>,
}

impl EffectForbidDto {
    /// Include callers whose restrictions extend to a local operation or flow.
    /// Incoming step edges include error handlers.
    #[must_use]
    pub fn for_file(graph: &Graph, local: &BTreeSet<&EntityKey>) -> Vec<Self> {
        let mut reachable = BTreeSet::new();
        let mut pending: Vec<_> = local
            .iter()
            .copied()
            .filter(|key| matches!(key.kind, EntityKind::Operation | EntityKind::Flow))
            .collect();
        while let Some(key) = pending.pop() {
            if reachable.insert(key) {
                pending.extend(
                    graph
                        .incoming(key)
                        .iter()
                        .filter(|edge| {
                            matches!(
                                (&edge.rel, edge.src.kind),
                                (EdgeRel::Steps, EntityKind::Flow)
                                    | (EdgeRel::Calls, EntityKind::Operation)
                            )
                        })
                        .map(|edge| &edge.src),
                );
            }
        }

        reachable
            .into_iter()
            .filter_map(|key| {
                let entity = graph.entities.get(key)?;
                let effects = if let Some(op) = entity.as_operation() {
                    &op.effects
                } else {
                    &entity.as_flow()?.effects
                };
                (!effects.forbids.is_empty()).then(|| Self {
                    entity: key.to_string(),
                    title: entity.title.clone(),
                    effects: effects.forbids.iter().copied().collect(),
                })
            })
            .collect()
    }
}

/// A whole-file binding has no label and carries no implied signature or line number.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CodeBindingDto {
    pub entity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<CodeLabelDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CodeLabelDto {
    pub tag: String,
    pub line: usize,
}

/// Keep typed keys for graph traversal alongside the binding sites used by the reader.
#[derive(Default)]
pub struct FileBindings<'a> {
    pub entities: BTreeSet<&'a EntityKey>,
    pub sites: Vec<CodeBindingDto>,
}

impl<'a> FileBindings<'a> {
    pub fn bind(
        &mut self,
        entity: &'a EntityKey,
        label: Option<CodeLabelDto>,
        purpose: Option<&str>,
    ) {
        self.entities.insert(entity);
        self.sites.push(CodeBindingDto {
            entity: entity.to_string(),
            label,
            purpose: purpose.map(str::to_owned),
        });
    }
}

/// All bindings for one symbol, including distinct purposes declared by the same entity.
#[derive(Default)]
pub struct SymbolBindings<'a> {
    by_owner: BTreeMap<&'a EntityKey, Vec<&'a str>>,
}

impl<'a> SymbolBindings<'a> {
    pub fn bind(&mut self, owner: &'a EntityKey, purpose: Option<&'a str>) {
        let purposes = self.by_owner.entry(owner).or_default();
        if let Some(text) = purpose
            && !purposes.contains(&text)
        {
            purposes.push(text);
        }
    }

    pub fn owners(&self) -> impl Iterator<Item = &'a EntityKey> + '_ {
        self.by_owner.keys().copied()
    }

    /// Distinct declared purposes for one owner, joined for compact display.
    #[must_use]
    pub fn purpose_for(&self, owner: &EntityKey) -> Option<String> {
        let texts = self.by_owner.get(owner)?;
        (!texts.is_empty()).then(|| texts.join("; "))
    }

    /// Project declared bindings. A source index supplies the span, signature and pin state.
    #[must_use]
    pub fn anchor(&self, symbol: String) -> AnchoredSymbolDto {
        let entities: Vec<_> = self.owners().map(ToString::to_string).collect();
        let purposes = self
            .by_owner
            .iter()
            .filter(|(_, texts)| !texts.is_empty())
            .map(|(key, texts)| {
                (
                    key.to_string(),
                    texts.iter().copied().map(str::to_owned).collect(),
                )
            })
            .collect();
        AnchoredSymbolDto {
            symbol,
            lines: [0, 0],
            signature: None,
            pin_state: PinState::Unavailable,
            entities,
            purposes,
        }
    }
}

/// Source symbol anchored by one or more AEL entities in a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnchoredSymbolDto {
    pub symbol: String,
    /// Inclusive source lines, or `[0, 0]` for an explicit file binding without a source index.
    pub lines: [usize; 2],
    pub entities: Vec<String>,
    pub signature: Option<String>,
    pub pin_state: PinState,
    /// Distinct purposes per owner. An owner with no purpose has no entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub purposes: BTreeMap<String, Vec<String>>,
}

/// Signature pin status for an [`AnchoredSymbolDto`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, strum::Display,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PinState {
    Unavailable,
    Match,
    Unpinned,
    SignatureChanged,
}

impl PinState {
    /// How the contract names this state next to a pinned symbol.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "no pin file",
            Self::Match => "signature pinned",
            Self::Unpinned => "not pinned yet",
            Self::SignatureChanged => "signature differs from pins",
        }
    }
}

/// Caller contract for one operation bound to a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OperationContractDto {
    pub title: String,
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ConfigGate>,
    /// Effects declared here. Restrictions inherited from callers apply to the file separately.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub direct_effects: BTreeSet<Effect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub satisfies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserves: Vec<String>,
    pub pre: Vec<String>,
    pub post: Vec<String>,
    pub errors: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl OperationContractDto {
    /// Project the operations bound to this file, including those sharing a symbol.
    #[must_use]
    pub fn for_entities<'a>(
        graph: &Graph,
        local: impl IntoIterator<Item = &'a EntityKey>,
    ) -> BTreeMap<String, Self> {
        local
            .into_iter()
            .filter_map(|key| {
                let entity = graph.entities.get(key)?;
                let operation = entity.as_operation()?;
                Some((
                    key.to_string(),
                    Self {
                        title: entity.title.clone(),
                        statement: entity.statement.clone(),
                        description: entity.description.clone(),
                        rationale: entity.rationale.clone(),
                        when: operation.when.clone(),
                        direct_effects: operation.effects.has.clone(),
                        satisfies: reference_ids(&operation.satisfies),
                        preserves: reference_ids(&operation.preserves),
                        pre: operation.pre.clone(),
                        post: operation.post.clone(),
                        errors: operation.errors.clone(),
                        extra: entity.extra.clone(),
                    },
                ))
            })
            .collect()
    }
}

/// Invariant or constraint scoped to bound code, the owning component, or an ancestor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScopedRuleDto {
    pub entity: String,
    pub title: String,
    pub category: String,
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    pub scope: ScopeLevel,
    pub via: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ConfigGate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bounds: Vec<ParsedBound>,
}

/// Specificity level at which a rule applies to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ScopeLevel {
    Symbol,
    /// Local code identified by a whole-file or label binding.
    Binding,
    Component,
    Ancestor,
}

/// Bound verifier projected onto a file's edit contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BoundVerifierDto {
    pub entity: String,
    pub kind: String,
    pub target: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_state: Option<PinState>,
}

impl BoundVerifierDto {
    /// Source contracts list checks on local code. A test or proof can itself be
    /// a verifier, even without any code anchors.
    #[must_use]
    pub fn for_file(
        kind: FileKind,
        direct: impl FnOnce() -> Vec<Self>,
        at_path: impl FnOnce() -> Vec<Self>,
    ) -> Vec<Self> {
        let mut attached = if matches!(kind, FileKind::Test | FileKind::Irrelevant) {
            Vec::new()
        } else {
            direct()
        };
        if matches!(kind, FileKind::Test | FileKind::Other) {
            for verifier in at_path() {
                if !attached
                    .iter()
                    .any(|known| known.identity() == verifier.identity())
                {
                    attached.push(verifier);
                }
            }
        }
        attached
    }

    fn identity(&self) -> (&str, &str, Option<&str>, Option<usize>) {
        (&self.entity, &self.target, self.file.as_deref(), self.line)
    }

    /// Preserve the authored target even when the index resolves a different location.
    #[must_use]
    pub fn declared(owner: &EntityKey, verifier: &crate::VerifierRef) -> Self {
        Self {
            entity: owner.to_string(),
            kind: verifier.kind().to_string(),
            target: verifier.display_target(),
            file: verifier.file_path().map(str::to_owned),
            line: None,
            purpose: verifier.purpose().map(str::to_owned),
            pin_state: None,
        }
    }
}

/// Governing decision reference projected onto a file's edit contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DecisionRefDto {
    pub entity: String,
    pub via: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
}

/// Informational note attached to an [`EditContract`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContractNoteDto {
    pub code: ContractNoteCode,
    pub message: String,
}

/// Machine-readable code for a [`ContractNoteDto`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ContractNoteCode {
    Unowned,
    SourceUnavailable,
    TestsNotBoundaryChecked,
    IrrelevantFile,
    SiblingComponentNotMatched,
    IgnoredFile,
    UnboundSymbols,
}
