//! Canonical graph-derived edit-contract obligations shared by `ael-engine` and `ael-wasm`.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AnchoredSymbolDto, BoundVerifierDto, ContractNoteDto, DecisionRefDto, EditContract,
    EffectForbidDto, FileBindings, FileKind, ForbidRuleDto, OperationContractDto, OwnerRef,
    OwnerScope, OwnershipOutcome, ScopedRuleDto, ScopedRules, SymbolOwnerDto, UnverifiedGap,
};
use crate::entity::{ComponentForbid, EntityKey};
use crate::graph::Graph;
use crate::views::context::ForbiddenOrigins;
use crate::views::dependency::DependencyDto;

/// Whether contract derivation has a live source index or only declared spec bindings.
#[derive(Default)]
pub enum ContractEvidence<'a> {
    /// Resolve imports lazily, only for files with declared dependencies.
    Observed(&'a dyn Fn() -> BTreeMap<String, BTreeSet<usize>>),
    /// No source evidence is available for this path.
    #[default]
    DeclaredOnly,
}

/// Inputs required to derive graph-level obligations for a file or directory path.
///
/// `'a` is the graph/entity-key lifetime retained by [`ContractObligations<'a>`]; `'i` is the
/// short-lived borrow of inputs only read during [`ContractObligations::derive`].
pub struct FileObligationInputs<'a, 'i> {
    pub owners: &'i BTreeSet<&'a EntityKey>,
    pub local: FileBindings<'a>,
    /// Entities explicitly verified by this path (contributes to `unverified_gaps`).
    pub verified_entities: &'i [&'a EntityKey],
    /// Owners whose `forbids` rules apply (`None` omits `forbids`, e.g. when boundaries are not
    /// enforced; files pass primary owners while directories pass all owners).
    pub forbid_owners: Option<&'i BTreeSet<&'a EntityKey>>,
    /// Optional precomputed forbid origins (e.g. `ForbiddenOrigins` cached across a WASI snapshot).
    pub forbidden_origins: Option<&'i ForbiddenOrigins>,
    pub evidence: ContractEvidence<'i>,
}

/// Canonical graph-derived obligations shared by `ael-engine` and `ael-wasm`.
pub struct ContractObligations<'a> {
    graph: &'a Graph,
    local: FileBindings<'a>,
    pub scope: OwnerScope<'a>,
    pub rules: ScopedRules<'a>,
    pub forbids: Vec<ForbidRuleDto>,
    pub forbidden_effects: Vec<EffectForbidDto>,
    pub uses: Vec<String>,
    pub dependencies: Vec<DependencyDto>,
    pub operations: BTreeMap<String, OperationContractDto>,
    pub decisions: Vec<DecisionRefDto>,
    pub unverified_gaps: Vec<UnverifiedGap>,
}

/// Caller-supplied file-level metadata combined with [`ContractObligations`] to build an [`EditContract`].
pub struct EditContractFrame {
    pub canonical: String,
    pub resolution_note: Option<String>,
    pub requirements: Vec<ScopedRuleDto>,
    pub kind: FileKind,
    pub ownership: OwnershipOutcome,
    pub exists: bool,
    pub owners: Vec<OwnerRef>,
    pub symbol_owners: Vec<SymbolOwnerDto>,
    pub boundaries_enforced: bool,
    pub anchors: Vec<AnchoredSymbolDto>,
    pub verifiers: Vec<BoundVerifierDto>,
    pub component_verifiers: Vec<BoundVerifierDto>,
    pub tests: Vec<String>,
    pub under_test: Vec<String>,
    pub notes: Vec<ContractNoteDto>,
}

impl<'a> ContractObligations<'a> {
    /// Derive all graph-level obligations for a file or directory from a single canonical implementation.
    #[must_use]
    pub fn derive(graph: &'a Graph, inputs: FileObligationInputs<'a, '_>) -> Self {
        let local = inputs.local;
        let scope = OwnerScope::for_file(graph, inputs.owners);
        let rules = ScopedRules::for_file(
            graph,
            &local.entities,
            &local.sites,
            &scope.primary,
            &scope.ancestors,
        );
        let (uses, mut dependencies) =
            DependencyDto::for_file(graph, scope.primary.iter().copied(), &local.entities);
        if let ContractEvidence::Observed(observed_imports) = inputs.evidence
            && !dependencies.is_empty()
        {
            let observed = observed_imports();
            for dep in &mut dependencies {
                dep.observed_import_lines =
                    Some(observed.get(&dep.to).cloned().unwrap_or_default());
            }
        }
        let decisions = rules.decisions(graph, &scope.primary);
        let unverified_gaps = rules.unverified_gaps(
            graph,
            &local.entities,
            &scope.primary,
            inputs.verified_entities.iter().copied(),
        );
        let forbids = Self::forbids(graph, inputs.forbid_owners, inputs.forbidden_origins);
        Self {
            scope,
            rules,
            uses,
            dependencies,
            decisions,
            unverified_gaps,
            forbidden_effects: EffectForbidDto::for_file(graph, &local.entities),
            operations: OperationContractDto::for_entities(graph, local.entities.iter().copied()),
            forbids,
            graph,
            local,
        }
    }

    fn forbids<'i>(
        graph: &'i Graph,
        owners: Option<&BTreeSet<&'a EntityKey>>,
        forbidden_origins: Option<&'i ForbiddenOrigins>,
    ) -> Vec<ForbidRuleDto> {
        let Some(owners) = owners else {
            return Vec::new();
        };
        let mut declarations = BTreeMap::new();
        for &owner in owners {
            let mut record =
                |target: &EntityKey, declared_by: &'i EntityKey, entry: &'i ComponentForbid| {
                    // Exempt self-edges before grouping expanded targets by declaration.
                    if target != owner {
                        declarations
                            .entry((entry.key(), declared_by))
                            .or_insert(entry);
                    }
                };
            if let Some(origins) = forbidden_origins {
                for (target, origin) in origins.get(owner).into_iter().flatten() {
                    record(target, &origin.declared_by, &origin.entry);
                }
            } else {
                for (target, (declared_by, entry)) in graph.component_forbids(owner).expanded() {
                    record(&target, declared_by, entry);
                }
            }
        }
        declarations
            .into_iter()
            .map(|((target, declared_by), entry)| ForbidRuleDto {
                target: target.to_string(),
                declared_by: declared_by.to_string(),
                reason: entry.reason.clone(),
                per: entry
                    .per
                    .iter()
                    .map(|rule| rule.key().to_string())
                    .collect(),
            })
            .collect()
    }

    /// Entity keys whose direct verifiers apply to this file.
    pub fn direct_verifier_owners(&self) -> impl Iterator<Item = &EntityKey> {
        self.rules
            .direct_verifier_owners(self.graph, &self.local.entities)
    }

    /// Entity keys whose component-level verifiers apply to this file.
    pub fn component_verifier_owners(&self) -> impl Iterator<Item = &EntityKey> {
        self.rules
            .component_verifier_owners(self.graph, &self.scope.primary)
    }

    /// Assemble the complete [`EditContract`], including canonical `also_in_scope` computation.
    #[must_use]
    pub fn into_edit_contract(self, frame: EditContractFrame) -> EditContract {
        let mut contract = EditContract {
            canonical: frame.canonical,
            resolution_note: frame.resolution_note,
            requirements: frame.requirements,
            kind: frame.kind,
            ownership: frame.ownership,
            exists: frame.exists,
            owners: frame.owners,
            symbol_owners: frame.symbol_owners,
            boundaries_enforced: frame.boundaries_enforced,
            anchors: frame.anchors,
            code_bindings: self.local.sites,
            verifiers: frame.verifiers,
            component_verifiers: frame.component_verifiers,
            tests: frame.tests,
            under_test: frame.under_test,
            notes: frame.notes,
            forbids: self.forbids,
            forbidden_effects: self.forbidden_effects,
            uses: self.uses,
            dependencies: self.dependencies,
            operations: self.operations,
            decisions: self.decisions,
            unverified_gaps: self.unverified_gaps,
            invariants: self.rules.invariants.into_values().collect(),
            constraints: self.rules.constraints.into_values().collect(),
            assumptions: self.rules.assumptions,
            also_in_scope: super::AlsoInScopeDto::default(),
            target_symbol: None,
            test_protection: None,
        };
        contract.also_in_scope = contract.related_entities(
            self.graph,
            &self.scope.primary,
            &self.scope.ancestors,
            &self.local.entities,
        );
        contract
    }
}
