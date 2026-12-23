//! File-local edit obligations projected from the live workspace bindings.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::target::{PathState, lexical_path, resolve_workspace_path};
use ael_ast::{
    IgnoreFilter, Role, SymbolSpan, dir_of, glob_matches, glob_specificity, normalize_repo_path,
};
use ael_model::views::context::ForbiddenOrigins;
pub use ael_model::views::contract::OwnershipOutcome;
use ael_model::views::contract::{
    ContractEvidence, ContractObligations, EditContractFrame, FileBindings, FileObligationInputs,
};
pub use ael_model::views::{
    AnchoredSymbolDto, BoundVerifierDto, ContractNoteCode, ContractNoteDto, FileKind, ItemError,
    ItemErrorCode, OwnerClaim, OwnerRef, PinState, SymbolContractFocusDto, SymbolOwnerDto,
    TestFileProtectionDto,
};
use ael_model::views::{DecisionRefDto, ScopeLevel, ScopedRuleDto};
use ael_model::{EdgeRel, EntityKey, EntityKind, Graph, Pinfile, VerifierRef};
use serde::{Deserialize, Serialize};

use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::git::GitRepo;
use crate::map::CorpusStatus;
use crate::refs::ImporterIndex;
use crate::{ResolvedTarget, TargetSpec};

/// Edit contracts and per-file errors in request order.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EditContractBatch {
    pub corpus_status: CorpusStatus,
    pub items: Vec<EditContractItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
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

/// Local obligations for a repository file or directory.
///
/// Wraps [`ael_model::views::EditContract`] transparently on the wire while adding workspace
/// projection.
#[derive(
    Debug,
    Clone,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    derive_more::Deref,
    derive_more::DerefMut,
)]
#[serde(transparent)]
pub struct EditContract {
    pub inner: ael_model::views::EditContract,
}

impl EditContract {
    /// Resolve local editing obligations, including glob ownership for directories and future files.
    ///
    /// # Errors
    /// The path must identify a file or directory location within the workspace.
    pub fn for_path(
        bound: &BoundWorkspace<'_>,
        pin: Option<&Pinfile>,
        path: &str,
    ) -> Result<Self, ItemError> {
        let mut workspace = ContractWorkspace::new(bound, pin)?;
        let (file, state) = workspace.resolve_path(path)?;
        Ok(workspace.project(&file, state, None))
    }
}

impl EditContractBatch {
    /// Resolve distinct paths in first-seen order with the caller's spec compilation status.
    #[must_use]
    pub fn for_paths(
        bound: &BoundWorkspace<'_>,
        pin: Option<&Pinfile>,
        paths: &[String],
        corpus_status: CorpusStatus,
    ) -> Self {
        let mut workspace = ContractWorkspace::new(bound, pin);
        let mut seen = BTreeSet::new();
        let items = paths
            .iter()
            .filter_map(|path| {
                let resolved = workspace
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|workspace| workspace.resolve_path(path));
                match resolved {
                    Ok((file, state)) => {
                        if !seen.insert(file.clone()) {
                            return None;
                        }
                        let workspace = workspace.as_mut().expect("path resolved in workspace");
                        Some(EditContractItem::Ok {
                            contract: Box::new(workspace.project(&file, state, None)),
                            file,
                        })
                    }
                    Err(error) => seen.insert(path.clone()).then(|| EditContractItem::Error {
                        file: path.clone(),
                        error,
                    }),
                }
            })
            .collect();
        Self {
            corpus_status,
            items,
        }
    }

    /// Resolve file, `FILE#SYMBOL`, and `--symbol NAME` requests in first-seen order.
    /// Task queries include satisfied requirements and their evidence beyond file-local bindings.
    #[must_use]
    pub fn for_targets(
        bound: &BoundWorkspace<'_>,
        pin: Option<&Pinfile>,
        targets: &[String],
        symbols: &[String],
        corpus_status: CorpusStatus,
    ) -> Self {
        let mut workspace = ContractWorkspace::new(bound, pin);
        let mut seen = BTreeSet::new();
        let mut errors = BTreeSet::new();
        let mut items = Vec::new();
        let queries = targets
            .iter()
            .map(|s| (s, false))
            .chain(symbols.iter().map(|s| (s, true)));
        for (raw, force_symbol) in queries {
            let query = raw.trim();
            if query.is_empty() {
                continue;
            }
            let resolved = workspace
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|ws| ws.resolve_target(query, force_symbol));
            match resolved {
                Ok((target, state)) if seen.insert(target.canonical.clone()) => {
                    let ws = workspace.as_mut().expect("resolved workspace");
                    let contract = ws.project(&target.file, state, Some(&target));
                    items.push(EditContractItem::Ok {
                        file: target.canonical,
                        contract: Box::new(contract),
                    });
                }
                Err(error) if errors.insert(query) => items.push(EditContractItem::Error {
                    file: raw.clone(),
                    error,
                }),
                _ => {}
            }
        }
        Self {
            corpus_status,
            items,
        }
    }
}

struct ContractWorkspace<'b, 'a> {
    bound: &'b BoundWorkspace<'a>,
    pin: Option<&'b Pinfile>,
    root: Option<PathBuf>,
    ignore: IgnoreFilter,
    forbidden_origins: ForbiddenOrigins,
    importers: std::cell::OnceCell<ImporterIndex>,
}

struct FileAnchors<'a> {
    anchors: Vec<AnchoredSymbolDto>,
    local: FileBindings<'a>,
}

impl<'b, 'a> ContractWorkspace<'b, 'a> {
    fn new(bound: &'b BoundWorkspace<'a>, pin: Option<&'b Pinfile>) -> Result<Self, ItemError> {
        let root = bound
            .repo_root()
            .map(Path::canonicalize)
            .transpose()
            .map_err(ItemError::workspace)?;
        let custom = root
            .as_ref()
            .map(|root| ael_kcl::load_ignore_patterns(&root.join(".ael")))
            .transpose()
            .map_err(ItemError::workspace)?
            .unwrap_or_default();
        Ok(Self {
            bound,
            pin,
            root,
            ignore: IgnoreFilter::new(custom),
            forbidden_origins: ForbiddenOrigins::new(),
            importers: std::cell::OnceCell::new(),
        })
    }

    fn resolve_target(
        &self,
        query: &str,
        force_symbol: bool,
    ) -> Result<(ResolvedTarget<'b>, PathState), ItemError> {
        let mut spec = if force_symbol {
            TargetSpec::Symbol(query.to_owned())
        } else {
            TargetSpec::parse_with_index(
                query,
                |path| match &self.root {
                    Some(root) => root.join(path).symlink_metadata().is_ok(),
                    None => lexical_path(None, path)
                        .is_ok_and(|file| self.bound.repo_files().contains(&file)),
                },
                Some(self.bound.index()),
            )
        };
        let state = match &mut spec {
            TargetSpec::File(file) | TargetSpec::FileSymbol { file, .. } => {
                let (path, state) = self.resolve_path(file)?;
                *file = path;
                state
            }
            TargetSpec::Symbol(_) => PathState::File,
        };
        let target = match spec.resolve(self.bound.index()) {
            Ok(target) => target,
            Err(error)
                if !force_symbol
                    && error.code == ItemErrorCode::UnknownTarget
                    && state == PathState::File =>
            {
                let TargetSpec::FileSymbol { file, symbol } = &spec else {
                    return Err(error);
                };
                if symbol.is_empty() {
                    return Err(error);
                }
                return Ok((
                    ResolvedTarget {
                        canonical: file.clone(),
                        file: file.clone(),
                        symbol: None,
                        resolution_note: Some(format!(
                            "Symbol `{symbol}` not indexed in `{file}` (may be macro-generated or private); showing file contract."
                        )),
                    },
                    state,
                ));
            }
            Err(error) => return Err(error),
        };
        if matches!(spec, TargetSpec::Symbol(_)) {
            self.resolve_path(&target.file)?;
        }
        Ok((target, state))
    }

    fn test_protection(&self, file: &str, kind: FileKind) -> Option<TestFileProtectionDto> {
        let graph = self.bound.graph();
        let mut whole_file_claims = BTreeSet::new();
        let mut pinned_symbols = BTreeSet::new();
        for (entity_key, binding) in &graph.impl_bindings {
            for verifier in &binding.verifiers {
                match verifier {
                    VerifierRef::File(file_ref) => {
                        if normalize_repo_path(&file_ref.path).as_ref() == file {
                            whole_file_claims.insert(entity_key.to_string());
                        }
                    }
                    VerifierRef::Symbol(symbol) => {
                        if self.bound.verifier_symbol_hits_file(symbol, file) {
                            pinned_symbols.insert(symbol.name.clone());
                        }
                    }
                    VerifierRef::Label(label) => {
                        if self.bound.verifier_label_hits_file(entity_key, label, file) {
                            pinned_symbols.insert(format!("@ael:{}", label.tag));
                        }
                    }
                }
            }
        }
        if kind != FileKind::Test && whole_file_claims.is_empty() && pinned_symbols.is_empty() {
            return None;
        }
        let protection = if !whole_file_claims.is_empty() {
            "whole_file"
        } else if !pinned_symbols.is_empty() {
            "symbol_pinned"
        } else {
            "unpinned"
        };
        Some(TestFileProtectionDto {
            protection: protection.to_owned(),
            whole_file_claims: whole_file_claims.into_iter().collect(),
            pinned_symbols: pinned_symbols.into_iter().collect(),
        })
    }

    fn project_symbol_focus(
        &self,
        file: &str,
        span: &SymbolSpan,
        is_test: bool,
        verifier_entities: &BTreeSet<EntityKey>,
    ) -> SymbolContractFocusDto {
        let bound = self.bound;
        let index = bound.index();
        let owners: Vec<String> = bound
            .symbol_owners(span)
            .into_iter()
            .map(ToString::to_string)
            .collect();
        let mut code_entities = BTreeSet::new();
        if let Some(bindings) = bound.concrete_bindings(span) {
            code_entities.extend(bindings.owners().cloned());
        }
        let direct_entities: Vec<String> = code_entities
            .union(verifier_entities)
            .map(ToString::to_string)
            .collect();
        let verifier_owners: Vec<&EntityKey> = if is_test {
            verifier_entities.iter().collect()
        } else {
            code_entities.iter().collect()
        };
        let mut direct_verifiers = self.verifiers(verifier_owners.into_iter(), None);
        direct_verifiers.sort_by(|a, b| {
            (
                &a.entity,
                &a.kind,
                &a.target,
                &a.file,
                a.line,
                &a.purpose,
                a.pin_state,
            )
                .cmp(&(
                    &b.entity,
                    &b.kind,
                    &b.target,
                    &b.file,
                    b.line,
                    &b.purpose,
                    b.pin_state,
                ))
        });
        direct_verifiers.dedup();
        let observed_importers = self
            .importers
            .get_or_init(|| ImporterIndex::build(index))
            .summary(index, file, Some(span));
        SymbolContractFocusDto {
            file: file.to_owned(),
            symbol: span.canonical_name().into_owned(),
            kind: span.kind().as_str().to_owned(),
            lines: [span.start_line(), span.end_line()],
            is_test_entry: span.is_test_entry(),
            owners,
            direct_entities,
            direct_verifiers,
            observed_importers,
        }
    }

    fn verifier_entities_for_symbol(
        &self,
        file: &str,
        span: &SymbolSpan,
        is_test: bool,
    ) -> BTreeSet<EntityKey> {
        let bound = self.bound;
        bound
            .graph()
            .impl_bindings
            .iter()
            .filter(|(_, binding)| {
                binding.verifiers.iter().any(|verifier| match verifier {
                    VerifierRef::Symbol(sym) => bound.verifier_symbol_hits_span(sym, span),
                    VerifierRef::File(file_ref) => {
                        is_test && normalize_repo_path(&file_ref.path).as_ref() == file
                    }
                    VerifierRef::Label(_) => false,
                })
            })
            .map(|(entity_key, _)| entity_key.clone())
            .collect()
    }

    fn resolve_path(&self, input: &str) -> Result<(String, PathState), ItemError> {
        if let Some(root) = &self.root {
            return resolve_workspace_path(root, self.bound.repo_root(), input);
        }
        let file = lexical_path(None, input)?;
        if file.is_empty() {
            return Err(ItemError::new(
                ItemErrorCode::InvalidPath,
                "Expected a repository path.",
            ));
        }
        let state = if self.bound.repo_files().contains(&file)
            || self.bound.index().role(&file).is_some()
        {
            PathState::File
        } else {
            PathState::Prospective
        };
        Ok((file, state))
    }

    // A language-recognized path carries its adapter role unless `[ael] ignore` excludes it.
    fn file_kind(&self, file: &str) -> FileKind {
        let index = self.bound.index();
        if ael_langs::builtins()
            .language_for_path(Path::new(file))
            .is_none()
        {
            return FileKind::Other;
        }
        if index.is_enabled_source(file) && !self.ignore.is_ignored(file) {
            match index.classify_path(file) {
                Role::Test => FileKind::Test,
                Role::Irrelevant => FileKind::Irrelevant,
                Role::Production => FileKind::Source,
            }
        } else {
            FileKind::Source
        }
    }

    fn project(
        &mut self,
        file: &str,
        state: PathState,
        target: Option<&ResolvedTarget<'_>>,
    ) -> EditContract {
        let focus = target.and_then(|query| query.symbol);
        let bound = self.bound;
        let graph = bound.graph();
        let indexed = bound.index().contains_file(file);
        let kind = match state {
            PathState::Directory => FileKind::Directory,
            PathState::File if indexed => FileKind::Source,
            _ => self.file_kind(file),
        };
        let owner_globs = if kind == FileKind::Irrelevant {
            BTreeMap::new()
        } else if state == PathState::Directory {
            self.directory_owner_globs(file)
        } else {
            bound
                .file_components(file)
                .into_iter()
                .map(|key| (key, self.matching_glob(key, file)))
                .collect()
        };
        let file_owners: BTreeSet<_> = owner_globs.keys().copied().collect();
        let ownership = match kind {
            FileKind::Directory => OwnershipOutcome::Directory,
            FileKind::Test => OwnershipOutcome::Test,
            FileKind::Irrelevant => OwnershipOutcome::Irrelevant,
            FileKind::Other => OwnershipOutcome::NonSource,
            FileKind::Source
                if !indexed
                    && (self.ignore.is_ignored(file)
                        || !bound.index().is_enabled_source(file)
                        || self.git_excludes(file).unwrap_or_default()) =>
            {
                OwnershipOutcome::Ignored
            }
            FileKind::Source if file_owners.is_empty() => OwnershipOutcome::UnownedWillFail,
            FileKind::Source => OwnershipOutcome::Owned,
        };
        let boundaries_enforced = match state {
            PathState::File => indexed && !file_owners.is_empty(),
            PathState::Directory => !file_owners.is_empty(),
            PathState::Prospective => ownership == OwnershipOutcome::Owned,
        };
        let FileAnchors { anchors, mut local } = self.anchors(file, focus);
        let symbol_ownership = (state != PathState::Directory && kind != FileKind::Irrelevant)
            .then(|| collect_symbol_ownership(bound, file))
            .flatten();
        let focus_is_test = focus.is_some_and(|span| {
            span.is_test() || bound.index().role(file) == Some(Role::Test) || kind == FileKind::Test
        });
        let focus_verifiers =
            focus.map(|span| self.verifier_entities_for_symbol(file, span, focus_is_test));
        let verified: Vec<_> = if let Some(entities) = &focus_verifiers {
            entities
                .iter()
                .filter_map(|key| graph.entities.get_key_value(key).map(|(key, _)| key))
                .collect()
        } else {
            bound
                .entities_for_verifier_path(file, bound.index())
                .into_iter()
                .map(|entity| &entity.key)
                .collect()
        };
        if focus.is_some() {
            local.entities.extend(verified.iter().copied());
        }
        let subjects = if target.is_some() {
            graph.applicable_subjects(
                local
                    .entities
                    .iter()
                    .copied()
                    .chain(file_owners.iter().copied()),
            )
        } else {
            BTreeSet::new()
        };
        let mut requirements = Vec::new();
        for &key in &subjects {
            if key.kind != EntityKind::Requirement {
                continue;
            }
            let Some(entity) = graph.entities.get(key) else {
                continue;
            };
            let via = graph
                .incoming(key)
                .iter()
                .find(|edge| edge.rel == EdgeRel::Satisfies && subjects.contains(&edge.src))
                .map_or(key, |edge| &edge.src);
            requirements.push(ScopedRuleDto {
                entity: key.to_string(),
                title: entity.title.clone(),
                category: "requirement".to_owned(),
                statement: entity.statement.clone(),
                description: entity.description.clone(),
                rationale: entity.rationale.clone(),
                via: via.to_string(),
                scope: if via.kind == EntityKind::Component {
                    ScopeLevel::Component
                } else {
                    ScopeLevel::Symbol
                },
                when: entity.config_gates().to_vec(),
                assumes: Vec::new(),
                bounds: graph.bounds_for_entity(key),
            });
            local.entities.insert(key);
        }
        let primary_owners = (boundaries_enforced && state != PathState::Directory)
            .then(|| bound.primary_file_components(file));
        let forbid_owners = if !boundaries_enforced {
            None
        } else if let Some(primary) = primary_owners.as_ref() {
            Some(primary)
        } else {
            Some(&file_owners)
        };
        if let Some(forbid_owners) = forbid_owners {
            for &owner in forbid_owners {
                self.forbidden_origins
                    .entry(owner.clone())
                    .or_insert_with(|| {
                        graph
                            .component_forbids(owner)
                            .expanded()
                            .map(|(target, origin)| (target, origin.into()))
                            .collect()
                    });
            }
        }
        let observed_imports = || {
            let mut imports = BTreeMap::<String, BTreeSet<usize>>::new();
            for span in bound.index().file_imports(file) {
                for target in bound.import_components(span).keys() {
                    imports
                        .entry(target.to_string())
                        .or_default()
                        .insert(span.start_line());
                }
            }
            imports
        };
        let mut obligations = ContractObligations::derive(
            graph,
            FileObligationInputs {
                owners: &file_owners,
                local,
                verified_entities: &verified,
                forbid_owners,
                forbidden_origins: Some(&self.forbidden_origins),
                evidence: if indexed {
                    ContractEvidence::Observed(&observed_imports)
                } else {
                    ContractEvidence::DeclaredOnly
                },
            },
        );
        let mut seen: BTreeSet<_> = obligations
            .decisions
            .iter()
            .map(|d| d.entity.clone())
            .collect();
        for subject in subjects {
            if focus.is_none() && subject.kind != EntityKind::Requirement {
                continue;
            }
            for decision in graph.decisions_for(subject) {
                let entity = decision.key.to_string();
                if seen.insert(entity.clone()) {
                    obligations.decisions.push(DecisionRefDto {
                        entity,
                        via: subject.to_string(),
                        title: Some(decision.title),
                        statement: Some(decision.statement),
                    });
                }
            }
        }
        let owners: BTreeMap<_, _> = owner_globs
            .into_iter()
            .filter_map(|(key, glob)| {
                let mut owner = obligations.scope.owner(graph, key, glob)?;
                let file_claim = graph
                    .file_refs(key)
                    .into_iter()
                    .find(|claim| normalize_repo_path(&claim.path).as_ref() == file);
                let symbol_claim = symbol_ownership
                    .as_ref()
                    .filter(|_| glob.is_none())
                    .and_then(|ownership| ownership.by_owner.get(key));
                if let Some(file_claim) = file_claim {
                    owner.claim = OwnerClaim::File;
                    owner.file = Some(file.to_owned());
                    if let Some(purpose) = &file_claim.purpose {
                        owner.purpose = Some(purpose.clone());
                    }
                } else if let Some((symbols, purposes)) = symbol_claim {
                    owner.claim = OwnerClaim::Symbol;
                    owner.symbols.clone_from(symbols);
                    if owner.purpose.is_none() && !purposes.is_empty() {
                        owner.purpose =
                            Some(purposes.iter().cloned().collect::<Vec<_>>().join("; "));
                    }
                }
                Some((key, owner))
            })
            .collect();
        let verifiers = BoundVerifierDto::for_file(
            kind,
            || self.verifiers(obligations.direct_verifier_owners(), None),
            || self.verifiers(verified.iter().copied(), Some(file)),
        );
        let component_verifiers = self.verifiers(obligations.component_verifier_owners(), None);
        let tests =
            if focus.is_some() || state == PathState::Directory || kind == FileKind::Irrelevant {
                Vec::new()
            } else {
                self.colocated_tests(file)
            };
        let under_test = if focus.is_none() && kind == FileKind::Test && state == PathState::File {
            self.under_test(file)
        } else {
            Vec::new()
        };

        let mut notes = contract_notes(graph, &owners, ownership);
        if let Some(ownership) = &symbol_ownership
            && !ownership.unbound.is_empty()
        {
            let noun = if ownership.unbound.len() == 1 {
                "declaration"
            } else {
                "declarations"
            };
            let names = ownership
                .unbound
                .iter()
                .map(|symbol| format!("`{symbol}`"))
                .collect::<Vec<_>>()
                .join(", ");
            notes.push(ContractNoteDto {
                code: ContractNoteCode::UnboundSymbols,
                message: format!(
                    "Unclaimed production {noun}: {names}. `ael check` reports `bind/unbound-symbol`."
                ),
            });
        }
        let mut symbol_owners = symbol_ownership
            .map(|ownership| ownership.entries)
            .unwrap_or_default();
        if let Some(span) = focus {
            symbol_owners.retain(|entry| span.canonical_name_eq(&entry.symbol));
        }
        let mut inner = obligations.into_edit_contract(EditContractFrame {
            requirements,
            canonical: target
                .map_or(file, |query| query.canonical.as_str())
                .to_owned(),
            resolution_note: target.and_then(|query| query.resolution_note.clone()),
            kind,
            ownership,
            exists: state != PathState::Prospective,
            notes,
            owners: owners.into_values().collect(),
            symbol_owners,
            boundaries_enforced,
            anchors,
            verifiers,
            component_verifiers,
            tests,
            under_test,
        });
        inner.target_symbol = focus.map(|span| {
            self.project_symbol_focus(
                file,
                span,
                focus_is_test,
                focus_verifiers.as_ref().expect("focus verifiers"),
            )
        });
        inner.test_protection = (state != PathState::Directory)
            .then(|| self.test_protection(file, kind))
            .flatten();
        EditContract { inner }
    }

    fn git_excludes(&self, file: &str) -> Option<bool> {
        let git = GitRepo::new(self.root.as_deref()?);
        let repo = git.open_repo().ok()?;
        repo.workdir()?;
        let path = git.repo_prefix(&repo).map_or_else(
            || std::borrow::Cow::Borrowed(file),
            |prefix| std::borrow::Cow::Owned(format!("{prefix}/{file}")),
        );
        let index = repo.index_or_empty().ok()?;
        // A missing tracked file will still be discovered when recreated under an ignore rule.
        if index.entry_by_path(path.as_bytes().into()).is_some() {
            return Some(false);
        }
        let mut excludes = repo.excludes(&index, None, Default::default()).ok()?;
        let entry = excludes
            .at_path(path.as_ref(), Some(gix::index::entry::Mode::FILE))
            .ok()?;
        Some(entry.is_excluded())
    }

    fn matching_glob(&self, owner: &EntityKey, file: &str) -> Option<&'a str> {
        self.bound
            .graph()
            .owned_globs(owner)
            .into_iter()
            .filter(|glob| glob_matches(glob, file))
            .max_by_key(|glob| glob_specificity(glob))
    }

    fn directory_owner_globs(&self, directory: &str) -> BTreeMap<&'a EntityKey, Option<&'a str>> {
        let prefix = if directory == "." {
            String::new()
        } else {
            format!("{directory}/")
        };
        let mut owners = BTreeMap::new();
        for path in self.bound.repo_files().with_prefix(&prefix) {
            for owner in self.bound.file_components(path) {
                let found = self.matching_glob(owner, path);
                let best = owners.entry(owner).or_insert(None);
                if found.map(glob_specificity) > best.map(glob_specificity) {
                    *best = found;
                }
            }
        }
        if owners.is_empty() {
            let probe = format!("{prefix}__probe__");
            owners.extend(
                self.bound
                    .owners_for_any_path(&probe)
                    .into_iter()
                    .map(|owner| (owner, self.matching_glob(owner, &probe))),
            );
        }
        owners
    }

    fn anchors(&self, file: &str, focus: Option<&SymbolSpan>) -> FileAnchors<'b> {
        let mut local = FileBindings::default();
        let mut anchors: Vec<_> = self
            .bound
            .index()
            .file(file)
            .iter()
            .filter(|span| !span.is_import() && span.is_production())
            .filter(|span| focus.is_none_or(|target| target.bytes == span.bytes))
            .filter_map(|span| {
                let bindings = self.bound.concrete_bindings(span)?;
                local.entities.extend(bindings.owners());
                let symbol = span.canonical_name();
                Some(AnchoredSymbolDto {
                    pin_state: pin_state(self.pin, bindings.owners(), span),
                    lines: [span.start_line(), span.end_line()],
                    signature: span.signature().map(str::to_owned),
                    ..bindings.anchor(symbol.into_owned())
                })
            })
            .collect();
        anchors.sort_by(|a, b| a.lines.cmp(&b.lines).then_with(|| a.symbol.cmp(&b.symbol)));
        if let Some(bindings) = self.bound.file_bindings(file) {
            local.sites.clone_from(&bindings.sites);
            local.entities.extend(&bindings.entities);
            if let Some(span) = focus {
                local.sites.retain(|site| {
                    site.label.as_ref().is_none_or(|label| {
                        (span.start_line()..=span.end_line()).contains(&label.line)
                    })
                });
                local.entities.retain(|key| {
                    local
                        .sites
                        .iter()
                        .any(|site| site.entity == key.to_string())
                        || anchors
                            .iter()
                            .any(|anchor| anchor.entities.contains(&key.to_string()))
                });
            }
        }
        FileAnchors { anchors, local }
    }

    fn colocated_tests(&self, file: &str) -> Vec<String> {
        let directory = dir_of(file);
        let index = self.bound.index();
        let nearby: BTreeSet<_> = self
            .bound
            .repo_files()
            .paths()
            .chain(
                index
                    .verification_spans()
                    .iter()
                    .map(|span| span.file.as_str()),
            )
            .filter(|path| dir_of(path) == directory)
            .collect();
        nearby
            .into_iter()
            .filter(|path| {
                *path != file
                    && self.file_kind(path) == FileKind::Test
                    && self
                        .bound
                        .entities_for_verifier_path(path, index)
                        .is_empty()
            })
            .map(str::to_owned)
            .collect()
    }

    fn under_test(&self, file: &str) -> Vec<String> {
        let index = self.bound.index();
        let spans = if index.contains_file(file) {
            index.file(file)
        } else {
            index.file_verification_imports(file)
        };
        spans
            .iter()
            .filter(|span| span.is_import())
            .flat_map(|span| index.resolve_import_targets(span))
            .filter(|path| index.contains_file(path) && self.file_kind(path) == FileKind::Source)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn verifiers<'k>(
        &self,
        entities: impl Iterator<Item = &'k EntityKey>,
        only_file: Option<&str>,
    ) -> Vec<BoundVerifierDto> {
        let mut verifiers = Vec::new();
        for key in entities {
            for verifier in self.bound.graph().verifier_refs(key) {
                let mut locations: Vec<(Option<String>, Option<usize>, Option<SymbolSpan>)> =
                    Vec::new();
                match verifier {
                    VerifierRef::File(file) => {
                        locations.push((
                            Some(normalize_repo_path(&file.path).into_owned()),
                            None,
                            None,
                        ));
                    }
                    VerifierRef::Symbol(symbol) => {
                        let (resolution, matches) = self.bound.resolve_verification_symbol(symbol);
                        let location = |span: &SymbolSpan| {
                            (
                                Some(span.file.as_str().to_owned()),
                                Some(span.start_line()),
                                Some(span.clone()),
                            )
                        };
                        match resolution {
                            AnchorResolution::Unique(span) => locations.push(location(span)),
                            AnchorResolution::Ambiguous if only_file.is_some() => {
                                locations.extend(matches.into_iter().map(location));
                            }
                            _ => locations.push((
                                symbol
                                    .file
                                    .as_deref()
                                    .map(|file| normalize_repo_path(file).into_owned()),
                                None,
                                None,
                            )),
                        }
                    }
                    VerifierRef::Label(label) => {
                        let files = self.bound.verifier_scoped_files(key);
                        locations.extend(
                            self.bound
                                .index()
                                .resolve_label(&files, label.as_str())
                                .into_iter()
                                .map(|span| {
                                    (Some(span.file.as_str().to_owned()), Some(span.line), None)
                                }),
                        );
                        if locations.is_empty() {
                            locations.push((None, None, None));
                        }
                    }
                }
                for (file, line, span) in locations {
                    if !only_file.is_none_or(|path| file.as_deref() == Some(path)) {
                        continue;
                    }
                    let pin_state =
                        verifier_pin_state(self.bound, self.pin, key, verifier, span.as_ref());
                    verifiers.push(BoundVerifierDto {
                        file,
                        line,
                        pin_state,
                        ..BoundVerifierDto::declared(key, verifier)
                    });
                }
            }
        }
        verifiers
    }
}
struct SymbolOwnership<'a> {
    entries: Vec<SymbolOwnerDto>,
    unbound: Vec<String>,
    /// Each owner's declarations in this file and their distinct purposes.
    by_owner: BTreeMap<&'a EntityKey, (Vec<String>, BTreeSet<String>)>,
}

/// Per-declaration ownership of a file with explicit `impl.symbol(...)` claims, in file order.
fn collect_symbol_ownership<'a>(
    bound: &BoundWorkspace<'a>,
    file: &str,
) -> Option<SymbolOwnership<'a>> {
    if bound.file_all_symbol_owners(file).is_empty() {
        return None;
    }
    let mut declarations: Vec<&SymbolSpan> = bound
        .index()
        .file(file)
        .iter()
        .filter(|span| span.as_decl().is_some() && span.is_production())
        .collect();
    declarations.sort_by_key(|span| (span.start_line(), span.end_line(), &span.qualified));
    let mut entries = Vec::with_capacity(declarations.len());
    let mut by_owner: BTreeMap<&'a EntityKey, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();
    let mut unbound_spans: Vec<&SymbolSpan> = Vec::new();
    for &span in &declarations {
        let owners = bound.symbol_owners(span);
        let bindings = bound.concrete_bindings(span);
        let mut purposes = Vec::new();
        for &owner in &owners {
            let (symbols, owner_purposes) = by_owner.entry(owner).or_default();
            symbols.push(span.qualified.clone());
            let purpose = bindings.and_then(|binding| binding.purpose_for(owner));
            if let Some(purpose) = purpose {
                if !purposes.contains(&purpose) {
                    purposes.push(purpose.clone());
                }
                owner_purposes.insert(purpose);
            }
        }
        if owners.is_empty() {
            unbound_spans.push(span);
        }
        entries.push(SymbolOwnerDto {
            symbol: span.qualified.clone(),
            lines: [span.start_line(), span.end_line()],
            owners: owners.iter().map(ToString::to_string).collect(),
            purpose: (!purposes.is_empty()).then(|| purposes.join("; ")),
        });
    }
    // Report only outermost unbound declarations; their members are unbound with them.
    let unbound = unbound_spans
        .iter()
        .filter(|&&span| {
            !unbound_spans
                .iter()
                .any(|&outer| !std::ptr::eq(outer, span) && outer.contains_member(span))
        })
        .map(|span| span.qualified.clone())
        .collect();
    Some(SymbolOwnership {
        entries,
        unbound,
        by_owner,
    })
}

/// Unbound top-level production declarations in files with explicit symbol claims.
pub(crate) fn unbound_symbols(bound: &BoundWorkspace<'_>, file: &str) -> Vec<String> {
    collect_symbol_ownership(bound, file)
        .map(|ownership| ownership.unbound)
        .unwrap_or_default()
}

fn anchor_pin_to_contract_pin(status: crate::anchor_recipe::AnchorPinStatus) -> PinState {
    match status {
        crate::anchor_recipe::AnchorPinStatus::Unavailable => PinState::Unavailable,
        crate::anchor_recipe::AnchorPinStatus::Unpinned => PinState::Unpinned,
        crate::anchor_recipe::AnchorPinStatus::Match => PinState::Match,
        crate::anchor_recipe::AnchorPinStatus::Drifted => PinState::SignatureChanged,
    }
}

fn verifier_pin_state(
    bound: &BoundWorkspace<'_>,
    pin: Option<&Pinfile>,
    owner: &EntityKey,
    verifier: &VerifierRef,
    span: Option<&SymbolSpan>,
) -> Option<PinState> {
    if pin.is_none() {
        return Some(PinState::Unavailable);
    }
    match verifier {
        VerifierRef::Symbol(_) => {
            let Some(span) = span else {
                return Some(PinState::Unpinned);
            };
            crate::drift::pin::compare_verifier_symbol_pin(pin, owner, span)
                .map(anchor_pin_to_contract_pin)
        }
        VerifierRef::File(file_ref) => {
            let path = normalize_repo_path(&file_ref.path);
            crate::drift::pin::compare_verifier_file_pin(bound, pin, owner, path.as_ref())
                .map(anchor_pin_to_contract_pin)
        }
        VerifierRef::Label(_) => Some(PinState::Unavailable),
    }
}

fn pin_state<'a>(
    pin: Option<&Pinfile>,
    owners: impl Iterator<Item = &'a EntityKey>,
    span: &SymbolSpan,
) -> PinState {
    let Some(pin) = pin else {
        return PinState::Unavailable;
    };
    owners
        .filter_map(|key| crate::drift::pin::compare_code_symbol_pin(Some(pin), key, span))
        .map(anchor_pin_to_contract_pin)
        .max()
        .unwrap_or(PinState::Unpinned)
}

fn contract_notes(
    graph: &Graph,
    owners: &BTreeMap<&EntityKey, OwnerRef>,
    ownership: OwnershipOutcome,
) -> Vec<ContractNoteDto> {
    let mut notes = Vec::new();
    let note = match ownership {
        OwnershipOutcome::UnownedWillFail => Some((
            ContractNoteCode::Unowned,
            "No component owns this production source. It fails `ael check` with `bind/unbound-file`.",
        )),
        OwnershipOutcome::Test => Some((
            ContractNoteCode::TestsNotBoundaryChecked,
            "Tests are exempt from import boundary checks.",
        )),
        OwnershipOutcome::Irrelevant => Some((
            ContractNoteCode::IrrelevantFile,
            "Classified as irrelevant (non-production, non-test); excluded from ownership, boundaries, labels, and drift.",
        )),
        OwnershipOutcome::Ignored => Some((
            ContractNoteCode::IgnoredFile,
            "This file is excluded from production indexing.",
        )),
        _ => None,
    };
    if let Some((code, message)) = note {
        notes.push(ContractNoteDto {
            code,
            message: message.to_owned(),
        });
    }
    for (key, owner) in owners
        .iter()
        .filter(|(_, owner)| owner.primary && ownership != OwnershipOutcome::Directory)
    {
        if owner.glob.is_empty() {
            continue;
        }
        let directory = glob_directory(&owner.glob);
        let children: Vec<_> = graph
            .incoming(key)
            .iter()
            .filter(|edge| edge.rel == EdgeRel::Parent && edge.src.kind == EntityKind::Component)
            .filter(|edge| {
                graph.owned_globs(&edge.src).iter().any(|glob| {
                    let child_dir = glob_directory(glob);
                    child_dir != directory && Path::new(child_dir).starts_with(directory)
                })
            })
            .map(|edge| format!("`{}`", edge.src))
            .collect();
        if !children.is_empty() {
            notes.push(ContractNoteDto {
                code: ContractNoteCode::SiblingComponentNotMatched,
                message: format!(
                    "No child component of `{key}` matches this file. The child directory globs belong to {}.",
                    children.join(", ")
                ),
            });
        }
    }
    notes
}

fn glob_directory(glob: &str) -> &str {
    let index = glob.find(['*', '?', '[', '{', '\\']).unwrap_or(glob.len());
    glob[..index].rsplit_once('/').map_or("", |(dir, _)| dir)
}
#[cfg(test)]
mod tests;

#[cfg(test)]
mod protection_tests {
    use super::*;
    use ael_testkit::TestRepo;
    use ael_testkit::contract::protection_repo;

    fn bound_repo(repo: &TestRepo) -> (ael_model::Workspace, ael_ast::SymbolIndex) {
        let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
        assert!(
            workspace.compile_error_messages().is_empty(),
            "{:?}",
            workspace.compile_error_messages()
        );
        let index = ael_langs::builtins().build_index(repo.root(), &[]);
        (workspace, index)
    }

    #[test]
    fn contract_projects_test_file_protection_states() {
        let repo = protection_repo();
        let (workspace, index) = bound_repo(&repo);
        let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);

        let whole = EditContract::for_path(&bound, None, "tests/whole.rs").unwrap();
        assert_eq!(
            whole.test_protection,
            Some(TestFileProtectionDto {
                protection: "whole_file".to_owned(),
                whole_file_claims: vec![
                    "invariant.whole_a".to_owned(),
                    "invariant.whole_b".to_owned(),
                    "invariant.whole_c".to_owned(),
                    "invariant.whole_d".to_owned(),
                ],
                pinned_symbols: Vec::new(),
            })
        );

        let pinned = EditContract::for_path(&bound, None, "tests/pinned.rs").unwrap();
        assert_eq!(
            pinned.test_protection,
            Some(TestFileProtectionDto {
                protection: "symbol_pinned".to_owned(),
                whole_file_claims: Vec::new(),
                pinned_symbols: vec!["pinned_one".to_owned(), "pinned_two".to_owned()],
            })
        );

        let unpinned = EditContract::for_path(&bound, None, "tests/unpinned.rs").unwrap();
        assert_eq!(
            unpinned.test_protection,
            Some(TestFileProtectionDto {
                protection: "unpinned".to_owned(),
                whole_file_claims: Vec::new(),
                pinned_symbols: Vec::new(),
            })
        );

        let production = EditContract::for_path(&bound, None, "src/lib.rs").unwrap();
        assert_eq!(production.test_protection, None);
        let wire = serde_json::to_value(&production).unwrap();
        assert!(wire.get("test_protection").is_none());
    }

    #[test]
    fn contract_falls_back_to_file_when_existing_file_symbol_is_unindexed() {
        let repo = protection_repo();
        let (workspace, index) = bound_repo(&repo);
        let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);

        let batch = EditContractBatch::for_targets(
            &bound,
            None,
            &["src/lib.rs#MacroGenerated".to_owned()],
            &[],
            CorpusStatus::Complete,
        );
        let [EditContractItem::Ok { file, contract }] = batch.items.as_slice() else {
            panic!("expected file-level fallback, got {:?}", batch.items);
        };
        assert_eq!(file, "src/lib.rs");
        assert_eq!(contract.canonical, "src/lib.rs");
        assert!(contract.target_symbol.is_none());
        assert_eq!(
            contract.resolution_note.as_deref(),
            Some(
                "Symbol `MacroGenerated` not indexed in `src/lib.rs` (may be macro-generated or private); showing file contract."
            )
        );
    }

    #[test]
    fn contract_keeps_errors_for_missing_files_and_symbol_queries() {
        let repo = protection_repo();
        let (workspace, index) = bound_repo(&repo);
        let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);

        for (targets, symbols) in [
            (vec!["src/missing.rs#MacroGenerated".to_owned()], vec![]),
            (vec![], vec!["MacroGenerated".to_owned()]),
        ] {
            let batch = EditContractBatch::for_targets(
                &bound,
                None,
                &targets,
                &symbols,
                CorpusStatus::Complete,
            );
            assert!(
                matches!(
                    batch.items.as_slice(),
                    [EditContractItem::Error { error, .. }]
                        if error.code == ItemErrorCode::UnknownTarget
                ),
                "unexpected items for {targets:?} {symbols:?}: {:?}",
                batch.items
            );
        }

        let mixed = EditContractBatch::for_targets(
            &bound,
            None,
            &["src/lib.rs".to_owned()],
            &["MacroGenerated".to_owned()],
            CorpusStatus::Complete,
        );
        assert!(
            matches!(
                mixed.items.as_slice(),
                [EditContractItem::Ok { .. }, EditContractItem::Error { error, .. }]
                    if error.code == ItemErrorCode::UnknownTarget
            ),
            "unexpected mixed items: {:?}",
            mixed.items
        );

        let outside = EditContractBatch::for_targets(
            &bound,
            None,
            &["../outside.rs#MacroGenerated".to_owned()],
            &[],
            CorpusStatus::Complete,
        );
        assert!(matches!(
            outside.items.as_slice(),
            [EditContractItem::Error { error, .. }] if error.code == ItemErrorCode::OutsideRepo
        ));
    }
}
