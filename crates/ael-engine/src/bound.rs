//! Language-agnostic [`BoundWorkspace`] joining [`ael_model::Graph`] entities with
//! [`ael_ast::SymbolIndex`] spans and memoized ownership bindings.

use crate::error::{EngineError, EngineResult};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use ael_ast::model::{ExternalImport, ImportResolution, ResolvedExternalImport};
use ael_ast::{
    CompiledGlobSet, IgnoreFilter, ImportFlags, RepoFiles, ResolvedImportTarget, SymbolIndex,
    SymbolSpan, glob_specificity, normalize_repo_path,
};
use ael_model::views::contract::{CodeLabelDto, FileBindings, SymbolBindings};
use ael_model::{
    CodeRef, EdgeRel, Entity, EntityKey, EntityKind, Graph, LabelRef, SymbolRef, VerifierRef,
};

use crate::drift::CoverageSummary;
use crate::git::{GitRepo, SourceSnapshot};
use crate::spec_fs::SpecDir;

/// Outcome of resolving a single entity code anchor within its component scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorResolution<'a> {
    Unique(&'a SymbolSpan),
    Missing,
    Ambiguous,
}

impl<'a> AnchorResolution<'a> {
    fn classify(matches: &[&'a SymbolSpan]) -> Self {
        match matches {
            [] => Self::Missing,
            [single] => Self::Unique(single),
            many => {
                let defs: Vec<&'a SymbolSpan> = many
                    .iter()
                    .copied()
                    .filter(|span| span.is_definition())
                    .collect();
                match defs.as_slice() {
                    [single_def] => Self::Unique(single_def),
                    _ => SymbolSpan::collapse_build_variant(&defs)
                        .map_or(Self::Ambiguous, Self::Unique),
                }
            }
        }
    }

    /// Resolve a single code anchor scoped to `owned_files`, returning both the classification
    /// and all matched spans.
    ///
    /// When multiple spans match (for example a C header prototype in `server.h` plus its
    /// implementation in `db.c`, or a static forward declaration plus definition in the same
    /// file), prefer a unique concrete definition (`span.is_definition()`).
    #[must_use]
    pub fn resolve_scoped(
        index: &'a SymbolIndex,
        owned_files: &BTreeSet<String>,
        anchor: &str,
    ) -> (Self, Vec<&'a SymbolSpan>) {
        let matches = index.resolve_scoped(owned_files, anchor);
        let resolution = Self::classify(&matches);
        (resolution, matches)
    }

    /// Structurally resolve a [`SymbolRef`] without `file#name` round-tripping.
    #[must_use]
    pub fn resolve_scoped_ref(
        index: &'a SymbolIndex,
        owned_files: &BTreeSet<String>,
        sym: &SymbolRef,
    ) -> (Self, Vec<&'a SymbolSpan>) {
        let matches = index.resolve_scoped_in(owned_files, sym.file.as_deref(), &sym.name);
        let resolution = Self::classify(&matches);
        (resolution, matches)
    }

    /// Structurally resolve a verification [`SymbolRef`] (`impl.Bind.verifiers`) repo-wide to a
    /// unique callable declaration (`Function` or `Method`), classifying `Missing`, `Unique`,
    /// or `Ambiguous`.
    #[must_use]
    pub fn resolve_verification(
        index: &'a SymbolIndex,
        sym: &SymbolRef,
    ) -> (Self, Vec<&'a SymbolSpan>) {
        let matches: Vec<&'a SymbolSpan> = index
            .resolve_verification_target_in(sym.file.as_deref(), &sym.name)
            .into_iter()
            .filter(|span| span.is_verifier_eligible())
            .collect();
        let resolution = Self::classify(&matches);
        (resolution, matches)
    }

    /// Compute the shortest unique `::`-aligned suffix (at least as specific as `qualified`)
    /// for each candidate in an ambiguous match set, falling back to
    /// `impl.symbol(..., file = ...)` when canonical names still collide.
    #[must_use]
    fn shortest_unique_suffixes(matches: &[&SymbolSpan]) -> Vec<String> {
        matches
            .iter()
            .enumerate()
            .map(|(idx, span)| {
                for cand in span.anchor_suffixes() {
                    let unique = matches
                        .iter()
                        .enumerate()
                        .all(|(other_idx, other)| other_idx == idx || !other.matches_anchor(&cand));
                    if unique {
                        return cand;
                    }
                }
                format!(
                    "impl.symbol(\"{}\", file = \"{}\")",
                    span.qualified, span.file
                )
            })
            .collect()
    }

    /// Format an ambiguous candidate list with disambiguating anchor suggestions and locations.
    #[must_use]
    pub fn format_ambiguity(matches: &[&SymbolSpan]) -> String {
        let suggestions = Self::shortest_unique_suffixes(matches);
        let locations: Vec<_> = matches
            .iter()
            .zip(suggestions)
            .map(|(span, suggestion)| format!("{suggestion} ({}:{})", span.file, span.start_line()))
            .collect();
        format!("is ambiguous across {}", locations.join(", "))
    }
}

/// Precedence of an import's resolved target component owner.
///
/// All owners enforce `forbids`; positive `uses` checks target `Primary` owners so importing
/// a leaf component does not also require declaring an outer facade component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ImportPrecedence {
    Secondary,
    Primary,
}

impl ImportPrecedence {
    /// True if this owner is a primary (concrete or most-specific) import target.
    #[must_use]
    pub const fn is_primary(self) -> bool {
        matches!(self, Self::Primary)
    }
}

/// Static empty file scope used when a component declares no ownership files.
static EMPTY_FILES: BTreeSet<String> = BTreeSet::new();

/// Resolve a `Component`'s `impl.symbol(...)` ownership claim against production declarations.
///
/// An explicit `file` scopes the lookup to that file; otherwise the lookup is repository-wide.
fn resolve_component_symbol<'a>(
    index: &'a SymbolIndex,
    sym: &SymbolRef,
) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
    let matches: Vec<&SymbolSpan> = index
        .resolve_scoped_in(&EMPTY_FILES, sym.file.as_deref(), &sym.name)
        .into_iter()
        .filter(|span| span.is_production())
        .collect();
    let resolution = AnchorResolution::classify(&matches);
    (resolution, matches)
}

fn insert_scope(map: &mut BTreeMap<EntityKey, usize>, key: EntityKey, spec: usize) {
    map.entry(key)
        .and_modify(|existing| *existing = (*existing).max(spec))
        .or_insert(spec);
}

/// Ownership tables depend on the graph and production paths. Source edits that preserve
/// those paths only need to resolve the concrete symbol anchors again.
#[derive(Debug, Clone)]
pub(crate) struct ComponentOwnership {
    globs: Vec<(EntityKey, usize, CompiledGlobSet)>,
    scopes: BTreeMap<String, BTreeMap<EntityKey, usize>>,
    /// Normalized paths explicitly claimed through a component's `impl.file(...)`.
    file_claims: BTreeMap<String, BTreeSet<EntityKey>>,
    /// Files directly declared by each component through `impl.glob(...)` or `impl.file(...)`.
    direct_files: BTreeMap<EntityKey, BTreeSet<String>>,
    /// Components declaring at least one `Glob`, `File`, or `Symbol` code entry.
    declares_ownership: BTreeSet<EntityKey>,
    all_globs_match: bool,
}

impl ComponentOwnership {
    pub(crate) fn new(graph: &Graph, index: &SymbolIndex) -> Self {
        let components: Vec<_> = graph
            .entities
            .keys()
            .filter(|key| key.kind == EntityKind::Component)
            .collect();
        let globs: Vec<_> = components
            .iter()
            .flat_map(|&key| {
                graph.owned_globs(key).into_iter().map(move |pattern| {
                    (
                        key.clone(),
                        glob_specificity(pattern),
                        CompiledGlobSet::compile(&[pattern.to_owned()]),
                    )
                })
            })
            .collect();
        let declares_ownership: BTreeSet<EntityKey> = components
            .iter()
            .filter(|&&key| {
                graph.code_refs(key).iter().any(|item| {
                    matches!(
                        item,
                        CodeRef::Glob(_) | CodeRef::File(_) | CodeRef::Symbol(_)
                    )
                })
            })
            .map(|&key| key.clone())
            .collect();
        let mut file_claims = BTreeMap::<String, BTreeSet<EntityKey>>::new();
        let mut direct_files = BTreeMap::<EntityKey, BTreeSet<String>>::new();
        for &key in &components {
            for file_ref in graph.file_refs(key) {
                let norm = normalize_repo_path(&file_ref.path).into_owned();
                file_claims
                    .entry(norm.clone())
                    .or_default()
                    .insert(key.clone());
                direct_files.entry(key.clone()).or_default().insert(norm);
            }
        }

        let mut matched = vec![false; globs.len()];
        let mut scopes = BTreeMap::new();
        for file in index.parsed_files() {
            let mut owners = BTreeMap::new();
            for (position, (key, specificity, glob)) in globs.iter().enumerate() {
                if glob.is_match(file) {
                    matched[position] = true;
                    direct_files
                        .entry(key.clone())
                        .or_default()
                        .insert(file.to_owned());
                    insert_scope(&mut owners, key.clone(), *specificity);
                }
            }
            scopes.insert(file.to_owned(), owners);
        }

        Self {
            globs,
            scopes,
            file_claims,
            direct_files,
            declares_ownership,
            all_globs_match: matched.into_iter().all(|matched| matched),
        }
    }

    fn glob_scopes(&self, path: &str) -> BTreeMap<EntityKey, usize> {
        let mut scopes = BTreeMap::new();
        for (key, specificity, glob) in &self.globs {
            if glob.is_match(path) {
                insert_scope(&mut scopes, key.clone(), *specificity);
            }
        }
        scopes
    }

    fn direct_files(&self, key: &EntityKey) -> &BTreeSet<String> {
        self.direct_files.get(key).unwrap_or(&EMPTY_FILES)
    }

    fn declares_ownership(&self, key: &EntityKey) -> bool {
        self.declares_ownership.contains(key)
    }
}

/// Positive checks for a generation, invalidated on source or probe changes.
#[derive(Debug, Clone, Default)]
pub(crate) struct CleanSources {
    pub(crate) imports: bool,
    pub(crate) base_drift: Option<(crate::git::GitRev, Option<ael_model::Pinfile>)>,
}

/// Resolved workspace binding a semantic [`Graph`] to one [`SymbolIndex`] snapshot (and optional
/// repository root) with memoized component ownership and concrete anchor tables.
pub struct BoundWorkspace<'a> {
    repo_root: Option<&'a Path>,
    path_ignore: Option<&'a IgnoreFilter>,
    graph: &'a Graph,
    index: &'a SymbolIndex,
    ownership: Cow<'a, ComponentOwnership>,
    pub(crate) snapshot: Arc<SourceSnapshot>,
    concrete_bindings: BTreeMap<&'a SymbolSpan, SymbolBindings<'a>>,
    file_bindings: BTreeMap<Cow<'a, str>, FileBindings<'a>>,
    /// Explicit `Component` `impl.symbol` claims grouped by file and declaration span.
    symbol_claims: BTreeMap<String, BTreeMap<SymbolSpan, BTreeSet<EntityKey>>>,
    /// Resolved ownership files per component, including inherited and symbol-claimed files.
    owned_files: BTreeMap<EntityKey, BTreeSet<String>>,
    symbol_anchors_resolve: bool,
}

impl<'a> BoundWorkspace<'a> {
    /// Bind a known-readable fixture. Use [Self::try_new] for fallible discovery.
    ///
    /// # Panics
    /// Panics if discovery fails or indexed files no longer match the checkout.
    #[must_use]
    #[cfg(any(test, feature = "testkit"))]
    pub fn new(repo_root: &'a Path, graph: &'a Graph, index: &'a SymbolIndex) -> Self {
        Self::try_new(repo_root, graph, index).expect("enumerating repository files")
    }

    /// Bind a live repository only after its complete inventory is available.
    pub fn try_new(
        repo_root: &'a Path,
        graph: &'a Graph,
        index: &'a SymbolIndex,
    ) -> EngineResult<Self> {
        let snapshot = GitRepo::new(repo_root)
            .snapshot_for(index, graph)
            .map_err(EngineError::Io)?;
        Ok(Self::for_worktree(repo_root, graph, index, snapshot))
    }

    pub(crate) fn for_worktree(
        repo_root: &'a Path,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        snapshot: Arc<SourceSnapshot>,
    ) -> Self {
        Self::build_internal(
            Some(repo_root),
            graph,
            index,
            Cow::Owned(ComponentOwnership::new(graph, index)),
            snapshot,
        )
    }

    /// Bind without a repository. Only parsed files are available.
    #[must_use]
    pub fn in_memory(graph: &'a Graph, index: &'a SymbolIndex) -> Self {
        Self::for_revision_snapshot(
            graph,
            index,
            RepoFiles::from_paths(index.parsed_files().map(str::to_owned)),
        )
    }

    pub(crate) fn for_check(
        repo_root: &'a Path,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        ownership: &'a ComponentOwnership,
        snapshot: Arc<SourceSnapshot>,
    ) -> Self {
        Self::build_internal(
            Some(repo_root),
            graph,
            index,
            Cow::Borrowed(ownership),
            snapshot,
        )
    }

    pub(crate) fn for_revision_snapshot(
        graph: &'a Graph,
        index: &'a SymbolIndex,
        files: RepoFiles,
    ) -> Self {
        Self::build_internal(
            None,
            graph,
            index,
            Cow::Owned(ComponentOwnership::new(graph, index)),
            Arc::new(files.into()),
        )
    }

    pub(crate) const fn with_path_ignore(mut self, ignore: &'a IgnoreFilter) -> Self {
        self.path_ignore = Some(ignore);
        self
    }

    fn build_internal(
        repo_root: Option<&'a Path>,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        ownership: Cow<'a, ComponentOwnership>,
        snapshot: Arc<SourceSnapshot>,
    ) -> Self {
        let mut symbol_anchors_resolve = true;
        let mut symbol_claims: BTreeMap<String, BTreeMap<SymbolSpan, BTreeSet<EntityKey>>> =
            BTreeMap::new();
        let mut symbol_files: BTreeMap<EntityKey, BTreeSet<String>> = BTreeMap::new();
        let mut concrete_bindings = BTreeMap::<&SymbolSpan, SymbolBindings>::new();
        let mut file_bindings = BTreeMap::<_, FileBindings>::new();
        for entity in graph
            .entities
            .values()
            .filter(|entity| entity.key.kind == EntityKind::Component)
        {
            let Some(binding) = graph.impl_bindings.get(&entity.key) else {
                continue;
            };
            for sym in binding.symbol_refs() {
                let (resolution, _) = resolve_component_symbol(index, sym);
                let AnchorResolution::Unique(span) = resolution else {
                    symbol_anchors_resolve = false;
                    continue;
                };
                symbol_claims
                    .entry(span.file.as_str().to_owned())
                    .or_default()
                    .entry(span.clone())
                    .or_default()
                    .insert(entity.key.clone());
                symbol_files
                    .entry(entity.key.clone())
                    .or_default()
                    .insert(span.file.as_str().to_owned());
                concrete_bindings
                    .entry(span)
                    .or_default()
                    .bind(&entity.key, sym.purpose.as_deref());
            }
        }

        let mut owned_files = BTreeMap::<EntityKey, BTreeSet<String>>::new();
        for key in graph
            .entities
            .keys()
            .filter(|key| key.kind == EntityKind::Component)
        {
            let files = graph
                .component_ancestors(key)
                .into_iter()
                .find(|ancestor| ownership.declares_ownership(ancestor))
                .map(|ancestor| {
                    let mut files = ownership.direct_files(&ancestor).clone();
                    if let Some(symbols) = symbol_files.get(&ancestor) {
                        files.extend(symbols.iter().cloned());
                    }
                    files
                })
                .unwrap_or_default();
            owned_files.insert(key.clone(), files);
        }

        for entity in graph
            .entities
            .values()
            .filter(|entity| entity.key.kind.is_anchorable())
        {
            let Some(binding) = graph.impl_bindings.get(&entity.key) else {
                continue;
            };
            let owned_files = graph
                .owning_component(&entity.key)
                .and_then(|key| owned_files.get(&key))
                .unwrap_or(&EMPTY_FILES);

            for file in binding.file_refs() {
                file_bindings
                    .entry(normalize_repo_path(&file.path))
                    .or_default()
                    .bind(&entity.key, None, file.purpose.as_deref());
            }
            for label in binding.code_label_refs() {
                for span in index.resolve_label(owned_files, label.as_str()) {
                    let location = CodeLabelDto {
                        tag: label.tag.clone(),
                        line: span.line,
                    };
                    file_bindings
                        .entry(Cow::Borrowed(span.file.as_str()))
                        .or_default()
                        .bind(&entity.key, Some(location), label.purpose.as_deref());
                }
            }
            if entity.key.kind != EntityKind::Component {
                for sym in binding.symbol_refs() {
                    let AnchorResolution::Unique(span) =
                        AnchorResolution::resolve_scoped_ref(index, owned_files, sym).0
                    else {
                        symbol_anchors_resolve = false;
                        continue;
                    };
                    concrete_bindings
                        .entry(span)
                        .or_default()
                        .bind(&entity.key, sym.purpose.as_deref());
                }
            }
        }

        Self {
            repo_root,
            path_ignore: None,
            graph,
            index,
            ownership,
            snapshot,
            concrete_bindings,
            file_bindings,
            symbol_claims,
            owned_files,
            symbol_anchors_resolve,
        }
    }

    /// Borrow the backing repository root, if present.
    #[must_use]
    pub const fn repo_root(&self) -> Option<&'a Path> {
        self.repo_root
    }

    /// Borrow the semantic [`Graph`].
    #[must_use]
    pub const fn graph(&self) -> &'a Graph {
        self.graph
    }

    /// Borrow the bound [`SymbolIndex`].
    #[must_use]
    pub const fn index(&self) -> &'a SymbolIndex {
        self.index
    }

    /// BLAKE3 hex digest of the captured bytes for `rel_path`, when present.
    #[must_use]
    pub(crate) fn file_content_hash(&self, rel_path: &str) -> Option<String> {
        let path = normalize_repo_path(rel_path);
        self.snapshot
            .bytes
            .get(path.as_ref())
            .map(|bytes| crate::drift::pin::blake3_hex(bytes))
    }

    /// Every repository file this workspace reasons about, classified once.
    ///
    /// Precedence: the tree of a historical snapshot if one is bound; otherwise the live repository
    /// enumerated from `repo_root` (tracked and untracked non-ignored files, including assets with
    /// no language adapter); otherwise the parsed files, for in-memory workspaces.
    ///
    /// Ownership globs, directory ownership, and path resolution use this set. Symbol anchors,
    /// signatures, imports, and labels use [`SymbolIndex::parsed_files`].
    #[must_use]
    pub fn repo_files(&self) -> &RepoFiles {
        &self.snapshot.files
    }

    /// Non-AST repository files matching `[ael] track_assets` and not excluded by `ignore`.
    pub(crate) fn tracked_asset_files<'b>(
        &'b self,
        track_assets: &[String],
        ignore: &IgnoreFilter,
    ) -> EngineResult<Vec<&'b str>> {
        if track_assets.is_empty() {
            return Ok(Vec::new());
        }
        let tracked = crate::features::asset_matcher(track_assets)?;
        Ok(self
            .repo_files()
            .paths()
            .filter(|file| {
                !self.index.contains_file(file)
                    && !ignore.is_ignored(file)
                    && tracked.is_match(file)
            })
            .collect())
    }

    /// Whether every component ownership glob matches at least one repository file.
    fn owned_globs_match_repo(&self) -> bool {
        let files = self.repo_files();
        self.graph
            .entities
            .keys()
            .filter(|key| key.kind == EntityKind::Component)
            .all(|key| {
                self.graph
                    .owned_globs(key)
                    .iter()
                    .all(|pattern| files.any_match(pattern))
            })
    }

    /// Construct a [`GitRepo`] handle when this workspace has a backing repository root.
    #[must_use]
    pub fn git(&self) -> Option<GitRepo<'a>> {
        self.repo_root.map(GitRepo::new)
    }

    /// Construct a [`SpecDir`] capability handle when this workspace has a backing repository root.
    #[must_use]
    pub fn spec_dir(&self) -> Option<SpecDir<'a>> {
        self.repo_root.map(SpecDir::new)
    }

    /// Files owned by `cmp_key`, including glob matches, `impl.file` claims, symbol-claimed files,
    /// and inheritance from the nearest ancestor declaring ownership code when this component
    /// declares none.
    #[must_use]
    pub fn owned_files_for_component(&self, cmp_key: &EntityKey) -> &BTreeSet<String> {
        self.owned_files.get(cmp_key).unwrap_or(&EMPTY_FILES)
    }

    /// Memoized owned files for `entity_key`'s owning component (or empty if unowned).
    #[must_use]
    pub fn owned_files_for_entity(&self, entity_key: &EntityKey) -> &BTreeSet<String> {
        self.graph
            .owning_component(entity_key)
            .map_or(&EMPTY_FILES, |cmp| self.owned_files_for_component(&cmp))
    }

    /// Resolve a [`SymbolRef`] scoped to `owned_files`.
    #[must_use]
    pub fn resolve_scoped_symbol_ref(
        &self,
        owned_files: &BTreeSet<String>,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        AnchorResolution::resolve_scoped_ref(self.index, owned_files, sym)
    }

    /// Resolve a [`SymbolRef`] automatically scoped to `entity_key`'s memoized owning component
    /// files.
    #[must_use]
    pub fn resolve_symbol_for(
        &self,
        entity_key: &EntityKey,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        let owned_files = self.owned_files_for_entity(entity_key);
        AnchorResolution::resolve_scoped_ref(self.index, owned_files, sym)
    }

    /// Resolve a verification [`SymbolRef`] (`impl.Bind.verifiers`) repo-wide.
    #[must_use]
    pub fn resolve_verification_symbol(
        &self,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        AnchorResolution::resolve_verification(self.index, sym)
    }

    /// Whether a verification symbol reference resolves to a declaration in `file`.
    pub(crate) fn verifier_symbol_hits_file(&self, sym: &SymbolRef, file: &str) -> bool {
        let (resolution, matches) = self.resolve_verification_symbol(sym);
        match resolution {
            AnchorResolution::Unique(span) => span.file.as_str() == file,
            AnchorResolution::Ambiguous => matches.iter().any(|span| span.file.as_str() == file),
            AnchorResolution::Missing => sym
                .file
                .as_deref()
                .is_some_and(|path| normalize_repo_path(path).as_ref() == file),
        }
    }

    /// Whether a verification symbol reference resolves to exactly `span`.
    pub(crate) fn verifier_symbol_hits_span(&self, sym: &SymbolRef, span: &SymbolSpan) -> bool {
        matches!(
            self.resolve_verification_symbol(sym).0,
            AnchorResolution::Unique(found)
                if found.file == span.file && found.bytes == span.bytes
        )
    }

    /// Whether a verification label resolves to a declaration in `file`.
    pub(crate) fn verifier_label_hits_file(
        &self,
        entity_key: &EntityKey,
        label: &LabelRef,
        file: &str,
    ) -> bool {
        let scoped = self.verifier_scoped_files(entity_key);
        self.index
            .resolve_label(&scoped, label.as_str())
            .iter()
            .any(|span| span.file.as_str() == file)
    }

    /// Resolve a `Component`'s `impl.symbol(...)` ownership claim against production declarations.
    #[must_use]
    pub(crate) fn resolve_component_symbol(
        &self,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        resolve_component_symbol(self.index, sym)
    }

    pub(crate) fn anchors_resolve(&self) -> bool {
        (self.ownership.all_globs_match || self.owned_globs_match_repo())
            && self.symbol_anchors_resolve
            && self.graph.impl_bindings.iter().all(|(key, binding)| {
                let files = self.owned_files_for_entity(key);
                binding
                    .code_label_refs()
                    .all(|label| !self.index.resolve_label(files, label.as_str()).is_empty())
            })
            && self.file_anchors_resolve()
    }

    /// Compute public symbol coverage using [`ael_ast::SymbolSpan::is_public_declaration`] and
    /// this workspace's memoized ownership bindings.
    #[must_use]
    pub fn coverage(&self) -> CoverageSummary {
        let mut coverage = CoverageSummary::default();
        for file in self.index.parsed_files() {
            for span in self
                .index
                .file(file)
                .iter()
                .filter(|span| span.is_production() && span.is_public_declaration())
            {
                coverage.total_public_symbols += 1;
                if !self.symbol_owners(span).is_empty() || self.has_concrete_owner(span) {
                    coverage.modeled_public_symbols += 1;
                }
            }
        }
        coverage
    }

    pub(crate) fn concrete_files(&self) -> impl Iterator<Item = &str> {
        self.concrete_bindings.keys().map(|span| span.file.as_str())
    }

    fn file_anchors_resolve(&self) -> bool {
        if !self.snapshot.missing_verifiers.is_empty() {
            return false;
        }
        let component_files_ok = self
            .graph
            .entities
            .values()
            .filter(|entity| entity.key.kind == EntityKind::Component)
            .all(|entity| {
                self.graph.file_refs(&entity.key).iter().all(|file| {
                    let norm = normalize_repo_path(&file.path);
                    SpecDir::is_safe_relative_path(norm.as_ref())
                        && self.repo_files().contains(norm.as_ref())
                })
            });
        if !component_files_ok {
            return false;
        }
        let Some(spec) = self.spec_dir() else {
            return false;
        };
        let Ok(root) = spec.repo_root().canonicalize() else {
            return false;
        };
        self.graph
            .impl_bindings
            .values()
            .flat_map(|binding| {
                binding
                    .file_refs()
                    .chain(binding.verifiers.iter().filter_map(|check| {
                        if let VerifierRef::File(file) = check {
                            Some(file)
                        } else {
                            None
                        }
                    }))
            })
            .all(|file| {
                spec.resolve_local_file_with_canon(&root, &file.path)
                    .is_ok()
            })
    }

    /// Entities with a binding covering this declaration.
    pub fn owners(&self, span: &SymbolSpan) -> impl Iterator<Item = &'a EntityKey> + '_ {
        let file = span.file.as_str();
        let mut owners: BTreeSet<&'a EntityKey> = self
            .ownership
            .scopes
            .get(file)
            .filter(|scopes| !scopes.is_empty() && self.index.file(file).contains(span))
            .into_iter()
            .flat_map(|scopes| scopes.keys().map(|key| self.graph_key(key)))
            .collect();
        owners.extend(self.concrete_owners(span));
        owners.extend(self.symbol_owners(span));
        owners.into_iter()
    }

    /// Whether `span` has at least one concrete anchor binding (`Operation`/`Interface`/`State`/`Config`).
    #[must_use]
    pub fn has_concrete_owner(&self, span: &SymbolSpan) -> bool {
        self.concrete_bindings.contains_key(span)
    }

    /// Resolve the owning `Component` key for `owner`, if present in the graph.
    #[must_use]
    pub fn component(&self, owner: &'a EntityKey) -> Option<&'a EntityKey> {
        self.graph
            .owning_component(owner)
            .and_then(|key| self.graph.entities.get_key_value(&key).map(|(k, _)| k))
    }

    pub(crate) fn concrete_bindings(&self, span: &SymbolSpan) -> Option<&SymbolBindings<'a>> {
        self.concrete_bindings.get(span)
    }

    /// File and label anchors locate code without claiming ownership or pinning a signature.
    pub(crate) fn file_bindings(&self, path: &str) -> Option<&FileBindings<'a>> {
        self.file_bindings.get(path)
    }

    pub(crate) fn concrete_owners(
        &self,
        span: &SymbolSpan,
    ) -> impl Iterator<Item = &'a EntityKey> + '_ {
        self.concrete_bindings(span)
            .into_iter()
            .flat_map(SymbolBindings::owners)
    }

    fn graph_key(&self, key: &EntityKey) -> &'a EntityKey {
        self.graph
            .entities
            .get_key_value(key)
            .expect("bound component")
            .0
    }

    /// Components whose explicit ownership globs match a repo-relative path, even if unindexed.
    #[must_use]
    pub fn owners_for_any_path(&self, path: &str) -> Vec<&'a EntityKey> {
        self.ownership
            .glob_scopes(path)
            .keys()
            .map(|key| self.graph_key(key))
            .collect()
    }

    fn scopes_for_path(&self, path: &str) -> Cow<'_, BTreeMap<EntityKey, usize>> {
        let norm = normalize_repo_path(path);
        self.ownership.scopes.get(norm.as_ref()).map_or_else(
            || Cow::Owned(self.ownership.glob_scopes(norm.as_ref())),
            Cow::Borrowed,
        )
    }

    /// All components claiming a repository-relative path through `Glob`, `File`, or a
    /// `Symbol` claim on at least one declaration in that file.
    ///
    /// For unindexed paths, ownership comes directly from glob and file matches.
    #[must_use]
    pub fn file_components(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let norm = normalize_repo_path(path);
        let mut owners: BTreeSet<&'a EntityKey> = self
            .scopes_for_path(norm.as_ref())
            .keys()
            .map(|key| self.graph_key(key))
            .collect();
        if let Some(file_owners) = self.ownership.file_claims.get(norm.as_ref()) {
            owners.extend(file_owners.iter().map(|key| self.graph_key(key)));
        }
        owners.extend(self.file_all_symbol_owners(norm.as_ref()));
        owners
    }

    /// Most-specific (primary) component owner(s) for a repository-relative path:
    /// `file_default_owners(path)` union every component with an explicit `Symbol` claim in
    /// `path`.
    ///
    /// Mirrors [`ImportPrecedence::Primary`] for file-level ownership: `File` claims outrank all
    /// globs, and narrower globs outrank broader ones. Multiple owners are returned on ties or
    /// mixed-owner files.
    #[must_use]
    pub fn primary_file_components(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let mut owners = self.file_default_owners(path);
        owners.extend(self.file_all_symbol_owners(path));
        owners
    }

    /// Highest-precedence file-level owner(s) for `path`: explicit `impl.file(...)` claims on a
    /// component outrank every glob, and the narrowest matching `Glob` wins over broader ones.
    /// Equal-precedence ties return all tied owners.
    ///
    /// This never consults symbol claims; use [`Self::symbol_owners`] for declaration queries and
    /// [`Self::file_all_symbol_owners`] for mixed-owner detection.
    #[must_use]
    pub fn file_default_owners(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let norm = normalize_repo_path(path);
        if let Some(owners) = self.ownership.file_claims.get(norm.as_ref()) {
            return owners.iter().map(|key| self.graph_key(key)).collect();
        }
        let scopes = self.scopes_for_path(norm.as_ref());
        let nearest = scopes.values().copied().max();
        scopes
            .iter()
            .filter(|(_, specificity)| Some(**specificity) == nearest)
            .map(|(key, _)| self.graph_key(key))
            .collect()
    }

    /// All components with an explicit `impl.symbol(...)` ownership claim on a production
    /// declaration in `path`. Used together with [`Self::file_default_owners`] to detect
    /// mixed-owner files in O(1) per path.
    #[must_use]
    pub fn file_all_symbol_owners(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let norm = normalize_repo_path(path);
        self.symbol_claims
            .get(norm.as_ref())
            .map(|claims| {
                claims
                    .values()
                    .flatten()
                    .map(|key| self.graph_key(key))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Highest-precedence owning component(s) for a specific declaration `span`:
    /// explicit `Symbol` claim (including inherited enclosing-declaration claims within the same
    /// file) > `File` > narrowest `Glob`. Equal-precedence ties return all tied owners.
    #[must_use]
    pub fn symbol_owners(&self, span: &SymbolSpan) -> BTreeSet<&'a EntityKey> {
        if let Some(claims) = self.symbol_claims.get(span.file.as_str()) {
            if let Some(owners) = claims.get(span) {
                return owners.iter().map(|key| self.graph_key(key)).collect();
            }
            let mut inherited: Option<(usize, BTreeSet<&'a EntityKey>)> = None;
            for (outer, owners) in claims {
                if !outer.contains_member(span) {
                    continue;
                }
                let width = outer.end_line().saturating_sub(outer.start_line());
                match &mut inherited {
                    Some((best, set)) if width < *best => {
                        *best = width;
                        *set = owners.iter().map(|key| self.graph_key(key)).collect();
                    }
                    Some((best, set)) if width == *best => {
                        set.extend(owners.iter().map(|key| self.graph_key(key)));
                    }
                    Some(_) => {}
                    None => {
                        inherited = Some((
                            width,
                            owners.iter().map(|key| self.graph_key(key)).collect(),
                        ));
                    }
                }
            }
            if let Some((_, owners)) = inherited {
                return owners;
            }
        }
        self.file_default_owners(span.file.as_str())
    }
}

/// Re-export route explaining how an import reached its defining file via `pub use`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReexportRoute {
    pub reexport_file: String,
    pub reexport_line: usize,
    pub origin_file: String,
}

/// Resolved target component precedence paired with an optional [`ReexportRoute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportComponentHit {
    pub precedence: ImportPrecedence,
    pub route: Option<ReexportRoute>,
}

fn declaration_matches_symbol(span: &SymbolSpan, name: &str) -> bool {
    if span.name == name || span.qualified == name || span.canonical_name().as_ref() == name {
        return true;
    }
    span.qualified
        .strip_suffix(name)
        .is_some_and(|prefix| prefix.ends_with("::") || prefix.ends_with('.'))
}

fn merge_import_hit<'a>(
    components: &mut BTreeMap<&'a EntityKey, ImportComponentHit>,
    owner: &'a EntityKey,
    precedence: ImportPrecedence,
    route: Option<&ReexportRoute>,
) {
    components
        .entry(owner)
        .and_modify(|prev| {
            prev.precedence = prev.precedence.max(precedence);
            if prev.route.is_none() {
                prev.route = route.cloned();
            }
        })
        .or_insert_with(|| ImportComponentHit {
            precedence,
            route: route.cloned(),
        });
}

impl<'a> BoundWorkspace<'a> {
    /// Resolve an import [`SymbolSpan`] to its target component owners and [`ImportPrecedence`].
    #[must_use]
    pub fn import_components(
        &self,
        span: &SymbolSpan,
    ) -> BTreeMap<&'a EntityKey, ImportPrecedence> {
        self.project_import(span, self.index.resolve_import(span), None)
            .into_iter()
            .map(|(k, hit)| (k, hit.precedence))
            .collect()
    }

    pub(crate) fn project_import(
        &self,
        span: &SymbolSpan,
        mut resolution: ImportResolution,
        unavailable: Option<&mut BTreeSet<String>>,
    ) -> BTreeMap<&'a EntityKey, ImportComponentHit> {
        if resolution.files.is_empty()
            && resolution.external.is_empty()
            && let Some(target) = self.unindexed_relative_import_target(span, unavailable)
        {
            resolution.files.push(target);
        }

        let named_symbols = self.import_named_symbols(span);
        let mut components = self.project_external_imports(&resolution.external);
        for target in resolution.files {
            let norm = normalize_repo_path(&target.file);
            let route = target.via_reexport.map(|hop| ReexportRoute {
                reexport_file: hop.file,
                reexport_line: hop.line,
                origin_file: norm.as_ref().to_string(),
            });
            let symbol_owners = self.file_all_symbol_owners(norm.as_ref());
            let scopes = self.scopes_for_path(norm.as_ref());
            let defaults = self.file_default_owners(norm.as_ref());
            if !symbol_owners.is_empty() && !named_symbols.is_empty() {
                let mut unresolved = false;
                let mut owner_hit = false;
                for name in &named_symbols {
                    let matches: Vec<&SymbolSpan> = self
                        .index
                        .file(norm.as_ref())
                        .iter()
                        .filter(|decl| decl.as_decl().is_some())
                        .filter(|decl| declaration_matches_symbol(decl, name))
                        .collect();
                    if matches.is_empty() {
                        unresolved = true;
                        continue;
                    }
                    for decl in matches {
                        for owner in self.symbol_owners(decl) {
                            owner_hit = true;
                            merge_import_hit(
                                &mut components,
                                owner,
                                ImportPrecedence::Primary,
                                route.as_ref(),
                            );
                        }
                    }
                }
                if unresolved || !owner_hit {
                    let added = self.add_import_owners(
                        &mut components,
                        route.as_ref(),
                        defaults.iter().copied(),
                        &scopes,
                    );
                    if !owner_hit && added == 0 {
                        for owner in &symbol_owners {
                            merge_import_hit(
                                &mut components,
                                owner,
                                ImportPrecedence::Primary,
                                route.as_ref(),
                            );
                        }
                    }
                }
                continue;
            }

            // Module, wildcard, header, or single-owner file imports resolve to the union of
            // default and explicit-symbol owners, plus broader outer ancestors as Secondary.
            self.add_import_owners(
                &mut components,
                route.as_ref(),
                defaults.into_iter().chain(symbol_owners),
                &scopes,
            );
        }
        components
    }

    /// Names read through a language-resolved dynamic import binding (`ImportFlags::DYNAMIC_NAMES`).
    pub(crate) fn dynamic_import_names(&self, span: &SymbolSpan) -> Option<BTreeSet<String>> {
        let import = span.import_ref()?;
        if !import.flags.contains(ImportFlags::DYNAMIC_NAMES) {
            return None;
        }
        self.index.import_names(span)
    }

    pub(crate) fn import_named_symbols(&self, span: &SymbolSpan) -> Vec<String> {
        let Some(import) = span.import_ref() else {
            return Vec::new();
        };
        if !import.named_symbols.is_empty() {
            return import
                .named_symbols
                .iter()
                .map(ToString::to_string)
                .collect();
        }
        if import.display_module.is_some()
            && let Some(names) = self.dynamic_import_names(span)
        {
            return names.into_iter().collect();
        }
        Vec::new()
    }

    fn add_import_owners(
        &self,
        components: &mut BTreeMap<&'a EntityKey, ImportComponentHit>,
        route: Option<&ReexportRoute>,
        primary: impl IntoIterator<Item = &'a EntityKey>,
        scopes: &BTreeMap<EntityKey, usize>,
    ) -> usize {
        let mut added = 0;
        for owner in primary {
            added += 1;
            merge_import_hit(components, owner, ImportPrecedence::Primary, route);
        }
        for key in scopes.keys() {
            let owner = self.graph_key(key);
            if !components
                .get(owner)
                .is_some_and(|hit| hit.precedence == ImportPrecedence::Primary)
            {
                added += 1;
                merge_import_hit(components, owner, ImportPrecedence::Secondary, route);
            }
        }
        added
    }

    pub(crate) fn external_components(
        &self,
        import: &ExternalImport,
    ) -> impl Iterator<Item = &'a EntityKey> {
        self.graph
            .entities
            .values()
            .filter(move |entity| {
                entity
                    .as_component()
                    .is_some_and(|component| component.external)
                    && (import.matches_declared(entity.key.id.as_str())
                        || self
                            .graph
                            .packages(&entity.key)
                            .iter()
                            .any(|package| import.matches_declared(package.name.as_str())))
            })
            .map(|entity| &entity.key)
    }

    pub(crate) fn project_external_imports<'b>(
        &self,
        targets: impl IntoIterator<Item = &'b ResolvedExternalImport>,
    ) -> BTreeMap<&'a EntityKey, ImportComponentHit> {
        let mut components = BTreeMap::new();
        for target in targets {
            let route = target.via_reexport.as_ref().map(|hop| ReexportRoute {
                reexport_file: hop.file.clone(),
                reexport_line: hop.line,
                origin_file: target.import.specifier().to_owned(),
            });
            for component in self.external_components(&target.import) {
                components
                    .entry(component)
                    .or_insert_with(|| ImportComponentHit {
                        precedence: ImportPrecedence::Primary,
                        route: route.clone(),
                    });
            }
        }

        components
    }

    fn unindexed_relative_import_target(
        &self,
        span: &SymbolSpan,
        mut unavailable: Option<&mut BTreeSet<String>>,
    ) -> Option<ResolvedImportTarget> {
        use ael_ast::ProbeStatus;
        for path in span.unindexed_import_candidates() {
            if path == span.file.as_str() {
                continue;
            }
            match self.index.probe(&path) {
                ProbeStatus::Enumerated | ProbeStatus::ProbeOnly => {
                    return Some(ResolvedImportTarget {
                        file: path,
                        via_reexport: None,
                    });
                }
                ProbeStatus::Unavailable => {
                    if let Some(paths) = unavailable.as_deref_mut() {
                        paths.insert(path);
                    }
                }
                ProbeStatus::Absent => {}
            }
        }
        None
    }

    fn path_root_keys(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let norm = normalize_repo_path(path);
        let explicit_directory = norm.ends_with('/') || norm.is_empty();
        let norm = norm.trim_end_matches('/');
        let ignored = |path| {
            self.path_ignore
                .is_some_and(|ignore| ignore.is_ignored(path))
        };
        if ignored(norm) {
            return BTreeSet::new();
        }
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}/")
        };
        let repo = self.repo_files();
        let mut keys = BTreeSet::new();
        if explicit_directory
            || (!self.index.contains_file(norm)
                && (repo.with_prefix(&prefix).next().is_some()
                    || (Path::new(norm)
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)))
                        && self.repo_root.is_some_and(|root| root.join(norm).is_dir()))))
        {
            for file in repo.with_prefix(&prefix) {
                keys.extend(self.path_owners(file));
            }
            let probe = format!("{prefix}__probe__");
            if !ignored(&probe) {
                keys.extend(self.owners_for_any_path(&probe));
            }
        } else {
            keys.extend(self.path_owners(norm));
        }
        let components: Vec<_> = keys.iter().filter_map(|key| self.component(key)).collect();
        keys.extend(components);
        keys
    }

    fn path_owners(&self, path: &str) -> impl Iterator<Item = &'a EntityKey> {
        self.index
            .file(path)
            .iter()
            .flat_map(|span| self.owners(span))
            .chain(
                self.file_bindings(path)
                    .into_iter()
                    .flat_map(|sites| sites.entities.iter().copied()),
            )
            .chain(self.file_components(path))
    }

    /// Find owners of a path and the invariants those owners preserve or fall under.
    #[must_use]
    pub fn entities_for_path(&self, path: &str) -> Vec<&'a Entity> {
        let mut keys = self.path_root_keys(path);
        let invariants: Vec<_> = keys
            .iter()
            .flat_map(|key| {
                let preserved = self
                    .graph
                    .outgoing(key)
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Preserves && edge.dst.kind == EntityKind::Invariant
                    })
                    .map(|edge| &edge.dst);
                let scoped = self
                    .graph
                    .incoming(key)
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Scope && edge.src.kind == EntityKind::Invariant
                    })
                    .map(|edge| &edge.src);
                preserved.chain(scoped)
            })
            .collect();
        keys.extend(invariants);
        keys.into_iter()
            .filter_map(|key| self.graph.entities.get(key))
            .collect()
    }

    /// Find entities whose `impl.Bind.verifiers` reference `path` via an exact `File` path, a
    /// `Symbol` resolved in `verification_index`, or an `@ael-label` found in `path`.
    #[must_use]
    pub fn entities_for_verifier_path(
        &self,
        path: &str,
        verification_index: &SymbolIndex,
    ) -> Vec<&'a Entity> {
        let norm = normalize_repo_path(path);
        let norm_str = norm.as_ref();
        let mut keys: BTreeSet<&'a EntityKey> = BTreeSet::new();

        for (entity_key, bind) in &self.graph.impl_bindings {
            if !bind.has_verifiers() {
                continue;
            }
            let mut matched = false;
            for check in &bind.verifiers {
                match check {
                    VerifierRef::File(file_ref) => {
                        if normalize_repo_path(&file_ref.path).as_ref() == norm_str {
                            matched = true;
                            break;
                        }
                    }
                    VerifierRef::Symbol(sym) => {
                        let (resolution, matches) =
                            AnchorResolution::resolve_verification(verification_index, sym);
                        let hit = match resolution {
                            AnchorResolution::Unique(span) => span.file.as_str() == norm_str,
                            AnchorResolution::Ambiguous => {
                                matches.iter().any(|span| span.file.as_str() == norm_str)
                            }
                            AnchorResolution::Missing => sym
                                .file
                                .as_deref()
                                .is_some_and(|f| normalize_repo_path(f).as_ref() == norm_str),
                        };
                        if hit {
                            matched = true;
                            break;
                        }
                    }
                    VerifierRef::Label(label_ref) => {
                        let scoped_files = self.verifier_scoped_files(entity_key);
                        if verification_index
                            .resolve_label(&scoped_files, label_ref.as_str())
                            .iter()
                            .any(|label| label.file.as_str() == norm_str)
                        {
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                keys.insert(entity_key);
            }
        }

        keys.into_iter()
            .filter_map(|key| self.graph.entities.get(key))
            .collect()
    }

    /// Human-readable coverage label describing the indexed source language(s).
    #[must_use]
    pub fn coverage_label(&self) -> String {
        let langs = self.index.indexed_languages();
        if langs.len() == 1
            && let Some(lang) = langs.iter().next().copied()
        {
            format!(
                "public {} symbols covered by component ownership or explicit anchors",
                ael_langs::builtins().meta_expect(lang).display_name
            )
        } else {
            "public source symbols covered by component ownership or explicit anchors".to_string()
        }
    }
}
