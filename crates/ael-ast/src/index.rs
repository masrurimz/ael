//! Repository-wide symbol, label, import, and decoupled verification indices.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::{PARALLEL_THRESHOLD, maybe_par_map};
use anyhow::{Context, Result};
use itertools::Itertools;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::model::{
    AnchorTarget, ExternalImport, ImportResolution, LabelSpan, LanguageId, NamedImport,
    SourceRootHint, SymbolSpan, TypeOnlyOrigin,
};
use crate::paths::{IgnoreFilter, in_repo_scope, normalize_repo_path};
use crate::{CoreFileView, DirSource, LoweringCache, Registry, SourceEntry, SourceSet};
use crate::{EnabledLanguages, IndexConfig, RepoPath};
use crate::{
    core::{
        LanguageDelta, ModelStore, ModelViews, ParsedFile, ProjectModelId, SlotCx, UnitInclusion,
        discover_model_closure, root_filenames_of,
    },
    project_model::*,
    resolve::*,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileUpdateMode {
    /// Insert a newly observed source file using pack classification (production, test, or irrelevant).
    InsertProduction,
    /// Insert a newly observed file into the verification index only as a test provider.
    InsertTest,
    /// Replace an existing indexed file, preserving its insertion mode.
    Replace,
}

#[derive(Debug, Clone)]
pub struct FileUpdate {
    pub path: String,
    pub bytes: Vec<u8>,
    pub mode: FileUpdateMode,
}

/// Compact lazy inverted index from lookup key to `(file_index, item_position)` in
/// deterministic `BTreeMap` file-path order, then item order.
struct PostingsIndex<T> {
    files: Vec<Arc<[T]>>,
    by_key: FxHashMap<String, Vec<(u32, u32)>>,
}

trait IndexedItem: Clone {
    fn keys(&self) -> impl Iterator<Item = String>;
}

impl IndexedItem for SymbolSpan {
    fn keys(&self) -> impl Iterator<Item = String> {
        let names = if self.is_import() {
            Vec::new()
        } else {
            let mut keys = self.anchor_suffixes();
            if !keys.contains(&self.name) {
                keys.push(self.name.clone());
            }
            keys
        };
        names
            .into_iter()
            .map(|name| canonicalize_dot_lookup_key(Cow::Owned(name)).into_owned())
    }
}

impl IndexedItem for LabelSpan {
    fn keys(&self) -> impl Iterator<Item = String> {
        std::iter::once(self.tag.clone())
    }
}

/// Keep file slices stable and materialize whole-index and inverted views on demand.
struct FileItems<T> {
    by_file: BTreeMap<String, Arc<[T]>>,
    names: OnceLock<PostingsIndex<T>>,
    all: OnceLock<Vec<T>>,
}

impl<T> Clone for FileItems<T> {
    fn clone(&self) -> Self {
        Self {
            by_file: self.by_file.clone(),
            names: OnceLock::new(),
            all: OnceLock::new(),
        }
    }
}

impl<T> Default for FileItems<T> {
    fn default() -> Self {
        Self {
            by_file: BTreeMap::new(),
            names: OnceLock::new(),
            all: OnceLock::new(),
        }
    }
}

impl<T: IndexedItem> FileItems<T> {
    fn insert(&mut self, file: &str, items: Arc<[T]>) {
        self.all.take();
        self.names.take();
        self.by_file.insert(file.to_owned(), items);
    }

    fn remove(&mut self, file: &str) -> Option<Arc<[T]>> {
        let items = self.by_file.remove(file)?;
        self.all.take();
        self.names.take();
        Some(items)
    }

    fn file(&self, path: &str) -> &[T] {
        self.by_file
            .get(normalize_repo_path(path).as_ref())
            .map_or(&[], AsRef::as_ref)
    }

    fn all(&self) -> &[T] {
        self.all.get_or_init(|| {
            self.by_file
                .values()
                .flat_map(|items| items.iter())
                .cloned()
                .collect()
        })
    }

    fn postings(&self) -> &PostingsIndex<T> {
        self.names.get_or_init(|| {
            let mut files = Vec::with_capacity(self.by_file.len());
            let mut by_key: FxHashMap<String, Vec<(u32, u32)>> = FxHashMap::default();
            for (file_idx, items) in self.by_file.values().enumerate() {
                files.push(Arc::clone(items));
                let file_idx = u32::try_from(file_idx).expect("file index fits in u32");
                for (position, item) in items.iter().enumerate() {
                    let position = u32::try_from(position).expect("item position fits in u32");
                    for key in item.keys() {
                        by_key.entry(key).or_default().push((file_idx, position));
                    }
                }
            }
            PostingsIndex { files, by_key }
        })
    }

    fn named(&self, key: &str) -> impl Iterator<Item = &T> + use<'_, T> {
        let postings = self.postings();
        postings
            .by_key
            .get(key)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(move |&(file_idx, position)| &postings.files[file_idx as usize][position as usize])
    }
}

impl FileItems<SymbolSpan> {
    fn resolve(&self, name: &str) -> Vec<&SymbolSpan> {
        matching_anchor(
            self.named(&canonicalize_dot_lookup_key(Cow::Borrowed(name))),
            name,
        )
    }
}

#[derive(Clone)]
struct IndexedSource {
    lowered: ParsedFile,
    // Preserve the requested insertion mode even when a manifest temporarily reclassifies this file.
    base_role: Role,
    // Effective role under the current manifest snapshot.
    role: Role,
}

// Queries made after the source borrow ends can introduce new dependencies.
// Each clone owns its pending requests so a query cannot mutate another snapshot.
#[derive(Default)]
struct PendingProbes(Mutex<BTreeSet<String>>);

impl Clone for PendingProbes {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.0.lock().unwrap().clone()))
    }
}

/// Production symbols and labels plus test/verifier symbols across both roles.
#[derive(Clone)]
pub struct SymbolIndex {
    enabled_languages: EnabledLanguages,
    raw: bool,
    source_roots: BTreeMap<LanguageId, Vec<RepoPath>>,
    missing_source_roots: BTreeMap<LanguageId, Vec<RepoPath>>,
    pub(crate) workspace_root: Option<PathBuf>,
    indexed_languages: BTreeSet<LanguageId>,
    language_counts: BTreeMap<LanguageId, usize>,
    spans: FileItems<SymbolSpan>,
    registry: &'static Registry,
    pub(crate) models: ModelStore,
    slots: BTreeMap<LanguageId, Box<dyn crate::core::registry::LangSlot>>,
    sources: BTreeMap<String, IndexedSource>,
    exclude: IgnoreFilter,
    probes: BTreeMap<String, ProbeStatus>,
    pending_probes: Option<PendingProbes>,
    batching: bool,
    production_dirty: bool,
    source_issues: Vec<LowerIssue>,
    input_digests: BTreeMap<String, blake3::Hash>,
    verification: FileItems<SymbolSpan>,
    verification_imports: BTreeMap<String, Vec<SymbolSpan>>,
    by_basename: OnceLock<std::collections::HashMap<String, Vec<String>>>,
    labels: FileItems<LabelSpan>,
}

impl std::fmt::Debug for SymbolIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SymbolIndex")
            .field("indexed_languages", &self.indexed_languages)
            .field("language_counts", &self.language_counts)
            .finish_non_exhaustive()
    }
}

impl SymbolIndex {
    pub const fn registry(&self) -> &'static Registry {
        self.registry
    }

    pub fn probe(&self, path: &str) -> ProbeStatus {
        if self.has_indexed(path) {
            return ProbeStatus::Enumerated;
        }
        if let Some(pending) = &self.pending_probes {
            pending.0.lock().unwrap().insert(path.to_owned());
        }
        let fallback = if self.pending_probes.is_some() {
            ProbeStatus::Unavailable
        } else {
            ProbeStatus::Absent
        };
        self.probes.get(path).copied().unwrap_or(fallback)
    }

    pub fn new(registry: &'static Registry) -> Self {
        let ids = registry.languages().map(|meta| meta.id).collect();
        Self::empty(
            registry,
            EnabledLanguages {
                catalog: registry.select(ids).unwrap(),
            },
        )
    }

    fn empty(registry: &'static Registry, enabled_languages: EnabledLanguages) -> Self {
        Self {
            registry,
            models: registry.new_models(),
            slots: registry.new_slots(),
            enabled_languages,
            raw: true,
            source_roots: Default::default(),
            missing_source_roots: Default::default(),
            workspace_root: Default::default(),
            indexed_languages: Default::default(),
            language_counts: Default::default(),
            sources: Default::default(),
            exclude: Default::default(),
            probes: Default::default(),
            pending_probes: None,
            batching: false,
            production_dirty: false,
            source_issues: Vec::new(),
            input_digests: Default::default(),
            spans: Default::default(),
            verification: Default::default(),
            verification_imports: Default::default(),
            by_basename: Default::default(),
            labels: Default::default(),
        }
    }

    /// Classify a repo-relative path using its enabled language pack and loaded project models.
    pub fn classify_path(&self, file: &str) -> Role {
        let norm = normalize_repo_path(file);
        let Some(lang_id) = self.resolver_for(&norm) else {
            return Role::Production;
        };
        let Some(slot) = self.slots.get(&lang_id) else {
            return Role::Production;
        };
        let models = ModelViews::new(&self.models);
        slot.classify_path(&RepoPath::new(&norm), models)
    }

    /// True when `file` belongs to an enabled language pack classified as `Role::Test`.
    pub fn is_test_file(&self, file: &str) -> bool {
        self.classify_path(file) == Role::Test
    }

    /// True when `file` belongs to an enabled language pack classified as `Role::Irrelevant`.
    pub fn is_irrelevant_file(&self, file: &str) -> bool {
        self.classify_path(file) == Role::Irrelevant
    }

    /// Effective stored role of `file` when it has been lowered by this index.
    pub fn role(&self, file: &str) -> Option<Role> {
        self.stored_role(normalize_repo_path(file).as_ref())
    }

    fn stored_role(&self, path: &str) -> Option<Role> {
        if let Some(source) = self.sources.get(path) {
            return Some(source.role);
        }
        if self.contains_file(path) {
            Some(Role::Production)
        } else {
            self.has_indexed(path).then_some(Role::Test)
        }
    }

    /// Optional `[ael] ignore` suggestion from `file`'s owning pack or another enabled ecosystem pack.
    pub fn suggested_ignore(&self, file: &str) -> Option<String> {
        let norm = normalize_repo_path(file);
        let repo_path = RepoPath::new(&norm);
        let models = ModelViews::new(&self.models);
        let owner = self.resolver_for(&norm);
        if let Some(id) = owner
            && let Some(slot) = self.slots.get(&id)
            && let Some(glob) = slot.suggested_ignore(&repo_path, models)
        {
            return Some(glob);
        }
        for (&id, slot) in &self.slots {
            if Some(id) == owner || !self.enabled_languages.contains(id) {
                continue;
            }
            if let Some(glob) = slot.suggested_ignore(&repo_path, models) {
                return Some(glob);
            }
        }
        None
    }

    /// Load policy inputs for initialization without lowering any source files.
    pub fn manifests_only_in(root: &Path, registry: &'static Registry) -> (Self, crate::RepoFiles) {
        let config = &registry.default_config();
        Self::manifests_from_source(
            &DirSource::with_schema(root, registry.schema().clone()),
            config,
            registry,
        )
        .unwrap_or_else(|error| {
            let mut index = Self::for_checkout(root, config, registry);
            index.record_source_error(root, &error);
            (index, crate::RepoFiles::default())
        })
    }

    /// Discover policy inputs and assets in the same snapshot without lowering code.
    pub fn manifests_from_source(
        source: &dyn SourceSet,
        config: &IndexConfig,
        registry: &'static Registry,
    ) -> Result<(Self, crate::RepoFiles)> {
        let mut index = Self::checkout(source.workspace_root(), config, registry);
        let entries = index.load_manifests(source)?;
        let files =
            crate::RepoFiles::from_paths(entries.into_iter().map(|entry| entry.path.to_string()));
        Ok((index, files))
    }

    pub fn project_name(&self) -> Option<String> {
        self.models.project_name(self.enabled_models())
    }

    /// Probe only root manifests when the worktree inventory excludes ignored files.
    pub fn root_project_name_in(source: &DirSource, registry: &'static Registry) -> Option<String> {
        let mut index = Self::new(registry);
        for name in root_filenames_of(&registry.schema().manifests) {
            let entry = SourceEntry {
                path: RepoPath::new(name),
                content: None,
            };
            if let Ok(bytes) = source.read(&entry) {
                index.models.insert_manifest(
                    index.enabled_languages.catalog.enabled_models(),
                    entry.path,
                    bytes.into(),
                );
            }
        }
        index.project_name()
    }

    /// Resolver search directories in manifest order, including missing directories.
    pub fn source_roots(&self) -> &BTreeMap<LanguageId, Vec<RepoPath>> {
        &self.source_roots
    }

    /// Configured directories absent from the snapshot that supplied this index.
    pub fn missing_source_roots(&self) -> &BTreeMap<LanguageId, Vec<RepoPath>> {
        &self.missing_source_roots
    }

    /// Install validated search paths without probing a filesystem for an in-memory index.
    pub fn set_source_roots(&mut self, roots: &crate::ValidatedSourceRoots) {
        if !self.raw {
            roots.assert_enabled(&self.enabled_languages);
        }
        self.source_roots = roots.to_map();
        self.missing_source_roots.clear();
    }

    fn missing_directories<E>(
        source_roots: &BTreeMap<LanguageId, Vec<RepoPath>>,
        mut exists: impl FnMut(&RepoPath) -> Result<bool, E>,
    ) -> Result<BTreeMap<LanguageId, Vec<RepoPath>>, E> {
        let mut missing = BTreeMap::<_, Vec<_>>::new();
        for (resolver, roots) in source_roots {
            for root in roots {
                if root.as_str() != "." && !exists(root)? {
                    missing.entry(*resolver).or_default().push(root.clone());
                }
            }
        }
        Ok(missing)
    }

    /// Validate every directory before changing either the configured or missing roots.
    pub fn refresh_source_roots(
        &mut self,
        source: &dyn SourceSet,
        roots: &crate::ValidatedSourceRoots,
    ) -> Result<bool> {
        let configured = roots.to_map();
        let missing = Self::missing_directories(&configured, |path| source.dir_exists(path))?;
        let changed = self.missing_source_roots != missing || self.source_roots != configured;
        if changed {
            self.set_source_roots(roots);
            self.missing_source_roots = missing;
        }
        Ok(changed)
    }

    pub fn build_with_registry(
        repo_root: &Path,
        config: &IndexConfig,
        registry: &'static Registry,
    ) -> Self {
        let source = DirSource::with_schema(repo_root, registry.schema().clone());
        let mut index = Self::checkout(source.workspace_root(), config, registry);
        // Keep readable search roots even if another root cannot be inspected.
        index.missing_source_roots = Self::missing_directories(&index.source_roots, |root| {
            Ok::<_, std::convert::Infallible>(source.dir_exists(root).unwrap_or_else(|error| {
                index.source_issues.push(LowerIssue {
                    file: root.clone(),
                    message: format!("{error:#}"),
                });
                false
            }))
        })
        .unwrap();
        if let Err(error) = index.load_inputs(&source, None) {
            index.record_source_error(repo_root, &error);
        }
        index
    }

    fn record_source_error(&mut self, root: &Path, error: &anyhow::Error) {
        self.source_issues.push(LowerIssue {
            file: RepoPath::new("."),
            message: format!("cannot index {}: {error:#}", root.display()),
        });
    }

    /// Publish an index only after all selected entries and directory probes succeed.
    pub fn build_from_source(
        source: &dyn SourceSet,
        config: &IndexConfig,
        registry: &'static Registry,
        cache: Option<&LoweringCache>,
    ) -> Result<Self> {
        let mut index = Self::checkout(source.workspace_root(), config, registry);
        index.missing_source_roots =
            Self::missing_directories(&index.source_roots, |root| source.dir_exists(root))?;
        index.load_inputs(source, cache)?;
        Ok(index)
    }

    fn load_inputs(&mut self, source: &dyn SourceSet, cache: Option<&LoweringCache>) -> Result<()> {
        let registry = self.registry;
        let entries = self.load_manifests(source)?;
        let prepare = |entry: &SourceEntry| -> Result<Option<PreparedInput>> {
            let mode = FileUpdateMode::InsertProduction;
            if self.exclude.is_ignored(&entry.path)
                || !self.is_enabled_source(&entry.path)
                || self.input_digests.contains_key(entry.path.as_str())
            {
                return Ok(None);
            }
            let lowered = match cache {
                Some(cache) => cache.lower(registry, &entry.path, entry.content, || {
                    entry.read_verified(source)
                })?,
                None => registry.lower(&entry.path, &entry.read_verified(source)?),
            };
            Ok(lowered.map(|value| PreparedInput::Source(value, mode)))
        };
        let prepared = maybe_par_map(&entries, |entry| {
            prepare(entry).with_context(|| format!("loading {}", entry.path))
        })
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
        self.insert_batch(prepared.into_iter().flatten().collect());
        self.refresh_probes(source);
        Ok(())
    }

    /// Exact file bytes consumed by this generation, including routing manifests.
    pub fn input_digests(&self) -> &BTreeMap<String, blake3::Hash> {
        &self.input_digests
    }

    fn compute_probes(
        &self,
        source: &dyn SourceSet,
    ) -> (BTreeMap<String, ProbeStatus>, BTreeSet<String>) {
        let checked_pending = self
            .pending_probes
            .as_ref()
            .map(|pending| pending.0.lock().unwrap().clone())
            .unwrap_or_default();
        let mut paths = checked_pending.clone();
        let file_candidates = |spans: &Arc<[SymbolSpan]>| {
            let mut local = Vec::new();
            for span in spans
                .iter()
                .filter(|span| span.is_import() && span.is_production())
            {
                if let Some(import) = span.import_ref()
                    && let Some(slot) = self.slots.get(&import.language)
                {
                    local.extend(slot.probe_candidates(self.view(import.language), span));
                }
            }
            local
        };
        if self.spans.by_file.len() >= PARALLEL_THRESHOLD {
            let discovered: Vec<_> = self
                .spans
                .by_file
                .par_iter()
                .map(|(_, spans)| file_candidates(spans))
                .collect();
            for batch in discovered {
                paths.extend(batch);
            }
        } else {
            for spans in self.spans.by_file.values() {
                paths.extend(file_candidates(spans));
            }
        }
        paths.retain(|path| !self.has_indexed(path));
        let probe = |path: String| {
            let status = source.probe(&RepoPath::new(&path));
            (path, status)
        };
        let mut next = BTreeMap::new();
        if paths.len() >= PARALLEL_THRESHOLD {
            next.par_extend(paths.into_par_iter().map(probe));
        } else {
            next.extend(paths.into_iter().map(probe));
        }
        (next, checked_pending)
    }

    /// Revalidate prior observations and discover dependencies on new resolution branches.
    pub fn refresh_probes(&mut self, source: &dyn SourceSet) -> bool {
        let (next, _) = self.compute_probes(source);
        let changed = self.probes != next;
        self.probes = next;
        self.pending_probes = Some(PendingProbes::default());
        changed
    }

    /// Revalidate probes without cloning a shared `Arc<Self>` when nothing changed.
    pub fn refresh_probes_cow(this: &mut Arc<Self>, source: &dyn SourceSet) -> bool {
        let (next, checked) = this.compute_probes(source);
        if this.pending_probes.is_some() && this.probes == next {
            if let Some(pending) = &this.pending_probes
                && !checked.is_empty()
            {
                pending
                    .0
                    .lock()
                    .unwrap()
                    .retain(|path| !checked.contains(path));
            }
            return false;
        }
        let index = Arc::make_mut(this);
        let changed = index.probes != next;
        index.probes = next;
        index.pending_probes = Some(PendingProbes::default());
        changed
    }

    /// Prepare updates in parallel, then apply manifests before sources in stable input order.
    pub fn apply_batch(&mut self, updates: &[FileUpdate]) {
        self.apply_batch_with_cache(updates, None);
    }

    pub fn apply_batch_with_cache(
        &mut self,
        updates: &[FileUpdate],
        cache: Option<&LoweringCache>,
    ) {
        let inputs: BTreeMap<_, _> = updates
            .iter()
            .filter(|u| !self.exclude.is_ignored(&u.path))
            .map(|u| (RepoPath::manifest_key(&u.path), &u.bytes))
            .collect();
        let bases = discover_model_closure(
            self.enabled_models(),
            inputs.keys(),
            |id, path| self.models.matches(id, path),
            |id, path, bytes| self.models.references(id, path, bytes),
            |p| Ok::<_, std::convert::Infallible>(inputs[p].clone()),
        )
        .unwrap();
        let prepare = |update: &FileUpdate| {
            if self.exclude.is_ignored(&update.path) {
                return None;
            }
            if bases.contains_key(update.path.as_str()) {
                return Some(PreparedInput::Manifest {
                    file: RepoPath::manifest_key(&update.path),
                    bytes: Arc::from(update.bytes.as_slice()),
                });
            }
            self.prepare_update(&update.path, &update.bytes, update.mode, cache)
        };
        let prepared = maybe_par_map(updates, prepare)
            .into_iter()
            .flatten()
            .collect();
        self.insert_batch(prepared);
    }

    // Stable ordering preserves repeated updates to one path while publishing each
    // source against the complete manifest snapshot, regardless of discovery order.
    fn insert_batch(&mut self, mut prepared: Vec<PreparedInput>) {
        prepared.sort_by_key(|item| !matches!(item, PreparedInput::Manifest { .. }));
        self.publish(prepared);
    }

    pub fn for_checkout(
        repo_root: &Path,
        config: &IndexConfig,
        registry: &'static Registry,
    ) -> Self {
        Self::checkout(std::path::absolute(repo_root).ok(), config, registry)
    }

    fn checkout(
        workspace_root: Option<PathBuf>,
        config: &IndexConfig,
        registry: &'static Registry,
    ) -> Self {
        Self {
            exclude: config.exclude.clone(),
            raw: false,
            source_roots: config.source_roots().to_map(),
            workspace_root,
            ..Self::empty(registry, config.languages().clone())
        }
    }

    /// Whether a path can be a source in this revision, even before the file exists.
    pub fn is_enabled_source(&self, file: &str) -> bool {
        in_repo_scope(file)
            && self
                .enabled_languages
                .catalog
                .for_path(Path::new(file))
                .is_some()
    }

    fn enabled_models(&self) -> &BTreeSet<ProjectModelId> {
        self.enabled_languages.catalog.enabled_models()
    }

    fn load_manifests(&mut self, source: &dyn SourceSet) -> Result<Vec<SourceEntry>> {
        let entries = source.entries()?;
        let manifests = self.discover_manifests(source, &entries)?;
        self.publish(
            manifests
                .into_iter()
                .map(|(file, bytes)| PreparedInput::Manifest { file, bytes }),
        );
        Ok(entries)
    }

    fn discover_manifests(
        &self,
        source: &dyn SourceSet,
        entries: &[SourceEntry],
    ) -> Result<ManifestSet> {
        let candidates: BTreeMap<_, _> = entries
            .iter()
            .filter(|e| !self.exclude.is_ignored(&e.path))
            .map(|e| (&e.path, e))
            .collect();
        let mut files = ManifestSet::new();
        discover_model_closure(
            self.enabled_models(),
            candidates.keys().copied(),
            |id, path| self.models.matches(id, path),
            |id, path, bytes| self.models.references(id, path, bytes),
            |path| {
                let bytes = candidates[path].read_verified(source)?;
                files.insert(path.clone(), Arc::from(bytes.as_slice()));
                Ok::<_, anyhow::Error>(bytes)
            },
        )?;
        Ok(files)
    }

    pub fn source_inputs_from_source(
        source: &dyn SourceSet,
        config: &IndexConfig,
        registry: &'static Registry,
    ) -> Result<Vec<String>> {
        let index = Self::checkout(source.workspace_root(), config, registry);
        let entries = source.entries()?;
        let manifests = index.discover_manifests(source, &entries)?;
        Ok(entries
            .into_iter()
            .filter(|e| {
                !index.exclude.is_ignored(&e.path)
                    && (index.is_enabled_source(&e.path) || manifests.contains_key(&e.path))
            })
            .map(|e| e.path.to_string())
            .collect())
    }

    pub fn manifest_issues(&self) -> impl Iterator<Item = &ManifestIssue> {
        self.models.issues(self.enabled_models())
    }

    pub fn same_model_state(&self, other: &Self) -> bool {
        self.workspace_root == other.workspace_root
            && self.enabled_models() == other.enabled_models()
            && self
                .enabled_models()
                .iter()
                .all(|&id| self.models.fingerprint(id) == other.models.fingerprint(id))
    }

    pub fn build_units(&self) -> Vec<CoreBuildUnit> {
        self.models
            .build_units(self.enabled_models())
            .into_iter()
            .filter(|u| {
                u.inclusion == UnitInclusion::Always || {
                    let prefix = format!("{}/", u.root);
                    self.spans
                        .by_file
                        .range(prefix.clone()..)
                        .next()
                        .is_some_and(|(file, _)| file.starts_with(&prefix))
                }
            })
            .collect()
    }

    pub fn file_flags(&self, file: &str) -> Option<FileFlags> {
        self.sources.get(file).map(|source| {
            let mut flags = source.lowered.flags;
            if self.classify_path(file) == Role::Test {
                flags.insert(FileFlags::TEST);
            }
            flags
        })
    }

    /// Whether `file` declares itself generated, as Go's `// Code generated ... DO NOT EDIT.`
    /// header does. A generated file is still owned, checked and anchorable.
    pub fn is_generated(&self, file: &str) -> bool {
        self.file_flags(file)
            .is_some_and(|f| f.contains(FileFlags::GENERATED))
    }

    /// Compare routing inputs independently of lazy cache population.
    pub fn same_state(&self, before: &Self) -> bool {
        std::ptr::eq(self, before)
            || (std::ptr::eq(self.registry, before.registry)
                && self.source_issues.is_empty()
                && before.source_issues.is_empty()
                && self.enabled_languages == before.enabled_languages
                && self.source_roots == before.source_roots
                && self.missing_source_roots == before.missing_source_roots
                && self.exclude == before.exclude
                && self.input_digests == before.input_digests
                && self.same_model_state(before)
                && self.labels.by_file == before.labels.by_file
                && self.verification_imports == before.verification_imports
                && self.sources.iter().all(|(path, item)| {
                    before.sources.get(path).is_some_and(|other| {
                        item.base_role == other.base_role
                            && item.role == other.role
                            && item.lowered.flags == other.lowered.flags
                            && item.lowered.issues == other.lowered.issues
                            && item.lowered.parse_recovery == other.lowered.parse_recovery
                    })
                })
                && self.probes == before.probes
                && self.workspace_root == before.workspace_root
                && self.spans.by_file == before.spans.by_file
                && self.verification.by_file == before.verification.by_file
                && self.slots.len() == before.slots.len()
                && self.slots.iter().all(|(id, slot)| {
                    before
                        .slots
                        .get(id)
                        .is_some_and(|other| slot.same(other.as_ref()))
                }))
    }

    fn resolver_for(&self, file: &str) -> Option<LanguageId> {
        self.enabled_languages.catalog.for_path(Path::new(file))
    }
    fn view(&self, id: LanguageId) -> SlotCx<'_> {
        SlotCx {
            models: &self.models,
            files: self,
            roots: self.source_roots.get(&id).map_or(&[], Vec::as_slice),
            checkout_root: self.workspace_root.as_deref(),
        }
    }

    // Include untracked and test providers, even when a byte edit leaves all public spans
    // unchanged. A role change takes precedence over a simultaneous edit.
    fn file_changes(
        &self,
        before: &Self,
        changed: &BTreeSet<Cow<'_, str>>,
    ) -> BTreeMap<RepoPath, FileChange> {
        let mut paths: BTreeSet<&str> = self
            .sources
            .keys()
            .chain(self.verification.by_file.keys())
            .map(String::as_str)
            .collect();
        paths.extend(
            before
                .sources
                .keys()
                .chain(before.verification.by_file.keys())
                .map(String::as_str),
        );
        let mut files = BTreeMap::new();
        // Manifests participate through model fingerprints, never as source edits.
        for path in paths {
            let after_role = self.stored_role(path);
            let before_role = before.stored_role(path);
            let change = match (before_role, after_role) {
                (None, None) | (Some(Role::Irrelevant), Some(Role::Irrelevant)) => continue,
                (None, Some(_)) => FileChange::Added,
                (Some(_), None) => FileChange::Removed,
                (Some(old), Some(new)) if old != new => FileChange::Reclassified,
                (Some(role), Some(_)) => {
                    let digest = &self.input_digests[path];
                    let old_digest = before.input_digests.get(path);
                    if role != Role::Irrelevant
                        && (old_digest != Some(digest) || changed.contains(path))
                    {
                        FileChange::Modified
                    } else {
                        continue;
                    }
                }
            };
            files.insert(RepoPath::new(path), change);
        }
        files
    }

    /// Unchanged production callers whose routing may differ between complete generations.
    pub fn routing_affected<'a>(
        &'a self,
        before: &Self,
        changed_paths: &[String],
    ) -> BTreeSet<&'a str> {
        let changed: BTreeSet<_> = changed_paths
            .iter()
            .map(|path| normalize_repo_path(path))
            .collect();
        let callers = || self.parsed_files().filter(|file| !changed.contains(*file));
        let active = self.enabled_languages.languages();
        if !std::ptr::eq(self.registry, before.registry)
            || active != before.enabled_languages.languages()
        {
            return callers().collect();
        }
        let all_files = self.file_changes(before, &changed);
        let mut delta = LanguageDelta {
            probes: self
                .probes
                .keys()
                .chain(before.probes.keys())
                .filter(|p| self.probes.get(*p) != before.probes.get(*p))
                .map(|p| RepoPath::new(p))
                .collect(),

            ..Default::default()
        };
        let mut files = BTreeSet::new();
        let mut families = BTreeSet::new();
        for &id in active {
            let lang_models = self
                .registry
                .schema()
                .language_models
                .get(&id)
                .copied()
                .unwrap_or(&[]);
            // A reported manifest edit may precede the new snapshot. Recheck all
            // callers owned by each language that consumes that manifest.
            if lang_models.iter().any(|&model| {
                changed.iter().any(|path| {
                    self.models.matches(model, path) || before.models.matches(model, path)
                })
            }) {
                families.insert(id);
                continue;
            }
            delta.config_changed = self.workspace_root != before.workspace_root
                || self.source_roots.get(&id) != before.source_roots.get(&id);
            delta.models = lang_models
                .iter()
                .copied()
                .filter(|&m| self.models.fingerprint(m) != before.models.fingerprint(m))
                .collect();
            delta.files = all_files
                .iter()
                .filter(|(path, _)| self.registry.watches_provider(id, self.resolver_for(path)))
                .map(|(p, c)| (p.clone(), *c))
                .collect();
            let impact = match (before.slots.get(&id), self.slots.get(&id)) {
                (Some(prev), Some(curr)) => {
                    curr.impact_since(prev.as_ref(), before.view(id), self.view(id), &delta)
                }
                _ => Impact::Language(id),
            };
            match impact {
                Impact::None => {}
                Impact::Files(paths) => files.extend(paths),
                Impact::Language(family) if active.contains(&family) => {
                    families.insert(family);
                }
                Impact::Language(_) | Impact::All => return callers().collect(),
            }
        }
        callers()
            .filter(|file| {
                files.contains(*file)
                    || self
                        .resolver_for(file)
                        .is_some_and(|id| families.contains(&id))
            })
            .collect()
    }

    pub fn insert(&mut self, file: &str, source: &str) {
        self.apply_update(file, source.as_bytes(), FileUpdateMode::InsertProduction);
    }

    /// Insert a non-production test/verification provider.
    pub fn insert_test(&mut self, file: &str, source: &str) {
        self.apply_update(file, source.as_bytes(), FileUpdateMode::InsertTest);
    }

    /// Replace a file's contributions, preserving its base role. New sources follow the
    /// configured filter. Manifest changes can move existing sources between roles.
    pub fn replace_file(&mut self, file: &str, source: &str) {
        self.apply_update(file, source.as_bytes(), FileUpdateMode::Replace);
    }

    fn apply_update(&mut self, file: &str, bytes: &[u8], mode: FileUpdateMode) {
        self.publish(self.prepare_update(file, bytes, mode, None));
    }

    fn prepare_update(
        &self,
        file: &str,
        bytes: &[u8],
        mode: FileUpdateMode,
        cache: Option<&LoweringCache>,
    ) -> Option<PreparedInput> {
        let path = normalize_repo_path(file);
        if self.exclude.is_ignored(&path) {
            return None;
        }
        let insert_production = mode != FileUpdateMode::InsertTest;
        if self.manifest_enabled(&path) {
            return Some(PreparedInput::Manifest {
                file: RepoPath::manifest_key(file),
                bytes: Arc::from(bytes),
            });
        }
        if (!self.raw || !insert_production) && !self.is_enabled_source(&path) {
            return None;
        }
        let path = RepoPath::new(&path);
        let lowered = match cache {
            Some(cache) => cache
                .lower(self.registry, &path, None, || Ok(bytes))
                .expect("in-memory update"),
            None => self.registry.lower(&path, bytes),
        };
        match lowered {
            Some(lowered) => Some(PreparedInput::Source(lowered, mode)),
            None if self.raw
                && insert_production
                && !self.registry.recognizes_path(Path::new(path.as_str())) =>
            {
                Some(PreparedInput::Unclassified(path, blake3::hash(bytes)))
            }
            None => None,
        }
    }

    fn manifest_enabled(&self, path: &str) -> bool {
        self.enabled_models()
            .iter()
            .any(|id| self.models.matches(*id, path))
    }

    fn invalidate_models(&mut self, changed: BTreeSet<ProjectModelId>) {
        if !changed.is_empty() {
            for (&lang_id, slot) in &mut self.slots {
                let deps = self
                    .registry
                    .schema()
                    .language_models
                    .get(&lang_id)
                    .copied()
                    .unwrap_or(&[]);
                if deps.iter().any(|id| changed.contains(id)) {
                    slot.invalidate();
                }
            }
        }
    }

    fn production_files_changed(&mut self) {
        if self.batching {
            self.production_dirty = true;
            return;
        }
        for slot in self.slots.values_mut() {
            slot.invalidate();
        }
    }

    pub fn remove_file(&mut self, file: &str) {
        let normalized = normalize_repo_path(file);
        if self.manifest_enabled(&normalized) {
            self.input_digests.remove(file);
            let changed = self
                .models
                .remove_manifest(self.enabled_languages.catalog.enabled_models(), file);
            self.invalidate_models(changed);
            self.refresh_roles();
            return;
        }
        let file = normalized.as_ref();
        if self
            .sources
            .get(file)
            .is_some_and(|source| source.role == Role::Irrelevant)
        {
            self.input_digests.remove(file);
            self.sources.remove(file);
            return;
        }
        let indexed = self.sources.contains_key(file)
            || self.verification.by_file.contains_key(file)
            || self.spans.by_file.contains_key(file);
        if self.spans.remove(file).is_some() {
            self.production_files_changed();
        }
        self.labels.remove(file);
        if self.verification.remove(file).is_some() {
            self.by_basename.take();
        }
        self.verification_imports.remove(file);
        if let Some(language) = self.resolver_for(file) {
            if let Some(slot) = self.slots.get_mut(&language) {
                slot.remove(&RepoPath::new(file));
            }
            if indexed && let Some(count) = self.language_counts.get_mut(&language) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.language_counts.remove(&language);
                    self.indexed_languages.remove(&language);
                }
            }
        }
        self.input_digests.remove(file);
        self.sources.remove(file);
    }

    fn publish(&mut self, inputs: impl IntoIterator<Item = PreparedInput>) {
        let mut refresh = false;
        self.batching = true;
        for input in inputs {
            match input {
                PreparedInput::Unclassified(path, digest) => {
                    self.input_digests.insert(path.to_string(), digest);
                    // Raw indexes can also enumerate assets for path-based probes.
                    self.by_basename.take();
                    self.verification.insert(&path, Arc::default());
                    self.spans.insert(&path, Arc::default());
                    self.production_files_changed();
                }
                PreparedInput::Manifest { file, bytes } => {
                    refresh |= !self.sources.is_empty();

                    self.input_digests
                        .insert(file.to_string(), blake3::hash(&bytes));
                    let changed = self.models.insert_manifest(
                        self.enabled_languages.catalog.enabled_models(),
                        file,
                        bytes,
                    );
                    self.invalidate_models(changed);
                }
                PreparedInput::Source(lowered, mode) => {
                    // Earlier entries in the same batch may already have changed this path's role.
                    let previous = self.sources.get(lowered.file.as_str()).map(|s| s.base_role);
                    let role = match (mode, previous) {
                        (FileUpdateMode::Replace, Some(previous)) => previous,
                        (FileUpdateMode::InsertProduction, Some(Role::Production))
                        | (FileUpdateMode::InsertTest, Some(_)) => continue,
                        (FileUpdateMode::InsertTest, None) => Role::Test,
                        _ => Role::Production,
                    };
                    self.insert_lowered(lowered, role);
                }
            }
        }
        if refresh {
            self.refresh_roles();
        }
        self.batching = false;
        if std::mem::take(&mut self.production_dirty) {
            self.production_files_changed();
        }
    }

    pub fn insert_lowered(&mut self, lowered: ParsedFile, base_role: Role) {
        if self.exclude.is_ignored(&lowered.file)
            || (!self.raw && !self.is_enabled_source(&lowered.file))
        {
            return;
        }
        let role = self.effective_role(&lowered.file, base_role);
        self.install(
            IndexedSource {
                lowered,
                base_role,
                role,
            },
            role,
        );
    }

    fn effective_role(&self, file: &str, base: Role) -> Role {
        if base == Role::Test {
            Role::Test
        } else {
            self.classify_path(file)
        }
    }

    fn refresh_roles(&mut self) {
        let changes: Vec<_> = self
            .sources
            .iter()
            .filter_map(|(file, source)| {
                let role = self.effective_role(file, source.base_role);
                (source.role != role).then(|| (file.clone(), role))
            })
            .collect();
        for (file, role) in changes {
            let source = self.sources.remove(&file).unwrap();
            self.install(source, role);
        }
    }

    fn install(&mut self, mut source: IndexedSource, role: Role) {
        source.role = role;
        let lowered = &source.lowered;
        let file = lowered.file.to_string();
        let language = lowered.language;
        let spans = &lowered.spans;
        self.remove_file(&file);
        self.input_digests.insert(file.clone(), lowered.digest);
        if role == Role::Irrelevant {
            self.sources.insert(file, source);
            return;
        }
        if let Some(slot) = self.slots.get_mut(&language) {
            slot.insert(&lowered.file, role, &lowered.data);
        }
        self.indexed_languages.insert(language);
        *self.language_counts.entry(language).or_default() += 1;
        let callables = spans
            .iter()
            .filter(|span| span.kind().is_callable())
            .cloned()
            .collect();
        self.verification.insert(&file, callables);
        self.by_basename.take();
        if role == Role::Test {
            let imports = spans
                .iter()
                .filter(|span| span.is_import())
                .cloned()
                .collect();
            self.verification_imports.insert(file.clone(), imports);
        } else {
            self.spans.insert(&file, spans.clone());
            let test_ranges: Vec<_> = spans
                .iter()
                .filter(|span| span.role() == Role::Test)
                .map(|span| (span.start_line(), span.end_line()))
                .collect();
            let labels = if test_ranges.is_empty() {
                lowered.labels.clone()
            } else {
                lowered
                    .labels
                    .iter()
                    .filter(|label| {
                        !test_ranges
                            .iter()
                            .any(|&(start, end)| label.line >= start && label.line <= end)
                    })
                    .cloned()
                    .collect::<Vec<_>>()
                    .into()
            };
            self.labels.insert(&file, labels);
            self.production_files_changed();
        }
        self.sources.insert(file, source);
    }

    /// Checkout failure or diagnostics from all lowered files, ordered by repository path.
    pub fn lower_issues(&self) -> impl Iterator<Item = &LowerIssue> {
        self.sources
            .values()
            .flat_map(|source| &source.lowered.issues)
            .chain(&self.source_issues)
    }

    /// Recovery evidence for every indexed file whose parse reported `has_error()`.
    pub fn parse_recovery_summaries(&self) -> impl Iterator<Item = (&str, ParseRecoverySummary)> {
        self.sources.iter().filter_map(|(file, source)| {
            source
                .lowered
                .parse_recovery
                .map(|summary| (file.as_str(), summary))
        })
    }

    /// Indexed files where tree-sitter returned no syntax tree at all.
    pub fn parse_failed_files(&self) -> impl Iterator<Item = &str> {
        self.sources.iter().filter_map(|(file, source)| {
            source
                .lowered
                .flags
                .contains(FileFlags::PARSE_FAILED)
                .then_some(file.as_str())
        })
    }

    pub fn has_source(&self) -> bool {
        !self.indexed_languages.is_empty()
    }

    pub const fn indexed_languages(&self) -> &BTreeSet<LanguageId> {
        &self.indexed_languages
    }

    /// Production paths only. Use RepoFiles for assets and ignored sources.
    pub fn parsed_files(&self) -> impl Iterator<Item = &str> {
        self.spans.by_file.keys().map(String::as_str)
    }

    /// Maximum 1-based ending line number observed per indexed production file.
    pub fn file_line_counts(&self) -> BTreeMap<&str, usize> {
        self.spans
            .by_file
            .iter()
            .filter_map(|(file, spans)| {
                let max_line = spans.iter().map(SymbolSpan::end_line).max()?;
                Some((file.as_str(), max_line))
            })
            .collect()
    }

    pub fn contains_file(&self, file: &str) -> bool {
        let norm = normalize_repo_path(file);
        self.spans.by_file.contains_key(norm.as_ref())
    }

    pub fn file(&self, path: &str) -> &[SymbolSpan] {
        self.spans.file(path)
    }

    /// All indexed spans (production and inline tests) for an enabled non-irrelevant file.
    pub fn file_all_spans(&self, path: &str) -> &[SymbolSpan] {
        let norm = normalize_repo_path(path);
        self.sources
            .get(norm.as_ref())
            .filter(|source| source.role != Role::Irrelevant)
            .map_or(&[], |source| source.lowered.spans.as_ref())
    }

    /// Production imports declared in a production file. Per-symbol `Role::Test` imports
    /// (for example Rust `#[cfg(test)]` imports) remain visible in [`Self::file`] but are
    /// excluded from production dependency checks.
    pub fn file_imports(&self, path: &str) -> impl Iterator<Item = &SymbolSpan> {
        self.file(path)
            .iter()
            .filter(|span| span.is_import() && span.is_production())
    }

    pub fn file_inline_test_imports(&self, path: &str) -> impl Iterator<Item = &SymbolSpan> {
        self.file(path)
            .iter()
            .filter(|span| span.is_import() && span.is_test())
    }

    pub fn spans(&self) -> &[SymbolSpan] {
        self.spans.all()
    }

    pub fn verification_spans(&self) -> &[SymbolSpan] {
        self.verification.all()
    }

    pub fn file_verification_spans(&self, path: &str) -> &[SymbolSpan] {
        self.verification.file(path)
    }

    /// Import spans indexed for a test (non-production) file, for discovering
    /// test-to-production import links.
    pub fn file_verification_imports(&self, path: &str) -> &[SymbolSpan] {
        self.verification_imports
            .get(normalize_repo_path(path).as_ref())
            .map_or(&[], Vec::as_slice)
    }

    pub fn verification_files(&self) -> impl Iterator<Item = &str> {
        self.verification.by_file.keys().map(String::as_str)
    }

    pub fn enabled_languages(&self) -> &EnabledLanguages {
        &self.enabled_languages
    }

    /// Enabled language registered for `path`, if any.
    pub fn language_for_file(&self, path: &str) -> Option<LanguageId> {
        self.resolver_for(normalize_repo_path(path).as_ref())
    }

    /// All indexed non-irrelevant files with their effective role.
    pub fn all_indexed_files(&self) -> impl Iterator<Item = (&str, Role)> {
        self.sources
            .iter()
            .filter(|(_, source)| source.role != Role::Irrelevant)
            .map(|(file, source)| (file.as_str(), source.role))
    }

    /// All indexed files stored with `Role::Test`, including files with zero recognized test entries.
    pub fn test_role_files(&self) -> impl Iterator<Item = &str> {
        self.sources
            .iter()
            .filter(|(_, source)| source.role == Role::Test)
            .map(|(file, _)| file.as_str())
    }

    /// Pack-recognized runnable test entry points inside `path` (distinct from `Role::Test` helpers).
    pub fn file_test_entries(&self, path: &str) -> Vec<&SymbolSpan> {
        self.file_verification_spans(path)
            .iter()
            .filter(|span| span.is_test_entry())
            .collect()
    }

    pub fn labels(&self) -> &[LabelSpan] {
        self.labels.all()
    }

    pub fn file_labels(&self, path: &str) -> &[LabelSpan] {
        self.labels.file(path)
    }

    /// Resolve an `impl.label("<tag>")` target literally (never splitting on `#`), scoped to
    /// `scoped_files` when non-empty, else repo-wide.
    pub fn resolve_label(&self, scoped_files: &BTreeSet<String>, tag: &str) -> Vec<&LabelSpan> {
        if scoped_files.is_empty() {
            return self.labels.named(tag).collect();
        }
        scoped_files
            .iter()
            .flat_map(|file| self.file_labels(file))
            .filter(|label| label.tag == tag)
            .collect()
    }

    /// Candidates for exact discovery, including method leaves that do not
    /// bind on their own. Callers must check spelling and deduplicate spans
    /// present in both the production and verification indexes.
    pub fn exact_name_candidates<'a>(
        &'a self,
        name: &str,
    ) -> impl Iterator<Item = &'a SymbolSpan> + use<'a> {
        let key = canonicalize_dot_lookup_key(Cow::Borrowed(name));
        self.spans.named(&key).chain(self.verification.named(&key))
    }

    pub fn resolve<'a>(&'a self, anchor: &str) -> impl Iterator<Item = &'a SymbolSpan> + use<'a> {
        self.spans.resolve(anchor).into_iter()
    }

    pub fn resolve_verification_target_in(
        &self,
        file: Option<&str>,
        name: &str,
    ) -> Vec<&SymbolSpan> {
        match file {
            Some(path) => matching_anchor(self.verification.file(path), name),
            None => self.verification.resolve(name),
        }
    }

    pub fn resolve_scoped(&self, owned_files: &BTreeSet<String>, anchor: &str) -> Vec<&SymbolSpan> {
        match AnchorTarget::parse(anchor) {
            AnchorTarget::FileScoped { file, name } => {
                self.resolve_scoped_in(owned_files, Some(file), name)
            }
            AnchorTarget::Unscoped(sym) => self.resolve_scoped_in(owned_files, None, sym),
        }
    }

    /// An explicit file takes precedence over ownership scope.
    pub fn resolve_scoped_in(
        &self,
        owned_files: &BTreeSet<String>,
        file: Option<&str>,
        sym: &str,
    ) -> Vec<&SymbolSpan> {
        if let Some(file) = file {
            return matching_anchor(self.file(file).iter(), sym);
        }
        self.resolve(sym)
            .filter(|span| owned_files.is_empty() || owned_files.contains(span.file.as_str()))
            .collect()
    }

    pub fn import_type_only_origin(&self, span: &SymbolSpan) -> TypeOnlyOrigin {
        let Some(import) = span.import_ref() else {
            return TypeOnlyOrigin::Ordinary;
        };
        self.slots
            .get(&import.language)
            .map_or(TypeOnlyOrigin::Ordinary, |slot| {
                slot.import_type_only_origin(self.view(import.language), span)
            })
    }

    /// Named imports in line, module specifier and symbol order. For package and module
    /// bindings, include the individual names read through the binding.
    pub fn file_named_imports<'a>(&'a self, file: &str) -> Vec<NamedImport<'a>> {
        let mut imports = Vec::new();
        for span in self.file_imports(file) {
            let import = span.import_ref().unwrap();
            let module = import
                .named_module
                .as_ref()
                .or(import.display_module.as_ref())
                .unwrap_or(&import.specifier);
            let named = |symbol| NamedImport {
                span,
                symbol,
                specifier: module.to_string(),
            };
            if import.flags.contains(crate::ImportFlags::DYNAMIC_NAMES) {
                imports.extend(self.import_names(span).into_iter().flatten().map(named));
            } else {
                let symbols = import.named_symbols.iter().map(ToString::to_string);
                imports.extend(symbols.map(named));
            }
        }
        imports.sort_by(|left, right| {
            left.span
                .start_line()
                .cmp(&right.span.start_line())
                .then_with(|| left.specifier.cmp(&right.specifier))
                .then_with(|| left.symbol.cmp(&right.symbol))
        });
        imports
    }

    /// None means unrestricted access or a language that does not track names.
    pub fn import_names(&self, span: &SymbolSpan) -> Option<BTreeSet<String>> {
        let import = span.import_ref()?;
        self.slots
            .get(&import.language)?
            .import_names(self.view(import.language), span)
    }

    /// Suggest a search directory for an unresolved external request. The caller must
    /// check declared external bindings before presenting this advice.
    pub fn unresolved_source_root_hint(&self, import: &ExternalImport) -> Option<SourceRootHint> {
        self.slots
            .get(&import.language)?
            .unresolved_source_root_hint(self.view(import.language), import)
    }

    pub fn resolve_import(&self, span: &SymbolSpan) -> ImportResolution {
        self.resolve_import_outcome(span).resolution
    }

    pub fn resolve_import_outcome(&self, span: &SymbolSpan) -> ResolutionOutcome {
        let Some(import) = span.import_ref() else {
            return ResolutionOutcome::default();
        };
        self.slots
            .get(&import.language)
            .map_or_else(ResolutionOutcome::default, |slot| {
                slot.resolve(self.view(import.language), span, import)
            })
    }

    /// Resolve a scan edge with full resolution issues preserved.
    pub fn resolve_import_for_scan_outcome(&self, span: &SymbolSpan) -> ResolutionOutcome {
        let Some(import) = span.import_ref() else {
            return ResolutionOutcome::default();
        };
        self.slots
            .get(&import.language)
            .map_or_else(ResolutionOutcome::default, |slot| {
                slot.resolve_for_scan(self.view(import.language), span, import)
            })
    }

    /// Resolve a scan edge without counting uses of local bindings as external dependencies.
    pub fn resolve_import_for_scan(&self, span: &SymbolSpan) -> ImportResolution {
        self.resolve_import_for_scan_outcome(span).resolution
    }

    pub fn resolve_import_targets(&self, span: &SymbolSpan) -> Vec<String> {
        self.resolve_import(span)
            .files
            .into_iter()
            .map(|target| target.file)
            .unique()
            .collect()
    }
}

impl CoreFileView for SymbolIndex {
    fn role(&self, path: &str) -> Option<Role> {
        self.role(path)
    }

    fn contains_production(&self, path: &str) -> bool {
        self.contains_file(path)
    }

    fn has_indexed(&self, path: &str) -> bool {
        self.verification.by_file.contains_key(path)
    }

    fn probe(&self, path: &str) -> ProbeStatus {
        self.probe(path)
    }
    fn dir_files<'a>(&'a self, dir: &'a str) -> Box<dyn Iterator<Item = &'a str> + 'a> {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        Box::new(
            self.spans
                .by_file
                .range(prefix.clone()..)
                .map(|(file, _)| file.as_str())
                .take_while(move |file| file.starts_with(&prefix))
                .filter(move |file| file.rsplit_once('/').map_or("", |(parent, _)| parent) == dir),
        )
    }

    fn production_files_for(&self, resolver: LanguageId) -> Box<dyn Iterator<Item = &str> + '_> {
        Box::new(
            self.parsed_files()
                .filter(move |file| self.resolver_for(file) == Some(resolver)),
        )
    }

    fn production_files(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        Box::new(self.parsed_files())
    }

    /// A project may be nested below the repository root. Restrict suffix matching
    /// to files with the requested basename, including verification-only providers.
    fn files_with_suffix(&self, suffix: &str) -> Vec<String> {
        fn basename(path: &str) -> &str {
            path.rsplit('/').next().unwrap()
        }
        let files = self.by_basename.get_or_init(|| {
            self.verification_files()
                .map(str::to_owned)
                .into_group_map_by(|path| basename(path).to_owned())
        });
        files
            .get(basename(suffix))
            .into_iter()
            .flatten()
            .filter(|file| Path::new(file).ends_with(suffix))
            .cloned()
            .collect()
    }

    fn file_spans(&self, path: &str) -> &[SymbolSpan] {
        self.file(path)
    }

    fn file_verification_spans(&self, path: &str) -> &[SymbolSpan] {
        self.file_verification_spans(path)
    }

    fn resolve<'a>(&'a self, name: &str) -> Box<dyn Iterator<Item = &'a SymbolSpan> + 'a> {
        Box::new(self.resolve(name))
    }
}

/// Package aliases only participate if no module name matches.
fn matching_anchor<'a>(
    spans: impl IntoIterator<Item = &'a SymbolSpan>,
    anchor: &str,
) -> Vec<&'a SymbolSpan> {
    let mut direct = Vec::new();
    let mut aliases = Vec::new();
    for span in spans {
        if span.matches_anchor(anchor) {
            direct.push(span);
        } else if direct.is_empty() && span.matches_package_anchor(anchor) {
            aliases.push(span);
        }
    }
    if direct.is_empty() { aliases } else { direct }
}

fn canonicalize_dot_lookup_key(key: Cow<'_, str>) -> Cow<'_, str> {
    if key.contains('.') {
        Cow::Owned(key.replace('.', "::"))
    } else {
        key
    }
}

enum PreparedInput {
    Unclassified(RepoPath, blake3::Hash),
    Manifest { file: RepoPath, bytes: Arc<[u8]> },
    Source(ParsedFile, FileUpdateMode),
}
