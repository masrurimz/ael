//! Split spec, source, and OID-keyed Git revision caches with BLAKE3 fingerprinting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use ael_ast::{
    IgnoreFilter, IndexConfig, LoweringCache, RepoPath, SourceEntry, SourceSet, SymbolIndex,
};
use ael_model::{Graph, Workspace};
use anyhow::{Context, Result};
use walkdir::WalkDir;

use crate::bound::{CleanSources, ComponentOwnership};
use crate::error::{EngineError, EngineResult};
use crate::features::build_head_index_config;
use crate::git::{
    GitRepo, GitRev, SourceSnapshot, WorktreeChanged, WorktreeSource, retry_worktree,
    worktree_changed,
};
use crate::session::reports::CheckReport;
use crate::spec_fs::{LEGACY_PINS_FILENAME, PINS_FILENAME, SpecDir};

const MAX_CACHED_GIT_ENTRIES: usize = 32;
const RACY_CLEAN_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStat {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileStat {
    fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        if !meta.is_file() {
            return None;
        }
        let modified = meta.modified().ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                len: meta.len(),
                modified,
                ino: meta.ino(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                modified,
            })
        }
    }
}

fn path_stat(root: &Path, path: &str) -> Option<FileStat> {
    fs::symlink_metadata(root.join(path))
        .ok()
        .and_then(|meta| FileStat::from_metadata(&meta))
}

/// Deterministic BLAKE3 fingerprint of a set of filesystem entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint(blake3::Hash);

impl Fingerprint {
    pub(crate) fn for_spec(repo_root: &Path, ael_dir: &Path) -> Result<Self> {
        let mut entries = Vec::new();
        for entry in WalkDir::new(ael_dir)
            .follow_root_links(false)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_str().unwrap_or("");
                e.file_type().is_symlink() || (name != ".gen" && name != PINS_FILENAME)
            })
        {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type();
            // An empty package directory can shadow its sibling .k module.
            let digest = if kind.is_dir() {
                blake3::hash(b"dir\0")
            } else if kind.is_symlink() {
                blake3::Hasher::new()
                    .update(b"symlink\0")
                    .update(fs::read_link(path)?.as_os_str().as_encoded_bytes())
                    .finalize()
            } else if kind.is_file() {
                blake3::Hasher::new()
                    .update(b"file\0")
                    .update(&fs::read(path)?)
                    .finalize()
            } else {
                continue;
            };
            entries.push((path.strip_prefix(repo_root)?.to_owned(), digest));
        }
        Ok(Self::finalize(entries))
    }

    fn finalize(mut entries: Vec<(PathBuf, blake3::Hash)>) -> Self {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut hasher = blake3::Hasher::new();
        for (path, digest) in entries {
            let path = path.as_os_str().as_encoded_bytes();
            hasher.update(&(path.len() as u64).to_le_bytes());
            hasher.update(path);
            hasher.update(digest.as_bytes());
        }
        Self(hasher.finalize())
    }
}

#[derive(Debug, Clone)]
struct CompiledWorkspace {
    workspace: Workspace,
    config: IndexConfig,
    fingerprint: Fingerprint,
}

pub(super) struct SourceInputs {
    source: WorktreeSource,
    updates: Vec<ael_ast::FileUpdate>,
    removed: Vec<String>,
    file_stats: BTreeMap<String, FileStat>,
    captured_at: SystemTime,
    fast_path_paths: BTreeSet<String>,
    #[cfg(test)]
    pub(super) fast_path_hits: usize,
}

#[derive(Debug, Clone)]
struct LiveIndex {
    snapshot: Arc<SourceSnapshot>,
    index: Arc<SymbolIndex>,
    config: IndexConfig,
    file_stats: BTreeMap<String, FileStat>,
    captured_at: SystemTime,
}

fn snapshots_match(
    old: &SourceSnapshot,
    new: &SourceSnapshot,
    fast_path_paths: &BTreeSet<String>,
) -> bool {
    old.files == new.files
        && old.untracked == new.untracked
        && old.missing_verifiers == new.missing_verifiers
        && new
            .bytes
            .iter()
            .all(|(path, bytes)| old.bytes.get(path) == Some(bytes))
        && old.bytes.iter().all(|(path, bytes)| {
            new.bytes.get(path) == Some(bytes) || fast_path_paths.contains(path)
        })
}

fn roots_differ(
    index: &SymbolIndex,
    source: &dyn SourceSet,
    roots: &ael_ast::ValidatedSourceRoots,
) -> Result<bool> {
    let configured = roots.to_map();
    let mut missing = BTreeMap::<_, Vec<_>>::new();
    for (resolver, dirs) in &configured {
        for dir in dirs {
            if dir.as_str() != "." && !source.dir_exists(dir)? {
                missing.entry(*resolver).or_default().push(dir.clone());
            }
        }
    }
    Ok(*index.missing_source_roots() != missing || *index.source_roots() != configured)
}

impl LiveIndex {
    fn new(
        root: &Path,
        config: &IndexConfig,
        cache: &LoweringCache,
        graph: Option<&Graph>,
    ) -> Result<Self> {
        let (index, snapshot) = GitRepo::new(root).index_snapshot(config, cache, graph)?;
        let mut file_stats = BTreeMap::new();
        for path in index.input_digests().keys() {
            if let Some(stat) = path_stat(root, path) {
                file_stats.insert(path.clone(), stat);
            }
        }
        let captured_at = SystemTime::now();
        Ok(Self {
            snapshot,
            index: Arc::new(index),
            config: config.clone(),
            file_stats,
            captured_at,
        })
    }

    fn read_source_inputs(&self, root: &Path) -> Result<SourceInputs> {
        let source = GitRepo::new(root).worktree_source()?;
        let paths =
            SymbolIndex::source_inputs_from_source(&source, &self.config, ael_langs::builtins())?;
        let mut previous = self
            .index
            .input_digests()
            .iter()
            .collect::<BTreeMap<_, _>>();
        let mut updates = Vec::new();
        let mut file_stats = BTreeMap::new();
        let mut fast_path_paths = BTreeSet::new();
        #[cfg(test)]
        let mut fast_path_hits = 0usize;
        for path in paths {
            let stat = path_stat(root, &path);
            let prior = previous.get(&path).copied();
            let fast_path = prior.is_some()
                && stat.is_some_and(|current| {
                    self.file_stats.get(&path) == Some(&current)
                        && self
                            .captured_at
                            .duration_since(current.modified)
                            .is_ok_and(|age| age >= RACY_CLEAN_WINDOW)
                })
                && self.snapshot.bytes.contains_key(&path);
            if let Some(stat) = stat {
                file_stats.insert(path.clone(), stat);
            }
            if fast_path {
                previous.remove(&path);
                fast_path_paths.insert(path);
                #[cfg(test)]
                {
                    fast_path_hits += 1;
                }
                continue;
            }
            let bytes = source.read(&SourceEntry {
                path: RepoPath::new(&path),
                content: None,
            })?;
            let old = previous.remove(&path);
            if old != Some(&blake3::hash(&bytes)) {
                let mode = if old.is_some() {
                    ael_ast::FileUpdateMode::Replace
                } else {
                    ael_ast::FileUpdateMode::InsertProduction
                };
                updates.push(ael_ast::FileUpdate { path, bytes, mode });
            }
        }
        let captured_at = SystemTime::now();
        // Discovery has already inspected all tracked candidates. A symlink
        // replacement is absent from both a fresh and a refreshed inventory.
        Ok(SourceInputs {
            source,
            updates,
            removed: previous.into_keys().cloned().collect(),
            file_stats,
            captured_at,
            fast_path_paths,
            #[cfg(test)]
            fast_path_hits,
        })
    }

    fn apply(
        &mut self,
        inputs: &SourceInputs,
        cache: &LoweringCache,
        config: &IndexConfig,
    ) -> Result<(bool, bool)> {
        let config_changed = &self.config != config;
        let roots_changed = roots_differ(&self.index, &inputs.source, config.source_roots())?;
        let files_changed = !inputs.updates.is_empty() || !inputs.removed.is_empty();
        let paths_changed = !inputs.removed.is_empty()
            || inputs.updates.iter().any(|u| {
                u.mode != ael_ast::FileUpdateMode::Replace || !self.index.is_enabled_source(&u.path)
            });

        if !config_changed && !roots_changed && !files_changed {
            let probes_changed = SymbolIndex::refresh_probes_cow(&mut self.index, &inputs.source);
            return Ok((probes_changed, probes_changed));
        }

        let index = Arc::make_mut(&mut self.index);
        if roots_changed {
            index.refresh_source_roots(&inputs.source, config.source_roots())?;
        }
        if config_changed {
            self.config = config.clone();
        }
        index.apply_batch_with_cache(&inputs.updates, Some(cache));
        for path in &inputs.removed {
            index.remove_file(path);
        }
        let probes_changed = index.refresh_probes(&inputs.source);
        let routing_changed = config_changed || roots_changed || probes_changed;
        Ok((
            files_changed || routing_changed,
            paths_changed || routing_changed,
        ))
    }
}

pub(super) struct CheckInputs<'a> {
    pub snapshot: Arc<SourceSnapshot>,
    pub workspace: &'a Workspace,
    pub index: &'a SymbolIndex,
    pub config: &'a IndexConfig,
    pub ownership: &'a ComponentOwnership,
    pub clean_sources: &'a mut CleanSources,
}

/// Shared live cache handle reused across sibling [`Engine`](crate::Engine) sessions for one repo.
#[derive(Debug, Clone, Default)]
pub struct SharedEngineCache(Arc<SharedLive>);

impl SharedEngineCache {
    /// Create an empty shared live cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Default)]
struct SharedLive {
    lowerings: Arc<LoweringCache>,
    state: Mutex<LiveState>,
}

#[derive(Debug, Default)]
struct LiveState {
    workspace: Option<Arc<CompiledWorkspace>>,
    index: Option<LiveIndex>,
    ownership: Option<Arc<ComponentOwnership>>,
    generation: u64,
}

impl LiveState {
    fn refresh_spec(&mut self, repo_root: &Path, ael_dir: &Path) -> EngineResult<bool> {
        let exists = ael_dir
            .try_exists()
            .with_context(|| format!("checking {}", ael_dir.display()))
            .map_err(EngineError::Io)?;
        if !exists {
            self.workspace = None;
            self.ownership = None;
            return Err(EngineError::MissingSpec);
        }
        let latest_spec = Fingerprint::for_spec(repo_root, ael_dir).map_err(EngineError::Io)?;
        if self
            .workspace
            .as_ref()
            .is_some_and(|c| c.fingerprint == latest_spec)
        {
            return Ok(false);
        }

        let workspace = match ael_kcl::load_workspace_from_ael_dir(ael_dir) {
            Ok(workspace) => workspace,
            Err(err) if crate::error::is_empty_workspace(&err) => {
                self.workspace = None;
                self.ownership = None;
                return Err(if ael_dir.join("kcl.mod").is_file() {
                    EngineError::EmptySpec
                } else {
                    EngineError::UninitializedSpecDir
                });
            }
            Err(err) => return Err(EngineError::Compile(err)),
        };
        let config = build_head_index_config(&workspace)?;
        self.workspace = Some(Arc::new(CompiledWorkspace {
            workspace,
            config,
            fingerprint: latest_spec,
        }));
        self.ownership = None;
        Ok(true)
    }

    fn refresh_retry(
        &mut self,
        root: &Path,
        config: &IndexConfig,
        lowerings: &LoweringCache,
        mut inputs: Option<Result<SourceInputs>>,
        prefetched_for: Option<&Arc<SymbolIndex>>,
    ) -> EngineResult<bool> {
        retry_worktree(|| {
            self.refresh_with_inputs(root, config, lowerings, inputs.take(), prefetched_for)
        })
        .map_err(EngineError::Io)
    }

    fn refresh_with_inputs(
        &mut self,
        root: &Path,
        config: &IndexConfig,
        lowerings: &LoweringCache,
        inputs: Option<Result<SourceInputs>>,
        prefetched_for: Option<&Arc<SymbolIndex>>,
    ) -> Result<bool> {
        let graph = self.workspace.as_ref().map(|ws| &ws.workspace.graph);
        let mut mutated = false;
        let refresh = || -> Result<(bool, bool)> {
            let Some(current) = self.index.as_mut().filter(|live| {
                live.config.languages() == config.languages()
                    && live.config.exclude == config.exclude
            }) else {
                self.index = Some(LiveIndex::new(root, config, lowerings, graph)?);
                self.generation = self.generation.wrapping_add(1);
                return Ok((true, true));
            };
            // Discard prefetched inputs computed against an earlier shared index snapshot.
            let inputs = if prefetched_for.is_some_and(|p| !Arc::ptr_eq(p, &current.index)) {
                None
            } else {
                inputs
            };
            // Changes to `exclude` rebuild above using the warm lowering cache.
            let inputs = match inputs.transpose()? {
                Some(inputs) => inputs,
                None => current.read_source_inputs(root)?,
            };
            let old_snapshot = Arc::clone(&current.snapshot);
            let changes = current.apply(&inputs, lowerings, config)?;
            mutated = changes.0;
            // A fast-path file skipped `source.read`, so confirm its stat still matches
            // before accepting the generation (covers prefetch-to-finish races cheaply).
            for path in &inputs.fast_path_paths {
                let unchanged = inputs
                    .file_stats
                    .get(path)
                    .is_some_and(|expected| path_stat(root, path).as_ref() == Some(expected));
                if !unchanged {
                    return Err(worktree_changed(path.clone()));
                }
            }
            let new_snapshot = inputs.source.finish(graph, Some(config))?;
            let snapshot_changed =
                !snapshots_match(&old_snapshot, &new_snapshot, &inputs.fast_path_paths);
            if snapshot_changed {
                let mut merged = new_snapshot;
                let snapshot = Arc::make_mut(&mut merged);
                for path in &inputs.fast_path_paths {
                    if let Some(bytes) = old_snapshot.bytes.get(path) {
                        snapshot
                            .bytes
                            .entry(path.clone())
                            .or_insert_with(|| bytes.clone());
                    }
                }
                current.snapshot = merged;
            }
            current.file_stats = inputs.file_stats;
            current.captured_at = inputs.captured_at;
            if changes.0 || changes.1 || snapshot_changed {
                self.generation = self.generation.wrapping_add(1);
            }
            Ok(changes)
        };
        let (changed, paths_changed) = refresh().inspect_err(|error| {
            // Validation can leave an intact generation available. Once in-place
            // lowering has changed it, every dependent cache must go with it.
            if mutated || !(error.is::<WorktreeChanged>() || error.is::<ael_ast::InvalidRepoPath>())
            {
                self.index = None;
                self.ownership = None;
            }
        })?;
        if paths_changed {
            self.ownership = None;
        }
        Ok(changed)
    }

    fn refresh_loaded(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
        lowerings: &LoweringCache,
        sources: Option<Result<SourceInputs>>,
        prefetched_for: Option<&Arc<SymbolIndex>>,
    ) -> EngineResult<()> {
        self.refresh_spec(repo_root, ael_dir)?;
        let config = self
            .workspace
            .as_ref()
            .expect("workspace loaded")
            .config
            .clone();
        self.refresh_retry(repo_root, &config, lowerings, sources, prefetched_for)?;
        Ok(())
    }
}

/// Key identifying one memoized [`CheckReport`] for the live cache generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CheckCacheKey {
    pub(super) spec_fingerprint: Fingerprint,
    pub(super) index_generation: u64,
    pub(super) pins_digest: Option<[u8; 32]>,
    pub(super) base_oid: Option<String>,
    pub(super) base_display: String,
    pub(super) strict: bool,
    pub(super) allow_spec_edit: bool,
    pub(super) incremental: bool,
    pub(super) review: bool,
}

/// Live working-tree caches for the compiled `.ael/` [`Workspace`] and [`SymbolIndex`].
#[derive(Debug, Clone)]
pub(crate) struct LiveCache {
    pub(super) lowerings: Arc<LoweringCache>,
    shared: Arc<SharedLive>,
    workspace: Option<Arc<CompiledWorkspace>>,
    index: Option<LiveIndex>,
    ownership: Option<Arc<ComponentOwnership>>,
    clean_sources: CleanSources,
    index_generation: u64,
    last_check: Option<(CheckCacheKey, CheckReport)>,
    check_cache_hits: usize,
}

impl Default for LiveCache {
    fn default() -> Self {
        Self::with_shared(SharedEngineCache::new())
    }
}

impl LiveCache {
    pub(crate) fn with_shared(shared: SharedEngineCache) -> Self {
        Self {
            lowerings: shared.0.lowerings.clone(),
            shared: shared.0,
            workspace: None,
            index: None,
            ownership: None,
            clean_sources: CleanSources::default(),
            index_generation: 0,
            last_check: None,
            check_cache_hits: 0,
        }
    }

    fn with_state<R>(&mut self, f: impl FnOnce(&mut LiveState, &LoweringCache) -> R) -> R {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let result = f(&mut state, &self.lowerings);
        let ws_changed = match (&self.workspace, &state.workspace) {
            (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
            (None, None) => false,
            _ => true,
        };
        let idx_changed = match (&self.index, &state.index) {
            (Some(a), Some(b)) => !Arc::ptr_eq(&a.index, &b.index) || a.config != b.config,
            (None, None) => false,
            _ => true,
        };
        if ws_changed || idx_changed {
            self.clean_sources = CleanSources::default();
        }
        self.workspace = state.workspace.clone();
        self.index = state.index.clone();
        self.ownership = state.ownership.clone();
        self.index_generation = state.generation;
        result
    }

    pub(crate) fn workspace(&self) -> Option<&Workspace> {
        self.workspace.as_ref().map(|c| &c.workspace)
    }

    pub(crate) fn index(&self) -> Option<&SymbolIndex> {
        self.index.as_ref().map(|c| c.index.as_ref())
    }

    pub(super) fn index_arc(&self) -> Arc<SymbolIndex> {
        self.index
            .as_ref()
            .expect("live index loaded")
            .index
            .clone()
    }

    pub(super) fn snapshot(&self) -> Arc<SourceSnapshot> {
        self.index
            .as_ref()
            .expect("live index loaded")
            .snapshot
            .clone()
    }

    /// Count non-production source inputs (test and irrelevant files), including files with no declarations.
    pub(super) fn ignored_source_count(&self) -> usize {
        let live = self.index.as_ref().expect("live index loaded");
        live.index
            .input_digests()
            .keys()
            .filter(|file| {
                live.index.is_enabled_source(file)
                    && matches!(
                        ael_ast::CoreFileView::role(live.index.as_ref(), file),
                        Some(ael_ast::resolve::Role::Test | ael_ast::resolve::Role::Irrelevant)
                    )
            })
            .count()
    }

    pub(crate) fn refresh_spec(&mut self, repo_root: &Path, ael_dir: &Path) -> EngineResult<bool> {
        self.with_state(|state, _| state.refresh_spec(repo_root, ael_dir))
    }

    pub(super) fn workspace_config(&self) -> Option<&IndexConfig> {
        self.workspace.as_ref().map(|c| &c.config)
    }

    pub(crate) fn refresh_index(
        &mut self,
        root: &Path,
        config: &IndexConfig,
    ) -> EngineResult<bool> {
        self.with_state(|state, lowerings| state.refresh_retry(root, config, lowerings, None, None))
    }

    pub(super) fn read_source_inputs(&self, root: &Path) -> Result<SourceInputs> {
        self.index
            .as_ref()
            .expect("live index loaded")
            .read_source_inputs(root)
    }

    pub(crate) fn ensure_workspace(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
    ) -> EngineResult<&Workspace> {
        self.refresh_spec(repo_root, ael_dir)?;
        Ok(self.workspace().expect("refresh_spec populates workspace"))
    }

    pub(crate) fn ensure_index(
        &mut self,
        repo_root: &Path,
        config: &IndexConfig,
    ) -> EngineResult<&SymbolIndex> {
        self.refresh_index(repo_root, config)?;
        Ok(self.index().expect("refresh_index populates index"))
    }

    pub(crate) fn ensure_loaded(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
    ) -> EngineResult<(&Workspace, &SymbolIndex, &IgnoreFilter)> {
        self.with_state(|state, lowerings| {
            state.refresh_loaded(repo_root, ael_dir, lowerings, None, None)
        })?;
        let ws = self.workspace().expect("workspace loaded");
        let index = self.index.as_ref().expect("index loaded");
        Ok((ws, &index.index, &index.config.exclude))
    }

    pub(crate) fn ensure_check_loaded(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
        sources: Option<Result<SourceInputs>>,
    ) -> EngineResult<CheckKeyMeta> {
        let prefetched_for = self.index.as_ref().map(|idx| Arc::clone(&idx.index));
        self.with_state(|state, lowerings| {
            state.refresh_loaded(
                repo_root,
                ael_dir,
                lowerings,
                sources,
                prefetched_for.as_ref(),
            )?;
            let workspace = state.workspace.as_ref().expect("workspace loaded");
            let index = state.index.as_ref().expect("index loaded");
            state.ownership.get_or_insert_with(|| {
                Arc::new(ComponentOwnership::new(
                    &workspace.workspace.graph,
                    &index.index,
                ))
            });
            EngineResult::Ok(())
        })?;
        let workspace = self.workspace.as_ref().expect("workspace loaded");
        Ok(CheckKeyMeta {
            spec_fingerprint: workspace.fingerprint,
            index_generation: self.index_generation,
            has_active_changes: !workspace.workspace.active_changes.is_empty(),
        })
    }

    pub(super) fn check_inputs(&mut self) -> CheckInputs<'_> {
        let workspace = &self.workspace.as_ref().expect("workspace loaded").workspace;
        let index = self.index.as_ref().expect("index loaded");
        let ownership = self.ownership.as_ref().expect("ownership loaded");
        CheckInputs {
            snapshot: index.snapshot.clone(),
            workspace,
            index: &index.index,
            config: &index.config,
            ownership,
            clean_sources: &mut self.clean_sources,
        }
    }

    pub(super) fn cached_check(&mut self, key: &CheckCacheKey) -> Option<CheckReport> {
        let (cached_key, report) = self.last_check.as_ref()?;
        if cached_key != key {
            return None;
        }
        self.check_cache_hits += 1;
        Some(report.clone())
    }

    pub(super) fn store_check(&mut self, key: CheckCacheKey, report: CheckReport) {
        self.last_check = Some((key, report));
    }

    #[cfg(test)]
    pub(crate) fn check_cache_hits(&self) -> usize {
        self.check_cache_hits
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CheckKeyMeta {
    pub(super) spec_fingerprint: Fingerprint,
    pub(super) index_generation: u64,
    pub(super) has_active_changes: bool,
}

/// BLAKE3 digest of `.ael/ael.pins`, `None` when absent, or the outer `None` when unreadable.
pub(super) fn pins_digest(repo_root: &Path) -> Option<Option<[u8; 32]>> {
    let spec_dir = SpecDir::new(repo_root);
    let text = match spec_dir.read_raw(PINS_FILENAME) {
        Ok(Some(text)) => text,
        Ok(None) => {
            return matches!(spec_dir.read_raw(LEGACY_PINS_FILENAME), Ok(None)).then_some(None);
        }
        Err(_) => return None,
    };
    Some(Some(*blake3::hash(text.as_bytes()).as_bytes()))
}

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
enum RevisionKey {
    Workspace(String),
    Index(String, [u8; 32]),
}

#[derive(Debug, Clone)]
enum RevisionEntry {
    Workspace(Box<Workspace>),
    Index(Box<SymbolIndex>),
}

/// Workspaces and revision indices share one eviction budget.
#[derive(Debug)]
pub(crate) struct GitRevCache {
    pub(super) lowerings: Arc<LoweringCache>,
    entries: clru::CLruCache<RevisionKey, RevisionEntry>,
}

impl Default for GitRevCache {
    fn default() -> Self {
        Self::new(Arc::default())
    }
}

impl Clone for GitRevCache {
    fn clone(&self) -> Self {
        let mut cache = Self::new(self.lowerings.clone());
        // Iteration starts at the most recently used entry.
        for (key, value) in self.entries.iter().rev() {
            cache.entries.put(key.clone(), value.clone());
        }
        cache
    }
}

impl GitRevCache {
    pub(super) fn new(lowerings: Arc<LoweringCache>) -> Self {
        Self {
            lowerings,
            entries: clru::CLruCache::new(
                std::num::NonZeroUsize::new(MAX_CACHED_GIT_ENTRIES).unwrap(),
            ),
        }
    }

    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn ensure_workspace(&mut self, repo_root: &Path, oid: &str) -> Result<()> {
        let key = RevisionKey::Workspace(oid.into());
        if self.entries.get(&key).is_none() {
            let ws = GitRepo::new(repo_root).compile_revision_str(oid)?;
            self.entries
                .put(key, RevisionEntry::Workspace(Box::new(ws)));
        }
        Ok(())
    }

    pub(crate) fn workspace(&self, oid: &str) -> Option<&Workspace> {
        match self.entries.peek(&RevisionKey::Workspace(oid.into()))? {
            RevisionEntry::Workspace(ws) => Some(ws),
            _ => unreachable!(),
        }
    }

    pub(crate) fn ensure_index(
        &mut self,
        repo_root: &Path,
        oid: &str,
        config: &IndexConfig,
    ) -> Result<()> {
        let key = RevisionKey::Index(oid.into(), config.fingerprint());
        if self.entries.get(&key).is_none() {
            let idx =
                GitRepo::new(repo_root).index_revision_with_cache(config, oid, &self.lowerings)?;
            self.entries.put(key, RevisionEntry::Index(Box::new(idx)));
        }
        Ok(())
    }

    pub(crate) fn index(&self, oid: &str, config: &IndexConfig) -> Option<&SymbolIndex> {
        match self
            .entries
            .peek(&RevisionKey::Index(oid.into(), config.fingerprint()))?
        {
            RevisionEntry::Index(idx) => Some(idx),
            _ => unreachable!(),
        }
    }

    pub(crate) fn get_or_load_workspace(
        &mut self,
        repo_root: &Path,
        rev: &GitRev,
    ) -> Result<&Workspace> {
        let oid = GitRepo::new(repo_root).resolve_rev(rev)?;
        self.ensure_workspace(repo_root, &oid)?;
        Ok(self.workspace(&oid).expect("workspace just populated"))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn rust_only() -> IndexConfig {
        ael_langs::builtins()
            .config_from_exclude_patterns(&[])
            .with_languages(
                ael_langs::builtins()
                    .select_languages([ael_langs::builtins().language_id("rust").unwrap()].into())
                    .unwrap(),
            )
    }

    #[test]
    fn stat_fast_path_skips_unchanged_non_racy_clean_files() {
        let repo = ael_testkit::TestRepo::non_git();
        repo.write("src/lib.rs", "pub fn api() {}");
        let path = repo.root().join("src/lib.rs");
        let old = SystemTime::now() - Duration::from_secs(10);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();

        let mut live = LiveCache::default();
        let config = rust_only();
        live.refresh_index(repo.root(), &config).unwrap();
        let snapshot_before = live.snapshot();
        let generation_before = live.index_generation;

        let inputs = live.read_source_inputs(repo.root()).unwrap();
        assert_eq!(inputs.fast_path_hits, 1);
        assert!(inputs.updates.is_empty());
        assert!(inputs.removed.is_empty());
        assert!(
            !live
                .with_state(|s, l| s.refresh_with_inputs(
                    repo.root(),
                    &config,
                    l,
                    Some(Ok(inputs)),
                    None
                ))
                .unwrap()
        );
        let snapshot_after = live.snapshot();
        assert!(Arc::ptr_eq(&snapshot_before, &snapshot_after));
        assert_eq!(live.index_generation, generation_before);
    }

    #[test]
    fn stat_fast_path_rejects_racy_clean_same_length_edits() {
        let repo = ael_testkit::TestRepo::non_git();
        let original = "pub fn api() -> i32 { 1 }\n";
        let edited = "pub fn api() -> i32 { 2 }\n";
        assert_eq!(original.len(), edited.len());
        repo.write("src/lib.rs", original);

        let mut live = LiveCache::default();
        let config = rust_only();
        live.refresh_index(repo.root(), &config).unwrap();
        // A freshly written file is racy-clean: its mtime is within 2s of capture.
        let fresh = live.read_source_inputs(repo.root()).unwrap();
        assert_eq!(fresh.fast_path_hits, 0);
        assert!(fresh.updates.is_empty());

        // A same-length rapid edit is detected immediately.
        repo.write("src/lib.rs", edited);
        let edited_inputs = live.read_source_inputs(repo.root()).unwrap();
        assert_eq!(edited_inputs.fast_path_hits, 0);
        assert_eq!(edited_inputs.updates.len(), 1);
        assert_eq!(edited_inputs.updates[0].path, "src/lib.rs");
        assert_eq!(edited_inputs.updates[0].bytes, edited.as_bytes());

        // Backdate the mtime so the unchanged file can take the fast path.
        let path = repo.root().join("src/lib.rs");
        let old = SystemTime::now() - Duration::from_secs(10);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        live.refresh_index(repo.root(), &config).unwrap();
        let warm = live.read_source_inputs(repo.root()).unwrap();
        assert_eq!(warm.fast_path_hits, 1);

        #[cfg(unix)]
        {
            // Restoring the old mtime still changes ctime (past the coarse fs tick),
            // so the edit cannot hide.
            std::thread::sleep(Duration::from_millis(50));
            repo.write("src/lib.rs", original);
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(old)
                .unwrap();
            let detected = live.read_source_inputs(repo.root()).unwrap();
            assert_eq!(detected.fast_path_hits, 0);
            assert_eq!(detected.updates.len(), 1);
            assert_eq!(detected.updates[0].bytes, original.as_bytes());
        }
    }

    #[test]
    fn refresh_rejects_inventory_changes_between_prefetch_and_probes() {
        let repo = ael_testkit::TestRepo::non_git();
        repo.write("app.ts", "import './dep';");
        let mut live = LiveCache::default();
        let config = ael_langs::builtins().config_from_exclude_patterns(&[]);
        live.refresh_index(repo.root(), &config).unwrap();
        let prefetched = live.read_source_inputs(repo.root()).unwrap();
        repo.write("dep.ts", "export function added() {}");
        assert!(
            live.with_state(|s, l| s.refresh_with_inputs(
                repo.root(),
                &config,
                l,
                Some(Ok(prefetched)),
                None
            ))
            .is_err()
        );
        let next = live.ensure_index(repo.root(), &config).unwrap();
        assert!(next.contains_file("dep.ts"));
    }

    #[test]
    fn refresh_retries_changed_inputs_but_ignores_unrelated_scratch_files() {
        let repo = ael_testkit::TestRepo::new();
        repo.write("app.rs", "fn old() {}");
        let mut live = LiveCache::default();
        let config = rust_only();
        live.refresh_index(repo.root(), &config).unwrap();
        let prefetched = live.read_source_inputs(repo.root());
        repo.write("scratch.tmp", "temporary");
        assert!(
            !live
                .with_state(|s, l| s.refresh_with_inputs(
                    repo.root(),
                    &config,
                    l,
                    Some(prefetched),
                    None
                ))
                .unwrap()
        );
        let prefetched = live.read_source_inputs(repo.root());
        repo.write("app.rs", "fn changed() {}");
        assert!(
            live.with_state(|s, l| s.refresh_retry(
                repo.root(),
                &config,
                l,
                Some(prefetched),
                None
            ))
            .unwrap()
        );
        assert_eq!(live.index().unwrap().resolve("changed").count(), 1);
    }

    #[test]
    fn symlink_replacement_removes_indexed_source() {
        let mut repo = ael_testkit::TestRepo::new();
        repo.write("a.rs", "fn old() {}")
            .write("z.rs", "fn last() {}");
        repo.commit("sources");
        let mut live = LiveCache::default();
        let config = rust_only();
        live.ensure_index(repo.root(), &config).unwrap();
        repo.write("a.rs", "fn changed() {}").remove("z.rs");
        symlink("a.rs", repo.path("z.rs")).unwrap();
        let recovered = live.ensure_index(repo.root(), &config).unwrap();
        assert_eq!(recovered.resolve("changed").count(), 1);
        assert!(!recovered.contains_file("z.rs"));
    }

    #[test]
    fn exclude_change_rebuilds_live_index_with_warm_lowering_cache() {
        let mut repo = ael_testkit::TestRepo::new();
        repo.write("src/lib.rs", "pub fn keep() {}")
            .write("fixtures/sample.rs", "pub fn sample() {}")
            .write("fixtures/Cargo.toml", "[package\nbroken =");
        repo.commit("initial");
        let base = ael_langs::builtins().config_from_exclude_patterns(&[]);
        let excluding = base
            .clone()
            .with_exclude(IgnoreFilter::new(["fixtures/**".into()]));
        let mut live = LiveCache::default();

        // Populate with fixtures excluded: neither source nor malformed manifest enters the index.
        let idx = live.ensure_index(repo.root(), &excluding).unwrap();
        assert!(idx.contains_file("src/lib.rs"));
        assert!(!idx.contains_file("fixtures/sample.rs"));
        assert!(!idx.input_digests().contains_key("fixtures/Cargo.toml"));
        assert_eq!(idx.manifest_issues().count(), 0);
        let kept_arc = Arc::clone(&live.index.as_ref().unwrap().index);

        // Removing the exclusion rebuilds LiveIndex, restoring source and discovering the manifest.
        assert!(live.refresh_index(repo.root(), &base).unwrap());
        let restored = live.index().unwrap();
        assert!(restored.contains_file("src/lib.rs"));
        assert!(restored.contains_file("fixtures/sample.rs"));
        assert!(restored.input_digests().contains_key("fixtures/Cargo.toml"));
        assert!(restored.manifest_issues().count() > 0);
        let restored_arc = Arc::clone(&live.index.as_ref().unwrap().index);
        assert!(!Arc::ptr_eq(&kept_arc, &restored_arc));
        let warm_lowerings = Arc::clone(&live.lowerings);

        // Re-applying the exclusion rebuilds cleanly while sharing the same LoweringCache.
        assert!(live.refresh_index(repo.root(), &excluding).unwrap());
        assert!(Arc::ptr_eq(&warm_lowerings, &live.lowerings));
        let rebuilt = live.index().unwrap();
        assert!(rebuilt.contains_file("src/lib.rs"));
        assert!(!rebuilt.contains_file("fixtures/sample.rs"));
        assert!(!rebuilt.input_digests().contains_key("fixtures/Cargo.toml"));
        assert_eq!(rebuilt.manifest_issues().count(), 0);
    }

    #[test]
    fn live_and_revision_indexes_follow_language_selection() {
        let mut repo = ael_testkit::TestRepo::new();
        repo.write("lib.rs", "fn run() {}")
            .write("app.py", "def run(): pass");
        let oid = repo.commit("mixed languages");
        let mut cache = GitRevCache::default();
        let all = ael_langs::builtins().config_from_exclude_patterns(&[]);
        let rust = rust_only();
        let mut live = LiveCache::default();
        for (config, python) in [(&all, true), (&rust, false), (&all, true)] {
            cache.ensure_index(repo.root(), &oid, config).unwrap();
            let revision = cache.index(&oid, config).unwrap();
            let current = live.ensure_index(repo.root(), config).unwrap();
            for index in [revision, current] {
                assert!(index.contains_file("lib.rs"));
                assert_eq!(index.contains_file("app.py"), python);
            }
            assert!(!live.refresh_index(repo.root(), config).unwrap());
        }
        assert_eq!(cache.entry_count(), 2);
        let tracked = all.with_track_assets(vec!["assets/**".into()]);
        assert!(live.refresh_index(repo.root(), &tracked).unwrap());
    }

    #[test]
    fn for_spec_hashes_symlinks_and_detects_add_retarget_and_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_root = tmp.path();
        let ael_dir = repo_root.join(".ael");
        fs::create_dir_all(&ael_dir).unwrap();
        fs::write(ael_dir.join("system.k"), "# baseline\n").unwrap();

        let outside_a = repo_root.join("outside_a.k");
        let outside_b = repo_root.join("outside_b.k");
        fs::write(&outside_a, "# a\n").unwrap();
        fs::write(&outside_b, "# b\n").unwrap();

        let fp_clean = Fingerprint::for_spec(repo_root, &ael_dir).unwrap();

        let link_path = ael_dir.join("escape.k");
        symlink(&outside_a, &link_path).unwrap();
        let fp_link_a = Fingerprint::for_spec(repo_root, &ael_dir).unwrap();
        assert_ne!(fp_clean, fp_link_a, "a planted symlink must invalidate");

        fs::remove_file(&link_path).unwrap();
        symlink(&outside_b, &link_path).unwrap();
        let fp_link_b = Fingerprint::for_spec(repo_root, &ael_dir).unwrap();
        assert_ne!(fp_link_a, fp_link_b, "retargeting must invalidate");

        fs::remove_file(&link_path).unwrap();
        let fp_after_remove = Fingerprint::for_spec(repo_root, &ael_dir).unwrap();
        assert_eq!(
            fp_clean, fp_after_remove,
            "removal restores the fingerprint"
        );
    }

    #[test]
    fn git_rev_cache_evicts_least_recently_used_entry_at_capacity() {
        let mut repo = ael_testkit::TestRepo::new();
        repo.write("lib.rs", "fn run() {}");
        let oids: Vec<_> = (0..=MAX_CACHED_GIT_ENTRIES)
            .map(|i| repo.commit(&i.to_string()))
            .collect();
        let config = rust_only();
        let mut cache = GitRevCache::default();
        for oid in &oids[..MAX_CACHED_GIT_ENTRIES] {
            cache.ensure_index(repo.root(), oid, &config).unwrap();
        }
        cache.ensure_index(repo.root(), &oids[0], &config).unwrap();
        let mut cloned = cache.clone();
        cloned
            .ensure_workspace(repo.root(), oids.last().unwrap())
            .unwrap();
        assert_eq!(cloned.entry_count(), MAX_CACHED_GIT_ENTRIES);
        assert!(cloned.index(&oids[0], &config).is_some());
        assert!(cloned.index(&oids[1], &config).is_none());
        assert!(cache.index(&oids[1], &config).is_some());
    }

    #[test]
    fn shared_engine_cache_reuses_workspace_index_and_propagates_edits() {
        let mut repo = ael_testkit::TestRepo::new();
        repo.with_kcl_mod("shared", &[]);
        repo.spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Core", statement = "Core module." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
"#,
        );
        repo.write("src/lib.rs", "pub fn alpha() -> i32 { 1 }\n");
        repo.commit("baseline");

        let shared = SharedEngineCache::new();
        let mut checker =
            crate::Engine::with_shared_cache(crate::EngineConfig::new(repo.root()), shared.clone())
                .unwrap();
        let mut reader =
            crate::Engine::with_shared_cache(crate::EngineConfig::new(repo.root()), shared)
                .unwrap();

        let check = checker.check(&crate::CheckOptions::default()).unwrap();
        assert_eq!(check.diagnostics().len(), 0, "{:?}", check.diagnostics());
        let initial_lowerings = checker.lowering_count();
        assert!(initial_lowerings >= 1);

        let ctx = reader
            .context(
                &["component.core".to_owned()],
                &crate::ContextOptions::default(),
            )
            .unwrap();
        assert!(
            ctx.entities
                .iter()
                .any(|entity| entity.key.to_string() == "component.core")
        );
        assert_eq!(
            reader
                .edit_contracts(&["src/lib.rs".to_owned()])
                .unwrap()
                .items
                .len(),
            1
        );
        assert!(reader.scan().unwrap().file_count >= 1);
        assert_eq!(reader.lowering_count(), initial_lowerings);
        assert!(Arc::ptr_eq(
            &checker.live.index.as_ref().unwrap().index,
            &reader.live.index.as_ref().unwrap().index
        ));

        repo.write(
            "src/lib.rs",
            "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
        );
        let _ = reader.edit_contracts(&["src/lib.rs".to_owned()]).unwrap();
        let after_edit_lowerings = reader.lowering_count();
        assert_eq!(after_edit_lowerings, initial_lowerings + 1);

        let check_after = checker.check(&crate::CheckOptions::default()).unwrap();
        assert_eq!(
            check_after.diagnostics().len(),
            0,
            "{:?}",
            check_after.diagnostics()
        );
        assert_eq!(checker.lowering_count(), after_edit_lowerings);
        assert_eq!(checker.cached_index().unwrap().resolve("beta").count(), 1);
    }
}
