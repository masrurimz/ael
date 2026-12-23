//! Shared Git domain types (`GitRev`, `DiffTarget`) and pure-Rust `gix` repository helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ael_ast::{
    ContentId, DirSource, EXCLUDED_DIRS, IndexConfig, LoweringCache, ProbeStatus, RegularFileProbe,
    RepoFiles, RepoPath, SourceEntry, SourceSet, SymbolIndex, normalize_repo_path,
    paths::in_repo_scope, strip_repo_prefix, workdir_prefix,
};
use ael_model::{Graph, Pinfile, VerifierRef, Workspace};
use anyhow::{Context, Result, anyhow, bail};
use gix::bstr::{BString, ByteSlice};
use gix::object::tree::diff::ChangeDetached;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use similar::{DiffOp, TextDiff};
use tempfile::TempDir;

use crate::error::{EngineError, EngineResult, is_empty_workspace};
use crate::spec_fs::PINS_FILENAME;

#[nutype::nutype(
    sanitize(trim),
    validate(not_empty, predicate = |s: &str| !s.starts_with('-')),
    derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Display, AsRef, Serialize, Deserialize)
)]
struct RevisionName(String);

/// Validated non-empty Git revision identifier (never starts with `-`).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    derive_more::Display,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(transparent)]
pub struct GitRev(#[schemars(with = "String")] RevisionName);

impl GitRev {
    /// Trim and validate a revision, rejecting empty names and option prefixes.
    pub fn parse(raw: impl AsRef<str>) -> EngineResult<Self> {
        RevisionName::try_new(raw.as_ref())
            .map(Self)
            .map_err(|e| EngineError::InvalidInput(format!("invalid Git revision: {e}")))
    }

    #[must_use]
    pub fn head() -> Self {
        Self::parse("HEAD").unwrap()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    pub(crate) fn from_resolved_oid(oid: String) -> Self {
        Self(RevisionName::try_new(oid).unwrap())
    }
}

impl AsRef<str> for GitRev {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for GitRev {
    type Err = EngineError;

    fn from_str(s: &str) -> EngineResult<Self> {
        Self::parse(s)
    }
}

/// Right-hand comparison target for semantic diffs and drift checks.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    strum::AsRefStr,
    strum::Display,
    schemars::JsonSchema,
)]
#[serde(tag = "kind", content = "rev", rename_all = "snake_case")]
pub enum DiffTarget {
    /// The live uncommitted working tree on disk.
    #[default]
    #[strum(serialize = "WORKTREE")]
    Worktree,
    /// A committed Git revision.
    #[strum(transparent)]
    Revision(GitRev),
}

/// 1-based line numbers touched on each side of a text diff.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ChangedLines {
    pub(crate) old: BTreeSet<usize>,
    pub(crate) new: BTreeSet<usize>,
}

/// Compact Git worktree status summary for UI top-bar and tooling surfaces.
pub use ael_model::views::{
    GitCommitSummary, GitHistoryStatus, GitRefSummary, GitRevisions, GitState,
};

/// Thin borrowed wrapper over a repository root for unified pure-Rust `gix` operations.
#[derive(Debug, Clone, Copy)]
pub struct GitRepo<'a> {
    root: &'a Path,
}

fn checked_prefix(repo_root: &Path, repo: &gix::Repository) -> Result<Option<String>> {
    repo.workdir()
        .map(|workdir| {
            workdir_prefix(repo_root, workdir).ok_or_else(|| {
                anyhow!(
                    "cannot derive worktree-relative prefix for {} inside workdir {}",
                    repo_root.display(),
                    workdir.display()
                )
            })
        })
        .transpose()
}

// Filter the subtree before decoding. A sibling outside this checkout can
// have an unrepresentable name without affecting the checkout's inventory.
fn relative_candidate<'a>(path: &'a [u8], prefix: &str) -> Option<&'a [u8]> {
    if prefix.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(prefix.as_bytes())?.strip_prefix(b"/")
    }
}

struct UntrackedFileCollector<'a> {
    prefix: &'a str,
    files: &'a mut Vec<Vec<u8>>,
}

impl gix::dir::walk::Delegate for UntrackedFileCollector<'_> {
    fn emit(
        &mut self,
        entry: gix::dir::EntryRef<'_>,
        _collapsed_directory_status: Option<gix::dir::entry::Status>,
    ) -> gix::dir::walk::Action {
        if entry.status != gix::dir::entry::Status::Untracked {
            return std::ops::ControlFlow::Continue(());
        }
        if entry.disk_kind != Some(gix::dir::entry::Kind::File) {
            return std::ops::ControlFlow::Continue(());
        }
        if let Some(path) = relative_candidate(entry.rela_path.as_ref(), self.prefix) {
            self.files.push(path.to_vec());
        }
        std::ops::ControlFlow::Continue(())
    }

    fn can_recurse(
        &mut self,
        entry: gix::dir::EntryRef<'_>,
        _for_deletion: Option<gix::dir::walk::ForDeletionMode>,
        worktree_root_is_repository: bool,
    ) -> bool {
        let is_dir_on_disk = entry.disk_kind.is_some_and(|ft| {
            if worktree_root_is_repository {
                matches!(
                    ft,
                    gix::dir::entry::Kind::Directory | gix::dir::entry::Kind::Repository
                )
            } else {
                matches!(ft, gix::dir::entry::Kind::Directory)
            }
        });
        if !is_dir_on_disk {
            return false;
        }
        if !matches!(
            entry.status,
            gix::dir::entry::Status::Untracked | gix::dir::entry::Status::Tracked
        ) {
            return false;
        }
        // This is only a pruning decision. Emitted names are checked byte-for-byte.
        let rela = entry.rela_path.to_str_lossy();
        if !self.prefix.is_empty() {
            if rela.is_empty()
                || rela.as_ref() == self.prefix
                || (self.prefix.starts_with(rela.as_ref())
                    && self.prefix.as_bytes().get(rela.len()) == Some(&b'/'))
            {
                return true;
            }
            let Some(sub_rel) = strip_repo_prefix(&rela, self.prefix) else {
                return false;
            };
            return !sub_rel
                .rsplit('/')
                .next()
                .is_some_and(|name| EXCLUDED_DIRS.contains(&name));
        }
        !rela
            .rsplit('/')
            .next()
            .is_some_and(|name| EXCLUDED_DIRS.contains(&name))
    }
}

fn open_fresh_index_or_empty(repo: &gix::Repository) -> Result<gix::index::File> {
    match repo.open_index() {
        Ok(index) => Ok(index),
        Err(_) if !repo.index_path().exists() => Ok(gix::index::File::from_state(
            gix::index::State::new(repo.object_hash()),
            repo.index_path(),
        )),
        Err(err) => Err(err.into()),
    }
}

fn is_indexed_input(file: &str, cfg: &IndexConfig) -> bool {
    let builtins = ael_langs::builtins();
    builtins
        .language_for_path(Path::new(file))
        .is_some_and(|meta| cfg.languages().contains(meta.id))
        || builtins.matches_manifest_for(file, cfg.languages())
}

enum CandidateMode<'a> {
    StatOnly,
    Preload(&'a IndexConfig),
    SkipVerified(&'a BTreeMap<String, Vec<u8>>),
}

/// Every in-scope regular file under `repo_root` via pure-Rust `gix` (tracked index entries plus
/// untracked non-ignored files).
fn gix_repo_scope_files(
    repo_root: &Path,
    repo: &gix::Repository,
    dir: &DirSource,
    mode: CandidateMode<'_>,
) -> Result<(SourceSnapshot, FxHashMap<String, Vec<u8>>)> {
    let prefix = checked_prefix(repo_root, repo)?;
    let Some(prefix) = prefix else {
        return Ok((
            SourceSnapshot::from(dir.repo_files()?),
            FxHashMap::default(),
        ));
    };
    let index = open_fresh_index_or_empty(repo)?;

    let mut candidates = Vec::new();
    for entry in index.entries() {
        if entry.mode.is_submodule()
            || entry.mode.is_sparse()
            || entry.mode == gix::index::entry::Mode::SYMLINK
        {
            continue;
        }
        if let Some(path) = relative_candidate(entry.path(&index).as_ref(), &prefix) {
            candidates.push(path.to_vec());
        }
    }

    let tracked_count = candidates.len();
    let options = repo
        .dirwalk_options()?
        .emit_tracked(false)
        .emit_ignored(None)
        .emit_pruned(false)
        .emit_empty_directories(false)
        .emit_untracked(gix::dir::walk::EmissionMode::Matching)
        .empty_patterns_match_prefix(false);
    let should_interrupt = AtomicBool::new(false);
    let mut collector = UntrackedFileCollector {
        prefix: &prefix,
        files: &mut candidates,
    };
    repo.dirwalk(
        &index,
        std::iter::empty::<&str>(),
        &should_interrupt,
        options,
        &mut collector,
    )?;

    let builtins = ael_langs::builtins();
    let inspected = crate::maybe_par_map_indexed(&candidates, |i, bytes| -> Result<_> {
        let Some(file) = builtins.inventory_entry(bytes)? else {
            return Ok(None);
        };
        if !in_repo_scope(&file) {
            return Ok(None);
        }
        let is_untracked = i >= tracked_count;
        match mode {
            CandidateMode::Preload(cfg) if is_indexed_input(file.as_str(), cfg) => {
                match dir.probe_and_read_regular_file(&file)? {
                    RegularFileProbe::Omitted => Ok(None),
                    RegularFileProbe::PresentUnloaded => {
                        Ok(Some((file.to_string(), is_untracked, None)))
                    }
                    RegularFileProbe::Present(data) => {
                        Ok(Some((file.to_string(), is_untracked, Some(data))))
                    }
                }
            }
            CandidateMode::SkipVerified(verified) if verified.contains_key(file.as_str()) => {
                Ok(Some((file.to_string(), is_untracked, None)))
            }
            _ if dir.is_regular_file(&file)? => Ok(Some((file.to_string(), is_untracked, None))),
            _ => Ok(None),
        }
    });

    let mut files = Vec::with_capacity(inspected.len());
    let mut untracked = BTreeSet::new();
    let mut preloaded = FxHashMap::default();
    if matches!(mode, CandidateMode::Preload(_)) {
        preloaded.reserve(inspected.len());
    }
    for candidate in inspected {
        if let Some((file, is_untracked, data)) = candidate? {
            if is_untracked {
                untracked.insert(file.clone());
            }
            if let Some(data) = data {
                preloaded.insert(file.clone(), data);
            }
            files.push(file);
        }
    }
    Ok((
        SourceSnapshot {
            files: RepoFiles::from_paths(files),
            untracked,
            ..Default::default()
        },
        preloaded,
    ))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SourceSnapshot {
    pub files: RepoFiles,
    pub untracked: BTreeSet<String>,
    pub bytes: BTreeMap<String, Vec<u8>>,
    pub missing_verifiers: BTreeSet<String>,
}

impl From<RepoFiles> for SourceSnapshot {
    fn from(files: RepoFiles) -> Self {
        Self {
            files,
            ..Self::default()
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("worktree changed during indexing: {0}")]
pub(crate) struct WorktreeChanged(String);

pub(crate) fn worktree_changed(path: String) -> anyhow::Error {
    WorktreeChanged(path).into()
}

/// Discard raced reads and retry from a new inventory. Persistent I/O
/// failures and invalid input are returned immediately.
pub(crate) fn retry_worktree<T>(mut read: impl FnMut() -> Result<T>) -> Result<T> {
    for _ in 0..2 {
        match read() {
            Err(e) if e.is::<WorktreeChanged>() => continue,
            result => return result,
        }
    }
    read()
}

fn workspace_root(default: PathBuf) -> PathBuf {
    std::env::var_os("AEL_WORKSPACE_ROOT")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.canonicalize().unwrap_or(path))
        .unwrap_or(default)
}

pub(crate) struct WorktreeSource {
    preloaded: FxHashMap<String, Vec<u8>>,
    bytes: Mutex<BTreeMap<String, Vec<u8>>>,
    probes: Mutex<BTreeMap<RepoPath, ProbeStatus>>,
    directories: Mutex<BTreeMap<RepoPath, bool>>,
    dir: DirSource,
    repo: Option<gix::ThreadSafeRepository>,
    inventory: SourceSnapshot,
}

impl WorktreeSource {
    fn capture_verifiers(&mut self, graph: &Graph) -> Result<()> {
        for verifier in graph
            .impl_bindings
            .values()
            .flat_map(|bind| &bind.verifiers)
        {
            let VerifierRef::File(file) = verifier else {
                continue;
            };
            anyhow::ensure!(
                crate::spec_fs::SpecDir::is_safe_relative_path(&file.path),
                "invalid verifier path: {}",
                file.path
            );
            let path = RepoPath::new(&file.path);
            // Absence is an anchor diagnostic. Inaccessible evidence invalidates the generation.
            if self.probe(&path) == ProbeStatus::Absent {
                self.inventory.missing_verifiers.insert(file.path.clone());
            } else {
                self.read(&SourceEntry {
                    path,
                    content: None,
                })
                .with_context(|| format!("capturing verifier {}", file.path))?;
            }
        }
        Ok(())
    }

    /// Optimistic validation spans discovery through the last resolver probe.
    /// Only the original bytes are published, never the validation reads.
    pub fn finish(
        mut self,
        graph: Option<&Graph>,
        config: Option<&IndexConfig>,
    ) -> Result<Arc<SourceSnapshot>> {
        if let Some(graph) = graph {
            self.capture_verifiers(graph)?;
        }
        let mut bytes = self.bytes.into_inner();
        for (path, data) in self.preloaded {
            bytes.entry(path).or_insert(data);
        }
        let root = self.dir.workspace_root().expect("directory root");
        let verify_dir = DirSource::new(&root);
        let current_inventory = match self.repo {
            Some(repo) => {
                let repo = repo.to_thread_local();
                gix_repo_scope_files(
                    &root,
                    &repo,
                    &verify_dir,
                    CandidateMode::SkipVerified(&bytes),
                )?
                .0
            }
            None => SourceSnapshot::from(verify_dir.repo_files()?),
        };
        if current_inventory.files != self.inventory.files
            || current_inventory.untracked != self.inventory.untracked
        {
            // Validate the inputs consumed by lowering and asset discovery. Other
            // files stay at their captured generation unless a resolver probed them.
            let assets = config
                .map(|cfg| crate::features::asset_matcher(&cfg.track_assets))
                .transpose()?;
            let relevant = |file: &str| {
                config.is_none_or(|cfg| {
                    is_indexed_input(file, cfg)
                        || assets.as_ref().is_some_and(|set| set.is_match(file))
                })
            };
            let changed = self
                .inventory
                .files
                .paths()
                .filter(|p| relevant(p))
                .ne(current_inventory.files.paths().filter(|p| relevant(p)))
                || self
                    .inventory
                    .untracked
                    .symmetric_difference(&current_inventory.untracked)
                    .any(|p| relevant(p));
            anyhow::ensure!(!changed, WorktreeChanged("inventory".into()));
        }
        crate::maybe_par_try_for_each(&bytes, bytes.len(), |(path, captured)| {
            anyhow::ensure!(
                verify_dir.verify_unchanged(&RepoPath::new(path), captured),
                WorktreeChanged(path.clone())
            );
            Ok(())
        })?;
        let probes = self.probes.into_inner();
        let probe_len = probes.len();
        crate::maybe_par_try_for_each(probes, probe_len, |(path, status)| {
            let actual = if current_inventory.files.contains(&path) {
                ProbeStatus::Enumerated
            } else {
                match verify_dir.probe(&path) {
                    ProbeStatus::Enumerated => ProbeStatus::ProbeOnly,
                    other => other,
                }
            };
            anyhow::ensure!(actual == status, WorktreeChanged(path.to_string()));
            Ok(())
        })?;
        for (path, exists) in self.directories.into_inner() {
            anyhow::ensure!(
                verify_dir.dir_exists(&path)? == exists,
                WorktreeChanged(path.to_string())
            );
        }
        Ok(Arc::new(SourceSnapshot {
            bytes,
            ..self.inventory
        }))
    }
}

impl SourceSet for WorktreeSource {
    fn entries(&self) -> Result<Vec<SourceEntry>> {
        let files = &self.inventory.files;
        Ok(files
            .paths()
            .map(|file| SourceEntry {
                path: RepoPath::new(file),
                content: None,
            })
            .collect())
    }

    fn read(&self, entry: &SourceEntry) -> Result<Vec<u8>> {
        if let Some(bytes) = self.preloaded.get(entry.path.as_str()) {
            return Ok(bytes.clone());
        }
        if let Some(bytes) = self.bytes.lock().get(entry.path.as_str()) {
            return Ok(bytes.clone());
        }
        let bytes = self
            .dir
            .read(entry)
            .with_context(|| format!("reading {}", entry.path))?;
        let mut captured = self.bytes.lock();
        Ok(captured
            .entry(entry.path.to_string())
            .or_insert(bytes)
            .clone())
    }

    fn probe(&self, path: &RepoPath) -> ProbeStatus {
        if self.inventory.files.contains(path) {
            return ProbeStatus::Enumerated;
        }
        if let Some(&status) = self.probes.lock().get(path) {
            return status;
        }
        let status = match self.dir.probe(path) {
            ProbeStatus::Enumerated => ProbeStatus::ProbeOnly,
            status => status,
        };
        *self.probes.lock().entry(path.clone()).or_insert(status)
    }

    fn dir_exists(&self, path: &RepoPath) -> Result<bool> {
        if let Some(&exists) = self.directories.lock().get(path) {
            return Ok(exists);
        }
        let exists = self.dir.dir_exists(path)?;
        Ok(*self
            .directories
            .lock()
            .entry(path.clone())
            .or_insert(exists))
    }

    fn workspace_root(&self) -> Option<PathBuf> {
        self.dir.workspace_root().map(workspace_root)
    }
}

pub(crate) struct RevisionTreeSource {
    repo: gix::ThreadSafeRepository,
    handles: Mutex<Vec<gix::Repository>>,
    root: PathBuf,
    tree: Option<gix::ObjectId>,
    blobs: BTreeMap<RepoPath, gix::ObjectId>,
    links: BTreeSet<RepoPath>,
}

impl RevisionTreeSource {
    fn with_repo<T>(&self, f: impl FnOnce(&gix::Repository) -> Result<T>) -> Result<T> {
        let repo = self.handles.lock().pop().unwrap_or_else(|| {
            let mut local = self.repo.to_thread_local();
            local.object_cache_size_if_unset(4 * 1024 * 1024);
            local
        });
        let result = f(&repo);
        // Keep the repository handle (and its pack delta cache) for subsequent reads on this pool.
        self.handles.lock().push(repo);
        result
    }
}

impl SourceSet for RevisionTreeSource {
    fn entries(&self) -> Result<Vec<SourceEntry>> {
        Ok(self
            .blobs
            .iter()
            .filter(|(path, _)| in_repo_scope(path))
            .map(|(path, oid)| SourceEntry {
                path: path.clone(),
                content: Some(ContentId::from_oid_bytes(oid.as_bytes())),
            })
            .collect())
    }

    fn read(&self, entry: &SourceEntry) -> Result<Vec<u8>> {
        let oid = self.blobs.get(&entry.path).context("missing tree entry")?;
        self.with_repo(|repo| {
            let blob = repo
                .find_blob(*oid)
                .with_context(|| format!("reading {} blob at {oid}", entry.path))?;
            let actual = gix::objs::compute_hash(oid.kind(), gix::object::Kind::Blob, &blob.data)?;
            anyhow::ensure!(
                actual == *oid,
                "content mismatch for {} at {oid}",
                entry.path
            );
            Ok(blob.detach().data)
        })
    }

    fn probe(&self, path: &RepoPath) -> ProbeStatus {
        if !self.links.is_empty()
            && Path::new(path.as_str())
                .ancestors()
                .filter_map(Path::to_str)
                .any(|ancestor| self.links.contains(ancestor))
        {
            ProbeStatus::Unavailable
        } else if !self.blobs.contains_key(path) {
            ProbeStatus::Absent
        } else if in_repo_scope(path) {
            ProbeStatus::Enumerated
        } else {
            ProbeStatus::ProbeOnly
        }
    }

    fn dir_exists(&self, path: &RepoPath) -> Result<bool> {
        anyhow::ensure!(
            self.probe(path) != ProbeStatus::Unavailable,
            "symlink in source directory {path}"
        );
        let Some(tree) = self.tree else {
            return Ok(false);
        };
        self.with_repo(|repo| {
            Ok(repo
                .find_tree(tree)?
                .lookup_entry_by_path(path.as_str())?
                .is_some_and(|entry| entry.mode().is_tree()))
        })
    }

    fn workspace_root(&self) -> Option<PathBuf> {
        Some(self.root.clone())
    }
}

impl GitRepo<'_> {
    pub(crate) fn worktree_source(&self) -> Result<WorktreeSource> {
        self.worktree_source_for_config(None)
    }

    pub(crate) fn worktree_source_for_config(
        &self,
        preload_config: Option<&IndexConfig>,
    ) -> Result<WorktreeSource> {
        let dir = DirSource::new(self.root);
        let (inventory, preloaded, repo) = match self.discover_optional()? {
            None => (
                dir.repo_files().map(SourceSnapshot::from)?,
                FxHashMap::default(),
                None,
            ),
            Some(repo) => {
                let mode = preload_config.map_or(CandidateMode::StatOnly, CandidateMode::Preload);
                let (inventory, preloaded) = gix_repo_scope_files(self.root, &repo, &dir, mode)?;
                (inventory, preloaded, Some(repo.into_sync()))
            }
        };
        Ok(WorktreeSource {
            dir,
            repo,
            inventory,
            preloaded,
            bytes: Default::default(),
            probes: Default::default(),
            directories: Default::default(),
        })
    }

    pub(crate) fn revision_source(&self, revision: &GitRev) -> Result<RevisionTreeSource> {
        let rev = revision.as_str();
        let repo = self.open_repo()?;
        let prefix = checked_prefix(self.root, &repo)?;
        let (tree, blobs, links) = {
            let root = repo.rev_parse_single(rev)?.object()?.peel_to_tree()?;
            let tree = match prefix.as_deref() {
                Some(sub) if !sub.is_empty() => lookup_subtree(&root, sub)?,
                _ => Some(root),
            };
            let mut blobs = BTreeMap::new();
            let mut links = BTreeSet::new();
            if let Some(tree) = &tree {
                for entry in tree.traverse().breadthfirst.files()? {
                    let raw = entry.filepath.as_slice();
                    // Excluded paths can answer explicit resolver probes, but
                    // unrepresentable names outside discovery are irrelevant.
                    let path = if in_repo_scope(&String::from_utf8_lossy(raw)) {
                        ael_langs::builtins().inventory_entry(raw)?
                    } else {
                        std::str::from_utf8(raw)
                            .ok()
                            .and_then(|path| RepoPath::parse(path).ok())
                    };
                    let Some(path) = path else { continue };
                    if entry.mode.is_link() {
                        links.insert(path);
                    } else if entry.mode.is_blob() {
                        anyhow::ensure!(
                            blobs.insert(path.clone(), entry.oid).is_none(),
                            "duplicate Git source path {path:?}"
                        );
                    }
                }
            }
            (tree.map(|tree| tree.id), blobs, links)
        };
        Ok(RevisionTreeSource {
            repo: repo.into_sync(),
            handles: Mutex::new(Vec::new()),
            root: workspace_root(std::path::absolute(self.root)?),
            tree,
            blobs,
            links,
        })
    }

    pub fn repo_files(&self) -> Result<RepoFiles> {
        Ok(self.worktree_source()?.inventory.files)
    }

    /// Build a Git-aware live index, falling back to directory discovery outside Git.
    pub fn index_worktree(&self, config: &IndexConfig) -> Result<SymbolIndex> {
        retry_worktree(|| {
            let source = self.worktree_source_for_config(Some(config))?;
            let index =
                SymbolIndex::build_from_source(&source, config, ael_langs::builtins(), None)?;
            source.finish(None, Some(config))?;
            Ok(index)
        })
    }

    pub(crate) fn snapshot_for(
        &self,
        index: &SymbolIndex,
        graph: &Graph,
    ) -> Result<Arc<SourceSnapshot>> {
        let source = self.worktree_source()?;
        for (file, digest) in index.input_digests() {
            let bytes = source.read(&SourceEntry {
                path: RepoPath::new(file),
                content: None,
            })?;
            anyhow::ensure!(
                &blake3::hash(&bytes) == digest,
                "file changed since indexing: {file}"
            );
        }
        source.finish(Some(graph), None)
    }

    pub(crate) fn index_snapshot(
        &self,
        config: &IndexConfig,
        cache: &LoweringCache,
        graph: Option<&Graph>,
    ) -> Result<(SymbolIndex, Arc<SourceSnapshot>)> {
        let source = self.worktree_source_for_config(Some(config))?;
        let index =
            SymbolIndex::build_from_source(&source, config, ael_langs::builtins(), Some(cache))?;
        Ok((index, source.finish(graph, Some(config))?))
    }

    /// Resolve the revision once and read all evidence from its pinned tree.
    pub fn index_revision(&self, config: &IndexConfig, revision: &str) -> Result<SymbolIndex> {
        SymbolIndex::build_from_source(
            &self.revision_source(&GitRev::parse(revision)?)?,
            config,
            ael_langs::builtins(),
            None,
        )
    }

    pub fn index_revision_with_cache(
        &self,
        config: &IndexConfig,
        revision: &str,
        cache: &LoweringCache,
    ) -> Result<SymbolIndex> {
        SymbolIndex::build_from_source(
            &self.revision_source(&GitRev::parse(revision)?)?,
            config,
            ael_langs::builtins(),
            Some(cache),
        )
    }
}
impl<'a> GitRepo<'a> {
    /// Wrap a repository root directory.
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    /// Borrow the repository root directory.
    #[must_use]
    pub const fn root(&self) -> &'a Path {
        self.root
    }

    /// Discover and open the enclosing Git repository via `gix`.
    pub(crate) fn open_repo(&self) -> Result<gix::Repository> {
        gix::discover(self.root)
            .with_context(|| format!("opening Git repository at `{}`", self.root.display()))
    }

    /// Whether a local repository has a baseline for implicit HEAD comparisons.
    pub(crate) fn has_drift_head(&self) -> Result<bool> {
        let Some(repo) = self.discover_optional()? else {
            return Ok(false);
        };
        Ok(!repo.head().context("reading Git HEAD")?.is_unborn())
    }

    pub(crate) fn discover_optional(&self) -> Result<Option<gix::Repository>> {
        match gix::discover(self.root) {
            Ok(repo) => Ok(Some(repo)),
            Err(err)
                if matches!(
                    err.downcast_any_ref::<gix::discover::upwards::Error>(),
                    Some(
                        gix::discover::upwards::Error::NoGitRepository { .. }
                            | gix::discover::upwards::Error::NoGitRepositoryWithinCeiling { .. }
                            | gix::discover::upwards::Error::NoGitRepositoryWithinFs { .. }
                    )
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(err)
                .with_context(|| format!("opening Git repository at `{}`", self.root.display())),
        }
    }

    /// Relative forward-slash prefix of `self.root` inside `repo.workdir()`, or `None` at repo root.
    pub(crate) fn repo_prefix(&self, repo: &gix::Repository) -> Option<String> {
        workdir_prefix(self.root, repo.workdir()?).filter(|prefix| !prefix.is_empty())
    }

    /// Return compact Git branch, HEAD OID, and dirty status for this workspace root.
    ///
    /// Returns all-`None` / `dirty: false` when `self.root` is not inside a Git working tree.
    #[must_use]
    pub fn status_summary(&self) -> GitState {
        let Ok(repo) = self.open_repo() else {
            return GitState::default();
        };
        if repo.workdir().is_none() {
            return GitState::default();
        }
        let branch = repo
            .head_name()
            .ok()
            .flatten()
            .map(|name| name.shorten().to_string());
        let head = repo
            .head_id()
            .ok()
            .map(|id| id.detach().to_hex().to_string());
        let prefix = self.repo_prefix(&repo);
        let patterns: Vec<BString> = prefix
            .as_deref()
            .map(|p| vec![BString::from(format!(":(top,literal){p}"))])
            .unwrap_or_default();
        let dirty = repo
            .status(gix::progress::Discard)
            .ok()
            .and_then(|platform| {
                platform
                    .tree_index_track_renames(gix::status::tree_index::TrackRenames::Disabled)
                    .index_worktree_rewrites(None)
                    .index_worktree_submodules(None)
                    .untracked_files(gix::status::UntrackedFiles::Collapsed)
                    .into_iter(patterns)
                    .ok()
            })
            .is_some_and(|mut iter| iter.any(|item| item.is_ok()));
        GitState {
            branch,
            head,
            dirty,
        }
    }

    /// List local branches and tags (at most `ref_limit` each) and the newest `commit_limit`
    /// commits reachable from HEAD, for revision pickers.
    ///
    /// Returns empty lists when `self.root` is not inside a Git repository or has no commits.
    #[must_use]
    pub fn revisions(&self, ref_limit: usize, commit_limit: usize) -> GitRevisions {
        let Ok(repo) = self.open_repo() else {
            return GitRevisions::default();
        };
        let summaries = |iter: gix::reference::iter::Iter<'_, '_>| -> Vec<GitRefSummary> {
            iter.filter_map(Result::ok)
                .take(ref_limit)
                .map(|mut reference| GitRefSummary {
                    name: reference.name().shorten().to_string(),
                    oid: reference
                        .peel_to_id()
                        .ok()
                        .map(|id| id.detach().to_hex().to_string()),
                })
                .collect()
        };
        let (branches, tags) = match repo.references() {
            Ok(platform) => (
                platform.local_branches().map(summaries).unwrap_or_default(),
                platform.tags().map(summaries).unwrap_or_default(),
            ),
            Err(_) => (Vec::new(), Vec::new()),
        };
        let commits = repo
            .head_commit()
            .ok()
            .and_then(|head| {
                repo.rev_walk([head.id])
                    .sorting(gix::revision::walk::Sorting::ByCommitTime(
                        gix::traverse::commit::simple::CommitTimeOrder::NewestFirst,
                    ))
                    .all()
                    .ok()
            })
            .map(|walk| {
                walk.filter_map(Result::ok)
                    .take(commit_limit)
                    .filter_map(|info| info.object().ok())
                    .map(|commit| {
                        let oid = commit.id.to_hex().to_string();
                        let short = commit
                            .short_id()
                            .map(|p| p.to_string())
                            .unwrap_or_else(|_| oid[..7.min(oid.len())].to_string());
                        let subject = commit
                            .message()
                            .map(|m| m.title.to_str_lossy().trim().to_string())
                            .unwrap_or_default();
                        let date = commit
                            .author()
                            .ok()
                            .and_then(|sig| sig.time().ok())
                            .map(|t| t.format_or_unix(gix::date::time::format::ISO8601_STRICT))
                            .unwrap_or_default();
                        GitCommitSummary {
                            oid,
                            short,
                            subject,
                            date,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        GitRevisions {
            branches,
            tags,
            commits,
        }
    }

    /// Resolve `rev` to its peeled immutable Git object ID (`<rev>^{}`).
    ///
    /// # Errors
    /// Returns an error if the repository cannot be opened or `rev` does not resolve to a valid object.
    pub fn resolve_rev(&self, rev: &GitRev) -> Result<String> {
        let repo = self.open_repo()?;
        Self::resolve_rev_in(&repo, rev)
    }

    pub(crate) fn resolve_rev_in(repo: &gix::Repository, rev: &GitRev) -> Result<String> {
        let id = repo
            .rev_parse_single(rev.as_str())
            .map_err(|err| InvalidGitRevision(format!("invalid Git revision `{rev}`: {err}")))?;
        let object = id
            .object()
            .map_err(|err| InvalidGitRevision(format!("reading Git object for `{rev}`: {err}")))?;
        let peeled = object
            .peel_tags_to_end()
            .map_err(|err| InvalidGitRevision(format!("invalid Git revision `{rev}`: {err}")))?;
        Ok(peeled.id.to_hex().to_string())
    }

    /// Compare workspace paths against one HEAD snapshot. A missing blob matches a
    /// deletion, while a failed Git read must not be reported as a committed deletion.
    pub(crate) fn head_matcher<'r>(
        &self,
        repo: &'r gix::Repository,
    ) -> Result<impl Fn(&str, Option<&[u8]>) -> Result<bool> + 'r> {
        let prefix = self.repo_prefix(repo);
        let head = (!repo.head()?.is_unborn())
            .then(|| repo.head_commit()?.tree())
            .transpose()?;
        Ok(move |path: &str, current: Option<&[u8]>| {
            let Some(head) = &head else { return Ok(false) };
            let full = join_repo_prefix(prefix.as_deref(), path);
            Ok(read_tree_blob_bytes(head, &full)?.as_deref() == current)
        })
    }

    /// Only historical trees can supply legacy pins. Choose the entry before reading it
    /// so a malformed or non-regular pin file never revives older fingerprints.
    pub(crate) fn read_revision_pins(&self, rev: &GitRev) -> Result<Option<Pinfile>> {
        let repo = self.open_repo()?;
        let Some(tree) = self.ael_tree(&repo, rev.as_str())? else {
            return Ok(None);
        };
        for name in [PINS_FILENAME, crate::spec_fs::LEGACY_PINS_FILENAME] {
            let Some(entry) = tree.lookup_entry_by_path(name)? else {
                continue;
            };
            if !entry.mode().is_blob() {
                bail!("expected a regular file at `{rev}:.ael/{name}`");
            }
            let blob = entry.object()?;
            return crate::spec_fs::parse_pinfile(std::str::from_utf8(&blob.data)?)
                .with_context(|| format!("parsing `{rev}:.ael/{name}`"))
                .map(Some);
        }
        Ok(None)
    }

    /// List sorted `root`-relative paths of files changed between `base` and `target`.
    ///
    /// For [`DiffTarget::Revision`], diffs the two commit trees with rename detection disabled.
    /// For [`DiffTarget::Worktree`], compares tracked files in `base` / index against the live
    /// working tree and includes untracked files that Git does not ignore.
    ///
    /// # Errors
    /// Returns an error if the repository cannot be opened, a revision is invalid, or status/diff fails.
    pub fn changed_files(&self, base: &GitRev, target: &DiffTarget) -> Result<Vec<String>> {
        self.changed_files_in(base, target, None)
    }

    pub(crate) fn changed_files_in(
        &self,
        base: &GitRev,
        target: &DiffTarget,
        generation: Option<(&SymbolIndex, &crate::bound::BoundWorkspace<'_>)>,
    ) -> Result<Vec<String>> {
        let repo = self.open_repo()?;
        let prefix = self.repo_prefix(&repo);
        let base_root_tree = resolve_commit_tree(&repo, base.as_str())?;

        match target {
            DiffTarget::Revision(rev) => {
                let target_root_tree = resolve_commit_tree(&repo, rev.as_str())?;
                let empty = repo.empty_tree();
                let base_sub = match prefix.as_deref() {
                    Some(p) => lookup_subtree(&base_root_tree, p)?,
                    None => Some(base_root_tree),
                };
                let target_sub = match prefix.as_deref() {
                    Some(p) => lookup_subtree(&target_root_tree, p)?,
                    None => Some(target_root_tree),
                };
                let changes = repo
                    .diff_tree_to_tree(
                        Some(base_sub.as_ref().unwrap_or(&empty)),
                        Some(target_sub.as_ref().unwrap_or(&empty)),
                        Some(gix::diff::Options::default().with_rewrites(None)),
                    )
                    .context("diffing Git commit trees")?;

                let mut out = BTreeSet::new();
                for change in changes {
                    if change_is_pure_tree(&change) {
                        continue;
                    }
                    if let Ok(path) = std::str::from_utf8(change_location(&change)) {
                        out.insert(normalize_repo_path(path).into_owned());
                    }
                }
                Ok(out.into_iter().collect())
            }
            DiffTarget::Worktree => {
                if repo.workdir().is_none() {
                    bail!(
                        "repository at `{}` has no working tree",
                        self.root.display()
                    );
                }

                let patterns: Vec<BString> = prefix
                    .as_deref()
                    .map(|p| vec![BString::from(format!(":(top,literal){p}"))])
                    .unwrap_or_default();

                let iter = repo
                    .status(gix::progress::Discard)
                    .context("initializing Git status")?
                    .head_tree(base_root_tree.id)
                    .tree_index_track_renames(gix::status::tree_index::TrackRenames::Disabled)
                    .index_worktree_rewrites(None)
                    .index_worktree_submodules(None)
                    .untracked_files(gix::status::UntrackedFiles::Files)
                    .into_iter(patterns)
                    .context("computing Git worktree status")?;

                let prefix = prefix.as_deref().unwrap_or_default();
                let mut changed = BTreeSet::new();
                let mut tracked = BTreeSet::new();

                for item in iter {
                    let item = item.context("reading Git status entry")?;
                    let Ok(raw) = std::str::from_utf8(item.location().as_ref()) else {
                        continue;
                    };
                    let path = normalize_repo_path(raw);
                    match &item {
                        gix::status::Item::IndexWorktree(
                            gix::status::index_worktree::Item::DirectoryContents { entry, .. },
                        ) => {
                            if entry.status == gix::dir::entry::Status::Untracked
                                && matches!(
                                    entry.disk_kind,
                                    Some(
                                        gix::dir::entry::Kind::File
                                            | gix::dir::entry::Kind::Symlink
                                    )
                                )
                                && let Some(rel) = strip_repo_prefix(&path, prefix)
                            {
                                changed.insert(rel.to_owned());
                            }
                        }
                        _ => {
                            tracked.insert(path.into_owned());
                        }
                    }
                }

                // Status may postdate indexing. Replace its source candidates with the
                // complete generation, including edits reverted before status ran.
                if let Some((before, after)) = generation {
                    let captured = &after.snapshot.bytes;
                    let managed = |file: &str| {
                        captured.contains_key(file)
                            || (before.input_digests().contains_key(file)
                                && !after.repo_files().contains(file))
                    };
                    changed.retain(|file| !in_repo_scope(file));
                    changed.extend(
                        after
                            .snapshot
                            .untracked
                            .iter()
                            .filter(|file| !managed(file))
                            .cloned(),
                    );
                    tracked.retain(|path| {
                        strip_repo_prefix(path, prefix).is_none_or(|file| !managed(file))
                    });
                    for (file, bytes) in captured {
                        if before.input_digests().get(file).is_some_and(|digest| {
                            Some(digest) == after.index().input_digests().get(file)
                        }) {
                            continue;
                        }
                        let path = join_repo_prefix(Some(prefix).filter(|p| !p.is_empty()), file);
                        let old = read_tree_blob_bytes(&base_root_tree, &path)?;
                        if !normalized_text_bytes_equal(old.as_deref(), Some(bytes)) {
                            changed.insert(file.clone());
                        }
                    }
                    changed.extend(
                        before
                            .input_digests()
                            .keys()
                            .filter(|path| !after.repo_files().contains(path))
                            .cloned(),
                    );
                }
                let dir = DirSource::new(self.root);
                for repo_path in &tracked {
                    let Some(rel) = strip_repo_prefix(repo_path, prefix) else {
                        continue;
                    };
                    // Verify whether the live worktree actually differs from `base` (ignoring
                    // CRLF-only text differences and staged-then-reverted no-op edits).
                    let base_bytes = read_tree_blob_bytes(&base_root_tree, repo_path)?;
                    let disk_bytes = dir.read_regular_file(rel)?;
                    if normalized_text_bytes_equal(base_bytes.as_deref(), disk_bytes.as_deref()) {
                        changed.remove(rel);
                        continue;
                    }
                    changed.insert(rel.to_owned());
                }

                Ok(changed.into_iter().collect())
            }
        }
    }

    /// Batch-compute `(before_lines, after_lines)` for a set of `root`-relative paths, opening the
    /// repository and resolving commit trees once.
    pub(crate) fn changed_lines_in(
        &self,
        base: &GitRev,
        target: &DiffTarget,
        files: &[String],
        snapshot: &SourceSnapshot,
    ) -> Result<BTreeMap<String, ChangedLines>> {
        let mut out = BTreeMap::new();
        if files.is_empty() {
            return Ok(out);
        }

        let repo = self.open_repo()?;
        let prefix = self.repo_prefix(&repo);
        let base_tree = resolve_commit_tree(&repo, base.as_str())?;
        let target_tree = match target {
            DiffTarget::Revision(rev) => Some(resolve_commit_tree(&repo, rev.as_str())?),
            DiffTarget::Worktree => None,
        };

        for rel_path in files {
            let norm = normalize_repo_path(rel_path);
            let repo_path = join_repo_prefix(prefix.as_deref(), norm.as_ref());
            let old_bytes = read_tree_blob_bytes(&base_tree, &repo_path)?;
            let pair = if let Some(tree) = &target_tree {
                let new_bytes = read_tree_blob_bytes(tree, &repo_path)?;
                diff_optional_bytes(old_bytes.as_deref(), new_bytes.as_deref())
            } else {
                let old_norm = old_bytes.map(normalize_text_crlf);
                let new_norm = snapshot
                    .bytes
                    .get(norm.as_ref())
                    .cloned()
                    .map(normalize_text_crlf);
                diff_optional_bytes(old_norm.as_deref(), new_norm.as_deref())
            };
            out.insert(rel_path.clone(), pair);
        }

        Ok(out)
    }

    /// Compute changed 1-based working-tree line numbers vs `HEAD` for a batch of repo-relative
    /// files in-process using `gix` + `similar`.
    #[must_use]
    pub fn working_tree_dirty_lines(&self, files: &[&str]) -> BTreeMap<String, BTreeSet<usize>> {
        if files.is_empty() {
            return BTreeMap::new();
        }
        let Ok(repo) = self.open_repo() else {
            return BTreeMap::new();
        };
        if repo.workdir().is_none() {
            return BTreeMap::new();
        }
        let Ok(head_commit) = repo.head_commit() else {
            return BTreeMap::new();
        };
        let Ok(head_tree) = head_commit.tree() else {
            return BTreeMap::new();
        };
        let index = repo.index_or_empty().ok();
        let prefix = self.repo_prefix(&repo);

        let mut out = BTreeMap::new();
        let dir = DirSource::new(self.root);
        for &file in files {
            let norm = normalize_repo_path(file);
            let repo_path = join_repo_prefix(prefix.as_deref(), norm.as_ref());

            // Deleted working-tree files have no live `After` lines (matching `+++ /dev/null`).
            let Ok(Some(new_bytes)) = dir.read_regular_file(&norm) else {
                continue;
            };
            let Ok(old_bytes) = read_tree_blob_bytes(&head_tree, &repo_path) else {
                continue;
            };
            if old_bytes.is_none() {
                // Untracked files (absent from both HEAD and index) are not reported by `git diff HEAD`.
                let in_index = index
                    .as_ref()
                    .is_some_and(|idx| idx.entry_by_path(repo_path.as_bytes().into()).is_some());
                if !in_index {
                    continue;
                }
            }

            let old_norm = old_bytes.map(normalize_text_crlf);
            let new_norm = normalize_text_crlf(new_bytes);
            let after_lines = diff_optional_bytes(old_norm.as_deref(), Some(&new_norm)).new;
            if !after_lines.is_empty() {
                out.insert(file.to_owned(), after_lines);
            }
        }
        out
    }

    pub(crate) fn ael_tree<'r>(
        &self,
        repo: &'r gix::Repository,
        rev: &str,
    ) -> Result<Option<gix::Tree<'r>>> {
        let prefix = self.repo_prefix(repo);
        let tree = resolve_commit_tree(repo, rev)?;
        lookup_subtree(&tree, &join_repo_prefix(prefix.as_deref(), ".ael"))
    }

    /// Export `.ael/` at `rev` directly from the Git object database into `temp` and compile it.
    pub(crate) fn compile_revision_str(&self, rev: &str) -> Result<Workspace> {
        let repo = self.open_repo()?;
        let Some(ael_tree) = self.ael_tree(&repo, rev)? else {
            return Ok(Workspace::default());
        };

        let temp = TempDir::new().context("creating temp dir for `.ael/` revision export")?;
        let ael_dir = temp.path().join(".ael");
        export_tree_to_dir(&repo, &ael_tree, &ael_dir)
            .with_context(|| format!("exporting `.ael/` at revision `{rev}`"))?;

        // An `.ael/` with no authored `.k` file has no model, the same as no `.ael/` at all.
        match ael_kcl::load_workspace_from_ael_dir(&ael_dir) {
            Err(err) if is_empty_workspace(&err) => Ok(Workspace::default()),
            loaded => loaded,
        }
    }
}

/// Typed error for caller-supplied Git revisions that do not resolve in the repository
/// (including shallow-clone parent lookups such as `HEAD~1`).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct InvalidGitRevision(String);

pub(crate) fn resolve_commit_tree<'r>(
    repo: &'r gix::Repository,
    rev: &str,
) -> Result<gix::Tree<'r>> {
    let id = repo
        .rev_parse_single(rev)
        .with_context(|| format!("invalid Git revision `{rev}`"))?;
    let commit = id
        .object()
        .with_context(|| format!("reading Git object for `{rev}`"))?
        .peel_to_commit()
        .with_context(|| format!("Git revision `{rev}` is not a commit"))?;
    commit
        .tree()
        .with_context(|| format!("loading root tree for `{rev}`"))
}

pub(crate) fn lookup_subtree<'r>(
    tree: &gix::Tree<'r>,
    rel_path: &str,
) -> Result<Option<gix::Tree<'r>>> {
    let Some(entry) = tree.lookup_entry_by_path(rel_path)? else {
        return Ok(None);
    };
    if !entry.mode().is_tree() {
        return Ok(None);
    }
    Ok(Some(entry.object()?.try_into_tree()?))
}

pub(crate) fn read_tree_blob_bytes(
    tree: &gix::Tree<'_>,
    rel_path: &str,
) -> Result<Option<Vec<u8>>> {
    let Some(entry) = tree.lookup_entry_by_path(rel_path)? else {
        return Ok(None);
    };
    if !entry.mode().is_blob() {
        return Ok(None);
    }
    let obj = entry.object()?;
    Ok(Some(obj.data.clone()))
}

pub(crate) fn join_repo_prefix(prefix: Option<&str>, rel_path: &str) -> String {
    let rel = rel_path.trim_start_matches('/');
    match prefix {
        None => rel.to_owned(),
        Some(p) if rel.is_empty() => p.to_owned(),
        Some(p) => format!("{p}/{rel}"),
    }
}

pub(crate) fn diff_text_lines(old: &[u8], new: &[u8]) -> ChangedLines {
    if old == new {
        return ChangedLines::default();
    }
    let diff = TextDiff::from_lines(old, new);
    let mut old_lines = BTreeSet::new();
    let mut new_lines = BTreeSet::new();

    for op in diff.ops() {
        match *op {
            DiffOp::Equal { .. } => {}
            DiffOp::Delete {
                old_index,
                old_len,
                new_index,
            } => {
                for n in (old_index + 1)..=(old_index + old_len) {
                    old_lines.insert(n);
                }
                if new_index > 0 {
                    new_lines.insert(new_index);
                }
            }
            DiffOp::Insert {
                old_index,
                new_index,
                new_len,
            } => {
                if old_index > 0 {
                    old_lines.insert(old_index);
                }
                for n in (new_index + 1)..=(new_index + new_len) {
                    new_lines.insert(n);
                }
            }
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => {
                for n in (old_index + 1)..=(old_index + old_len) {
                    old_lines.insert(n);
                }
                for n in (new_index + 1)..=(new_index + new_len) {
                    new_lines.insert(n);
                }
            }
        }
    }

    ChangedLines {
        old: old_lines,
        new: new_lines,
    }
}

fn normalize_text_crlf(bytes: Vec<u8>) -> Vec<u8> {
    if bytes.contains(&0) || !bytes.windows(2).any(|w| w == b"\r\n") {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn normalized_text_bytes_equal(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            if a == b {
                return true;
            }
            if a.contains(&0) || b.contains(&0) {
                return false;
            }
            normalize_text_crlf(a.to_vec()) == normalize_text_crlf(b.to_vec())
        }
        _ => false,
    }
}

fn diff_optional_bytes(old_bytes: Option<&[u8]>, new_bytes: Option<&[u8]>) -> ChangedLines {
    diff_text_lines(old_bytes.unwrap_or_default(), new_bytes.unwrap_or_default())
}

fn export_tree_to_dir(repo: &gix::Repository, tree: &gix::Tree<'_>, dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)?;
    let entries = tree
        .traverse()
        .breadthfirst
        .files()
        .context("traversing Git tree")?;

    for entry in entries {
        let rel_str = std::str::from_utf8(entry.filepath.as_ref())?;
        let rel_path = Path::new(rel_str);
        anyhow::ensure!(
            is_safe_relative_path(rel_path),
            "invalid tree path {rel_str:?}"
        );
        let out_path = dest_dir.join(rel_path);
        if entry.mode.is_tree() {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        anyhow::ensure!(
            entry.mode.is_blob(),
            "expected regular file in spec tree: {}",
            entry.filepath
        );
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let obj = repo.find_object(entry.oid)?;
        fs::write(&out_path, &obj.data)?;
    }

    Ok(())
}

pub(crate) fn is_safe_relative_path(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        !s.contains(['\\', '\0']) && s.split('/').all(|c| !matches!(c, "" | "." | ".."))
    }) && path.components().all(|c| matches!(c, Component::Normal(_)))
}

fn change_is_pure_tree(change: &ChangeDetached) -> bool {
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

fn change_location(change: &ChangeDetached) -> &[u8] {
    match change {
        ChangeDetached::Addition { location, .. }
        | ChangeDetached::Deletion { location, .. }
        | ChangeDetached::Modification { location, .. }
        | ChangeDetached::Rewrite { location, .. } => location.as_ref(),
    }
}

/// Default number of recent first-parent commits inspected for churn and co-change.
pub const DEFAULT_GIT_WINDOW: usize = 300;
/// Commits touching more files than this are skipped as bulk/reformat commits.
pub const MAX_COCHANGE_COMMIT_FILES: usize = 50;
/// Minimum shared commits required to emit a co-change pair.
pub const MIN_COCHANGE_SHARED_COMMITS: usize = 3;

/// Pair of currently indexed files that frequently change in the same first-parent commits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CoChangePair {
    pub file_a: String,
    pub file_b: String,
    pub shared_commits: usize,
    pub jaccard: f64,
}

/// Per-file commit frequency and file-pair co-change metrics derived from recent first-parent history.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GitBehaviorReport {
    pub status: GitHistoryStatus,
    pub file_commits: BTreeMap<String, usize>,
    pub cochanges: Vec<CoChangePair>,
}

impl GitBehaviorReport {
    /// Report representing `--git-window 0` (Git behavioral signals explicitly disabled).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            status: GitHistoryStatus {
                git_available: false,
                disabled: true,
                shallow: false,
                commits_scanned: 0,
            },
            file_commits: BTreeMap::new(),
            cochanges: Vec::new(),
        }
    }
}

impl GitRepo<'_> {
    /// Discover the canonical Git worktree root containing `path`, ignoring fake or empty nested
    /// `.ael/` directories. Returns `None` if `path` is outside a valid Git worktree.
    #[must_use]
    pub fn discover_worktree_root(path: &Path) -> Option<std::path::PathBuf> {
        let repo = gix::discover(path).ok()?;
        let workdir = repo.workdir()?;
        workdir.canonicalize().ok()
    }

    /// Resolve `HEAD` to its hex commit OID when inside a Git repository with at least one commit.
    #[must_use]
    pub fn head_oid(&self) -> Option<String> {
        let repo = self.open_repo().ok()?;
        let id = repo.head_id().ok()?;
        Some(id.detach().to_hex().to_string())
    }

    /// Walk up to `window` first-parent commits from `HEAD` to compute per-file commit counts and
    /// file-pair co-change (`shared_commits >= 3`, Jaccard similarity) restricted to `indexed_files`.
    ///
    /// Degrades gracefully on non-Git directories, unborn `HEAD`, `window == 0`, or shallow clones.
    #[must_use]
    pub fn analyze_behavior(
        &self,
        indexed_files: &BTreeSet<String>,
        window: usize,
    ) -> GitBehaviorReport {
        if window == 0 {
            return GitBehaviorReport::disabled();
        }
        let Ok(repo) = self.open_repo() else {
            return GitBehaviorReport::default();
        };
        let Ok(head_id) = repo.head_id() else {
            return GitBehaviorReport::default();
        };
        let shallow = repo.is_shallow().unwrap_or(false);
        let prefix = self.repo_prefix(&repo);
        let empty = repo.empty_tree();

        let mut commits_scanned = 0usize;
        let mut file_commits: BTreeMap<String, usize> = BTreeMap::new();
        let mut pair_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut cursor = Some(head_id.detach());

        while let Some(oid) = cursor {
            if commits_scanned >= window {
                break;
            }
            let Ok(commit) = repo.find_commit(oid) else {
                break;
            };
            let next_parent = commit.parent_ids().next().map(gix::Id::detach);
            let Ok(commit_root_tree) = commit.tree() else {
                cursor = next_parent;
                continue;
            };
            // Distinguish a true root commit (`next_parent == None`) from a shallow boundary commit
            // whose parent OID is absent from the local object store. Never diff a shallow boundary
            // against an empty tree, which would inflate every file's commit count and pollute pairs.
            let parent_root_tree = match next_parent {
                Some(pid) => {
                    let Ok(parent) = repo.find_commit(pid) else {
                        commits_scanned += 1;
                        break;
                    };
                    let Ok(tree) = parent.tree() else {
                        commits_scanned += 1;
                        break;
                    };
                    Some(tree)
                }
                None => None,
            };

            let commit_sub = match prefix.as_deref() {
                Some(p) => lookup_subtree(&commit_root_tree, p).ok().flatten(),
                None => Some(commit_root_tree),
            };
            let parent_sub = match (&parent_root_tree, prefix.as_deref()) {
                (Some(tree), Some(p)) => lookup_subtree(tree, p).ok().flatten(),
                (Some(tree), None) => Some(tree.clone()),
                (None, _) => None,
            };

            commits_scanned += 1;
            if let Ok(changes) = repo.diff_tree_to_tree(
                Some(parent_sub.as_ref().unwrap_or(&empty)),
                Some(commit_sub.as_ref().unwrap_or(&empty)),
                Some(gix::diff::Options::default().with_rewrites(None)),
            ) {
                let mut total_touched = 0usize;
                let mut matched_files: Vec<String> = Vec::new();
                for change in changes {
                    if change_is_pure_tree(&change) {
                        continue;
                    }
                    total_touched += 1;
                    if total_touched > MAX_COCHANGE_COMMIT_FILES {
                        break;
                    }
                    if let Ok(path) = std::str::from_utf8(change_location(&change)) {
                        let norm = normalize_repo_path(path);
                        if indexed_files.contains(norm.as_ref()) {
                            matched_files.push(norm.into_owned());
                        }
                    }
                }
                if total_touched <= MAX_COCHANGE_COMMIT_FILES && !matched_files.is_empty() {
                    matched_files.sort();
                    matched_files.dedup();
                    for file in &matched_files {
                        *file_commits.entry(file.clone()).or_insert(0) += 1;
                    }
                    for i in 0..matched_files.len() {
                        for j in (i + 1)..matched_files.len() {
                            *pair_counts
                                .entry((matched_files[i].clone(), matched_files[j].clone()))
                                .or_insert(0) += 1;
                        }
                    }
                }
            }

            cursor = next_parent;
        }

        let status = GitHistoryStatus {
            git_available: true,
            disabled: false,
            shallow,
            commits_scanned,
        };
        if !status.has_usable_history() {
            return GitBehaviorReport {
                status,
                file_commits: BTreeMap::new(),
                cochanges: Vec::new(),
            };
        }

        let mut cochanges: Vec<CoChangePair> = pair_counts
            .into_iter()
            .filter(|&(_, shared)| shared >= MIN_COCHANGE_SHARED_COMMITS)
            .map(|((file_a, file_b), shared_commits)| {
                let ca = file_commits.get(&file_a).copied().unwrap_or(shared_commits);
                let cb = file_commits.get(&file_b).copied().unwrap_or(shared_commits);
                let denom = (ca + cb).saturating_sub(shared_commits).max(1);
                let jaccard = (shared_commits as f64 / denom as f64 * 1000.0).round() / 1000.0;
                CoChangePair {
                    file_a,
                    file_b,
                    shared_commits,
                    jaccard,
                }
            })
            .collect();
        cochanges.sort_by(|a, b| {
            b.shared_commits
                .cmp(&a.shared_commits)
                .then_with(|| b.jaccard.total_cmp(&a.jaccard))
                .then_with(|| (&a.file_a, &a.file_b).cmp(&(&b.file_a, &b.file_b)))
        });

        GitBehaviorReport {
            status,
            file_commits,
            cochanges,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_text_lines_matches_u0_hunk_semantics() {
        for (case, old_text, new_text, old_lines, new_lines) in [
            (
                "replacement",
                "a\nb\nc\n",
                "a\nB\nc\n",
                [2].as_slice(),
                [2].as_slice(),
            ),
            (
                "insertion between lines",
                "a\nb\n",
                "a\nx\nb\n",
                [1].as_slice(),
                [2].as_slice(),
            ),
            (
                "insertion at top",
                "a\nb\n",
                "x\na\nb\n",
                [].as_slice(),
                [1].as_slice(),
            ),
            (
                "deletion of line 2",
                "a\nb\nc\n",
                "a\nc\n",
                [2].as_slice(),
                [1].as_slice(),
            ),
            (
                "deletion of line 1",
                "a\nb\n",
                "b\n",
                [1].as_slice(),
                [].as_slice(),
            ),
            (
                "identical",
                "same\n",
                "same\n",
                [].as_slice(),
                [].as_slice(),
            ),
        ] {
            let ChangedLines { old, new } =
                diff_text_lines(old_text.as_bytes(), new_text.as_bytes());
            assert_eq!(
                old,
                old_lines.iter().copied().collect(),
                "{case}: old lines"
            );
            assert_eq!(
                new,
                new_lines.iter().copied().collect(),
                "{case}: new lines"
            );
        }
    }

    #[test]
    fn safe_relative_path_only_accepts_contained_repo_relative_paths() {
        for accepted in ["system.k", "ext/custom.k"] {
            assert!(is_safe_relative_path(Path::new(accepted)), "{accepted}");
        }
        for rejected in [
            "",
            "../escape.k",
            "a/../escape.k",
            "/etc/passwd",
            "./system.k",
        ] {
            assert!(!is_safe_relative_path(Path::new(rejected)), "{rejected}");
        }
    }

    #[test]
    fn prefix_helpers_handle_root_and_subdirectories() {
        for (path, prefix, want) in [
            ("src/lib.rs", "", Some("src/lib.rs")),
            ("apps/api/src/lib.rs", "apps/api", Some("src/lib.rs")),
            ("apps/api2/src/lib.rs", "apps/api", None),
        ] {
            assert_eq!(strip_repo_prefix(path, prefix), want, "{path}");
        }
        assert_eq!(join_repo_prefix(None, ".ael"), ".ael");
        assert_eq!(join_repo_prefix(Some("apps/api"), ".ael"), "apps/api/.ael");
    }

    #[test]
    fn repo_prefix_is_none_at_the_worktree_root_and_relative_below_it() {
        let repo = ael_testkit::TestRepo::new();
        fs::create_dir_all(repo.path("apps/api")).unwrap();
        let gix_repo = gix::discover(repo.root()).unwrap();
        assert_eq!(GitRepo::new(repo.root()).repo_prefix(&gix_repo), None);
        assert_eq!(
            GitRepo::new(&repo.path("apps/api")).repo_prefix(&gix_repo),
            Some("apps/api".to_owned())
        );
    }

    #[test]
    fn git_rev_parse_rejects_empty_and_flag_prefixes() {
        for rejected in ["", "   ", "--exec=evil"] {
            assert!(
                matches!(GitRev::parse(rejected), Err(EngineError::InvalidInput(_))),
                "{rejected:?}"
            );
        }
        assert_eq!(GitRev::parse(" main ").unwrap().as_str(), "main");
    }

    #[test]
    fn non_git_directory_returns_empty_dirty_lines() {
        let dir = TempDir::new().unwrap();
        let repo = GitRepo::new(dir.path());
        assert!(repo.working_tree_dirty_lines(&["src/lib.rs"]).is_empty());
    }

    #[test]
    fn byte_lines_distinguish_invalid_utf8() {
        let ChangedLines { old, new } = diff_optional_bytes(Some(b"\xfe"), Some(b"\xff"));
        assert_eq!((old, new), (BTreeSet::from([1]), BTreeSet::from([1])));
    }

    #[test]
    fn diff_optional_bytes_handles_latin1_non_utf8_files() {
        let old = b"line 1\ncaf\xe9 = 1\nline 3\n";
        let new = b"line 1\ncaf\xe9 = 2\nline 3\n";
        let ChangedLines {
            old: before,
            new: after,
        } = diff_optional_bytes(Some(old), Some(new));
        assert_eq!(before, BTreeSet::from([2]));
        assert_eq!(after, BTreeSet::from([2]));
    }

    use ael_testkit::git_cmd;

    #[test]
    fn crlf_worktree_normalization_ignores_line_ending_only_diffs() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        git_cmd(root, &["init", "-b", "main"]);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            b"pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\npub fn three() -> i32 { 3 }\n",
        )
        .unwrap();
        git_cmd(root, &["add", "."]);
        git_cmd(root, &["commit", "-m", "initial lf"]);

        // A CRLF-only worktree rewrite is not a semantic change.
        fs::write(
            root.join("src/lib.rs"),
            b"pub fn one() -> i32 { 1 }\r\npub fn two() -> i32 { 2 }\r\npub fn three() -> i32 { 3 }\r\n",
        )
        .unwrap();
        let git = GitRepo::new(root);
        let head = GitRev::head();
        assert!(
            git.changed_files(&head, &DiffTarget::Worktree)
                .unwrap()
                .is_empty(),
            "CRLF-only worktree must not report changed files"
        );
        assert!(
            git.working_tree_dirty_lines(&["src/lib.rs"]).is_empty(),
            "CRLF-only worktree must not report dirty lines"
        );
        let snapshot = || {
            git.index_snapshot(
                &ael_langs::builtins().config_from_exclude_patterns(&[]),
                &LoweringCache::default(),
                None,
            )
            .unwrap()
            .1
        };
        let lines = git
            .changed_lines_in(
                &head,
                &DiffTarget::Worktree,
                &["src/lib.rs".to_string()],
                &snapshot(),
            )
            .unwrap();
        assert_eq!(
            lines.get("src/lib.rs"),
            Some(&ChangedLines {
                old: BTreeSet::new(),
                new: BTreeSet::new(),
            })
        );

        // A line edit that keeps CRLF endings reports only that line.
        fs::write(
            root.join("src/lib.rs"),
            b"pub fn one() -> i32 { 1 }\r\npub fn two() -> i32 { 22 }\r\npub fn three() -> i32 { 3 }\r\n",
        )
        .unwrap();
        assert_eq!(
            git.changed_files(&head, &DiffTarget::Worktree).unwrap(),
            vec!["src/lib.rs"]
        );
        assert_eq!(
            git.working_tree_dirty_lines(&["src/lib.rs"])
                .get("src/lib.rs"),
            Some(&BTreeSet::from([2]))
        );
        let edited_lines = git
            .changed_lines_in(
                &head,
                &DiffTarget::Worktree,
                &["src/lib.rs".to_string()],
                &snapshot(),
            )
            .unwrap();
        assert_eq!(
            edited_lines.get("src/lib.rs"),
            Some(&ChangedLines {
                old: BTreeSet::from([2]),
                new: BTreeSet::from([2]),
            })
        );

        // Binary files containing NUL bytes are never CRLF-normalized.
        assert!(!normalized_text_bytes_equal(
            Some(b"\x00a\nb"),
            Some(b"\x00a\r\nb")
        ));
    }

    #[test]
    fn analyze_behavior_handles_non_git_bulk_skip_cochange_and_shallow_clone() {
        let indexed = BTreeSet::from(["src/a.rs".to_owned(), "src/b.rs".to_owned()]);

        // 1. Non-Git directory degrades gracefully.
        let non_git = TempDir::new().unwrap();
        let report = GitRepo::new(non_git.path()).analyze_behavior(&indexed, DEFAULT_GIT_WINDOW);
        assert!(!report.status.git_available);
        assert!(!report.status.has_usable_history());
        assert!(report.cochanges.is_empty());

        // 2. Three co-change commits, then one bulk commit (>50 files) that must be skipped.
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        git_cmd(root, &["init", "-q"]);
        fs::create_dir_all(root.join("src")).unwrap();
        for i in 1..=3 {
            fs::write(
                root.join("src/a.rs"),
                format!("pub fn a() -> i32 {{ {i} }}\n"),
            )
            .unwrap();
            fs::write(
                root.join("src/b.rs"),
                format!("pub fn b() -> i32 {{ {i} }}\n"),
            )
            .unwrap();
            git_cmd(root, &["add", "."]);
            git_cmd(root, &["commit", "-qm", &format!("cochange {i}")]);
        }
        fs::create_dir_all(root.join("bulk")).unwrap();
        for i in 0..55 {
            fs::write(root.join(format!("bulk/f{i}.rs")), "pub fn x() {}\n").unwrap();
        }
        fs::write(root.join("src/a.rs"), "pub fn a() -> i32 { 99 }\n").unwrap();
        git_cmd(root, &["add", "."]);
        git_cmd(root, &["commit", "-qm", "bulk reformat"]);

        let report = GitRepo::new(root).analyze_behavior(&indexed, DEFAULT_GIT_WINDOW);
        assert!(report.status.git_available);
        assert!(!report.status.shallow);
        assert_eq!(report.status.commits_scanned, 4);
        assert_eq!(report.file_commits.get("src/a.rs"), Some(&3));
        assert_eq!(report.file_commits.get("src/b.rs"), Some(&3));
        assert_eq!(report.cochanges.len(), 1);
        assert_eq!(report.cochanges[0].shared_commits, 3);
        assert!((report.cochanges[0].jaccard - 1.0).abs() < 1e-6);

        // 3. A shallow clone below the usable-history threshold degrades cleanly.
        let shallow_dir = TempDir::new().unwrap();
        let clone_out = std::process::Command::new("git")
            .args([
                "clone",
                "-q",
                "--depth=2",
                &format!("file://{}", root.display()),
                shallow_dir.path().to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(clone_out.status.success(), "{clone_out:?}");
        let shallow_report =
            GitRepo::new(shallow_dir.path()).analyze_behavior(&indexed, DEFAULT_GIT_WINDOW);
        assert!(shallow_report.status.git_available);
        assert!(shallow_report.status.shallow);
        assert_eq!(shallow_report.status.commits_scanned, 2);
        assert!(!shallow_report.status.has_usable_history());
        assert!(shallow_report.cochanges.is_empty());

        // 4. A shallow clone with usable history must not diff the shallow boundary commit
        //    against an empty tree, so an untouched ancient file has 0 commits rather than 1.
        let deep_dir = TempDir::new().unwrap();
        let droot = deep_dir.path();
        git_cmd(droot, &["init", "-q"]);
        fs::create_dir_all(droot.join("src")).unwrap();
        fs::write(droot.join("src/ancient.rs"), "pub fn ancient() {}\n").unwrap();
        fs::write(droot.join("src/a.rs"), "pub fn a() -> i32 { 0 }\n").unwrap();
        git_cmd(droot, &["add", "."]);
        git_cmd(droot, &["commit", "-qm", "root"]);
        for i in 1..=6 {
            fs::write(
                droot.join("src/a.rs"),
                format!("pub fn a() -> i32 {{ {i} }}\n"),
            )
            .unwrap();
            git_cmd(droot, &["add", "."]);
            git_cmd(droot, &["commit", "-qm", &format!("edit {i}")]);
        }
        let shallow6 = TempDir::new().unwrap();
        let clone6 = std::process::Command::new("git")
            .args([
                "clone",
                "-q",
                "--depth=6",
                &format!("file://{}", droot.display()),
                shallow6.path().to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(clone6.status.success(), "{clone6:?}");
        let deep_indexed = BTreeSet::from(["src/ancient.rs".to_owned(), "src/a.rs".to_owned()]);
        let shallow6_report =
            GitRepo::new(shallow6.path()).analyze_behavior(&deep_indexed, DEFAULT_GIT_WINDOW);
        assert!(shallow6_report.status.has_usable_history());
        assert_eq!(
            shallow6_report.file_commits.get("src/ancient.rs"),
            None,
            "shallow boundary commit must not inflate untouched ancient.rs: {:?}",
            shallow6_report.file_commits
        );
        assert_eq!(shallow6_report.file_commits.get("src/a.rs"), Some(&5));
    }
}
