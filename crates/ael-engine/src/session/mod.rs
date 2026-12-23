//! Stateful, synchronous, in-process AEL session engine with split cache invalidation.
//!
//! [`Engine`] lazily loads and caches the compiled `.ael/` [`Workspace`], the Tree-sitter
//! [`SymbolIndex`], and Git base-revision snapshots, invalidating each layer independently:
//! - Source edits update [`SymbolIndex`] without recompiling KCL.
//! - Ignore or language selection changes rebuild the index using the warm lowering cache.
//! - Git snapshots use resolved object IDs, with a configuration fingerprint for each index.

mod cache;
mod reports;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
#[cfg(windows)]
use std::os::windows::fs::symlink_file as symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ael_ast::{
    DirSource, IgnoreFilter, IndexConfig, RepoFiles, RepoPath, SourceEntry, SourceSet, SymbolIndex,
};
use ael_model::{
    AgentDiagnostic, CheckPhases, Diagnostic, EntityKey, PhaseState, Pinfile, Rule, Severity,
    Workspace,
};
use anyhow::{Context as _, anyhow, ensure};
use gix::objs::tree::EntryKind;
use tempfile::TempDir;

use crate::bound::BoundWorkspace;
use crate::change;
use crate::context::{
    ContextBuilder, ContextEnvelope, ContextOptions, ContextScope, SnippetOptions,
};
use crate::diff::DiffReport;
use crate::drift::{CodeDriftComparer, DriftBase, PrecedentCache};
use crate::error::{EngineError, EngineResult};
use crate::features::{build_base_index_config, build_head_index_config};
use crate::git::{DiffTarget, GitBehaviorReport, GitRepo, GitRev, resolve_commit_tree};
use crate::history::HistoryReport;
use crate::ignore::collect_git_behavior_files;
use crate::manifests::ManifestFacts;
use crate::scan::{RepoScan, ScanOptions, render_scan_jsonl};
pub use crate::session::cache::SharedEngineCache;
use crate::session::cache::{
    CheckCacheKey, CheckInputs, GitRevCache, LiveCache, SourceInputs, pins_digest,
};
use crate::spec_fs::{SpecDir, UnsupportedPinScheme};
use crate::vet::{VetOptions, VetReport};

pub use self::reports::{
    CheckOptions, CheckOutcome, CheckReport, EngineConfig, EvaluatedCheck, FindingId,
    KnownFindings, PinDelta, PinReport, RefreshStatus, ShowEntityDetail, ShowQuery, ShowReport,
    SourceSlice, binding_guidance, split_reexport_location,
};

pub(crate) const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CHECK_BASELINES: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinMode {
    Write,
    Preview,
    Migrate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BaseResolution {
    Resolved(String),
    Failed(String),
}

type ChangeBaseResolutions = BTreeMap<GitRev, BaseResolution>;

/// Inputs specific to evaluating the exported Git tree for an incremental check.
struct BaselineInputs<'a> {
    change_bases: &'a mut ChangeBaseResolutions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckBaselineKey {
    base: GitRev,
    strict: bool,
    allow_spec_edit: bool,
}

#[derive(Debug, Clone)]
struct CheckBaseline {
    key: CheckBaselineKey,
    change_bases: ChangeBaseResolutions,
    git_metadata: Option<Arc<TempDir>>,
    diagnostics: Vec<AgentDiagnostic>,
}

impl CheckBaseline {
    fn is_current(&self) -> bool {
        self.git_metadata.as_ref().is_none_or(|metadata| {
            let git = GitRepo::new(metadata.path());
            self.change_bases
                .iter()
                .all(|(rev, res)| match (git.resolve_rev(rev).ok(), res) {
                    (Some(live), BaseResolution::Resolved(cached)) => &live == cached,
                    (None, BaseResolution::Failed(_)) => true,
                    _ => false,
                })
        })
    }
}

#[derive(Debug, Clone)]
struct GitBehaviorCache {
    head_oid: String,
    window: usize,
    files_hash: [u8; 32],
    report: GitBehaviorReport,
}

/// Stateful, synchronous, in-process AEL session engine.
#[derive(Debug, Clone)]
pub struct Engine {
    config: EngineConfig,
    ael_dir: PathBuf,
    live: LiveCache,
    git_cache: GitRevCache,
    git_behavior: Option<GitBehaviorCache>,
    check_baselines: VecDeque<CheckBaseline>,
}

impl Engine {
    fn bound_live(&self) -> BoundWorkspace<'_> {
        let ws = self.live.workspace().expect("workspace loaded");
        let index = self.live.index().expect("live index loaded");
        BoundWorkspace::for_worktree(
            &self.config.repo_root,
            &ws.graph,
            index,
            self.live.snapshot(),
        )
    }

    /// Construct a new lazily-loaded [`Engine`] for `config`.
    ///
    /// # Errors
    /// Returns an error if `config.repo_root` cannot be canonicalized.
    pub fn new(config: EngineConfig) -> EngineResult<Self> {
        Self::new_with_live(config, LiveCache::default())
    }

    /// Construct a new lazily-loaded [`Engine`] sharing live workspace, symbol index, ownership,
    /// and lowering caches across sibling sessions for the same repository.
    ///
    /// # Errors
    /// Returns an error if `config.repo_root` cannot be canonicalized.
    pub fn with_shared_cache(
        config: EngineConfig,
        shared: SharedEngineCache,
    ) -> EngineResult<Self> {
        Self::new_with_live(config, LiveCache::with_shared(shared))
    }

    fn new_with_live(mut config: EngineConfig, live: LiveCache) -> EngineResult<Self> {
        let raw_root = config.repo_root.clone();
        config.repo_root =
            config
                .repo_root
                .canonicalize()
                .map_err(|source| EngineError::InvalidRepoRoot {
                    path: raw_root,
                    source,
                })?;
        let ael_dir = config.repo_root.join(".ael");
        let git_cache = GitRevCache::new(live.lowerings.clone());
        Ok(Self {
            config,
            ael_dir,
            live,
            git_cache,
            git_behavior: None,
            check_baselines: VecDeque::new(),
        })
    }

    /// Number of source lowerings performed across live and historical snapshots.
    pub fn lowering_count(&self) -> usize {
        self.live.lowerings.lowering_count()
    }

    /// Return the engine's configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Return the canonicalized repository root directory.
    #[must_use]
    pub fn repo_root(&self) -> &Path {
        &self.config.repo_root
    }

    /// Return the currently cached [`Workspace`], if loaded.
    #[must_use]
    pub fn cached_workspace(&self) -> Option<&Workspace> {
        self.live.workspace()
    }

    /// Return the currently cached [`SymbolIndex`], if loaded.
    #[must_use]
    pub fn cached_index(&self) -> Option<&SymbolIndex> {
        self.live.index()
    }

    /// Return the number of cached Git revision snapshots (workspaces + symbol indices).
    #[must_use]
    pub fn cached_git_entries(&self) -> usize {
        self.git_cache.entry_count()
    }

    /// Incrementally refresh only the stale live cache layers:
    /// - `.ael/` changes recompile the KCL [`Workspace`] and invalidate the source index
    ///   only when the effective indexing configuration changes.
    /// - Source file changes update [`SymbolIndex`] without recompiling KCL.
    ///
    /// # Errors
    /// Returns an error if compilation, input discovery or source reads fail.
    pub fn refresh_if_stale(&mut self) -> EngineResult<RefreshStatus> {
        let spec_reloaded = match self
            .live
            .refresh_spec(&self.config.repo_root, &self.ael_dir)
        {
            Ok(reloaded) => reloaded,
            Err(err) if err.code() == crate::error::ErrorCode::MissingSpec => false,
            Err(err) => return Err(err),
        };
        let config = self
            .live
            .workspace_config()
            .cloned()
            .unwrap_or_else(|| ael_langs::builtins().default_config());
        let source_reloaded = self.live.refresh_index(&self.config.repo_root, &config)?;
        Ok(RefreshStatus {
            spec_reloaded,
            source_reloaded,
        })
    }

    /// Run full workspace verification, code drift checks, active change/waiver evaluation,
    /// and read-only `.ael/` enforcement against the base.
    ///
    /// `.ael/` is read-only when the base contains `.ael/`, unless [`CheckOptions::allow_spec_edit`] accepts
    /// the change. With no explicit base, a repository without commits (or a directory outside
    /// Git) has no base, so the read-only and base comparisons are skipped.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing (outside read-only `.ael/` error reporting), an
    /// explicit base cannot be resolved, Git verification fails, or KCL compilation fails without
    /// a read-only `.ael/` violation.
    pub fn check(&mut self, opts: &CheckOptions) -> EngineResult<CheckReport> {
        let git = GitRepo::new(&self.config.repo_root);
        let explicit_base = opts.base.clone().or_else(|| self.config.base.clone());
        let base = explicit_base.clone().unwrap_or_else(GitRev::head);

        // Resolve the base to an immutable OID once so read-only enforcement, drift checks, and
        // baseline evaluation inspect the same commit. Only an implicit `HEAD` may be absent.
        let pinned_base =
            if explicit_base.is_some() || git.has_drift_head().map_err(revision_lookup_error)? {
                let oid = git.resolve_rev(&base).map_err(revision_lookup_error)?;
                Some(GitRev::from_resolved_oid(oid))
            } else {
                None
            };
        let (prv_diags, sources) = self.check_preflight(opts, &base, pinned_base.as_ref())?;
        let meta =
            match self
                .live
                .ensure_check_loaded(&self.config.repo_root, &self.ael_dir, sources)
            {
                Ok(meta) => meta,
                Err(err) => {
                    if prv_diags.is_empty() {
                        return Err(err);
                    }
                    let mut report = readonly_blocked_report(opts.strict, &prv_diags);
                    if opts.review {
                        report.review = Some(crate::review::readonly_check_review());
                    }
                    return Ok(report);
                }
            };
        let cache_key = if prv_diags.is_empty() && !meta.has_active_changes {
            pins_digest(&self.config.repo_root).map(|pins_digest| CheckCacheKey {
                spec_fingerprint: meta.spec_fingerprint,
                index_generation: meta.index_generation,
                pins_digest,
                base_oid: pinned_base.as_ref().map(|oid| oid.as_str().to_owned()),
                base_display: base.as_str().to_owned(),
                strict: opts.strict,
                allow_spec_edit: opts.allow_spec_edit,
                incremental: opts.incremental,
                review: opts.review,
            })
        } else {
            None
        };
        if let Some(key) = &cache_key
            && let Some(report) = self.live.cached_check(key)
        {
            return Ok(report);
        }
        let inputs = self.live.check_inputs();
        let mut report = Self::evaluate_check_loaded(
            &self.config.repo_root,
            &mut self.git_cache,
            opts,
            &base,
            pinned_base.as_ref(),
            None,
            prv_diags,
            inputs,
        )?;
        if opts.incremental {
            let baseline = self.check_baseline(opts, pinned_base.as_ref(), &report)?;
            report.retain_new_diagnostics(&baseline);
        }
        if opts.review {
            let review = if report.is_readonly_spec_violation() {
                crate::review::readonly_check_review()
            } else {
                let bound = (self.live.workspace().is_some() && self.live.index().is_some())
                    .then(|| self.bound_live());
                crate::review::build_check_review(
                    &report,
                    &self.config.repo_root,
                    pinned_base.as_ref(),
                    bound.as_ref(),
                )
            };
            report.review = Some(review);
        }
        if let Some(key) = cache_key {
            self.live.store_check(key, report.clone());
        }
        Ok(report)
    }

    fn check_preflight(
        &mut self,
        opts: &CheckOptions,
        base: &GitRev,
        pinned_base: Option<&GitRev>,
    ) -> EngineResult<(Vec<Diagnostic>, Option<anyhow::Result<SourceInputs>>)> {
        let git = GitRepo::new(&self.config.repo_root);
        // `--allow-spec-edit` accepts a `.ael/` change against the base and nothing else.
        match pinned_base.filter(|_| !opts.allow_spec_edit) {
            Some(pinned) => {
                let verify = || {
                    git.check_readonly_spec_at(pinned, base)
                        .map_err(EngineError::Git)
                };
                if self.live.index().is_some_and(SymbolIndex::has_source) {
                    // Both operations only read the worktree. Apply the source snapshot after
                    // frozen-spec verification and compilation decide its scope.
                    std::thread::scope(|scope| {
                        let read = scope.spawn(|| self.live.read_source_inputs(git.root()));
                        Ok::<_, EngineError>((
                            verify()?,
                            Some(read.join().expect("reading worktree sources")),
                        ))
                    })
                } else {
                    Ok((verify()?, None))
                }
            }
            None => Ok((Vec::new(), None)),
        }
    }

    /// Diagnostics the pinned base has, evaluated with the same options and cached per base.
    fn check_baseline(
        &mut self,
        opts: &CheckOptions,
        pinned: Option<&GitRev>,
        report: &CheckReport,
    ) -> EngineResult<Vec<AgentDiagnostic>> {
        let Some(pinned) = pinned else {
            return Ok(Vec::new());
        };
        if report.diagnostics().is_empty() {
            return Ok(Vec::new());
        }

        let key = CheckBaselineKey {
            base: pinned.clone(),
            strict: opts.strict,
            allow_spec_edit: opts.allow_spec_edit,
        };
        if let Some(cached) = self.check_baselines.iter().find(|cached| cached.key == key)
            && cached.is_current()
        {
            return Ok(cached.diagnostics.clone());
        }
        let (snapshot, subdirectory) =
            snapshot_check_base(self.repo_root(), pinned).map_err(EngineError::Git)?;
        let baseline_root = snapshot.path().join(subdirectory);
        let mut change_bases = BTreeMap::new();
        let diagnostics = if baseline_root.is_dir() {
            let mut baseline = Self::new(EngineConfig::new(baseline_root))?;
            let inputs = BaselineInputs {
                change_bases: &mut change_bases,
            };
            match baseline.evaluate_check(opts, pinned, Some(pinned), Some(inputs)) {
                Ok(base_report) => base_report.into_diagnostics(),
                Err(err) if err.code() == crate::error::ErrorCode::MissingSpec => Vec::new(),
                Err(err) => return Err(err),
            }
        } else {
            Vec::new()
        };

        // Preserve the pinned HEAD and shared refs for revalidation, releasing the exported tree.
        let git_metadata = if change_bases.is_empty() {
            None
        } else {
            let metadata = TempDir::new()
                .context("creating base Git metadata directory")
                .map_err(EngineError::Io)?;
            fs::rename(snapshot.path().join(".git"), metadata.path().join(".git"))
                .context("retaining base Git metadata")
                .map_err(EngineError::Io)?;
            Some(Arc::new(metadata))
        };
        self.check_baselines.retain(|cached| cached.key != key);
        if self.check_baselines.len() == MAX_CHECK_BASELINES {
            self.check_baselines.pop_back();
        }
        self.check_baselines.push_front(CheckBaseline {
            key,
            change_bases,
            git_metadata,
            diagnostics: diagnostics.clone(),
        });
        Ok(diagnostics)
    }

    fn evaluate_check(
        &mut self,
        opts: &CheckOptions,
        base: &GitRev,
        pinned_base: Option<&GitRev>,
        baseline: Option<BaselineInputs<'_>>,
    ) -> EngineResult<CheckReport> {
        let (prv_diags, sources) = self.check_preflight(opts, base, pinned_base)?;
        if let Err(err) =
            self.live
                .ensure_check_loaded(&self.config.repo_root, &self.ael_dir, sources)
        {
            if prv_diags.is_empty() {
                return Err(err);
            }
            return Ok(readonly_blocked_report(opts.strict, &prv_diags));
        }
        let inputs = self.live.check_inputs();
        Self::evaluate_check_loaded(
            &self.config.repo_root,
            &mut self.git_cache,
            opts,
            base,
            pinned_base,
            baseline,
            prv_diags,
            inputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_check_loaded(
        repo_root: &Path,
        git_cache: &mut GitRevCache,
        opts: &CheckOptions,
        base: &GitRev,
        pinned_base: Option<&GitRev>,
        mut baseline: Option<BaselineInputs<'_>>,
        prv_diags: Vec<Diagnostic>,
        inputs: CheckInputs<'_>,
    ) -> EngineResult<CheckReport> {
        let git = GitRepo::new(repo_root);
        // Borrow live caches immutably while mutably accessing `git_cache` — zero full clones.
        let CheckInputs {
            snapshot,
            workspace: ws,
            index,
            config,
            ownership,
            clean_sources,
        } = inputs;
        let bound = BoundWorkspace::for_check(repo_root, &ws.graph, index, ownership, snapshot);
        let coverage = bound.coverage();
        let (resolved_verifiers, total_verifiers) = bound.verifier_counts();

        let mut diags = ws.graph.diagnostics.clone();
        let mut root_warnings = Vec::new();

        let mut change_report = change::evaluate_changes_with_base_loader(ws, &mut diags, |rev| {
            let workspace = if let Some(inputs) = baseline.as_mut()
                && gix::ObjectId::from_hex(rev.as_str().as_bytes()).is_err()
            {
                let res = inputs.change_bases.entry(rev.clone()).or_insert_with(|| {
                    match git.resolve_rev(rev) {
                        Ok(oid) => BaseResolution::Resolved(oid),
                        Err(err) => BaseResolution::Failed(format!("{err:#}")),
                    }
                });
                match res {
                    BaseResolution::Resolved(oid) => {
                        git_cache
                            .ensure_workspace(repo_root, oid)
                            .map_err(|err| format!("{err:#}"))?;
                        Ok(git_cache.workspace(oid).expect("workspace just populated"))
                    }
                    BaseResolution::Failed(err) => Err(err.clone()),
                }
            } else {
                git_cache
                    .get_or_load_workspace(repo_root, rev)
                    .map_err(|err| format!("{err:#}"))
            };
            workspace.and_then(|rev_ws| {
                if let Some(summary) = rev_ws.compile_error_summary() {
                    Err(format!("`.ael/` compile error(s):\n{summary}"))
                } else {
                    Ok(rev_ws.graph.clone())
                }
            })
        });

        let mut phases = CheckPhases {
            spec_compile: PhaseState::Ran,
            static_graph: PhaseState::Ran,
            code_boundaries: PhaseState::Blocked,
            drift_and_pins: PhaseState::Blocked,
        };
        let mut forbidden_imports = None;
        if !diags.iter().any(|d| d.severity == Severity::Error) {
            let cached_base = if let Some(pinned) = pinned_base {
                git_cache
                    .ensure_index(repo_root, pinned.as_str(), config)
                    .map_err(EngineError::Git)?;
                git_cache.index(pinned.as_str(), config)
            } else {
                None
            };
            let base = DriftBase {
                rev: pinned_base.unwrap_or(base),
                display_rev: base,
                cached_index: cached_base,
            };
            let pins = SpecDir::new(repo_root).read_pins();
            let code_outcome = bound.verify_code_detailed(
                &base,
                &config.exclude,
                pins,
                resolved_verifiers == total_verifiers,
                Some(clean_sources),
            );
            let mut code_diags = code_outcome.diagnostics;
            let assets_checked = bound.check_unowned_tracked_assets(
                &config.track_assets,
                &config.exclude,
                &mut code_diags,
            )?;
            phases.code_boundaries = if code_outcome.source_checked || assets_checked {
                PhaseState::Ran
            } else {
                PhaseState::Inapplicable
            };
            phases.drift_and_pins = PhaseState::Ran;
            root_warnings.extend(code_outcome.source_root_warnings);
            code_diags.extend(bound.index_issue_diagnostics());
            let code_waivers = ws.apply_waivers(&mut code_diags);
            change_report.waived.extend(code_waivers.waived);
            // A waiver is truly unused only if it matched neither static nor code diagnostics.
            change_report
                .unused_waivers
                .retain(|u| code_waivers.unused_waivers.contains(u));

            code_outcome.groups.dedup(&mut code_diags);
            code_outcome
                .forbidden_imports
                .dedup(bound.graph(), &mut code_diags);
            forbidden_imports = Some(code_outcome.forbidden_imports);

            diags.extend(code_diags);
        } else {
            // Do not flag waivers as unused when code verification was skipped due to earlier errors.
            change_report.unused_waivers.clear();
        }

        diags.extend(prv_diags);
        let violating_files = forbidden_imports
            .as_ref()
            .map(|imports| imports.files())
            .unwrap_or_default();
        let mut precedent_cache = PrecedentCache::default();
        let mut agent_diags: Vec<AgentDiagnostic> = diags
            .iter()
            .map(|raw| {
                let boundary = forbidden_imports
                    .as_ref()
                    .and_then(|imports| imports.boundary(raw));
                let decisions = if raw.rule == Rule::ArchForbiddenDep {
                    boundary
                        .map(|boundary| boundary.governing_decisions(bound.graph()))
                        .unwrap_or_default()
                } else {
                    raw.entity
                        .as_ref()
                        .map(|entity| {
                            if matches!(
                                raw.rule,
                                Rule::PinNeedsUpdate | Rule::DriftSignatureChanged
                            ) {
                                bound.anchor_governing_decisions(entity)
                            } else {
                                bound.scoped_governing_decisions(entity)
                            }
                        })
                        .unwrap_or_default()
                };
                let mut agent = raw.enrich(decisions);
                if boundary.is_some()
                    && let Some(precedent) = bound.forbidden_dep_precedent_excluding(
                        raw,
                        &violating_files,
                        &mut precedent_cache,
                    )
                {
                    agent.fix_in_code.push('\n');
                    agent.fix_in_code.push_str(&precedent);
                }
                agent
            })
            .collect();
        agent_diags.extend(root_warnings.into_iter().map(|diagnostic| AgentDiagnostic {
            diagnostic,
            governing_decisions: Vec::new(),
            fix_in_code: "Check the directories and search order in `.ael/kcl.mod` against the project's import paths.".into(),
            escalate_hint: "Ask the owner to review any change that redirects an existing import.".into(),
            doc: "ael doc kcl.mod".into(),
        }));
        let coverage_label = bound.coverage_label();

        Ok(CheckReport {
            strict: opts.strict,
            outcome: CheckOutcome::Evaluated(Box::new(EvaluatedCheck {
                phases,
                incremental_base: opts.incremental.then(|| {
                    pinned_base.map_or_else(|| "none".to_owned(), |oid| format!("{base} ({oid})"))
                }),
                entities: ws.graph.entities.len(),
                active_changes: ws.active_changes.clone(),
                change_report,
                diagnostics: agent_diags,
                coverage,
                coverage_label,
                resolved_verifiers,
                total_verifiers,
            })),
            known: None,
            review: None,
        })
    }

    /// List every entity, or the entities of one kind.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn show(&mut self, query: &ShowQuery) -> EngineResult<ShowReport> {
        match query {
            ShowQuery::ByKind(kind) => {
                let ws = self
                    .live
                    .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
                let entities = ws
                    .graph
                    .entities
                    .values()
                    .filter(|e| e.key.kind == *kind)
                    .cloned()
                    .collect();
                Ok(ShowReport::ByKind {
                    kind: *kind,
                    entities,
                    compile_errors: ws.compile_error_messages(),
                })
            }
            ShowQuery::All => {
                let ws = self
                    .live
                    .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
                let matches = ws
                    .graph
                    .entities
                    .values()
                    .map(|entity| ShowEntityDetail::from_graph(&ws.graph, entity))
                    .collect();
                Ok(ShowReport::Query {
                    query: String::new(),
                    matches,
                    compile_errors: ws.compile_error_messages(),
                })
            }
        }
    }

    /// Build the [`crate::map::MapReport`] from the compiled spec without scanning source files.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn map(&mut self) -> EngineResult<crate::map::MapReport> {
        self.map_filtered(None)
    }

    /// Build a [`crate::map::MapReport`] optionally filtered by a case-insensitive keyword query,
    /// from the compiled spec without scanning source files.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn map_filtered(&mut self, query: Option<&str>) -> EngineResult<crate::map::MapReport> {
        let ws = self
            .live
            .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
        let pin_status = match SpecDir::new(&self.config.repo_root).read_pins() {
            Ok(Some(_)) => crate::map::MapPinStatus::Present,
            Ok(None) => crate::map::MapPinStatus::Missing,
            Err(_) => crate::map::MapPinStatus::Unreadable,
        };
        Ok(crate::map::MapReport::from_workspace_filtered(
            ws, pin_status, query,
        ))
    }

    /// Build [`crate::contract::EditContractBatch`] edit contracts for one or more paths in a
    /// single workspace bind (works for existing, prospective, and test files).
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn edit_contracts(
        &mut self,
        paths: &[String],
    ) -> EngineResult<crate::contract::EditContractBatch> {
        self.contract_batch(|bound, pin, corpus_status| {
            crate::contract::EditContractBatch::for_paths(bound, pin, paths, corpus_status)
        })
    }

    /// Build edit contracts for positional file / `FILE#SYMBOL` targets and repeatable
    /// `--symbol NAME` queries in first-seen order, preserving `(path, symbol)` identity.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn edit_contracts_with_symbols(
        &mut self,
        targets: &[String],
        symbols: &[String],
    ) -> EngineResult<crate::contract::EditContractBatch> {
        self.contract_batch(|bound, pin, corpus_status| {
            crate::contract::EditContractBatch::for_targets(
                bound,
                pin,
                targets,
                symbols,
                corpus_status,
            )
        })
    }

    fn contract_batch(
        &mut self,
        build: impl FnOnce(
            &BoundWorkspace<'_>,
            Option<&Pinfile>,
            crate::map::CorpusStatus,
        ) -> crate::contract::EditContractBatch,
    ) -> EngineResult<crate::contract::EditContractBatch> {
        self.live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let ws = self.live.workspace().unwrap();
        let bound = self.bound_live();
        let pin = SpecDir::new(&self.config.repo_root)
            .read_pins()
            .map_err(|e| EngineError::InvalidInput(format!("{e:#}")))?;
        let corpus_status = if ws.compile_error_messages().is_empty() {
            crate::map::CorpusStatus::Complete
        } else {
            crate::map::CorpusStatus::Partial
        };
        Ok(build(&bound, pin.as_ref(), corpus_status))
    }

    /// Build a batched [`crate::history::HistoryBatch`] for one or more entity targets.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn history_batch(
        &mut self,
        targets: &[String],
        commit_limit: usize,
    ) -> EngineResult<crate::history::HistoryBatch> {
        let mut seen = std::collections::BTreeSet::new();
        let mut items = Vec::with_capacity(targets.len());
        for raw in targets {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !seen.insert(trimmed.to_owned()) {
                continue;
            }
            match self.history(trimmed, commit_limit) {
                Ok(report) => items.push(crate::history::HistoryBatchItem::Ok {
                    target: trimmed.to_owned(),
                    history: Box::new(report),
                }),
                Err(err @ (EngineError::EntityResolution(_) | EngineError::InvalidInput(_))) => {
                    items.push(crate::history::HistoryBatchItem::Error {
                        target: trimmed.to_owned(),
                        error: crate::contract::ItemError {
                            code: crate::contract::ItemErrorCode::UnknownTarget,
                            message: err.to_string(),
                        },
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(crate::history::HistoryBatch { items })
    }

    /// Build a deterministic [`ContextEnvelope`] for `queries`.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn context(
        &mut self,
        queries: &[String],
        opts: &ContextOptions,
    ) -> EngineResult<ContextEnvelope> {
        self.context_for_display(queries, opts.snippets, Some(opts.scope))
    }

    /// Compact displays (no explicit scope) need the full neighborhood for shared claims.
    ///
    /// # Errors
    /// Returns an error if the workspace or its pins cannot be loaded.
    pub fn context_for_display(
        &mut self,
        queries: &[String],
        snippets: Option<SnippetOptions>,
        scope: Option<ContextScope>,
    ) -> EngineResult<ContextEnvelope> {
        self.live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let ws = self.live.workspace().unwrap();
        let scope = scope.unwrap_or_else(|| {
            let root_keys: BTreeSet<_> = queries
                .iter()
                .flat_map(|q| ws.graph.search(q))
                .map(|hit| &hit.key)
                .collect();
            if root_keys.len() == 1 {
                ContextScope::Essential
            } else {
                ContextScope::Full
            }
        });
        let bound = self
            .bound_live()
            .with_path_ignore(&self.live.workspace_config().unwrap().exclude);
        let pin = SpecDir::new(&self.config.repo_root)
            .read_pins()
            .map_err(|e| EngineError::InvalidInput(format!("{e:#}")))?;
        Ok(
            ContextBuilder::new(&bound, ContextOptions { snippets, scope })
                .with_pinfile(pin.as_ref())
                .with_compile_errors(ws.compile_error_messages())
                .build(queries),
        )
    }

    /// Compute a rename-aware semantic diff and code-drift report between `base` and `head`.
    ///
    /// # Errors
    /// Returns an error if Git export, KCL compilation, or drift analysis fails.
    pub fn diff(&mut self, base: &GitRev, head: &DiffTarget) -> EngineResult<DiffReport> {
        let git = GitRepo::new(&self.config.repo_root);
        let mut missing = None;
        if matches!(head, DiffTarget::Worktree) {
            match self
                .live
                .refresh_spec(&self.config.repo_root, &self.ael_dir)
            {
                Ok(_) => {}
                Err(err) if err.code() == crate::error::ErrorCode::MissingSpec => {
                    if base.as_str() == "HEAD"
                        && !git.has_drift_head().map_err(revision_lookup_error)?
                    {
                        return Err(err);
                    }
                    missing = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        let base_oid = git.resolve_rev(base).map_err(revision_lookup_error)?;
        let head_oid = match head {
            DiffTarget::Revision(rev) => Some(git.resolve_rev(rev).map_err(revision_lookup_error)?),
            DiffTarget::Worktree => None,
        };

        self.git_cache
            .ensure_workspace(&self.config.repo_root, &base_oid)
            .map_err(EngineError::Git)?;
        let base_workspace = self
            .git_cache
            .workspace(&base_oid)
            .expect("base workspace loaded");
        if let Some(msg) = base_workspace.compile_error_summary() {
            return Err(EngineError::Compile(anyhow!(
                "refusing to diff: base revision `{base}` has `.ael/` compile error(s):\n{msg}"
            )));
        }
        if let Some(err) = missing
            && !base_workspace.has_declarations()
        {
            return Err(err);
        }
        // A deleted spec is an empty diff target only. Never cache it as a loaded workspace.
        let empty = Workspace::default();
        let target = match head_oid.as_deref() {
            Some(oid) => {
                self.git_cache
                    .ensure_workspace(&self.config.repo_root, oid)
                    .map_err(EngineError::Git)?;
                self.git_cache
                    .workspace(oid)
                    .expect("head workspace loaded")
            }
            None => self.live.workspace().unwrap_or(&empty),
        };
        if let Some(msg) = target.compile_error_summary() {
            return Err(EngineError::Compile(anyhow!(
                "refusing to diff: head target `{head}` has `.ael/` compile error(s):\n{msg}"
            )));
        }
        let head_config = build_head_index_config(target)?;
        // Compare both trees in the target's production and verification tiers. Language
        // coverage and resolver inputs still come from each tree's own manifest.
        let base_workspace = self
            .git_cache
            .workspace(&base_oid)
            .expect("base workspace loaded");
        let pinned_base = GitRev::from_resolved_oid(base_oid.clone());
        let pinned_head = head_oid.clone().map_or(DiffTarget::Worktree, |oid| {
            DiffTarget::Revision(GitRev::from_resolved_oid(oid))
        });
        let pins = git
            .read_diff_pins(&pinned_base, &pinned_head)
            .map_err(|err| pin_input_error(err, EngineError::Git))?;
        let (base_config, base_config_diags) =
            build_base_index_config(base_workspace, head_config.exclude.clone());
        // Migration proof must reconstruct the original production role, including
        // declarations the head intentionally moved out of scope.
        let trusted_config = (pins.migration().is_some()
            && (base_workspace.settings.ignore != target.settings.ignore
                || base_config.languages() != head_config.languages()))
        .then(|| {
            base_config.with_exclude(IgnoreFilter::new(base_workspace.settings.ignore.clone()))
        });
        if let Some(config) = &trusted_config {
            self.git_cache
                .ensure_index(&self.config.repo_root, &base_oid, config)
                .map_err(EngineError::Git)?;
        }
        if let Some(oid) = head_oid.as_deref() {
            self.git_cache
                .ensure_index(&self.config.repo_root, oid, &head_config)
                .map_err(EngineError::Git)?;
        } else {
            self.live
                .ensure_index(&self.config.repo_root, &head_config)?;
        }

        self.git_cache
            .ensure_index(&self.config.repo_root, &base_oid, &base_config)
            .map_err(EngineError::Git)?;

        let ws_a = self
            .git_cache
            .workspace(&base_oid)
            .expect("base workspace loaded");
        let ws_b = match head_oid.as_deref() {
            Some(oid) => self
                .git_cache
                .workspace(oid)
                .expect("head workspace loaded"),
            None => self.live.workspace().unwrap_or(&empty),
        };
        let before_index = self
            .git_cache
            .index(&base_oid, &base_config)
            .expect("base index loaded");
        let after_index = match head_oid.as_deref() {
            Some(oid) => self
                .git_cache
                .index(oid, &head_config)
                .expect("head index loaded"),
            None => self.live.index().expect("live index loaded"),
        };

        let before_bound = git
            .bind_revision(&ws_a.graph, before_index, &pinned_base)
            .map_err(EngineError::Git)?;
        let after_bound = match &pinned_head {
            DiffTarget::Revision(rev) => git
                .bind_revision(&ws_b.graph, after_index, rev)
                .map_err(EngineError::Git)?,
            DiffTarget::Worktree => BoundWorkspace::for_worktree(
                &self.config.repo_root,
                &ws_b.graph,
                after_index,
                self.live.snapshot(),
            ),
        };
        let trusted_index = trusted_config.as_ref().map_or(before_index, |config| {
            self.git_cache
                .index(&base_oid, config)
                .expect("trusted index loaded")
        });
        let mut drift_res = CodeDriftComparer::for_revisions(
            &self.config.repo_root,
            &pinned_base,
            &before_bound,
            &after_bound,
            pins,
            trusted_index,
        )
        .diff_revisions_detailed(&ws_a.graph, &head_config.exclude, &pinned_head)
        .map_err(EngineError::Git)?
        .finish(&before_bound, &after_bound, &head_config)?;
        drift_res.findings.extend(base_config_diags);
        drift_res
            .findings
            .extend(after_bound.index_issue_diagnostics());

        Ok(DiffReport::from_workspaces(
            base.clone(),
            head.clone(),
            ws_a,
            ws_b,
            drift_res.findings,
            drift_res.pinned_changes,
            |findings| drift_res.groups.dedup(&ws_b.graph, findings),
        ))
    }

    /// Compute source/import/test impact for `base..head` with graceful handling of all spec
    /// states (no `.ael/`, added, removed, partial compile). Never depends on the production-only
    /// drift pipeline, so deleted declarations and verifier-only test edits remain visible.
    ///
    /// # Errors
    /// Returns an error if Git revisions cannot be resolved or a snapshot cannot be read.
    pub fn diff_impact(
        &mut self,
        base: &GitRev,
        head: &DiffTarget,
        paths: &[String],
    ) -> EngineResult<crate::impact::DiffImpactReport> {
        let repo_root = self.config.repo_root.clone();
        let git = GitRepo::new(&repo_root);
        let base_oid = git.resolve_rev(base).map_err(revision_lookup_error)?;
        let head_oid = match head {
            DiffTarget::Revision(rev) => Some(git.resolve_rev(rev).map_err(revision_lookup_error)?),
            DiffTarget::Worktree => None,
        };
        let pinned_base = GitRev::from_resolved_oid(base_oid.clone());
        let mut degraded_notes = Vec::new();
        let lowerings = Arc::clone(&self.git_cache.lowerings);

        let base_data = load_revision_impact_side(
            &git,
            &mut self.git_cache,
            &lowerings,
            &repo_root,
            &base_oid,
            &pinned_base,
            "base",
            false,
            &mut degraded_notes,
        )?;
        let base_bound = git
            .bind_revision(&base_data.workspace.graph, &base_data.index, &pinned_base)
            .map_err(EngineError::Git)?;
        let before_side = crate::impact::ImpactSide {
            workspace: &base_data.workspace,
            index: &base_data.index,
            bound: &base_bound,
            pin: base_data.pin.as_ref(),
            config: &base_data.config,
            has_spec: base_data.has_spec,
            compile_errors: base_data.compile_errors,
            revision_oid: Some(base_oid),
            repo_root: &repo_root,
        };

        let head_rev_data;
        let head_wt_ws;
        let head_wt_config;
        let head_wt_pin;
        let (
            head_ws,
            head_has_spec,
            head_config,
            head_index,
            head_pin,
            head_errors,
            head_bound,
            diff_target,
        ) = if let Some(oid) = head_oid.as_deref() {
            let pinned_head = GitRev::from_resolved_oid(oid.to_owned());
            head_rev_data = load_revision_impact_side(
                &git,
                &mut self.git_cache,
                &lowerings,
                &repo_root,
                oid,
                &pinned_head,
                "head",
                true,
                &mut degraded_notes,
            )?;
            let bound = git
                .bind_revision(
                    &head_rev_data.workspace.graph,
                    &head_rev_data.index,
                    &pinned_head,
                )
                .map_err(EngineError::Git)?;
            (
                &head_rev_data.workspace,
                head_rev_data.has_spec,
                &head_rev_data.config,
                &head_rev_data.index,
                head_rev_data.pin.as_ref(),
                head_rev_data.compile_errors,
                bound,
                DiffTarget::Revision(pinned_head),
            )
        } else {
            let has_spec = self.ael_dir.is_dir()
                && ael_kcl::has_authored_files(&self.ael_dir).map_err(EngineError::Compile)?;
            let mut load_errors = Vec::new();
            head_wt_ws = if has_spec {
                match self.live.refresh_spec(&repo_root, &self.ael_dir) {
                    Ok(_) => self.live.workspace().cloned().unwrap_or_default(),
                    Err(err)
                        if matches!(
                            err.code(),
                            crate::error::ErrorCode::MissingSpec
                                | crate::error::ErrorCode::CompileError
                        ) =>
                    {
                        let message = format!("{err:#}");
                        degraded_notes.push(format!("head workspace load failed: {message}"));
                        load_errors.push(message);
                        Workspace::default()
                    }
                    Err(err) => return Err(err),
                }
            } else if self.ael_dir.join("kcl.mod").is_file() {
                crate::features::manifest_settings(&self.ael_dir).unwrap_or_else(|err| {
                    degraded_notes.push(format!("head manifest settings unreadable: {err:#}"));
                    Workspace::default()
                })
            } else {
                Workspace::default()
            };
            head_wt_pin = SpecDir::new(&repo_root).read_pins().ok().flatten();
            head_wt_config =
                head_index_config_or_fallback(&head_wt_ws, has_spec, &mut degraded_notes);
            if let Err(err) = self.live.ensure_index(&repo_root, &head_wt_config) {
                let message = format!("{err:#}");
                degraded_notes.push(format!("head worktree index failed: {message}"));
                load_errors.push(message);
                self.live
                    .ensure_index(&repo_root, &ael_langs::builtins().default_config())?;
            }
            let index = self.live.index().expect("live index loaded");
            let bound = BoundWorkspace::for_worktree(
                &repo_root,
                &head_wt_ws.graph,
                index,
                self.live.snapshot(),
            );
            let mut errors = head_wt_ws.compile_error_messages();
            errors.extend(load_errors);
            (
                &head_wt_ws,
                has_spec,
                &head_wt_config,
                index,
                head_wt_pin.as_ref(),
                errors,
                bound,
                DiffTarget::Worktree,
            )
        };

        let raw_changes = crate::impact::raw_file_changes(
            &git,
            &pinned_base,
            &diff_target,
            Some(&base_data.index),
            Some(&head_bound),
        )?;
        let fidelity = Some(crate::fidelity::IndexFidelity::compute(
            head_index,
            Some(head_bound.repo_files()),
            &head_config.exclude,
        ));
        let after_side = crate::impact::ImpactSide {
            workspace: head_ws,
            index: head_index,
            bound: &head_bound,
            pin: head_pin,
            config: head_config,
            has_spec: head_has_spec,
            compile_errors: head_errors,
            revision_oid: head_oid,
            repo_root: &repo_root,
        };
        Ok(crate::impact::build_diff_impact_report(
            base,
            head,
            paths,
            raw_changes,
            &before_side,
            &after_side,
            fidelity,
            degraded_notes,
        ))
    }

    /// Walk live governing `Decision`s, assumptions, changes, notes, and Git provenance for `target`.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing/invalid or `target` matches zero or multiple entities.
    pub fn history(&mut self, target: &str, commit_limit: usize) -> EngineResult<HistoryReport> {
        let ws = self
            .live
            .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
        HistoryReport::build(&self.config.repo_root, ws, target, commit_limit)
    }

    /// Produce a read-only structural repository scan (works even before `.ael/` exists).
    ///
    /// Enriches cluster ownership from `.ael/` on a best-effort basis when a compiling workspace is
    /// present, without ever failing `scan` if `.ael/` is absent or broken.
    ///
    /// # Errors
    /// Returns an error if `.ael/kcl.mod` exists and cannot be parsed.
    pub fn scan(&mut self) -> EngineResult<RepoScan> {
        self.scan_report(&ScanOptions::default())
    }

    /// Cached Git behavioral analysis (per-file commits + co-change pairs) keyed by `HEAD` OID,
    /// window, and BLAKE3 hash of the sorted indexed file set.
    pub(crate) fn cached_git_behavior(
        &mut self,
        indexed_files: &BTreeSet<String>,
        window: usize,
    ) -> GitBehaviorReport {
        if window == 0 {
            return GitBehaviorReport::disabled();
        }
        let git = GitRepo::new(&self.config.repo_root);
        let Some(head_oid) = git.head_oid() else {
            return GitBehaviorReport::default();
        };
        let mut hasher = blake3::Hasher::new();
        for file in indexed_files {
            hasher.update(file.as_bytes());
            hasher.update(b"\0");
        }
        let files_hash = *hasher.finalize().as_bytes();
        if let Some(cached) = &self.git_behavior
            && cached.head_oid == head_oid
            && cached.window == window
            && cached.files_hash == files_hash
        {
            return cached.report.clone();
        }
        let report = git.analyze_behavior(indexed_files, window);
        self.git_behavior = Some(GitBehaviorCache {
            head_oid,
            window,
            files_hash,
            report: report.clone(),
        });
        report
    }

    /// Vet the live `.ael/` draft against live AST imports and Git co-change.
    ///
    /// Works on any compiling `.ael/` draft, including empty workspaces (zero `.k` files) or
    /// partial ownership-only drafts. Never aborts on `bind/unbound-file` or `arch/forbidden-dep`.
    ///
    /// # Errors
    /// Returns [`EngineError::Compile`] for invalid specs or [`EngineError::InvalidInput`]
    /// for unknown components or sections. A missing spec is treated as an empty draft.
    pub fn vet(&mut self, opts: &VetOptions) -> EngineResult<VetReport> {
        let has_k_files = self.ael_dir.is_dir()
            && ael_kcl::has_authored_files(&self.ael_dir).map_err(EngineError::Compile)?;
        let config = manifest_index_config(&self.ael_dir)?;
        if has_k_files {
            let (ws, _, _) = self
                .live
                .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
            if let Some(summary) = ws.compile_error_summary() {
                return Err(EngineError::Compile(anyhow!(summary)));
            }
        } else {
            self.live.ensure_index(&self.config.repo_root, &config)?;
        }
        let all_files = self.git_behavior_files(&config.exclude);
        let git = self.cached_git_behavior(&all_files, opts.git_window);
        let index = self.live.index().expect("live index loaded");
        let ignored_files = self.live.ignored_source_count();
        if !has_k_files {
            let graph = ael_model::Graph::default();
            let bound = BoundWorkspace::try_new(&self.config.repo_root, &graph, index)?;
            let assets = bound.tracked_asset_files(&config.track_assets, &config.exclude)?;
            return VetReport::build_empty_with_assets(index, assets, ignored_files, &git, opts);
        }
        let ws = self.live.workspace().expect("workspace loaded");
        let bound = self.bound_live().with_path_ignore(&config.exclude);
        VetReport::build(
            ws,
            &bound,
            index,
            &config.exclude,
            ignored_files,
            &git,
            opts,
        )
    }

    /// Build a repository scan with grouping, Git churn/co-change,
    /// manifest discovery, and opt-in `--symbols` / `--tests`.
    ///
    /// # Errors
    /// Returns an error if `.ael/kcl.mod` exists and cannot be parsed, or `--section` is invalid.
    pub fn scan_report(&mut self, opts: &ScanOptions) -> EngineResult<RepoScan> {
        let section = opts.selected_section()?;
        let git_window = if crate::scan::uses_history(section) {
            opts.git_window
        } else {
            0
        };
        self.with_scan_inputs(git_window, |root, index, repo_files, git, bound, config| {
            let manifests = ManifestFacts::from_index(root, index);
            let assets = if section == Some("files") && !config.track_assets.is_empty() {
                let tracked = crate::features::asset_matcher(&config.track_assets)?;
                repo_files
                    .paths()
                    .filter(|file| {
                        !index.contains_file(file)
                            && !config.exclude.is_ignored(file)
                            && tracked.is_match(file)
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let mut report = RepoScan::build_with_assets(
                index,
                &manifests,
                git,
                bound,
                config.exclude.patterns(),
                opts,
                &assets,
            )?;
            if !report.uses_history() && opts.git_window != 0 {
                // Report availability without walking commits or collecting co-changes.
                let repo = GitRepo::new(root).open_repo().ok();
                report.git.disabled = false;
                report.git.git_available = repo.is_some();
                report.git.shallow = repo.is_some_and(|r| r.is_shallow().unwrap_or(false));
            }
            if matches!(section, None | Some("fidelity" | "symbols" | "tests")) {
                report.fidelity = Some(crate::fidelity::IndexFidelity::compute(
                    index,
                    Some(repo_files),
                    &config.exclude,
                ));
            }
            Ok(report)
        })
    }

    /// Stream normalized relational rows (`--jsonl`) for ad-hoc agent slicing.
    ///
    /// # Errors
    /// Returns an error if `.ael/kcl.mod` exists and cannot be parsed.
    pub fn scan_jsonl(&mut self, opts: &ScanOptions) -> EngineResult<String> {
        self.with_scan_inputs(opts.git_window, |root, index, _, git, bound, _| {
            let manifests = ManifestFacts::from_index(root, index);
            Ok(render_scan_jsonl(index, &manifests, git, bound, opts))
        })
    }

    fn git_behavior_files(&self, ignore: &IgnoreFilter) -> BTreeSet<String> {
        collect_git_behavior_files(
            &self.live.snapshot().files,
            self.live.index().expect("live index loaded"),
            ignore,
        )
    }

    fn load_scan_index(&mut self) -> EngineResult<(IndexConfig, bool)> {
        let config = manifest_index_config(&self.ael_dir)?;
        let loaded = self.ael_dir.is_dir()
            && ael_kcl::has_authored_files(&self.ael_dir).unwrap_or(false)
            && self
                .live
                .ensure_loaded(&self.config.repo_root, &self.ael_dir)
                .is_ok_and(|(ws, _, _)| ws.compile_error_summary().is_none());
        if !loaded {
            self.live.ensure_index(&self.config.repo_root, &config)?;
        }
        Ok((config, loaded))
    }

    fn with_scan_inputs<R>(
        &mut self,
        git_window: usize,
        render: impl FnOnce(
            &Path,
            &SymbolIndex,
            &RepoFiles,
            &GitBehaviorReport,
            Option<&BoundWorkspace<'_>>,
            &IndexConfig,
        ) -> EngineResult<R>,
    ) -> EngineResult<R> {
        let (config, loaded) = self.load_scan_index()?;
        let index = self.live.index_arc();
        let git = if git_window == 0 {
            GitBehaviorReport::disabled()
        } else {
            let production = index.parsed_files().map(str::to_owned).collect();
            self.cached_git_behavior(&production, git_window)
        };
        let repo_files = &self.live.snapshot().files;
        let bound = loaded.then(|| self.bound_live());
        render(
            &self.config.repo_root,
            &index,
            repo_files,
            &git,
            bound.as_ref(),
            &config,
        )
    }

    /// Resolve import-level incoming and/or outgoing references for a file or symbol (`ael scan --refs`).
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidInput`] if the target is missing or ambiguous, or if
    /// `.ael/kcl.mod` cannot be parsed.
    pub fn scan_refs_report(
        &mut self,
        opts: &crate::refs::RefsScanOptions,
    ) -> EngineResult<crate::refs::RefsScanReport> {
        self.with_scan_inputs(0, |root, index, _, _, bound, config| {
            crate::refs::build_refs_report(root, index, bound, &config.exclude, opts)
        })
    }

    /// Render paste-ready anchors for a repository path.
    ///
    /// Compatibility wrapper around [`Self::scan_anchors_report`] for the bound engine API.
    ///
    /// # Errors
    /// Returns an error if the path is outside the workspace, does not exist, or if
    /// `.ael/kcl.mod` cannot be parsed.
    pub fn scan_anchors(
        &mut self,
        path: &str,
        name: Option<&str>,
        include_internal: bool,
        git_window: usize,
    ) -> EngineResult<String> {
        let _ = git_window;
        let report = self.scan_anchors_report(&crate::anchor_recipe::AnchorScanOptions {
            path: Some(path.to_owned()),
            match_name: name.map(str::to_owned),
            internal: include_internal,
            ..Default::default()
        })?;
        Ok(crate::anchor_recipe::render_anchor_scan_markdown(&report))
    }

    /// Resolve matching declarations, labels and file anchors.
    ///
    /// # Errors
    /// Returns an error if `--path` escapes or does not exist in the repository, or if
    /// `.ael/kcl.mod` cannot be parsed.
    pub fn scan_anchors_report(
        &mut self,
        opts: &crate::anchor_recipe::AnchorScanOptions,
    ) -> EngineResult<crate::anchor_recipe::AnchorScanReport> {
        let root = &self.config.repo_root;
        let dir = DirSource::new(root);
        let scoped_path = match opts
            .path
            .as_deref()
            .map(|p| p.trim_end_matches('/'))
            .filter(|p| !p.is_empty() && *p != ".")
        {
            Some(raw) => {
                let path = RepoPath::parse_normalized(raw)
                    .map_err(|e| EngineError::InvalidInput(e.to_string()))?;
                let is_dir = dir
                    .dir_exists(&path)
                    .map_err(|e| EngineError::InvalidInput(e.to_string()))?;
                if !is_dir && !dir.is_regular_file(&path).map_err(EngineError::Io)? {
                    return Err(EngineError::InvalidInput(format!(
                        "expected a repository file or directory: {path}"
                    )));
                }
                Some((path.to_string(), is_dir))
            }
            None => None,
        };

        let pin = SpecDir::new(&self.config.repo_root)
            .read_pins()
            .ok()
            .flatten();
        let (config, loaded) = self.load_scan_index()?;
        let index = self.live.index_arc();
        let fidelity = crate::fidelity::IndexFidelity::compute(
            &index,
            Some(&self.live.snapshot().files),
            &config.exclude,
        );
        if !opts.targets.is_empty() {
            let snapshot = self.live.snapshot();
            let bound = loaded.then(|| self.bound_live());
            return Ok(crate::anchor_recipe::batch_report(
                &index,
                &snapshot.files,
                &opts.targets,
                bound.as_ref(),
                pin.as_ref(),
                fidelity,
            ));
        }
        let bound = loaded.then(|| self.bound_live());
        Ok(crate::anchor_recipe::scoped_report(
            &index,
            scoped_path,
            opts,
            bound.as_ref(),
            pin.as_ref(),
            fidelity,
        ))
    }

    /// Recompute and atomically write `.ael/ael.pins` for all currently bound `code` symbol
    /// signatures, verifiers, and `@ael-label` anchors.
    ///
    /// The new pin file is a `.ael/` change, so the next check against a base that contains `.ael/`
    /// needs it accepted.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile, or atomic pinfile I/O fails.
    pub fn pin(&mut self) -> EngineResult<PinReport> {
        self.update_pins(PinMode::Write)
    }

    /// Compute the same candidate and delta as [`Self::pin`] without replacing the pinfile.
    ///
    /// # Errors
    /// Returns the same validation and read errors as [`Self::pin`].
    pub fn preview_pins(&mut self) -> EngineResult<PinReport> {
        self.update_pins(PinMode::Preview)
    }

    /// Upgrade an existing pinfile only if every binding verifies under its recorded scheme.
    ///
    /// # Errors
    /// Refuses missing, unsupported or stale pins and unresolved anchors or verifiers.
    pub fn migrate_pins(&mut self) -> EngineResult<PinReport> {
        self.update_pins(PinMode::Migrate)
    }

    fn update_pins(&mut self, mode: PinMode) -> EngineResult<PinReport> {
        let migrate = mode == PinMode::Migrate;
        let verb = if mode == PinMode::Preview {
            "preview"
        } else {
            "update"
        };
        self.live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let ws = self.live.workspace().unwrap();
        if let Some(msg) = ws.compile_error_summary() {
            return Err(EngineError::Compile(anyhow!(
                "refusing to {verb} `.ael/ael.pins` with incomplete spec:\n{msg}"
            )));
        }
        let bound = self.bound_live();
        // Validate the candidate independently so plain pin can recover malformed JSON.
        let mut anchor_errors: Vec<String> = bound
            .verify_anchors()
            .into_iter()
            .filter(|d| {
                d.severity == Severity::Error
                    && matches!(d.rule, Rule::BindBrokenAnchor | Rule::BindMissingVerifier)
            })
            .map(|d| format!("  - {}: {}", d.rule, d.message))
            .collect();
        let projection = bound.live_pins(ael_model::CURRENT_PIN_SCHEME);
        anchor_errors.extend(projection.errors);
        if !anchor_errors.is_empty() {
            let shown: Vec<&str> = anchor_errors.iter().take(5).map(String::as_str).collect();
            let extra = anchor_errors
                .len()
                .checked_sub(5)
                .filter(|&n| n > 0)
                .map(|n| format!("\n  - ... and {n} more anchor/verifier error(s)"))
                .unwrap_or_default();
            return Err(EngineError::Compile(anyhow!(
                "refusing to {verb} `.ael/ael.pins` with unresolved anchors or verifiers:\n{}{extra}",
                shown.join("\n")
            )));
        }
        let spec_dir = SpecDir::new(&self.config.repo_root);
        let prior_pin = match spec_dir.read_pins() {
            Ok(pin) => pin,
            Err(err) if !migrate && crate::spec_fs::is_corrupt_json(&err) => None,
            Err(err) => return Err(EngineError::InvalidInput(format!("{err:#}"))),
        };
        let prior = prior_pin.as_ref();
        // A file-only verifier can be repinned from its captured bytes even
        // without an indexed language. Never erase the last evidence that way.
        if !bound.index().has_source()
            && prior.is_some_and(|pin| {
                pin.requires_source()
                    || (!pin.entities.is_empty() && projection.pin.entities.is_empty())
            })
        {
            return Err(EngineError::InvalidInput(format!(
                "cannot {verb} existing pins without source evidence"
            )));
        }
        if migrate {
            let existing = prior.ok_or_else(|| {
                EngineError::InvalidInput("cannot migrate missing `.ael/ael.pins`".into())
            })?;
            let diagnostics = bound.verify_pins(existing).diagnostics;
            if !diagnostics.is_empty() {
                return Err(stale_pins(diagnostics.into_iter().map(|d| d.message)));
            }
        }

        let pin = projection.pin;
        // Compare in the recorded scheme, using the same verifier file bytes
        // as the proposed replacement. Verification alone accepts some partial
        // historical fingerprints; migration requires complete evidence.
        let recorded = prior
            .filter(|old| old.scheme != pin.scheme)
            .map(|old| bound.reproject_pins(&pin, old.scheme));
        let snapshot = recorded.as_ref().unwrap_or(&pin);
        let mut delta = PinDelta::between(prior, snapshot);
        if migrate && prior != Some(snapshot) {
            if delta.items.is_empty() {
                delta.items.push("pinfile contains empty entries".into());
            }
            return Err(stale_pins(delta.items));
        }
        if snapshot.scheme != pin.scheme {
            delta
                .items
                .push(format!("pin scheme {} → {}", snapshot.scheme, pin.scheme));
        }
        if mode == PinMode::Write || (migrate && snapshot.scheme != pin.scheme) {
            spec_dir.write_pins(&pin).map_err(EngineError::Io)?;
        }
        Ok(PinReport {
            path: crate::spec_fs::PINS_REL_PATH.to_string(),
            entities: pin.entities.len(),
            signatures: pin.total_signatures(),
            verifiers: pin.total_verifiers(),
            labels: pin.total_labels(),
            delta: Some(delta),
        })
    }

    /// True when `.ael/ael.pins` matches the workspace under its recorded scheme.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile, or if `.ael/ael.pins` cannot
    /// be read or parsed.
    pub fn pins_are_current(&mut self) -> EngineResult<bool> {
        self.live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let ws = self.live.workspace().unwrap();
        if let Some(msg) = ws.compile_error_summary() {
            return Err(EngineError::Compile(anyhow!(
                "cannot compare `.ael/ael.pins` with an incomplete spec:\n{msg}"
            )));
        }
        let Some(pin) = SpecDir::new(&self.config.repo_root)
            .read_pins()
            .map_err(|err| pin_input_error(err, EngineError::Io))?
        else {
            return Ok(false);
        };
        let bound = self.bound_live();
        Ok(bound.live_pins(pin.scheme).matches(&pin))
    }

    /// Return compact Git branch, HEAD OID, and dirty state for this workspace.
    #[must_use]
    pub fn git_state(&self) -> crate::git::GitState {
        GitRepo::new(&self.config.repo_root).status_summary()
    }

    /// Local branches, tags, and recent HEAD commits for revision pickers (see
    /// [`GitRepo::revisions`]).
    #[must_use]
    pub fn git_revisions(&self, ref_limit: usize, commit_limit: usize) -> crate::git::GitRevisions {
        GitRepo::new(&self.config.repo_root).revisions(ref_limit, commit_limit)
    }

    /// Resolve and confine `file` to a regular, non-hidden file inside this workspace root
    /// (allowing `.ael/`).
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidInput`] for empty/NUL paths, escapes (including symlinks),
    /// hidden paths outside `.ael/`, or non-regular files; [`EngineError::FileNotFound`] if missing.
    pub fn confine_workspace_file(&self, file: &str) -> EngineResult<ael_ast::RepoPath> {
        let path = RepoPath::parse_normalized(file)
            .map_err(|_| EngineError::InvalidInput("file escapes the workspace".into()))?;
        if path
            .as_str()
            .split('/')
            .any(|part| part.starts_with('.') && part != ".ael")
        {
            return Err(EngineError::InvalidInput(
                "file is under a hidden path".into(),
            ));
        }
        let dir = DirSource::new(&self.config.repo_root);
        if !dir.is_regular_file(&path).map_err(EngineError::Io)? {
            if dir.probe(&path) == ael_ast::ProbeStatus::Unavailable
                || dir.dir_exists(&path).map_err(EngineError::Io)?
            {
                return Err(EngineError::InvalidInput(
                    "file is not a regular workspace file".into(),
                ));
            }
            return Err(EngineError::FileNotFound(file.into()));
        }
        Ok(path)
    }

    /// Read a confined, bounded 1-based inclusive line slice (`max 400 lines`, `max 2 MiB` file)
    /// from a regular, non-hidden workspace file (allowing `.ael/`).
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidInput`] for invalid paths, escapes, hidden paths, non-regular
    /// files, oversized files, or invalid line ranges; [`EngineError::FileNotFound`] if missing.
    pub fn read_source_slice(
        &self,
        file: &str,
        start: usize,
        end: usize,
    ) -> EngineResult<SourceSlice> {
        const MAX_SOURCE_LINES: usize = 400;

        let rel = self.confine_workspace_file(file)?;
        if start == 0 || end == 0 {
            return Err(EngineError::InvalidInput(
                "start and end must be 1-based line numbers".to_string(),
            ));
        }
        if end < start {
            return Err(EngineError::InvalidInput("end precedes start".to_string()));
        }

        let check_size = |size| {
            if size > MAX_SOURCE_BYTES {
                return Err(EngineError::InvalidInput(format!(
                    "file exceeds maximum source slice size ({MAX_SOURCE_BYTES} bytes)"
                )));
            }
            Ok(())
        };
        let metadata = cap_std::fs::Dir::open_ambient_dir(
            &self.config.repo_root,
            cap_std::ambient_authority(),
        )
        .and_then(|root| root.symlink_metadata(rel.as_str()))
        .map_err(|err| EngineError::Io(err.into()))?;
        check_size(metadata.len())?;
        let bytes = DirSource::new(&self.config.repo_root)
            .read(&SourceEntry {
                path: rel.clone(),
                content: None,
            })
            .map_err(EngineError::Io)?;
        check_size(bytes.len() as u64)?;

        let text = String::from_utf8_lossy(&bytes);
        let all: Vec<&str> = text.split('\n').collect();
        let total = all.len();
        let last = end
            .min(start.saturating_add(MAX_SOURCE_LINES - 1))
            .min(total);
        let lines = if start > total {
            Vec::new()
        } else {
            all[start - 1..last]
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        };
        Ok(SourceSlice {
            file: rel.as_str().to_string(),
            start,
            end: last,
            total,
            lines,
        })
    }
}

fn readonly_blocked_report(strict: bool, diags: &[Diagnostic]) -> CheckReport {
    CheckReport {
        strict,
        outcome: CheckOutcome::ReadonlySpecBlocked {
            diagnostics: Diagnostic::enrich_standalone(diags),
        },
        known: None,
        review: None,
    }
}

pub(crate) fn discovery_config(root: &Path) -> EngineResult<IndexConfig> {
    manifest_index_config(&root.join(".ael"))
}

/// Discovery can run before the first authored KCL file exists.
fn manifest_index_config(ael_dir: &Path) -> EngineResult<IndexConfig> {
    let ws = crate::features::manifest_settings(ael_dir)?;
    build_head_index_config(&ws)
}

impl BoundWorkspace<'_> {
    pub(crate) fn index_issue_diagnostics(&self) -> Vec<Diagnostic> {
        let index = self.index();
        let mut diagnostics = Vec::new();
        let mut warn = |rule, path: &str, message: String| {
            let diagnostic = Diagnostic::new(rule, message).with_loc(Some(ael_model::SourceLoc {
                file: if rule == Rule::ConfigSourceRootMissing {
                    ".ael/kcl.mod"
                } else {
                    path
                }
                .into(),
                line: 1,
            }));
            let owners = self.primary_file_components(path);
            if owners.is_empty() {
                diagnostics.push(diagnostic);
            } else {
                // Each owner has an independent waiver scope.
                diagnostics.extend(
                    owners
                        .into_iter()
                        .map(|owner| diagnostic.clone().with_entity(owner.clone())),
                );
            }
        };
        for (resolver, roots) in index.missing_source_roots() {
            for root in roots {
                warn(
                    Rule::ConfigSourceRootMissing,
                    root,
                    format!(
                        "Configured [ael.source_roots].{resolver} entry `{root}` does not exist as a directory in the repository"
                    ),
                );
            }
        }
        let mut issues: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for issue in index.manifest_issues() {
            issues
                .entry((issue.path.as_str(), issue.operation))
                .or_default()
                .push(issue.message.as_str());
        }
        for ((file, operation), messages) in issues {
            warn(
                Rule::IndexManifestRejected,
                file,
                format!(
                    "Cannot {operation} `{file}`: {}. Import resolution may be incomplete.",
                    messages.join("; ")
                ),
            );
        }
        for issue in index
            .lower_issues()
            .filter(|issue| index.contains_file(&issue.file))
        {
            warn(
                Rule::IndexSourceDecoded,
                &issue.file,
                format!("{} in `{}`.", issue.message, issue.file),
            );
        }
        diagnostics
    }
}

struct RevisionImpactData {
    workspace: Workspace,
    has_spec: bool,
    config: IndexConfig,
    index: SymbolIndex,
    pin: Option<ael_model::Pinfile>,
    compile_errors: Vec<String>,
}

fn head_index_config_or_fallback(
    ws: &Workspace,
    has_spec: bool,
    degraded_notes: &mut Vec<String>,
) -> IndexConfig {
    match build_head_index_config(ws) {
        Ok(config) => config,
        Err(err) => {
            degraded_notes.push(format!("head index config fell back after error: {err}"));
            if has_spec {
                build_base_index_config(ws, IgnoreFilter::new(ws.settings.ignore.clone())).0
            } else {
                ael_langs::builtins().default_config()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn load_revision_impact_side(
    git: &GitRepo<'_>,
    git_cache: &mut GitRevCache,
    lowerings: &Arc<ael_ast::LoweringCache>,
    repo_root: &Path,
    oid: &str,
    pinned: &GitRev,
    label: &str,
    use_head_config: bool,
    degraded_notes: &mut Vec<String>,
) -> EngineResult<RevisionImpactData> {
    let mut load_errors = Vec::new();
    let has_spec = crate::impact::revision_has_authored_spec(git, pinned)?;
    let workspace = match git_cache.ensure_workspace(repo_root, oid) {
        Ok(()) => git_cache.workspace(oid).cloned().unwrap_or_default(),
        Err(err) => {
            let message = format!("{err:#}");
            degraded_notes.push(format!("{label} workspace load failed: {message}"));
            load_errors.push(message);
            Workspace::default()
        }
    };
    let workspace = if !has_spec
        && let Some(manifest_ws) = crate::impact::revision_manifest_workspace(git, pinned)
    {
        manifest_ws
    } else {
        workspace
    };
    let config = if use_head_config {
        head_index_config_or_fallback(&workspace, has_spec, degraded_notes)
    } else {
        build_base_index_config(
            &workspace,
            IgnoreFilter::new(workspace.settings.ignore.clone()),
        )
        .0
    };
    let index = match git.index_revision_with_cache(&config, oid, lowerings) {
        Ok(index) => index,
        Err(err) => {
            let message = format!("{err:#}");
            degraded_notes.push(format!("{label} source index failed: {message}"));
            load_errors.push(message);
            git.index_revision_with_cache(&ael_langs::builtins().default_config(), oid, lowerings)
                .map_err(EngineError::Git)?
        }
    };
    let pin = git
        .read_revision_pins(pinned)
        .map_err(|err| {
            degraded_notes.push(format!("{label} pinfile unreadable: {err:#}"));
        })
        .ok()
        .flatten();
    let mut compile_errors = workspace.compile_error_messages();
    compile_errors.extend(load_errors);
    Ok(RevisionImpactData {
        workspace,
        has_spec,
        config,
        index,
        pin,
        compile_errors,
    })
}

fn revision_lookup_error(err: anyhow::Error) -> EngineError {
    let is_user = |cause: &(dyn std::error::Error + 'static)| {
        cause.is::<crate::git::InvalidGitRevision>()
            || cause.is::<gix::revision::spec::parse::Error>()
            || cause.is::<gix::discover::upwards::Error>()
    };
    if err.chain().any(is_user) || gix::error::classify(err.as_ref()).any(|c| is_user(c.error())) {
        EngineError::InvalidInput(format!("{err:#}"))
    } else {
        EngineError::Git(err)
    }
}

fn snapshot_check_base(root: &Path, pinned: &GitRev) -> anyhow::Result<(TempDir, String)> {
    let git = GitRepo::new(root);
    let repo = git.open_repo()?;
    let tree = resolve_commit_tree(&repo, pinned.as_str())?;
    let snapshot = TempDir::new().context("creating trusted-base check directory")?;
    let worktree = snapshot.path().canonicalize()?;
    let checkout = gix::init(&worktree)?;
    let git_dir = checkout.git_dir();
    // Keep HEAD and the worktree private while allowing change declarations to resolve
    // the original repository's other refs. Evaluation only reads Git metadata.
    fs::write(
        git_dir.join("commondir"),
        repo.common_dir().as_os_str().as_encoded_bytes(),
    )?;
    fs::write(git_dir.join("HEAD"), format!("{pinned}\n"))?;
    let mut index = repo.index_from_tree(&tree.id)?;
    index.set_path(git_dir.join("index"));
    index.write(Default::default(), Default::default())?;

    let mut links = Vec::new();
    for entry in tree.traverse().breadthfirst.files()? {
        let kind = entry.mode.kind();
        if !matches!(
            kind,
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link
        ) {
            continue;
        }
        let path = entry.filepath.as_slice();
        ensure!(
            path.split(|byte| *byte == b'/').all(|part| {
                !part.is_empty()
                    && (!cfg!(windows) || !part.iter().any(|b| matches!(b, b'\\' | b':')))
                    && part != b"."
                    && part != b".."
                    && !part.eq_ignore_ascii_case(b".git")
            }),
            "unsafe path in trusted-base Git tree: {}",
            entry.filepath
        );
        let dest = worktree.join(git_os_str(path)?);
        fs::create_dir_all(dest.parent().expect("Git tree entry has a parent"))?;
        let blob = repo.find_blob(entry.oid)?;
        if kind == EntryKind::Link {
            links.push((dest, blob.detach().data));
        } else {
            fs::write(&dest, &blob.data)?;
            #[cfg(unix)]
            if kind == EntryKind::BlobExecutable {
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
            }
        }
    }

    for (link, target) in &links {
        symlink(git_os_str(target)?, link)?;
    }
    for (link, _) in links {
        // Keep external or dangling tracked links observable without exposing their targets.
        if !link
            .canonicalize()
            .is_ok_and(|target| target.starts_with(&worktree) && !target.starts_with(git_dir))
        {
            fs::remove_file(&link)?;
            symlink(git_dir.join("unavailable-snapshot-target"), link)?;
        }
    }
    Ok((snapshot, git.repo_prefix(&repo).unwrap_or_default()))
}

fn git_os_str(bytes: &[u8]) -> anyhow::Result<&OsStr> {
    #[cfg(unix)]
    return Ok(OsStr::from_bytes(bytes));
    #[cfg(windows)]
    Ok(OsStr::new(std::str::from_utf8(bytes)?))
}

fn stale_pins(items: impl IntoIterator<Item = String>) -> EngineError {
    EngineError::InvalidInput(format!(
        "refusing to migrate stale `.ael/ael.pins`:\n{}",
        items.into_iter().collect::<Vec<_>>().join("\n")
    ))
}

fn pin_input_error(err: anyhow::Error, fallback: fn(anyhow::Error) -> EngineError) -> EngineError {
    if err.is::<UnsupportedPinScheme>() {
        EngineError::InvalidInput(format!("{err:#}"))
    } else {
        fallback(err)
    }
}

impl PinDelta {
    pub(crate) fn between(prior: Option<&Pinfile>, next: &Pinfile) -> Self {
        let mut delta = Self::default();
        let migration = prior.filter(|old| old.scheme != next.scheme);
        if let Some(old) = migration {
            delta
                .items
                .push(format!("pin scheme {} → {}", old.scheme, next.scheme));
        }
        let mut all_entities: BTreeSet<&EntityKey> = BTreeSet::new();
        if let Some(p) = prior {
            all_entities.extend(p.entities.keys());
        }
        all_entities.extend(next.entities.keys());

        for entity in all_entities {
            let old = prior.and_then(|p| p.entities.get(entity));
            let new = next.entities.get(entity);

            delta.record_map_changes(
                "signature",
                entity,
                old.map(|e| &e.signatures),
                new.map(|e| &e.signatures),
                |a, b| a.file != b.file || (migration.is_none() && a != b),
            );
            delta.record_map_changes(
                "verifier",
                entity,
                old.map(|e| &e.verifier_symbols),
                new.map(|e| &e.verifier_symbols),
                |a, b| {
                    a.file != b.file
                        || a.body_hash != b.body_hash
                        || (migration.is_none() && a.signature_hash != b.signature_hash)
                },
            );
            delta.record_map_changes(
                "verifier file",
                entity,
                old.map(|e| &e.verifier_files),
                new.map(|e| &e.verifier_files),
                PartialEq::ne,
            );
            delta.record_map_changes(
                "label",
                entity,
                old.map(|e| &e.labels),
                new.map(|e| &e.labels),
                PartialEq::ne,
            );
        }

        delta
    }

    fn record_map_changes<V>(
        &mut self,
        kind: &str,
        entity: &EntityKey,
        old: Option<&BTreeMap<String, V>>,
        new: Option<&BTreeMap<String, V>>,
        changed: impl Fn(&V, &V) -> bool,
    ) {
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        if let Some(m) = old {
            keys.extend(m.keys().map(String::as_str));
        }
        if let Some(m) = new {
            keys.extend(m.keys().map(String::as_str));
        }
        for k in keys {
            let change = match (old.and_then(|m| m.get(k)), new.and_then(|m| m.get(k))) {
                (None, Some(_)) => "added",
                (Some(_), None) => "removed",
                (Some(a), Some(b)) if changed(a, b) => "updated",
                _ => continue,
            };
            self.items
                .push(format!("{kind} `{k}` on `{entity}` ({change})"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use tempfile::TempDir;

    use super::{Engine, EngineConfig};

    use ael_testkit::git_cmd;

    #[test]
    fn cached_git_behavior_invalidates_when_file_paths_change_with_same_count() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        git_cmd(root, &["init", "-b", "main"]);
        fs::create_dir_all(root.join("src")).expect("src");
        for i in 0..6 {
            fs::write(
                root.join("src/a.rs"),
                format!("pub fn a() -> i32 {{ {i} }}\n"),
            )
            .expect("a");
            fs::write(
                root.join("src/b.rs"),
                format!("pub fn b() -> i32 {{ {i} }}\n"),
            )
            .expect("b");
            git_cmd(root, &["add", "."]);
            git_cmd(root, &["commit", "-m", &format!("c{i}")]);
        }

        let mut engine = Engine::new(EngineConfig::new(root.to_path_buf())).expect("engine");
        let set1: BTreeSet<String> = ["src/a.rs".to_string(), "src/b.rs".to_string()].into();
        let r1 = engine.cached_git_behavior(&set1, 300);
        assert!(r1.status.git_available);
        assert_eq!(r1.file_commits.get("src/a.rs").copied(), Some(6));
        assert_eq!(r1.file_commits.get("src/b.rs").copied(), Some(6));

        // Same HEAD OID and same file_count (2), but different file paths.
        let set2: BTreeSet<String> = ["src/a.rs".to_string(), "src/c.rs".to_string()].into();
        let r2 = engine.cached_git_behavior(&set2, 300);
        assert!(r2.status.git_available);
        assert_eq!(r2.file_commits.get("src/a.rs").copied(), Some(6));
        assert!(
            !r2.file_commits.contains_key("src/b.rs"),
            "cache must invalidate when indexed file paths change even if count is unchanged"
        );
    }

    const CHECK_CACHE_SPEC: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Core", statement = "Core module." }
ael.Operation(ref.component("core"), "run") { title = "Run", statement = "Run primary logic." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("run")) { code = [impl.symbol("alpha", file = "src/lib.rs")] }
"#;

    fn cache_repo() -> ael_testkit::TestRepo {
        let mut repo = ael_testkit::TestRepo::new();
        repo.with_kcl_mod("repo", &[])
            .spec("system.k", CHECK_CACHE_SPEC)
            .write("src/lib.rs", "pub fn alpha() -> i32 { 1 }\n");
        repo.commit("baseline");
        let mut setup = Engine::new(EngineConfig::new(repo.root().to_path_buf())).unwrap();
        setup.pin().unwrap();
        repo.commit("pins");
        repo
    }

    #[test]
    fn check_report_cache_hits_and_invalidates_on_inputs() {
        let repo = cache_repo();
        let mut engine = Engine::new(EngineConfig::new(repo.root().to_path_buf())).unwrap();
        let opts = crate::CheckOptions {
            allow_spec_edit: true,
            ..Default::default()
        };
        let first = engine.check(&opts).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 0);
        let second = engine.check(&opts).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 1);
        assert_eq!(
            serde_json::to_value(&first).unwrap(),
            serde_json::to_value(&second).unwrap()
        );

        let inc = crate::CheckOptions {
            incremental: true,
            ..opts.clone()
        };
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 1);
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 2);

        // Source edit invalidates immediately.
        repo.write("src/lib.rs", "pub fn alpha() -> i64 { 2 }\n");
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 2);
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 3);

        // Pinfile edit invalidates immediately.
        let pins = repo.path(".ael/ael.pins");
        let mut pins_text = fs::read_to_string(&pins).unwrap();
        pins_text.push('\n');
        fs::write(&pins, pins_text).unwrap();
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 3);
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 4);

        // Spec edit invalidates immediately.
        let spec = repo.path(".ael/system.k");
        let text = fs::read_to_string(&spec).unwrap();
        fs::write(&spec, text.replace("Core module.", "Core module updated.")).unwrap();
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 4);
        let _ = engine.check(&inc).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 5);
    }

    #[test]
    fn memoized_check_never_bypasses_readonly_spec_for_staged_ael_changes() {
        let repo = cache_repo();
        let mut engine = Engine::new(EngineConfig::new(repo.root().to_path_buf())).unwrap();
        let opts = crate::CheckOptions::default();
        let first = engine.check(&opts).unwrap();
        assert!(first.passed(), "{:?}", first.diagnostics());
        let _ = engine.check(&opts).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 1);

        let spec = repo.path(".ael/system.k");
        let text = fs::read_to_string(&spec).unwrap();
        fs::write(&spec, text.replace("Core module.", "Staged tamper.")).unwrap();
        git_cmd(repo.root(), &["add", ".ael/system.k"]);
        let report = engine.check(&opts).unwrap();
        assert_eq!(engine.live.check_cache_hits(), 1);
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|d| d.rule == ael_model::Rule::SpecReadonly),
            "{:?}",
            report.diagnostics()
        );
    }
}
