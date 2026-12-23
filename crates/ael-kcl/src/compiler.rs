//! 3-pass KCL workspace compiler producing a typed [`ael_model::Workspace`], plus `ael init`
//! workspace scaffolding.
//!
//! - **Pass 1**: Parse `.ael/ext/**/*.k` and live `.k` files with `kcl-parser`, enforce
//!   `spec/import-isolation`, resolve repo-local extension subclasses, discover entities,
//!   detect `id` collisions, and materialize `.gen/ael` and `.gen/packs`.
//! - **Pass 2**: Evaluate live entity directories via `kcl-runner` (`ael_live_bundle` collecting
//!   `ael.Entity.instances(True)`, `impl.Bind.instances(True)`, and enabled pack bindings) and
//!   decode into typed [`ael_model`] values.
//! - **Pass 3**: Separately evaluate `.ael/changes/*.k` (`change.Change.instances(True)`), then
//!   build [`Graph::build_with_overlays`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ael_model::{
    Change, Diagnostic, Entity, EntityKey, Graph, ImplBinding, PackId, Rule, SecurityBinding,
    Severity, SourceLoc, SystemContext, Term, Workspace, WorkspaceContext, normalize_context_key,
};
use anyhow::{Context, Result, anyhow, bail};
use fs_err as fs;
use kcl_ast::ast::{ExternalPkg, Stmt};
use kcl_error::{Diagnostic as KclDiagnostic, Level as KclLevel, RenderedError};
use kcl_parser::{ParseSession, load_program, parse_file_with_global_session};
use kcl_runner::{ExecProgramArgs, exec_program, execute};
use serde_json::Value;

use crate::KclError;
use crate::cache::Snapshot;
use crate::codegen::{KCL_EDITION, materialize_ontology, materialize_packs, prune_gen_dir};
use crate::discovery::{ContextKind, DiscoveredContext, DiscoveredEntity, SchemaHierarchy};
use crate::isolation::KCL_STDLIB_PACKAGES;
use crate::layout::{
    KclManifest, ParsedBatch, ParsedModule, PreparedWorkspace, WorkspaceLayout, ensure_gen_dir,
    reject_if_symlink, write_if_changed,
};

/// Report returned by [`init_workspace_with_ignores`] describing scaffolded files and enabled packs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub ael_dir: PathBuf,
    pub package_name: String,
    pub created_files: Vec<PathBuf>,
    pub packs: Vec<PackId>,
}

/// Scaffold a fresh `.ael/` workspace (`kcl.mod`, `.gitignore`, and `.gen/` packages) under
/// `repo_root`, optionally writing deduplicated sorted `[ael] ignore` globs alongside `[ael] packs`,
/// and refusing cleanly to overwrite an existing `.ael/kcl.mod`.
///
/// # Errors
/// Returns an error if `.ael/kcl.mod` already exists or if creating files/directories fails.
pub fn init_workspace_with_ignores(
    repo_root: &Path,
    name: Option<&str>,
    packs: &[PackId],
    ignores: &[String],
) -> Result<InitReport> {
    let configured = ignores.iter().any(|glob| !glob.trim().is_empty());
    init_workspace(repo_root, name, packs, configured.then_some(ignores))
}

/// Scaffold a workspace. Pass an explicit ignore list, even if empty, to expose
/// the setting in the generated manifest.
///
/// # Errors
/// Returns an error on an existing manifest or if workspace creation fails.
pub fn init_workspace(
    repo_root: &Path,
    name: Option<&str>,
    packs: &[PackId],
    ignores: Option<&[String]>,
) -> Result<InitReport> {
    let ael_dir = repo_root.join(".ael");
    reject_if_symlink(&ael_dir)?;
    let manifest_path = ael_dir.join("kcl.mod");
    if manifest_path.exists() {
        return Err(KclError::InitConflict(manifest_path).into());
    }

    fs::create_dir_all(&ael_dir)?;

    let raw_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| infer_package_name(repo_root), str::to_owned);
    let package_name = sanitize_kcl_pkg_name(&raw_name);

    let enabled_packs: BTreeSet<PackId> = packs.iter().copied().collect();
    let ordered_packs: Vec<PackId> = enabled_packs.iter().copied().collect();
    let ordered_ignores: Vec<String> = ignores
        .unwrap_or_default()
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let manifest = manifest_text(
        &package_name,
        &ordered_packs,
        ignores.map(|_| ordered_ignores.as_slice()),
    );

    fs::write(&manifest_path, &manifest)?;
    let mut created_files = vec![manifest_path];

    let gitignore_path = ael_dir.join(".gitignore");
    if !gitignore_path.exists() {
        fs::write(&gitignore_path, ".gen/\n")?;
        created_files.push(gitignore_path);
    }

    // Materialize `.gen/` packages immediately so editors/KCL CLI have autocomplete right away.
    let gen_dir = ensure_gen_dir(&ael_dir)?;
    prune_gen_dir(&gen_dir, &enabled_packs, true, true)?;
    let gen_ael = gen_dir.join("ael");
    let gen_packs = gen_dir.join("packs");
    materialize_ontology(&gen_ael)?;
    let canonical_ael = gen_ael.canonicalize().unwrap_or(gen_ael);
    materialize_packs(&gen_packs, &canonical_ael, &enabled_packs)?;

    Ok(InitReport {
        ael_dir,
        package_name,
        created_files,
        packs: ordered_packs,
    })
}

/// Render the `.ael/kcl.mod` text that `ael init` writes. `ael doc kcl.mod` prints the same
/// template. Callers pass `packs` and `ignores` already sorted and deduplicated.
#[must_use]
pub fn render_manifest(package_name: &str, packs: &[PackId], ignores: &[String]) -> String {
    manifest_text(package_name, packs, Some(ignores))
}

fn manifest_text(package_name: &str, packs: &[PackId], ignores: Option<&[String]>) -> String {
    let mut manifest = format!(
        "[package]\nname = \"{package_name}\"\nedition = \"{KCL_EDITION}\"\nversion = \"0.1.0\"\n\n[dependencies]\nael = {{ path = \".gen/ael\" }}\npacks = {{ path = \".gen/packs\" }}\n"
    );
    if !packs.is_empty() || ignores.is_some() {
        manifest.push_str("\n[ael]\n");
        if !packs.is_empty() {
            let quoted: Vec<String> = packs
                .iter()
                .map(|p| toml::Value::String(p.to_string()).to_string())
                .collect();
            let _ = writeln!(manifest, "packs = [{}]", quoted.join(", "));
        }
        if let Some(ignores) = ignores {
            manifest.push_str("# Repository-relative globs excluded from source indexing.\n");
            let quoted: Vec<String> = ignores
                .iter()
                .map(|ig| toml::Value::String(ig.clone()).to_string())
                .collect();
            let _ = writeln!(manifest, "ignore = [{}]", quoted.join(", "));
        }
    }
    manifest
}

fn infer_package_name(repo_root: &Path) -> String {
    if let Some(dir_name) = repo_root
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_owned))
        .filter(|s| !s.trim().is_empty())
    {
        return dir_name;
    }

    "app".to_owned()
}

fn sanitize_kcl_pkg_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '.' || ch == ' ') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_owned();
    if trimmed.is_empty() || trimmed.as_bytes()[0].is_ascii_digit() {
        format!("ael_{trimmed}").trim_end_matches('_').to_owned()
    } else {
        trimmed
    }
}

/// Load a repository's `.ael/` workspace using the 3-pass pipeline.
///
/// # Errors
/// Returns an error if KCL parsing, dependency materialization, change decoding, or entity
/// evaluation fails or the default compilation deadline expires.
pub fn load_workspace(repo_root: &Path) -> Result<Workspace> {
    load_workspace_from_ael_dir(&repo_root.join(".ael"))
}

/// Load a repository's `.ael/` workspace within `timeout`, which includes waiting for a worker
/// slot. Zero runs inline. A timed-out embedded evaluator keeps its slot until it finishes or
/// the process exits.
///
/// # Errors
/// Returns an error if workspace compilation fails, or [`KclError::CompileTimeout`]
/// if `timeout` expires before the result is available.
pub fn load_workspace_with_timeout(repo_root: &Path, timeout: Duration) -> Result<Workspace> {
    crate::timeout::load(&repo_root.join(".ael"), timeout)
}

/// Compile an `.ael/` directory end-to-end into a [`Workspace`] within `AEL_KCL_TIMEOUT_MS`
/// (30 seconds by default). Portable workspaces reuse a persistent cache unless `AEL_NO_CACHE=1`.
///
/// # Errors
/// Returns an error if workspace compilation fails, or [`KclError::CompileTimeout`]
/// if the wall-clock budget expires before the result is available.
pub fn load_workspace_from_ael_dir(ael_dir: &Path) -> Result<Workspace> {
    crate::timeout::load(ael_dir, crate::timeout::default_timeout())
}

/// Load optional custom `[ael] ignore` globs from `<ael_dir>/kcl.mod` (empty when absent).
///
/// # Errors
/// Returns an error if `kcl.mod` exists but cannot be read or parsed as TOML.
pub fn load_ignore_patterns(ael_dir: &Path) -> Result<Vec<String>> {
    Ok(KclManifest::load(ael_dir)?.ael.ignore)
}

/// Report whether `ael_dir` holds at least one authored `.k` file outside `.gen/` and `.git/`.
///
/// Uses the same discovery as compilation, so `false` here means compilation fails with
/// [`KclError::EmptyWorkspace`].
///
/// # Errors
/// Returns an error if `ael_dir` is a symlink, cannot be resolved or walked, contains a symlink
/// outside `.gen/` and `.git/`, or `kcl.mod` is invalid TOML.
pub fn has_authored_files(ael_dir: &Path) -> Result<bool> {
    Ok(!WorkspaceLayout::discover(ael_dir)?.is_empty())
}

#[derive(Debug, Default)]
struct LiveEvalBundle {
    systems: Vec<(Value, PathBuf, SourceLoc)>,
    terms: Vec<(Value, PathBuf, SourceLoc)>,
    entities: Vec<Value>,
    impl_binds: Vec<(Value, SourceLoc)>,
    security_binds: Vec<(Value, SourceLoc)>,
}

struct CompiledDeclarations {
    systems: Vec<SystemContext>,
    terms: Vec<Term>,
    entities: Vec<Entity>,
    impl_binds: Vec<ImplBinding>,
    security_binds: Vec<SecurityBinding>,
}

const LIVE_BUNDLE_SELECTOR: &str = "ael_live_bundle";
const CHANGES_SELECTOR: &str = "ael_changes";

impl WorkspaceLayout {
    /// Compile this discovered workspace end-to-end through the 3-pass KCL pipeline.
    pub(crate) fn compile(self, snapshot: Option<Snapshot<'_>>) -> Result<Workspace> {
        let mut layout = self;
        let settings = layout.manifest.take_index_settings()?;
        if layout.is_empty() {
            return Err(KclError::EmptyWorkspace {
                ael_dir: layout.ael_dir,
            }
            .into());
        }

        // Reject unknown packs before preparing any generated packages.
        let packs = layout.manifest.enabled_packs()?;
        let root = layout.ael_dir.clone();
        let mut ws = layout.compile_graph(snapshot)?;
        ws.packs = packs;
        ws.settings = settings;
        relativize_workspace_locs(&mut ws, &root);
        Ok(ws)
    }

    fn compile_graph(self, snapshot: Option<Snapshot<'_>>) -> Result<Workspace> {
        // Pass 1: Parse `.ael/ext/**/*.k` + live entity `.k` files once with `kcl-parser`,
        // and separately parse `.ael/changes/**/*.k` so import isolation covers every authored
        // file while keeping `change_files` out of Pass-1 live entity discovery.
        let mut diagnostics = Vec::new();
        let mut live_and_ext = self.parse_kcl_files(&self.ext_files, &mut diagnostics)?;
        let live = self.parse_kcl_files(&self.live_files, &mut diagnostics)?;
        live_and_ext.modules.extend(live.modules);
        live_and_ext.failed_files.extend(live.failed_files);
        let changes = self.parse_kcl_files(&self.change_files, &mut diagnostics)?;

        if let Some(snapshot) = &snapshot {
            let mut explicit = self.manifest.dep_paths();
            if !self.manifest.ael.packs.is_empty() {
                explicit.insert("packs".into(), Path::new(".gen/packs"));
            }
            // Collectors and the embedded ontology import `ael` even in workspaces
            // whose authored modules have no imports.
            anyhow::ensure!(snapshot.vendor_empty || explicit.contains_key("ael"));
            anyhow::ensure!(
                !live_and_ext
                    .modules
                    .iter()
                    .chain(&changes.modules)
                    .any(|parsed| { uses_ambient_kcl(parsed, &explicit, snapshot.vendor_empty) }),
                "non-portable KCL import"
            );
        }

        self.check_import_isolation(&live_and_ext.modules, &mut diagnostics);
        self.check_import_isolation(&changes.modules, &mut diagnostics);
        if diagnostics
            .iter()
            .any(|d| d.rule == Rule::SpecImportIsolation)
        {
            return Ok(Workspace::from_diagnostics(diagnostics));
        }

        let hierarchy = SchemaHierarchy::from_modules(&live_and_ext.modules);
        let discovered_context = hierarchy.discover_context(
            live_and_ext
                .modules
                .iter()
                .filter(|m| self.live_files.contains(&m.path)),
        );
        let discovered = hierarchy.discover_entities(&live_and_ext.modules, &mut diagnostics);
        let discovered_binds = hierarchy.discover_impl_binds(&live_and_ext.modules);
        if diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error && d.rule != Rule::SpecSchema)
        {
            return Ok(Workspace::from_diagnostics(diagnostics));
        }

        let entity_by_loc: BTreeMap<SourceLoc, EntityKey> = discovered
            .iter()
            .map(|item| (item.loc.clone(), item.key.clone()))
            .collect();

        let mut failed_live_dirs: BTreeSet<PathBuf> = live_and_ext
            .failed_files
            .iter()
            .filter(|path| self.live_files.contains(path))
            .map(|path| path.parent().unwrap_or(&self.ael_dir).to_path_buf())
            .collect();

        if let Some(snapshot) = &snapshot {
            // Keep the live compiler's editor packages and validation on a miss; skip when
            // `.ael/` is mounted read-only.
            if let Err(err) = snapshot.live.clone().prepare()
                && !is_readonly_io(&err)
            {
                return Err(err);
            }
        }
        let mut prepared = self.prepare()?;
        prepared.portable = snapshot.is_some();

        // Pass 2: Evaluate live entity directories (excluding `.gen/**`, `ext/**`, `changes/**`).
        let bundle =
            prepared.evaluate_live(&entity_by_loc, &mut failed_live_dirs, &mut diagnostics)?;

        let failed_dir_keys: BTreeSet<EntityKey> = if failed_live_dirs.is_empty() {
            BTreeSet::new()
        } else {
            discovered
                .iter()
                .filter(|item| {
                    let dir = item.loc.file.parent().unwrap_or(&prepared.layout.ael_dir);
                    failed_live_dirs.contains(dir)
                })
                .map(|item| item.key.clone())
                .collect()
        };

        let mut declarations = bundle.decode(
            discovered,
            discovered_context,
            discovered_binds,
            &prepared.layout.ael_dir,
        )?;

        // Relativize Context source locations before validation so duplicate diagnostics embed
        // portable repo-relative paths rather than absolute staging or worktree paths.
        if let Some(repo_root) = prepared.layout.ael_dir.parent() {
            for sys in &mut declarations.systems {
                if let Some(loc) = sys.loc.as_mut() {
                    strip_repo_root_prefix(&mut loc.file, repo_root);
                }
            }
            for term in &mut declarations.terms {
                if let Some(loc) = term.loc.as_mut() {
                    strip_repo_root_prefix(&mut loc.file, repo_root);
                }
            }
        }
        let context =
            WorkspaceContext::build(declarations.systems, declarations.terms, &mut diagnostics);

        // Pass 3: Evaluate active change files with `.gen/ael` in scope.
        let active_changes =
            prepared.evaluate_changes(&changes.failed_files, &entity_by_loc, &mut diagnostics)?;

        dedup_schema_diagnostics(&mut diagnostics);

        let mut graph = Graph::build_with_overlays(
            declarations.entities,
            declarations.impl_binds,
            declarations.security_binds,
            prepared.enabled_packs,
            diagnostics,
        );
        if !failed_dir_keys.is_empty() {
            suppress_cascading_unresolved_refs(&mut graph.diagnostics, &failed_dir_keys);
        }

        Ok(Workspace {
            context,
            graph,
            active_changes,
            ..Workspace::default()
        })
    }

    fn parse_kcl_files(
        &self,
        files: &[PathBuf],
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<ParsedBatch> {
        let gen_dir = self.ael_dir.join(".gen");
        let empty_entities = BTreeMap::new();
        let mut modules = Vec::with_capacity(files.len());
        let mut failed_files = BTreeSet::new();
        for file in files {
            let filename = file.to_string_lossy();
            #[expect(
                clippy::arc_with_non_send_sync,
                reason = "kcl_parser::parse_file_with_global_session requires ParseSessionRef"
            )]
            let sess = Arc::new(ParseSession::default());
            let parsed = parse_file_with_global_session(sess.clone(), &filename, None);
            let parse_diags: Vec<KclDiagnostic> =
                sess.1.read().diagnostics.iter().cloned().collect();
            let has_diag_errors =
                !parse_diags.is_empty() || sess.0.diag_handler.has_errors().unwrap_or(false);

            if has_diag_errors {
                let fallback_loc = SourceLoc {
                    file: file.clone(),
                    line: 1,
                };
                let fallback_msg = sess
                    .0
                    .emit_nth_diag_into_string(0)
                    .ok()
                    .flatten()
                    .and_then(Result::ok)
                    .unwrap_or_else(|| format!("KCL syntax error in {}", file.display()));
                diagnostics.extend(kcl_diagnostics_to_ael(
                    &parse_diags,
                    &fallback_msg,
                    &gen_dir,
                    &fallback_loc,
                    &empty_entities,
                ));
                failed_files.insert(file.clone());
                continue;
            }

            let module = parsed.with_context(|| format!("parsing KCL file {}", file.display()))?;
            modules.push(ParsedModule {
                path: file.clone(),
                module,
            });
        }
        Ok(ParsedBatch {
            modules,
            failed_files,
        })
    }
}

fn uses_ambient_kcl(
    parsed: &ParsedModule,
    explicit: &BTreeMap<String, &Path>,
    vendor_empty: bool,
) -> bool {
    parsed.module.body.iter().any(|stmt| {
        let Stmt::Import(import) = &stmt.node else {
            return false;
        };
        let path = import.path.node.as_str();
        let root = path.trim_start_matches('.').split('.').next().unwrap();
        // KCL resolves builtins before its explicit package map. Even `net` has
        // hostname and DNS operations, so its evaluation can vary across invocations.
        matches!(
            root,
            "manifests"
                | "datetime"
                | "yaml"
                | "json"
                | "crypto"
                | "file"
                | "template"
                | "runtime"
                | "net"
                | "kcl_plugin"
        ) || (!vendor_empty
            && !KCL_STDLIB_PACKAGES.contains(&path)
            && (path.starts_with('.') || !explicit.contains_key(root)))
    })
}

enum KclExecOutput {
    Json(String),
    Diagnostics(Vec<Diagnostic>),
}

struct Collection {
    module: &'static str,
    schema: &'static str,
    output: &'static str,
}

const SYSTEMS: Collection = Collection {
    module: "ael",
    schema: "ael.System",
    output: "systems",
};
const TERMS: Collection = Collection {
    module: "ael",
    schema: "ael.Term",
    output: "terms",
};
const ENTITIES: Collection = Collection {
    module: "ael",
    schema: "ael.Entity",
    output: "entities",
};
const IMPL_BINDS: Collection = Collection {
    module: "ael.impl",
    schema: "impl.Bind",
    output: "impl_binds",
};
const SECURITY_BINDS: Collection = Collection {
    module: "packs.security as security",
    schema: "security.Label",
    output: "security_binds",
};

fn live_collector(packs: &BTreeSet<PackId>) -> String {
    let optional = packs.iter().map(|pack| match pack {
        PackId::Security => SECURITY_BINDS,
    });
    let collections = [SYSTEMS, TERMS, ENTITIES, IMPL_BINDS]
        .into_iter()
        .chain(optional);
    let mut seen_imports: BTreeSet<&str> = BTreeSet::new();
    let mut imports = String::new();
    let mut bundle = format!("\n{LIVE_BUNDLE_SELECTOR} = {{\n");
    for Collection {
        module,
        schema,
        output,
    } in collections
    {
        if seen_imports.insert(module) {
            let _ = writeln!(imports, "import {module}");
        }
        let _ = writeln!(bundle, "    {output} = {schema}.instances(True)");
    }
    bundle.push_str("}\n");
    imports + &bundle
}

impl PreparedWorkspace {
    fn materialize_live_collector(&self) -> Result<PathBuf> {
        let path = self.gen_dir.join("_collect.k");
        write_if_changed(&path, &live_collector(&self.enabled_packs))?;
        Ok(path)
    }

    fn materialize_changes_collector(&self) -> Result<PathBuf> {
        let path = self.gen_dir.join("_collect_changes.k");
        write_if_changed(
            &path,
            "import ael.change\n\nael_changes = change.Change.instances(True)\n",
        )?;
        Ok(path)
    }

    fn exec_selector(
        &self,
        k_files: &[PathBuf],
        collector_file: &Path,
        selector: &str,
        fallback_loc: &SourceLoc,
        entity_by_loc: &BTreeMap<SourceLoc, EntityKey>,
    ) -> Result<KclExecOutput> {
        let mut k_filename_list: Vec<String> = k_files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        k_filename_list.push(collector_file.to_string_lossy().into_owned());

        #[cfg_attr(not(target_arch = "wasm32"), expect(unused_mut))]
        let mut external_pkgs: Vec<ExternalPkg> = self
            .deps
            .iter()
            .map(|(pkg_name, pkg_path)| ExternalPkg {
                pkg_name: pkg_name.clone(),
                pkg_path: pkg_path.to_string_lossy().into_owned(),
            })
            .collect();
        #[cfg(target_arch = "wasm32")]
        if !self.layout.ext_files.is_empty() && !self.deps.contains_key("ext") {
            external_pkgs.push(ExternalPkg {
                pkg_name: "ext".to_owned(),
                pkg_path: self
                    .layout
                    .ael_dir
                    .join("ext")
                    .to_string_lossy()
                    .into_owned(),
            });
        }

        let args = ExecProgramArgs {
            work_dir: Some(self.layout.ael_dir.to_string_lossy().into_owned()),
            k_filename_list,
            external_pkgs,
            path_selector: vec![selector.to_string()],
            format: Some("json".to_string()),
            disable_yaml_result: true,
            sort_keys: true,
            ..Default::default()
        };

        #[expect(
            clippy::arc_with_non_send_sync,
            reason = "kcl_runner::exec_program requires ParseSessionRef (Arc<ParseSession>)"
        )]
        let sess = Arc::new(ParseSession::default());
        let result = if self.portable {
            let mut opts = args.get_load_program_options();
            opts.vendor_dirs.clear();
            let paths = args.get_files();
            load_program(sess.clone(), &paths, Some(opts), None)
                .and_then(|loaded| execute(sess, loaded.program, &args))
        } else {
            exec_program(sess, &args)
        };
        match result {
            Ok(exec_res) => {
                if exec_res.err_message.is_empty() {
                    Ok(KclExecOutput::Json(exec_res.json_result))
                } else {
                    Ok(KclExecOutput::Diagnostics(kcl_diagnostics_to_ael(
                        &exec_res.diagnostics,
                        &exec_res.err_message,
                        &self.gen_dir,
                        fallback_loc,
                        entity_by_loc,
                    )))
                }
            }
            Err(err) => {
                if let Some(rendered) = err.downcast_ref::<RenderedError>() {
                    Ok(KclExecOutput::Diagnostics(kcl_diagnostics_to_ael(
                        &rendered.diagnostics,
                        &rendered.message,
                        &self.gen_dir,
                        fallback_loc,
                        entity_by_loc,
                    )))
                } else {
                    Err(err).context("KCL evaluation failed")
                }
            }
        }
    }

    fn evaluate_live(
        &self,
        entity_by_loc: &BTreeMap<SourceLoc, EntityKey>,
        failed_live_dirs: &mut BTreeSet<PathBuf>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<LiveEvalBundle> {
        if self.layout.live_files.is_empty() {
            return Ok(LiveEvalBundle::default());
        }

        let mut by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
        for file in &self.layout.live_files {
            let dir = file.parent().unwrap_or(&self.layout.ael_dir).to_path_buf();
            by_dir.entry(dir).or_default().push(file.clone());
        }

        let collector_path = self.materialize_live_collector()?;
        let mut combined = LiveEvalBundle::default();

        for (dir, mut files) in by_dir {
            if failed_live_dirs.contains(&dir) {
                continue;
            }
            files.sort();

            let dir_loc = SourceLoc {
                file: if files.len() == 1 {
                    files[0].clone()
                } else {
                    dir.clone()
                },
                line: 1,
            };

            let raw_json = match self.exec_selector(
                &files,
                &collector_path,
                LIVE_BUNDLE_SELECTOR,
                &dir_loc,
                entity_by_loc,
            )? {
                KclExecOutput::Json(json) => json,
                KclExecOutput::Diagnostics(diags) => {
                    diagnostics.extend(diags);
                    failed_live_dirs.insert(dir);
                    continue;
                }
            };
            let mut obj = parse_kcl_bundle_json(&raw_json, LIVE_BUNDLE_SELECTOR)?;
            if let Some(Value::Array(arr)) = obj.remove(SYSTEMS.output) {
                combined
                    .systems
                    .extend(arr.into_iter().map(|v| (v, dir.clone(), dir_loc.clone())));
            }
            if let Some(Value::Array(arr)) = obj.remove(TERMS.output) {
                combined
                    .terms
                    .extend(arr.into_iter().map(|v| (v, dir.clone(), dir_loc.clone())));
            }
            if let Some(Value::Array(arr)) = obj.remove(ENTITIES.output) {
                combined.entities.extend(arr);
            }
            if let Some(Value::Array(arr)) = obj.remove(IMPL_BINDS.output) {
                combined
                    .impl_binds
                    .extend(arr.into_iter().map(|v| (v, dir_loc.clone())));
            }
            if let Some(Value::Array(arr)) = obj.remove(SECURITY_BINDS.output) {
                combined
                    .security_binds
                    .extend(arr.into_iter().map(|v| (v, dir_loc.clone())));
            }
        }

        Ok(combined)
    }

    fn evaluate_changes(
        &self,
        failed_change_files: &BTreeSet<PathBuf>,
        entity_by_loc: &BTreeMap<SourceLoc, EntityKey>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<Vec<Change>> {
        if self.layout.change_files.is_empty() {
            return Ok(Vec::new());
        }
        let collector_path = self.materialize_changes_collector()?;

        let mut out = Vec::new();
        let mut seen_ids = BTreeSet::new();
        for file in &self.layout.change_files {
            if failed_change_files.contains(file) {
                continue;
            }
            let file_loc = SourceLoc {
                file: file.clone(),
                line: 1,
            };
            let raw_json = match self
                .exec_selector(
                    std::slice::from_ref(file),
                    &collector_path,
                    CHANGES_SELECTOR,
                    &file_loc,
                    entity_by_loc,
                )
                .with_context(|| format!("evaluating {}", file.display()))?
            {
                KclExecOutput::Json(json) => json,
                KclExecOutput::Diagnostics(diags) => {
                    diagnostics.extend(diags);
                    continue;
                }
            };
            let values = parse_kcl_instances_json(&raw_json, CHANGES_SELECTOR)?;

            for val in values {
                let mut chg: Change = serde_json::from_value(val)
                    .with_context(|| format!("deserializing Change from {}", file.display()))?;
                chg.source_file = Some(file.clone());
                if !seen_ids.insert(chg.id.clone()) {
                    diagnostics.push(
                        Diagnostic::new(
                            Rule::SpecDuplicateId,
                            format!("duplicate active Change id `{}`", chg.id),
                        )
                        .with_loc(Some(file_loc.clone())),
                    );
                }
                for waiver in &chg.waivers {
                    if let Some(diag) = waiver.rule.validate(&chg.id, Some(file_loc.clone())) {
                        diagnostics.push(diag);
                    }
                }
                out.push(chg);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }
}

impl LiveEvalBundle {
    fn decode(
        self,
        discovered: Vec<DiscoveredEntity>,
        discovered_context: Vec<DiscoveredContext>,
        discovered_binds: BTreeMap<EntityKey, Vec<SourceLoc>>,
        ael_dir: &Path,
    ) -> Result<CompiledDeclarations> {
        let mut loc_map: BTreeMap<EntityKey, SourceLoc> = discovered
            .into_iter()
            .map(|item| (item.key, item.loc))
            .collect();

        let mut context_locs: ContextLocPool = BTreeMap::new();
        for item in discovered_context {
            let dir = item.loc.file.parent().unwrap_or(ael_dir).to_path_buf();
            let norm_title = item.title.as_deref().map(normalize_context_key);
            context_locs
                .entry((dir, item.kind))
                .or_default()
                .push((norm_title, item.loc));
        }

        let mut systems = Vec::with_capacity(self.systems.len());
        for (val, dir, fallback_loc) in self.systems {
            let mut sys = decode_system_context(val)?;
            sys.loc = Some(claim_context_loc(
                &mut context_locs,
                dir,
                ContextKind::System,
                &sys.title,
                fallback_loc,
            ));
            systems.push(sys);
        }

        let mut terms = Vec::with_capacity(self.terms.len());
        for (val, dir, fallback_loc) in self.terms {
            let mut term = decode_term(val)?;
            term.loc = Some(claim_context_loc(
                &mut context_locs,
                dir,
                ContextKind::Term,
                &term.title,
                fallback_loc,
            ));
            terms.push(term);
        }

        let mut entities = Vec::with_capacity(self.entities.len());
        for val in self.entities {
            let Value::Object(raw) = val else {
                continue;
            };
            let mut entity = Entity::from_raw_map(raw)
                .map_err(|err| anyhow!("decoding entity from KCL output: {err}"))?;
            entity.loc = loc_map.remove(&entity.key);
            entities.push(entity);
        }

        let mut bind_locs_by_key = discovered_binds;
        let mut impl_binds = Vec::with_capacity(self.impl_binds.len());
        for (val, fallback_loc) in self.impl_binds {
            let mut bind: ImplBinding = serde_json::from_value(val)
                .map_err(|err| anyhow!("decoding impl.Bind from KCL output: {err}"))?;
            let resolved_loc = bind_locs_by_key.get_mut(&bind.target).and_then(|locs| {
                let target_dir = if fallback_loc.file.is_dir() {
                    fallback_loc.file.as_path()
                } else {
                    fallback_loc
                        .file
                        .parent()
                        .unwrap_or(fallback_loc.file.as_path())
                };
                let pos = locs
                    .iter()
                    .position(|loc| loc.file.parent() == Some(target_dir))
                    .unwrap_or(0);
                (!locs.is_empty()).then(|| locs.remove(pos))
            });
            bind.loc = Some(resolved_loc.unwrap_or(fallback_loc));
            impl_binds.push(bind);
        }

        let mut security_binds = Vec::with_capacity(self.security_binds.len());
        for (val, loc) in self.security_binds {
            let mut bind: SecurityBinding = serde_json::from_value(val)
                .map_err(|err| anyhow!("decoding security.Label from KCL output: {err}"))?;
            bind.loc = Some(loc);
            security_binds.push(bind);
        }

        Ok(CompiledDeclarations {
            systems,
            terms,
            entities,
            impl_binds,
            security_binds,
        })
    }
}

type ContextLocPool = BTreeMap<(PathBuf, ContextKind), Vec<(Option<String>, SourceLoc)>>;

fn decode_system_context(mut val: Value) -> Result<SystemContext> {
    if let Value::Object(ref mut map) = val {
        map.retain(|key, _| {
            matches!(
                key.as_str(),
                "title" | "statement" | "description" | "rationale"
            )
        });
    }
    serde_json::from_value(val).map_err(|err| anyhow!("decoding ael.System from KCL output: {err}"))
}

fn decode_term(mut val: Value) -> Result<Term> {
    if let Value::Object(ref mut map) = val {
        map.retain(|key, _| matches!(key.as_str(), "title" | "statement" | "avoid"));
    }
    serde_json::from_value(val).map_err(|err| anyhow!("decoding ael.Term from KCL output: {err}"))
}

fn claim_context_loc(
    pool: &mut ContextLocPool,
    dir: PathBuf,
    kind: ContextKind,
    title: &str,
    fallback_loc: SourceLoc,
) -> SourceLoc {
    let Some(entries) = pool.get_mut(&(dir, kind)) else {
        return fallback_loc;
    };
    let wanted = normalize_context_key(title);
    if let Some(pos) = entries
        .iter()
        .position(|(candidate, _)| candidate.as_deref() == Some(wanted.as_str()))
    {
        return entries.remove(pos).1;
    }
    if let Some(pos) = entries
        .iter()
        .position(|(candidate, _)| candidate.is_none())
    {
        return entries.remove(pos).1;
    }
    if !entries.is_empty() {
        return entries.remove(0).1;
    }
    fallback_loc
}

fn kcl_diagnostics_to_ael(
    kcl_diags: &[KclDiagnostic],
    fallback_msg: &str,
    gen_dir: &Path,
    fallback_loc: &SourceLoc,
    entity_by_loc: &BTreeMap<SourceLoc, EntityKey>,
) -> Vec<Diagnostic> {
    let canonical_gen_dir = gen_dir
        .canonicalize()
        .unwrap_or_else(|_| gen_dir.to_path_buf());
    let mut out = Vec::new();
    let mut seen: BTreeSet<(Option<SourceLoc>, String)> = BTreeSet::new();

    for kcl_diag in kcl_diags {
        if matches!(kcl_diag.level, KclLevel::Warning | KclLevel::Note) {
            continue;
        }
        let loc = extract_kcl_diag_loc(kcl_diag, &canonical_gen_dir, fallback_loc);
        let message = extract_kcl_diag_message(kcl_diag, fallback_msg);
        if !seen.insert((Some(loc.clone()), message.clone())) {
            continue;
        }
        let mut diag = Diagnostic::new(Rule::SpecSchema, message).with_loc(Some(loc.clone()));
        if let Some(entity_key) = entity_by_loc.get(&loc) {
            diag = diag.with_entity(entity_key.clone());
        }
        out.push(diag);
    }

    if out.is_empty() {
        let message = clean_fallback_kcl_message(fallback_msg);
        let mut diag =
            Diagnostic::new(Rule::SpecSchema, message).with_loc(Some(fallback_loc.clone()));
        if let Some(entity_key) = entity_by_loc.get(fallback_loc) {
            diag = diag.with_entity(entity_key.clone());
        }
        out.push(diag);
    }

    out
}

fn extract_kcl_diag_loc(
    kcl_diag: &KclDiagnostic,
    canonical_gen_dir: &Path,
    fallback_loc: &SourceLoc,
) -> SourceLoc {
    for msg in &kcl_diag.messages {
        let pos = &msg.range.0;
        if pos.filename.is_empty() {
            continue;
        }
        let raw_path = PathBuf::from(&pos.filename);
        let canonical_path = raw_path.canonicalize().unwrap_or(raw_path);
        if !canonical_path.starts_with(canonical_gen_dir) {
            return SourceLoc {
                file: canonical_path,
                line: pos.line.max(1),
            };
        }
    }
    fallback_loc.clone()
}

fn extract_kcl_diag_message(kcl_diag: &KclDiagnostic, fallback_msg: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for msg in &kcl_diag.messages {
        let trimmed = msg.message.trim();
        if trimmed.is_empty() || parts.contains(&trimmed) {
            continue;
        }
        parts.push(trimmed);
    }
    if parts.len() > 1 {
        parts.retain(|p| *p != "Instance check failed");
    }
    if parts.is_empty() {
        clean_fallback_kcl_message(fallback_msg)
    } else {
        parts.join(": ")
    }
}

fn clean_fallback_kcl_message(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "KCL schema validation failed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn dedup_schema_diagnostics(diagnostics: &mut Vec<Diagnostic>) {
    let mut seen: BTreeSet<(Option<SourceLoc>, String)> = BTreeSet::new();
    diagnostics.retain(|diag| {
        if diag.rule != Rule::SpecSchema {
            return true;
        }
        seen.insert((diag.loc.clone(), diag.message.clone()))
    });
}

fn suppress_cascading_unresolved_refs(
    diagnostics: &mut Vec<Diagnostic>,
    failed_dir_keys: &BTreeSet<EntityKey>,
) {
    diagnostics.retain(|diag| {
        if diag.rule != Rule::SpecUnresolvedRef {
            return true;
        }
        !is_cascading_unresolved_ref(&diag.message, failed_dir_keys)
    });
}

fn is_cascading_unresolved_ref(message: &str, failed_dir_keys: &BTreeSet<EntityKey>) -> bool {
    const MARKER: &str = "unresolved target ";
    let Some(pos) = message.find(MARKER) else {
        return false;
    };
    let rest = &message[pos + MARKER.len()..];
    let target = rest.split_whitespace().next().unwrap_or("");
    failed_dir_keys.iter().any(|key| key.to_string() == target)
}

fn parse_kcl_bundle_json(raw: &str, selector: &str) -> Result<serde_json::Map<String, Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Map::new());
    }
    let mut val: Value =
        serde_json::from_str(trimmed).context("parsing KCL live bundle JSON output")?;
    if let Value::Object(ref mut obj) = val {
        if let Some(Value::Object(inner)) = obj.remove(selector) {
            return Ok(inner);
        }
        return Ok(std::mem::take(obj));
    }
    bail!("expected JSON object from KCL `{selector}` collector")
}

fn parse_kcl_instances_json(raw: &str, selector: &str) -> Result<Vec<Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('[') {
        let arr: Vec<Value> =
            serde_json::from_str(trimmed).context("parsing KCL JSON array output")?;
        return Ok(arr);
    }

    let stream: Result<Vec<Value>, _> = serde_json::Deserializer::from_str(trimmed)
        .into_iter::<Value>()
        .collect();
    if let Ok(mut values) = stream {
        if values.len() == 1
            && let Value::Object(ref mut obj) = values[0]
            && let Some(Value::Array(arr)) = obj.remove(selector)
        {
            return Ok(arr);
        }
        return Ok(values);
    }

    let wrapped = format!("[{trimmed}]");
    let arr: Vec<Value> =
        serde_json::from_str(&wrapped).context("parsing KCL JSON object sequence output")?;
    Ok(arr)
}

fn strip_repo_root_prefix(path: &mut PathBuf, repo_root: &Path) {
    if let Ok(rel) = path.strip_prefix(repo_root) {
        *path = rel.to_path_buf();
    }
}

/// Normalize every `SourceLoc.file` and `Change.source_file` in `ws` to a repo-relative path
/// (stripping the canonical repository root parent of `ael_dir`) so CLI, MCP, and JSON outputs
/// never leak host-absolute or temporary export paths.
fn relativize_workspace_locs(ws: &mut Workspace, ael_dir: &Path) {
    let Some(repo_root) = ael_dir.parent() else {
        return;
    };
    if let Some(loc) = ws
        .context
        .system
        .as_mut()
        .and_then(|system| system.loc.as_mut())
    {
        strip_repo_root_prefix(&mut loc.file, repo_root);
    }
    for term in &mut ws.context.terms {
        if let Some(loc) = term.loc.as_mut() {
            strip_repo_root_prefix(&mut loc.file, repo_root);
        }
    }
    for entity in ws.graph.entities.values_mut() {
        if let Some(loc) = entity.loc.as_mut() {
            strip_repo_root_prefix(&mut loc.file, repo_root);
        }
    }
    for binding in ws.graph.impl_bindings.values_mut() {
        for loc in &mut binding.locs {
            strip_repo_root_prefix(&mut loc.file, repo_root);
        }
    }
    for diag in &mut ws.graph.diagnostics {
        if let Some(loc) = diag.loc.as_mut() {
            strip_repo_root_prefix(&mut loc.file, repo_root);
        }
    }
    for chg in &mut ws.active_changes {
        if let Some(file) = chg.source_file.as_mut() {
            strip_repo_root_prefix(file, repo_root);
        }
    }
}

/// True when `err` was caused by a permission-denied or read-only-filesystem write.
pub(crate) fn is_readonly_io(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                )
            })
    })
}

#[cfg(test)]
mod tests {

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn live_collector_is_deterministic_with_and_without_security() {
        for packs in [&[][..], &[PackId::Security][..]] {
            let repo = TempDir::new().unwrap();
            let report =
                init_workspace_with_ignores(repo.path(), Some("demo"), packs, &[]).unwrap();
            let mut spec = String::from("import ael\nimport ael.ref\nimport ael.impl\n");
            if !packs.is_empty() {
                spec.push_str("import packs.security as security\n");
            }
            spec.push_str(
                r#"
ael.Component("core") { title = "Core", statement = "Runs jobs." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
"#,
            );
            if !packs.is_empty() {
                spec.push_str(
                    r#"security.Label(ref.component("core")) { privilege = "privileged" }"#,
                );
            }
            fs::write(report.ael_dir.join("system.k"), spec).unwrap();
            let compile = || {
                let layout = WorkspaceLayout::discover(&report.ael_dir).unwrap();
                let ws = layout.compile(None).unwrap();
                assert!(!ws.graph.has_errors(), "{:?}", ws.graph.diagnostics);
                assert_eq!(ws.graph.entities.len(), 1);
                assert_eq!(ws.graph.impl_bindings.len(), 1);
                assert_eq!(ws.graph.security_bindings.len(), packs.len());
                fs::read_to_string(report.ael_dir.join(".gen/_collect.k")).unwrap()
            };
            assert_eq!(compile(), compile());
        }
    }
}
