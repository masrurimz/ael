//! Embedded core ontology materialization (`.gen/ael/`) and built-in opt-in pack materialization
//! (`.gen/packs/`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use ael_model::PackId;
use anyhow::{Context, Result, bail};
use fs_err as fs;
use walkdir::WalkDir;

use crate::layout::{
    KclManifest, PreparedWorkspace, WorkspaceLayout, ensure_gen_dir, ensure_real_dir,
    ensure_real_dir_chain, is_redirect, is_staging_tmp_name, normalize_lexical,
    reject_symlinks_under, write_if_changed,
};

/// KCL edition pinned by embedded ontology and generated packages.
pub const KCL_EDITION: &str = "v0.13.3";

/// Embedded `(relative_path, content)` pairs from `schema/ael/`.
pub const ONTOLOGY_FILES: &[(&str, &str)] = &[
    ("kcl.mod", include_str!("../../../schema/ael/kcl.mod")),
    ("base.k", include_str!("../../../schema/ael/base.k")),
    ("context.k", include_str!("../../../schema/ael/context.k")),
    ("intent.k", include_str!("../../../schema/ael/intent.k")),
    ("arch.k", include_str!("../../../schema/ael/arch.k")),
    ("behavior.k", include_str!("../../../schema/ael/behavior.k")),
    (
        "reasoning.k",
        include_str!("../../../schema/ael/reasoning.k"),
    ),
    ("ref/ref.k", include_str!("../../../schema/ael/ref/ref.k")),
    (
        "impl/bind.k",
        include_str!("../../../schema/ael/impl/bind.k"),
    ),
    (
        "change/change.k",
        include_str!("../../../schema/ael/change/change.k"),
    ),
];

/// Embedded `(pack_id, relative_path, content)` tuples from `schema/packs/`.
pub const PACK_FILES: &[(PackId, &str, &str)] = &[(
    PackId::Security,
    "security/label.k",
    include_str!("../../../schema/packs/security/label.k"),
)];

/// Write all embedded ontology files into `dir`, creating nested subpackage directories if needed
/// and refusing to traverse or overwrite symlinks.
///
/// # Errors
/// Returns an error if `dir` or any descendant is a symlink, or if creating directories or writing
/// any ontology file fails.
pub fn materialize_ontology(dir: &Path) -> Result<()> {
    reject_symlinks_under(dir)?;
    ensure_real_dir(dir)?;
    for (rel_path, content) in ONTOLOGY_FILES {
        if let Some(rel_parent) = Path::new(rel_path).parent()
            && !rel_parent.as_os_str().is_empty()
        {
            ensure_real_dir_chain(dir, rel_parent)?;
        }
        write_if_changed(&dir.join(rel_path), content)?;
    }
    Ok(())
}

/// Materialize `.gen/packs/kcl.mod` and only the enabled built-in pack subpackages under
/// `packs_dir`, refusing to traverse or overwrite symlinks.
///
/// Disabled pack directories left over from earlier runs are removed so disabling a pack takes
/// immediate effect.
///
/// # Errors
/// Returns an error if `packs_dir` or any descendant is a symlink, or if creating directories or
/// writing pack files fails.
pub fn materialize_packs(
    packs_dir: &Path,
    ael_dep: &Path,
    enabled_packs: &BTreeSet<PackId>,
) -> Result<()> {
    reject_symlinks_under(packs_dir)?;
    ensure_real_dir(packs_dir)?;

    let ael_dep_val = toml::Value::String(ael_dep.to_string_lossy().into_owned());
    let kcl_mod = format!(
        "[package]\nname = \"packs\"\nedition = \"{KCL_EDITION}\"\nversion = \"0.1.0\"\n\n[dependencies]\nael = {{ path = {ael_dep_val} }}\n"
    );
    write_if_changed(&packs_dir.join("kcl.mod"), &kcl_mod)?;

    for pack in <PackId as ael_model::VariantArray>::VARIANTS {
        let pack_subdir = packs_dir.join(pack.as_ref());
        if !enabled_packs.contains(pack) {
            match fs::symlink_metadata(&pack_subdir) {
                Ok(meta) if is_redirect(&meta) => {
                    bail!(
                        "refusing to write through symlink {}",
                        pack_subdir.display()
                    );
                }
                Ok(meta) if meta.is_dir() => {
                    fs::remove_dir_all(&pack_subdir).with_context(|| {
                        format!("removing disabled pack dir {}", pack_subdir.display())
                    })?;
                }
                Ok(_) => {
                    fs::remove_file(&pack_subdir).with_context(|| {
                        format!("removing disabled pack entry {}", pack_subdir.display())
                    })?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
    }

    for (pack, rel_path, content) in PACK_FILES {
        if !enabled_packs.contains(pack) {
            continue;
        }
        if let Some(rel_parent) = Path::new(rel_path).parent()
            && !rel_parent.as_os_str().is_empty()
        {
            ensure_real_dir_chain(packs_dir, rel_parent)?;
        }
        write_if_changed(&packs_dir.join(rel_path), content)?;
    }

    Ok(())
}

/// Audit `.ael/.gen/` without following symlinks, rejecting any symlink immediately and removing
/// every file or subdirectory outside the exact compiler-owned allowlist.
///
/// # Errors
/// Returns an error if `gen_dir` or any entry inside it is a symlink, or if pruning fails.
pub(crate) fn prune_gen_dir(
    gen_dir: &Path,
    enabled_packs: &BTreeSet<PackId>,
    include_ael: bool,
    include_packs: bool,
) -> Result<()> {
    reject_symlinks_under(gen_dir)?;

    let mut allowed_files: BTreeSet<PathBuf> = [
        PathBuf::from(".gitignore"),
        PathBuf::from("_collect.k"),
        PathBuf::from("_collect_changes.k"),
    ]
    .into_iter()
    .collect();
    let mut allowed_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    if include_ael {
        allowed_dirs.insert(PathBuf::from("ael"));
        for (rel, _) in ONTOLOGY_FILES {
            let rel_path = Path::new("ael").join(rel);
            insert_parent_dirs(&rel_path, &mut allowed_dirs);
            allowed_files.insert(rel_path);
        }
    }

    if include_packs {
        allowed_dirs.insert(PathBuf::from("packs"));
        allowed_files.insert(PathBuf::from("packs").join("kcl.mod"));
        for (pack, rel, _) in PACK_FILES {
            if !enabled_packs.contains(pack) {
                continue;
            }
            let rel_path = Path::new("packs").join(rel);
            insert_parent_dirs(&rel_path, &mut allowed_dirs);
            allowed_files.insert(rel_path);
        }
    }

    for entry in WalkDir::new(gen_dir)
        .follow_links(false)
        .contents_first(true)
        .sort_by_file_name()
    {
        let entry = match entry {
            Ok(e) => e,
            Err(err)
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err).with_context(|| format!("walking {}", gen_dir.display())),
        };
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if entry.file_type().is_symlink() || is_redirect(&meta) {
            bail!("refusing to write through symlink {}", path.display());
        }
        let rel = path.strip_prefix(gen_dir).unwrap_or(path);
        if meta.is_dir() {
            if !allowed_dirs.contains(rel) {
                match fs::remove_dir_all(path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("pruning unexpected directory {}", path.display())
                        });
                    }
                }
            }
        } else if !allowed_files.contains(rel)
            && !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_staging_tmp_name)
        {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("pruning unexpected file {}", path.display()));
                }
            }
        }
    }

    Ok(())
}

fn insert_parent_dirs(rel_path: &Path, allowed_dirs: &mut BTreeSet<PathBuf>) {
    let mut cur = rel_path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        allowed_dirs.insert(dir.to_path_buf());
        cur = dir.parent();
    }
}

impl WorkspaceLayout {
    /// Validate enabled packs, audit/prune `.ael/.gen/`, materialize `.gen/ael/` and
    /// `.gen/packs/`, and resolve contained `[dependencies]` paths.
    ///
    /// # Errors
    /// Returns an error if any configured pack is unknown, `.ael/.gen/` contains symlinks,
    /// ontology/pack materialization fails, or any path dependency escapes `.ael/`.
    pub(crate) fn prepare(self) -> Result<PreparedWorkspace> {
        let enabled_packs = self.manifest.enabled_packs()?;
        let gen_dir = ensure_gen_dir(&self.ael_dir)?;
        let deps = self.prepare_dependencies(&gen_dir, &enabled_packs)?;
        Ok(PreparedWorkspace {
            layout: self,
            gen_dir,
            enabled_packs,
            deps,
            portable: false,
        })
    }

    /// Prune `.ael/.gen/` to compiler-owned entries, materialize `.gen/ael/` and `.gen/packs/`
    /// for enabled packs, and resolve `[dependencies]` paths while rejecting any path dependency
    /// that escapes `.ael/`.
    fn prepare_dependencies(
        &self,
        gen_dir: &Path,
        enabled_packs: &BTreeSet<PackId>,
    ) -> Result<BTreeMap<String, PathBuf>> {
        let paths = self.manifest.dep_paths();
        let (materialize_ael, materialize_packs_dep) =
            self.manifest.materialized_gen_dirs(enabled_packs);

        prune_gen_dir(
            gen_dir,
            enabled_packs,
            materialize_ael,
            materialize_packs_dep,
        )?;

        if paths.is_empty() && enabled_packs.is_empty() {
            return Ok(BTreeMap::new());
        }

        let canonical_ael_dir = crate::layout::canonicalize_path(&self.ael_dir)
            .with_context(|| format!("resolving AEL directory {}", self.ael_dir.display()))?;

        if materialize_ael {
            materialize_ontology(&gen_dir.join("ael"))?;
        }

        let mut deps = BTreeMap::new();
        for (name, path) in paths {
            if name == "packs" && materialize_packs_dep {
                // Built-in `packs` is always materialized and pinned strictly inside `.ael/.gen/packs`.
                continue;
            }
            let resolved = resolve_contained_dep_path(&canonical_ael_dir, &name, path)?;
            deps.insert(name, resolved);
        }

        if materialize_packs_dep {
            let Some(ael_dep) = deps.get("ael").cloned() else {
                bail!(
                    "could not locate `[dependencies] ael = {{ path = ... }}` in {}",
                    canonical_ael_dir.join("kcl.mod").display()
                );
            };
            // Always write generated built-in packs strictly inside compiler-owned `.ael/.gen/packs`,
            // never into a user-supplied external `[dependencies] packs` path.
            let packs_dir = gen_dir.join("packs");
            materialize_packs(&packs_dir, &ael_dep, enabled_packs)?;
            deps.insert(
                "packs".to_owned(),
                packs_dir.canonicalize().unwrap_or(packs_dir),
            );
        }

        Ok(deps)
    }
}

pub(crate) fn resolve_contained_dep_path(
    canonical_ael_dir: &Path,
    name: &str,
    dep_path: &Path,
) -> Result<PathBuf> {
    let target = canonical_ael_dir.join(dep_path);
    match crate::layout::canonicalize_path(&target) {
        Ok(canonical_target) => {
            if !canonical_target.starts_with(canonical_ael_dir) {
                bail!(
                    "dependency `{name}` path `{}` resolves outside `.ael/` ({}); external path dependencies are not allowed",
                    dep_path.display(),
                    canonical_ael_dir.display()
                );
            }
            Ok(canonical_target)
        }
        Err(err) => {
            let normalized = normalize_lexical(&target);
            if !normalized.starts_with(canonical_ael_dir) {
                bail!(
                    "dependency `{name}` path `{}` escapes `.ael/` ({}); external path dependencies are not allowed",
                    dep_path.display(),
                    canonical_ael_dir.display()
                );
            }
            Err(err).with_context(|| {
                format!(
                    "resolving dependency `{name}` path `{}` inside {}",
                    dep_path.display(),
                    canonical_ael_dir.display()
                )
            })
        }
    }
}

impl KclManifest {
    /// Whether the compiler owns `.gen/ael` and `.gen/packs`.
    pub(crate) fn materialized_gen_dirs(&self, enabled_packs: &BTreeSet<PackId>) -> (bool, bool) {
        let generated = |name: &str| {
            self.dependencies
                .get(name)
                .and_then(|dep| dep.path())
                .is_some_and(|path| is_gen_subpath(path, name))
        };
        (
            generated("ael"),
            !enabled_packs.is_empty() || generated("packs"),
        )
    }
}

pub(crate) fn is_gen_subpath(path: &Path, subdir: &str) -> bool {
    let parts: Vec<&str> = path
        .components()
        .filter_map(|c| match c {
            Component::CurDir => None,
            Component::Normal(s) => s.to_str(),
            _ => Some("\0"),
        })
        .collect();
    parts.as_slice() == [".gen", subdir]
}
