//! Persistent cache for portable KCL inputs. A miss evaluates a private copy of exactly the
//! bytes used for its key, so edits during compilation cannot poison an entry.

use crate::layout::WorkspaceLayout;

pub(crate) struct Snapshot<'a> {
    pub(crate) live: &'a WorkspaceLayout,
    pub(crate) vendor_empty: bool,
}

#[cfg(any(windows, target_arch = "wasm32"))]
pub(crate) fn load(ael_dir: &std::path::Path) -> anyhow::Result<ael_model::Workspace> {
    WorkspaceLayout::discover(ael_dir)?.compile(None)
}

#[cfg(unix)]
pub(crate) use native::load;

#[cfg(unix)]
mod native {
    use super::Snapshot;
    use std::borrow::Cow;
    use std::collections::BTreeSet;
    use std::env;
    use std::fs::{self, DirBuilder, File};
    use std::io::{self, Read as _, Write as _};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    use std::path::{Component, Path, PathBuf};

    use ael_model::{Change, Graph, IndexSettings, PackId, Workspace, WorkspaceContext};
    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;
    use walkdir::WalkDir;

    use crate::codegen::{
        ONTOLOGY_FILES, PACK_FILES, is_gen_subpath, prune_gen_dir, resolve_contained_dep_path,
    };
    use crate::compiler::is_readonly_io;
    use crate::layout::{KclManifest, WorkspaceLayout, reject_symlinks_under};

    // Bump whenever evaluation semantics or the private wire representation change.
    const FORMAT: &[u8] = b"ael-kcl-workspace-v8";

    pub(crate) fn load(ael_dir: &Path) -> anyhow::Result<Workspace> {
        if let Some(workspace) = load_portable(ael_dir) {
            return Ok(workspace);
        }
        match WorkspaceLayout::discover(ael_dir)?.compile(None) {
            Ok(workspace) => Ok(workspace),
            Err(err) if is_readonly_io(&err) => compile_staged_readonly(ael_dir).or(Err(err)),
            Err(err) => Err(err),
        }
    }

    fn compile_staged_readonly(ael_dir: &Path) -> anyhow::Result<Workspace> {
        let root = ael_dir.canonicalize()?;
        let (inputs, _) = Inputs::read(&root)?;
        let snapshot = tempfile::Builder::new().prefix("ael-ro-").tempdir()?;
        let staged = inputs.stage(&snapshot)?;
        WorkspaceLayout::discover(&staged)?.compile(None)
    }

    fn load_portable(ael_dir: &Path) -> Option<Workspace> {
        if env::var_os("AEL_NO_CACHE").as_deref() == Some("1".as_ref())
            || env::var_os("KCL_DEBUG_ERROR").is_some()
            || !fs::symlink_metadata(ael_dir).ok()?.is_dir()
        {
            return None;
        }
        let root = ael_dir.canonicalize().ok()?;
        if root.file_name()? != ".ael" || root.to_str().is_none() {
            return None;
        }
        let gen_dir = root.join(".gen");
        if fs::symlink_metadata(&gen_dir).is_ok_and(|meta| !meta.is_dir()) {
            return None;
        }
        reject_symlinks_under(&gen_dir).ok()?;

        let dir = cache_dir(root.parent()?)?;
        dir.to_str()?;
        let (inputs, manifest) = Inputs::read(&root).ok()?;
        let vendor_empty = vendor_is_empty();
        let key = inputs.key(vendor_empty);
        let path = dir.join(format!("{key}.json"));
        if let Some(workspace) = read_entry(&path, &key) {
            sync_live_gen_dir(&root, &gen_dir, &manifest)?;
            return Some(workspace);
        }

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .ok()?;
        let meta = fs::symlink_metadata(&dir).ok()?;
        if !meta.is_dir() || !private_metadata(&meta) || meta.permissions().readonly() {
            return None;
        }
        let layout = WorkspaceLayout::discover(&root).ok()?;
        let snapshot = tempfile::Builder::new()
            .prefix(".inputs-")
            .tempdir_in(dir)
            .ok()?;
        let staged = inputs.stage(&snapshot).ok()?;
        let workspace = WorkspaceLayout::discover(&staged)
            .ok()?
            .compile(Some(Snapshot {
                live: &layout,
                vendor_empty,
            }))
            .ok()?;
        // KCL can embed absolute filenames in its rendered error text. Let the live compile
        // report those errors with their original filenames.
        if workspace.graph.diagnostics.iter().any(|diag| {
            diag.message
                .contains(snapshot.path().to_str().unwrap_or_default())
                || diag.loc.as_ref().is_some_and(|loc| loc.file.is_absolute())
        }) {
            return None;
        }
        let _ = write_entry(&path, &key, &workspace);
        sync_live_gen_dir(&root, &gen_dir, &manifest)?;
        Some(workspace)
    }

    fn sync_live_gen_dir(root: &Path, gen_dir: &Path, manifest: &KclManifest) -> Option<()> {
        let enabled_packs = manifest.enabled_packs().ok()?;
        if !enabled_packs.is_empty() && !gen_dir.join("packs/kcl.mod").is_file() {
            match WorkspaceLayout::discover(root).ok()?.prepare() {
                Ok(_) => return Some(()),
                Err(err) if is_readonly_io(&err) => return Some(()),
                Err(_) => return None,
            }
        }
        if gen_dir.exists() {
            let (include_ael, include_packs) = manifest.materialized_gen_dirs(&enabled_packs);
            if let Err(err) = prune_gen_dir(gen_dir, &enabled_packs, include_ael, include_packs)
                && !is_readonly_io(&err)
            {
                return None;
            }
        }
        Some(())
    }

    enum InputEntry {
        Dir(PathBuf),
        File { path: PathBuf, bytes: Vec<u8> },
    }

    impl InputEntry {
        fn path(&self) -> &Path {
            match self {
                Self::Dir(path) | Self::File { path, .. } => path,
            }
        }
    }

    struct Inputs(Vec<InputEntry>);

    impl Inputs {
        fn read(root: &Path) -> anyhow::Result<(Self, KclManifest)> {
            let manifest_path = root.join("kcl.mod");
            anyhow::ensure!(fs::symlink_metadata(&manifest_path)?.is_file());
            let manifest_bytes = fs::read(manifest_path)?;
            let manifest: KclManifest = toml::from_str(std::str::from_utf8(&manifest_bytes)?)?;
            let mut deps = Vec::new();
            for (name, path) in manifest.dep_paths() {
                if (name == "ael" && is_gen_subpath(path, "ael"))
                    || (name == "packs"
                        && (is_gen_subpath(path, "packs") || !manifest.ael.packs.is_empty()))
                {
                    continue;
                }
                // Keep path resolution inside the copied tree, using the same containment check
                // as preparation. Absolute paths would still point at the live tree after copying.
                anyhow::ensure!(path.components().all(|part| match part {
                    Component::CurDir => true,
                    Component::Normal(name) => name != ".gen" && name != ".git",
                    _ => false,
                }));
                let resolved = resolve_contained_dep_path(root, &name, path)?;
                deps.push(resolved.strip_prefix(root)?.to_path_buf());
            }

            let mut files = Vec::new();
            for entry in WalkDir::new(root)
                .min_depth(1)
                .into_iter()
                .filter_entry(|entry| !matches!(entry.file_name().to_str(), Some(".gen" | ".git")))
            {
                let entry = entry?;
                let relative = entry.path().strip_prefix(root)?;
                anyhow::ensure!(relative.to_str().is_some());
                let kind = entry.file_type();
                // Directory structure participates in KCL's file-versus-package resolution.
                let entry_item = if kind.is_dir() {
                    InputEntry::Dir(relative.to_path_buf())
                } else {
                    anyhow::ensure!(kind.is_file());
                    let bytes = if relative == Path::new("kcl.mod") {
                        manifest_bytes.clone()
                    } else if relative.extension().is_some_and(|ext| ext == "k")
                        || matches!(entry.file_name().to_str(), Some("kcl.mod" | "kcl.mod.lock"))
                        || deps.iter().any(|dep| relative.starts_with(dep))
                    {
                        fs::read(entry.path())?
                    } else {
                        Vec::new()
                    };
                    InputEntry::File {
                        path: relative.to_path_buf(),
                        bytes,
                    }
                };
                files.push(entry_item);
            }
            files.sort_unstable_by(|left, right| left.path().cmp(right.path()));
            anyhow::ensure!(files.iter().any(|entry| matches!(
                entry,
                InputEntry::File { path, .. } if path == Path::new("kcl.mod")
            )));
            Ok((Self(files), manifest))
        }

        fn key(&self, vendor_empty: bool) -> String {
            let mut hasher = blake3::Hasher::new();
            hash_field(&mut hasher, FORMAT);
            hash_field(&mut hasher, env!("CARGO_PKG_VERSION").as_bytes());
            hash_field(&mut hasher, env::consts::ARCH.as_bytes());
            hash_field(&mut hasher, env::consts::OS.as_bytes());
            // Entries with unmapped imports are reusable only without ambient packages.
            hasher.update(&[u8::from(vendor_empty)]);
            hasher.update(&(ONTOLOGY_FILES.len() as u64).to_le_bytes());
            for (path, content) in ONTOLOGY_FILES {
                hash_field(&mut hasher, path.as_bytes());
                hash_field(&mut hasher, content.as_bytes());
            }
            hasher.update(&(PACK_FILES.len() as u64).to_le_bytes());
            for (pack, path, content) in PACK_FILES {
                hash_field(&mut hasher, pack.as_ref().as_bytes());
                hash_field(&mut hasher, path.as_bytes());
                hash_field(&mut hasher, content.as_bytes());
            }
            for entry in &self.0 {
                hash_field(&mut hasher, entry.path().as_os_str().as_encoded_bytes());
                match entry {
                    InputEntry::Dir(_) => {
                        hasher.update(&[0]);
                    }
                    InputEntry::File { bytes, .. } => {
                        hasher.update(&[1]);
                        hash_field(&mut hasher, bytes);
                    }
                }
            }
            hasher.finalize().to_hex().to_string()
        }

        fn stage(self, temp: &TempDir) -> io::Result<PathBuf> {
            let root = temp.path().join(".ael");
            fs::create_dir(&root)?;
            for entry in self.0 {
                match entry {
                    InputEntry::Dir(path) => fs::create_dir(root.join(path))?,
                    InputEntry::File { path, bytes } => fs::write(root.join(path), bytes)?,
                }
            }
            Ok(root)
        }
    }

    fn hash_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }

    fn absolute_env(name: &str) -> Option<PathBuf> {
        env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    }

    fn vendor_is_empty() -> bool {
        // KCL checks both the explicit package map and the ambient vendor directory for
        // internal imports. A vendor package can shadow an otherwise identical workspace.
        let vendor = if env::var_os("KCL_PKG_PATH").is_some() {
            absolute_env("KCL_PKG_PATH")
        } else {
            absolute_env("HOME").map(|home| home.join(".kcl/kpm"))
        };
        vendor.is_some_and(|path| match fs::read_dir(path) {
            Ok(mut entries) => entries.next().is_none(),
            Err(err) => err.kind() == io::ErrorKind::NotFound,
        })
    }

    fn cache_dir(repo_root: &Path) -> Option<PathBuf> {
        let path = absolute_env("XDG_CACHE_HOME")
            .or_else(|| absolute_env("HOME").map(|home| home.join(".cache")))
            .map_or_else(
                || {
                    env::temp_dir()
                        .join(format!("ael-{}", rustix::process::getuid().as_raw()))
                        .join("kcl")
                },
                |root| root.join("ael/kcl"),
            );
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return None;
        }
        // Resolve existing ancestors before any mkdir, including symlinked cache homes.
        for ancestor in path.ancestors() {
            match ancestor.canonicalize() {
                Ok(real) => {
                    let dir = real.join(path.strip_prefix(ancestor).unwrap());
                    return (!dir.starts_with(repo_root)).then_some(dir);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        None
    }

    fn private_metadata(meta: &fs::Metadata) -> bool {
        meta.uid() == rustix::process::getuid().as_raw() && meta.mode() & 0o022 == 0
    }

    #[derive(Serialize, Deserialize)]
    struct CachedWorkspace<'a> {
        #[serde(default)]
        context: Cow<'a, WorkspaceContext>,
        graph: Cow<'a, Graph>,
        changes: Vec<CachedChange<'a>>,
        packs: Cow<'a, BTreeSet<PackId>>,
        settings: Cow<'a, IndexSettings>,
    }

    #[derive(Serialize, Deserialize)]
    struct CachedChange<'a> {
        change: Cow<'a, Change>,
        // The public Change wire format omits this compiler-owned provenance.
        source_file: Option<Cow<'a, Path>>,
    }

    fn read_entry(path: &Path, key: &str) -> Option<Workspace> {
        let directory = fs::symlink_metadata(path.parent()?).ok()?;
        if !directory.is_dir() || !private_metadata(&directory) {
            return None;
        }
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .ok()?;
        let mut file = File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file() || !private_metadata(&meta) {
            return None;
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        // The writer uses the fixed JSON envelope ["<64 hex digits>",<workspace>].
        // Check the raw payload before decoding it, without a second JSON parse.
        let (digest, rest) = bytes.strip_prefix(b"[\"")?.split_at_checked(64)?;
        let payload = rest.strip_prefix(b"\",")?.strip_suffix(b"]")?;
        if digest != entry_digest(key, payload).to_hex().as_bytes() {
            return None;
        }
        let wire: CachedWorkspace<'_> = serde_json::from_slice(payload).ok()?;
        Some(Workspace {
            context: wire.context.into_owned(),
            graph: wire.graph.into_owned(),
            active_changes: wire
                .changes
                .into_iter()
                .map(|cached| {
                    let mut change = cached.change.into_owned();
                    change.source_file = cached.source_file.map(Cow::into_owned);
                    change
                })
                .collect(),
            packs: wire.packs.into_owned(),
            settings: wire.settings.into_owned(),
        })
    }

    fn write_entry(path: &Path, key: &str, workspace: &Workspace) -> anyhow::Result<()> {
        let wire = CachedWorkspace {
            context: Cow::Borrowed(&workspace.context),
            graph: Cow::Borrowed(&workspace.graph),
            changes: workspace
                .active_changes
                .iter()
                .map(|change| CachedChange {
                    change: Cow::Borrowed(change),
                    source_file: change.source_file.as_deref().map(Cow::Borrowed),
                })
                .collect::<Vec<_>>(),
            packs: Cow::Borrowed(&workspace.packs),
            settings: Cow::Borrowed(workspace.index_settings()),
        };
        let payload = serde_json::to_vec(&wire)?;
        let digest = entry_digest(key, &payload);
        let mut tmp = tempfile::Builder::new()
            .prefix(&format!("{key}.{}.", std::process::id()))
            .suffix(".tmp")
            .tempfile_in(path.parent().unwrap())?;
        write!(tmp, "[\"{digest}\",")?;
        tmp.write_all(&payload)?;
        tmp.write_all(b"]")?;
        tmp.persist(path)?;
        Ok(())
    }

    fn entry_digest(key: &str, payload: &[u8]) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(key.as_bytes());
        hasher.update(payload);
        hasher.finalize()
    }

    #[test]
    fn manifest_gates_survive_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        DirBuilder::new().mode(0o700).create(&cache).unwrap();
        let path = cache.join("entry");
        let parse = |gate: &str| {
            toml::from_str::<KclManifest>(&format!("[ael]\nexperimental = [\"{gate}\"]"))
                .unwrap()
                .experimental_gates()
        };
        let ws = Workspace {
            settings: IndexSettings {
                experimental: parse("lang:rust").unwrap(),
                ignore: vec!["tests/**".into()],
                source_roots: [("python".into(), vec!["src".into(), "lib".into()])].into(),
                track_assets: vec!["assets/**".into()],
            },
            ..Workspace::default()
        };
        write_entry(&path, "demo", &ws).unwrap();
        let cached = read_entry(&path, "demo").unwrap();
        assert_eq!(
            cached.settings.experimental,
            BTreeSet::from([ael_model::FeatureGate::Lang("rust".into())])
        );
        assert_eq!(cached.index_settings(), ws.index_settings());
        for gate in ["pack:bogus", "badgate", "lang:Rust", "lang:1x", "lang:"] {
            let error = parse(gate).unwrap_err().to_string();
            assert!(
                error.contains(gate) && error.contains("[ael] experimental"),
                "{error}"
            );
        }
    }
}
