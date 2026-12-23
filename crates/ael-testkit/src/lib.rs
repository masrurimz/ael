//! Hermetic, in-process `gix`-backed repository fixtures shared across AEL test suites.
//!
//! Avoids developer `~/.gitconfig` interference (`commit.gpgsign`, `status.showUntrackedFiles`,
//! `core.autocrlf`) and eliminates duplicated `run_git` / `init_git_repo` preambles across crates.

pub mod contract;
mod git;
pub use git::git_cmd;
use serde_json::Value;
pub mod middleware;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub const KCL_IMPORTS: &str = "import ael\nimport ael.impl\nimport ael.ref";

/// Prefix a spec body with the `ael`, `ael.impl`, and `ael.ref` imports every fixture needs.
#[must_use]
pub fn kcl(body: &str) -> String {
    format!("{KCL_IMPORTS}\n\n{body}")
}

/// The `.ael/` directory of the spec-only fixture `name` under `fixtures/specs/`.
///
/// Compiling writes `.gen/` next to the sources, so copy the directory before compiling it.
#[must_use]
pub fn fixture_spec_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/specs")
        .join(name)
        .join(".ael")
}

/// Hermetic temporary Git + `.ael/` repository fixture.
pub struct TestRepo {
    /// Owns the temporary directory and removes it on drop.
    _dir: TempDir,
    /// The directory's resolved path. On macOS the default temp folder is under `/var`, a link
    /// to `/private/var`, and `ael` reports resolved paths.
    root: PathBuf,
    commit_seq: i64,
}

impl TestRepo {
    /// Create a bare temporary directory without Git initialization.
    ///
    /// # Panics
    /// Panics if temporary directory creation fails.
    #[must_use]
    pub fn non_git() -> Self {
        let dir = TempDir::new().expect("create temp non-git dir");
        Self {
            root: dir
                .path()
                .canonicalize()
                .expect("resolve temp test repo dir"),
            _dir: dir,
            commit_seq: 1_700_000_000,
        }
    }

    /// Root path of the temporary repository on disk.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Join a relative path against the repository root.
    #[must_use]
    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// Write raw bytes to a repository-relative path, creating parent directories as needed.
    ///
    /// # Panics
    /// Panics on filesystem errors.
    pub fn write_bytes(&self, rel: &str, bytes: &[u8]) -> &Self {
        let dest = self.root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&dest, bytes).expect("write fixture file");
        self
    }

    /// Write UTF-8 text to a repository-relative path, creating parent directories as needed.
    pub fn write(&self, rel: &str, content: &str) -> &Self {
        self.write_bytes(rel, content.as_bytes())
    }

    /// Recursively copy all files from `src` into this repository's root, creating parent dirs.
    pub fn copy_dir(&self, src: impl AsRef<Path>) -> &Self {
        let src = src.as_ref();
        let mut stack = vec![src.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("read fixture dir") {
                let entry = entry.expect("read fixture dir entry");
                let path = entry.path();
                let kind = entry.file_type().expect("read fixture entry type");
                if kind.is_dir() {
                    stack.push(path);
                } else if kind.is_file() {
                    let rel = path.strip_prefix(src).expect("strip fixture root");
                    let dest = self.root.join(rel);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent).expect("create parent dirs");
                    }
                    fs::copy(&path, &dest).expect("copy fixture file");
                }
            }
        }
        self
    }

    /// Write a `.ael/<rel>` specification file.
    pub fn spec(&self, rel: &str, content: &str) -> &Self {
        self.write(&format!(".ael/{rel}"), content)
    }

    /// Write a minimal `.ael/kcl.mod` (and `.ael/.gitignore`) configured with optional packs.
    pub fn with_kcl_mod(&self, package_name: &str, packs: &[&str]) -> &Self {
        let mut manifest = format!(
            "[package]\nname = \"{package_name}\"\nedition = \"v0.13.3\"\nversion = \"0.1.0\"\n\n[dependencies]\nael = {{ path = \".gen/ael\" }}\npacks = {{ path = \".gen/packs\" }}\n"
        );
        if !packs.is_empty() {
            let quoted: Vec<String> = packs.iter().map(|p| format!("\"{p}\"")).collect();
            manifest.push_str(&format!("\n[ael]\npacks = [{}]\n", quoted.join(", ")));
        }
        self.spec("kcl.mod", &manifest);
        self.spec(".gitignore", ".gen/\n");
        self
    }

    /// Remove a file from the working tree (ignoring missing files).
    pub fn remove(&self, rel: &str) -> &Self {
        let _ = fs::remove_file(self.root.join(rel));
        self
    }
}

/// Validate the structural Draft 2020-12 keywords emitted for Workbench reports.
pub fn matches_schema(document: &Value, schema: &Value, wire: &Value) -> bool {
    if let Some(accept) = schema.as_bool() {
        return accept;
    }
    if let Some(reference) = schema["$ref"].as_str() {
        let target = document
            .pointer(reference.strip_prefix('#').expect("local ref"))
            .expect("resolved ref");
        return matches_schema(document, target, wire);
    }
    if let Some(options) = schema["anyOf"].as_array() {
        return options
            .iter()
            .any(|opt| matches_schema(document, opt, wire));
    }
    if let Some(options) = schema["oneOf"].as_array() {
        return options
            .iter()
            .filter(|opt| matches_schema(document, opt, wire))
            .count()
            == 1;
    }
    if let Some(constant) = schema.get("const") {
        return constant == wire;
    }
    if let Some(values) = schema["enum"].as_array() {
        return values.contains(wire);
    }
    let type_matches = |kind: &Value| match kind.as_str().expect("type string") {
        "object" => wire.as_object().is_some_and(|object| {
            let required_ok = schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .all(|field| object.contains_key(field.as_str().expect("field name")));
            if !required_ok {
                return false;
            }
            object.iter().all(|(field, value)| {
                if let Some(prop) = schema["properties"].get(field) {
                    return matches_schema(document, prop, value);
                }
                if let Some(additional) = schema.get("additionalProperties") {
                    return matches_schema(document, additional, value);
                }
                true
            })
        }),
        "array" => wire.as_array().is_some_and(|items| {
            items
                .iter()
                .all(|item| matches_schema(document, &schema["items"], item))
        }),
        "string" => wire.is_string(),
        "boolean" => wire.is_boolean(),
        "null" => wire.is_null(),
        "integer" => wire.is_i64() || wire.is_u64(),
        "number" => wire.is_number(),
        other => panic!("unexpected schema type {other}"),
    };
    match &schema["type"] {
        Value::Array(types) => types.iter().any(type_matches),
        kind => type_matches(kind),
    }
}
