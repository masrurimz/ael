//! Shared declaration lookup for repository reads. Callers own path confinement.

use fs_err as fs;
use std::io::ErrorKind;
use std::path::Path;

use ael_ast::{SymbolIndex, SymbolKind, SymbolSpan, normalize_rel_path, normalize_repo_path};
use ael_model::views::{ItemError, ItemErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    File(String),
    FileSymbol { file: String, symbol: String },
    Symbol(String),
}

#[derive(Debug)]
pub struct ResolvedTarget<'a> {
    pub canonical: String,
    pub file: String,
    pub symbol: Option<&'a SymbolSpan>,
    pub resolution_note: Option<String>,
}

impl TargetSpec {
    /// Resolve literal paths relative to the caller's workspace, including symlinks.
    pub fn in_workspace(root: &Path, raw: &str) -> Self {
        Self::parse_with_index(raw, |path| root.join(path).symlink_metadata().is_ok(), None)
    }

    /// An existing literal path wins, followed by the longest existing prefix
    /// before a hash. This keeps both files and symbols containing hashes usable.
    pub(crate) fn parse_with_index(
        raw: &str,
        exists: impl Fn(&str) -> bool,
        index: Option<&SymbolIndex>,
    ) -> Self {
        let raw = raw.trim();
        if exists(raw) {
            return Self::File(raw.to_owned());
        }
        let split = raw
            .rmatch_indices('#')
            .find(|(i, _)| *i > 0 && exists(&raw[..*i]))
            .map(|(i, _)| i)
            .or_else(|| {
                raw.match_indices('#').map(|(i, _)| i).find(|&i| {
                    let prefix = &raw[..i];
                    i != 0
                        && !prefix.ends_with("::")
                        && (!prefix.ends_with('.') || prefix.contains(['/', '\\']))
                })
            });
        if let Some(i) = split {
            return Self::FileSymbol {
                file: raw[..i].to_owned(),
                symbol: raw[i + 1..].trim().to_owned(),
            };
        }
        if raw.contains(['/', '\\']) || matches!(raw, "." | "..") {
            return Self::File(raw.to_owned());
        }
        // A prospective root file and a dot-qualified declaration have the same spelling.
        if raw.contains('.')
            && !raw.contains("::")
            && !raw.contains('#')
            && !index.is_some_and(|idx| {
                idx.resolve(raw).next().is_some()
                    || !idx.resolve_verification_target_in(None, raw).is_empty()
            })
        {
            return Self::File(raw.to_owned());
        }
        Self::Symbol(raw.to_owned())
    }

    /// Resolve file targets lexically (including prospective paths). Symbol
    /// targets must identify exactly one indexed declaration.
    pub fn resolve<'a>(&self, index: &'a SymbolIndex) -> Result<ResolvedTarget<'a>, ItemError> {
        let (file, name) = match self {
            Self::File(path) => {
                let file = normalize_repo_path(path).into_owned();
                return Ok(ResolvedTarget {
                    canonical: file.clone(),
                    file,
                    symbol: None,
                    resolution_note: None,
                });
            }
            Self::FileSymbol { file, symbol } => (Some(normalize_repo_path(file)), symbol),
            Self::Symbol(symbol) => (None, symbol),
        };
        let name = name.trim();
        let (production, verification) = match file.as_deref() {
            Some(path) => (
                index.file_all_spans(path),
                index.file_verification_spans(path),
            ),
            None => (index.spans(), index.verification_spans()),
        };
        let mut matches = Vec::new();
        let mut best = 0;
        for span in production.iter().chain(verification) {
            if span.as_decl().is_none() || name.is_empty() {
                continue;
            }
            let rank = if span.canonical_name_eq(name) || span.qualified == name {
                3
            } else if span.matches_anchor(name) || span.matches_package_anchor(name) {
                2
            } else if span.name == name
                || span
                    .qualified
                    .strip_suffix(name)
                    .is_some_and(|p| p.ends_with("::") || p.ends_with('.'))
            {
                1
            } else {
                continue;
            };
            if rank > best {
                matches.clear();
                best = rank;
            }
            if rank == best {
                matches.push(span);
            }
        }
        matches.sort_by_key(|s| (s.file.as_str(), s.bytes.start, s.bytes.end));
        matches.dedup_by_key(|s| (s.file.as_str(), s.bytes.start, s.bytes.end));
        let span = match matches.as_slice() {
            [] => {
                let scope = file
                    .as_deref()
                    .map_or(String::new(), |f| format!(" in `{f}`"));
                return Err(ItemError::new(
                    ItemErrorCode::UnknownTarget,
                    format!(
                        "no symbol matches `{name}`{scope} in the index. Check `ael scan --section fidelity` for indexing limits."
                    ),
                ));
            }
            [span] => *span,
            many => {
                let candidates = many
                    .iter()
                    .map(|s| format!("{}#{} (line {})", s.file, s.qualified, s.start_line()))
                    .collect::<Vec<_>>();
                return Err(ItemError::new(
                    ItemErrorCode::AmbiguousTarget,
                    format!(
                        "ambiguous symbol `{name}`. Candidates:\n  - {}",
                        candidates.join("\n  - ")
                    ),
                ));
            }
        };
        let resolution_note = (span.kind() == SymbolKind::Method).then(|| {
            "Imports identify the enclosing type or file only. Method invocations are not indexed."
                .to_owned()
        });
        Ok(ResolvedTarget {
            canonical: format!("{}#{}", span.file, span.canonical_name()),
            file: span.file.to_string(),
            symbol: Some(span),
            resolution_note,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathState {
    File,
    Directory,
    Prospective,
}

/// Deduplication key for contract requests. Absolute paths require a matching root.
/// Filesystem aliases and symlink confinement are checked during resolution.
#[must_use]
pub fn lexical_path_key(root: Option<&Path>, input: &str) -> Option<String> {
    lexical_path(root, input).ok()
}

fn outside() -> ItemError {
    ItemError::new(
        ItemErrorCode::OutsideRepo,
        "Path escapes the repository root.",
    )
}

fn invalid() -> ItemError {
    ItemError::new(
        ItemErrorCode::InvalidPath,
        "Expected a repository file or directory path.",
    )
}

pub(crate) fn lexical_path<'a>(
    roots: impl IntoIterator<Item = &'a Path>,
    input: &str,
) -> Result<String, ItemError> {
    if input.trim().is_empty() || input.contains('\0') {
        return Err(invalid());
    }
    let input = input.replace('\\', "/");
    let path = Path::new(&input);
    let relative = if path.is_absolute() {
        roots
            .into_iter()
            .find_map(|root| path.strip_prefix(root).ok())
            .ok_or_else(outside)?
            .to_str()
            .ok_or_else(invalid)?
    } else {
        &input
    };
    normalize_rel_path(".", relative).ok_or_else(outside)
}

pub(crate) fn resolve_workspace_path(
    root: &Path,
    alias: Option<&Path>,
    input: &str,
) -> Result<(String, PathState), ItemError> {
    let file = lexical_path(std::iter::once(root).chain(alias), input)?;
    // Resolve the closest existing ancestor so prospective paths cannot escape via symlinks.
    let candidate = root.join(file);
    let mut prefix = candidate.as_path();
    loop {
        match prefix.canonicalize() {
            Ok(resolved) => {
                let rel = resolved.strip_prefix(root).map_err(|_| outside())?;
                let metadata = fs::metadata(&resolved).map_err(ItemError::workspace)?;
                let (path, state) = match (prefix == candidate, metadata.file_type()) {
                    (true, kind) if kind.is_dir() => (rel.to_path_buf(), PathState::Directory),
                    (true, kind) if kind.is_file() => (rel.to_path_buf(), PathState::File),
                    (false, kind) if kind.is_dir() => (
                        rel.join(candidate.strip_prefix(prefix).expect("ancestor prefix")),
                        PathState::Prospective,
                    ),
                    _ => return Err(invalid()),
                };
                let file = path.to_str().ok_or_else(invalid)?;
                return Ok((if file.is_empty() { "." } else { file }.to_owned(), state));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match prefix.symlink_metadata() {
                    Ok(_) => return Err(invalid()),
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(ItemError::workspace(error)),
                }
                if prefix == root {
                    return Err(ItemError::workspace(error));
                }
                prefix = prefix
                    .parent()
                    .expect("candidate is below the workspace root");
            }
            Err(error) if error.kind() == ErrorKind::NotADirectory => return Err(invalid()),
            Err(error) => return Err(ItemError::workspace(error)),
        }
    }
}
