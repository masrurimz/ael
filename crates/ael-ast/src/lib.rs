//! Grammar-free AST kernel, language-pack traits, Tree-sitter query builders, and symbol index.
//!
//! This crate has zero dependencies on concrete Tree-sitter grammar crates, ecosystem manifest
//! parsers, Git (`gix`), KCL, or `ael-model`. Language packs implement [`Language`] and
//! [`ProjectModel`] against this crate and register into a [`Registry`].

pub mod config;
pub mod core;
pub mod identifiers;
pub mod index;
pub mod model;
pub mod paths;
pub mod query;
pub mod repo_files;
pub mod resolve;
pub mod source;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use crate::config::{
    IndexConfig, SourceRootError, SourceRootValidation, StableDigest, ValidatedSourceRoots,
    normalize_source_root, validate_source_roots,
};
pub use crate::core::*;
pub use crate::identifiers::declaration_identifiers;
pub use crate::index::{FileUpdate, FileUpdateMode, SymbolIndex};
pub use crate::model::{
    AnchorTarget, ByteSpan, DeclDetails, DeclKind, EnabledLanguages, ImportBinding,
    ImportDestination, ImportDetails, ImportMention, ImportRef, ImportResolution, ImportRoute,
    ImportSupport, InvalidRepoPath, LabelSpan, LanguageCapabilities, LanguageId, LanguageLimit,
    LanguageMaturity, LanguageMeta, LineSpan, MappingProvenance, NamedImport, NormalizedSignature,
    PinScheme, ReexportHop, RepoPath, ResolvedExternalImport, ResolvedImportTarget, SchemeHashes,
    SignatureMode, SourceRootHint, SymbolDetails, SymbolKind, SymbolSpan, TestDetection,
    TypeOnlyOrigin,
};
pub use crate::paths::{
    CompiledGlobSet, EXCLUDED_DIRS, IgnoreFilter, dir_of, escape_glob_path, glob_matches,
    glob_specificity, in_repo_scope, normalize_rel_path, normalize_repo_path, strip_repo_prefix,
    strip_utf8_bom, workdir_prefix, workspace_globs,
};
pub use crate::query::parse_tree;
pub use crate::repo_files::{RepoFileKind, RepoFiles};
pub use crate::resolve::{FileFlags, ParseRecoverySummary, ProbeStatus, Role};
pub use crate::source::{
    ContentId, DirSource, LoweringCache, RegularFileProbe, SourceEntry, SourceSet,
};

/// Minimum batch size before fanning out onto Rayon, keeping tiny repos serial.
pub const PARALLEL_THRESHOLD: usize = 16;

/// Map `f` over `items`, fanning out onto Rayon once `items.len() >= PARALLEL_THRESHOLD`.
#[inline]
pub fn maybe_par_map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync + Send) -> Vec<U> {
    use rayon::prelude::*;
    if items.len() < PARALLEL_THRESHOLD {
        items.iter().map(f).collect()
    } else {
        items.par_iter().map(f).collect()
    }
}

/// Return all non-import symbols whose line span intersects any line in `changed_lines`.
#[must_use]
pub fn symbols_touching_lines<'a>(
    symbols: &'a [SymbolSpan],
    changed_lines: &std::collections::BTreeSet<usize>,
) -> Vec<&'a SymbolSpan> {
    symbols
        .iter()
        .filter(|sym| {
            !sym.is_import() && sym.is_production() && sym.intersects_lines(changed_lines)
        })
        .collect()
}
