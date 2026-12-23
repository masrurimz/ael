use std::collections::{BTreeMap, BTreeSet};

use crate::core::CatalogSchema;
use crate::{EnabledLanguages, IgnoreFilter, LanguageId, RepoPath};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceRootError {
    #[error("unknown `[ael.source_roots]` resolver `{resolver}`")]
    UnknownResolver { resolver: String },
    #[error("`[ael.source_roots.{resolver}]` requires `{resolver}` to be enabled")]
    DisabledResolver { resolver: String },
    #[error("language `{resolver}` does not support `[ael.source_roots]`")]
    UnsupportedResolver { resolver: String },
    #[error("invalid `[ael.source_roots.{resolver}]` path `{raw}`: {reason}")]
    InvalidPath {
        resolver: String,
        raw: String,
        reason: &'static str,
    },
    #[error("duplicate `[ael.source_roots.{resolver}]` root `{normalized}`")]
    DuplicateRoot {
        resolver: String,
        normalized: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatedSourceRoots(BTreeMap<LanguageId, Vec<RepoPath>>);

impl ValidatedSourceRoots {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, resolver: &str) -> Option<&[RepoPath]> {
        self.0.get(resolver).map(Vec::as_slice)
    }

    pub(crate) fn assert_enabled(&self, languages: &EnabledLanguages) {
        for id in self.0.keys() {
            assert!(
                languages.contains(*id),
                "source roots for disabled language `{id}`"
            );
        }
    }

    pub fn to_map(&self) -> BTreeMap<LanguageId, Vec<RepoPath>> {
        self.0.clone()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceRootValidation {
    pub valid: ValidatedSourceRoots,
    pub errors: Vec<SourceRootError>,
}

pub fn normalize_source_root(raw: &str) -> Result<RepoPath, &'static str> {
    if raw.is_empty() {
        return Err("source root must not be empty");
    }
    if raw.contains(['\0', '\\']) {
        return Err("backslashes and NUL bytes are not allowed");
    }
    if raw.contains(['*', '?', '[', ']', '{', '}']) {
        return Err("glob characters are not allowed in source roots");
    }
    let mut parts = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err("parent traversal (`..`) is not allowed"),
            other => parts.push(other),
        }
    }
    let path = parts.join("/");
    if raw.starts_with('/') || matches!(path.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..]) {
        return Err("expected a repository-relative directory");
    }
    Ok(RepoPath::new(if path.is_empty() { "." } else { &path }))
}

pub fn validate_source_roots(
    raw: &BTreeMap<String, Vec<String>>,
    enabled: &EnabledLanguages,
) -> SourceRootValidation {
    use SourceRootError::*;
    let mut result = SourceRootValidation::default();
    for (resolver, entries) in raw {
        let Some(meta) = enabled.catalog.registered_meta(resolver) else {
            result.errors.push(UnknownResolver {
                resolver: resolver.clone(),
            });
            continue;
        };
        let id = meta.id;
        if !meta.accepts_source_roots || !enabled.contains(id) {
            let resolver = resolver.clone();
            result.errors.push(if meta.accepts_source_roots {
                DisabledResolver { resolver }
            } else {
                UnsupportedResolver { resolver }
            });
            continue;
        }
        let mut roots = Vec::new();
        for entry in entries {
            match normalize_source_root(entry) {
                Err(reason) => result.errors.push(InvalidPath {
                    resolver: resolver.clone(),
                    raw: entry.clone(),
                    reason,
                }),
                Ok(root) if roots.contains(&root) => result.errors.push(DuplicateRoot {
                    resolver: resolver.clone(),
                    normalized: root.to_string(),
                }),
                Ok(root) => roots.push(root),
            }
        }
        if !roots.is_empty() {
            result.valid.0.insert(id, roots);
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexConfig {
    /// Effective patterns that exclude matching sources and manifests from indexing in both tiers.
    pub exclude: IgnoreFilter,
    languages: EnabledLanguages,
    /// Search roots in resolution order, keyed by resolver.
    source_roots: ValidatedSourceRoots,
    pub track_assets: Vec<String>,
}

impl IndexConfig {
    pub fn new(schema: &CatalogSchema) -> Self {
        let mut ids = BTreeSet::new();
        for &meta in &schema.languages {
            if meta.is_default_enabled() {
                ids.insert(meta.id);
            }
        }
        let catalog = crate::core::select_enabled(schema, ids).expect("valid catalog schema");
        Self {
            exclude: IgnoreFilter::default(),
            languages: EnabledLanguages { catalog },
            source_roots: ValidatedSourceRoots::default(),
            track_assets: Vec::new(),
        }
    }

    pub fn from_exclude_filter_in(schema: &CatalogSchema, exclude: IgnoreFilter) -> Self {
        Self {
            exclude,
            ..Self::new(schema)
        }
    }

    pub fn from_exclude_patterns_in(schema: &CatalogSchema, patterns: &[String]) -> Self {
        Self::from_exclude_filter_in(schema, IgnoreFilter::new(patterns.iter().cloned()))
    }

    /// Apply user `[ael] ignore` patterns excluded from source indexing and manifest discovery.
    #[must_use]
    pub fn with_exclude(&self, exclude: IgnoreFilter) -> Self {
        Self {
            exclude,
            ..self.clone()
        }
    }

    /// Select adapters and discard roots for resolvers no longer enabled.
    #[must_use]
    pub fn with_languages(mut self, languages: EnabledLanguages) -> Self {
        self.source_roots.0.retain(|id, _| languages.contains(*id));
        self.languages = languages;
        self
    }

    pub fn languages(&self) -> &EnabledLanguages {
        &self.languages
    }

    pub fn source_roots(&self) -> &ValidatedSourceRoots {
        &self.source_roots
    }

    pub fn try_with_source_roots(
        self,
        raw: &BTreeMap<String, Vec<String>>,
    ) -> Result<Self, Vec<SourceRootError>> {
        let validation = validate_source_roots(raw, &self.languages);
        if !validation.errors.is_empty() {
            return Err(validation.errors);
        }
        Ok(self.with_validated_source_roots(validation.valid))
    }

    /// Validated roots belong to the same revision's enabled resolver set.
    #[must_use]
    pub fn with_validated_source_roots(mut self, roots: ValidatedSourceRoots) -> Self {
        roots.assert_enabled(&self.languages);
        self.source_roots = roots;
        self
    }

    #[must_use]
    pub fn with_track_assets(mut self, track_assets: Vec<String>) -> Self {
        self.track_assets = track_assets;
        self
    }

    /// Identify an index scope independently of its source tree or Git object ID.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut digest = StableDigest::default();
        digest.field(&self.languages.catalog.registry_fingerprint);
        digest.strings(self.exclude.patterns().iter().map(String::as_str));
        digest.strings(self.languages.languages().iter().map(|lang| lang.as_str()));
        digest.count(self.source_roots.0.len());
        for (resolver, roots) in &self.source_roots.0 {
            digest.field(resolver.as_str().as_bytes());
            digest.strings(roots.iter().map(RepoPath::as_str));
        }
        digest.strings(self.track_assets.iter().map(String::as_str));
        digest.finish()
    }
}

// Prefix both collections and individual values so adjacent fields cannot alias.
#[derive(Default)]
pub struct StableDigest(blake3::Hasher);

impl StableDigest {
    pub fn count(&mut self, len: usize) {
        self.0.update(&(len as u64).to_le_bytes());
    }

    pub fn field(&mut self, bytes: &[u8]) {
        self.count(bytes.len());
        self.0.update(bytes);
    }

    pub fn strings<'a>(&mut self, values: impl ExactSizeIterator<Item = &'a str>) {
        self.count(values.len());
        for value in values {
            self.field(value.as_bytes());
        }
    }

    pub fn serde(value: &impl serde::Serialize) -> [u8; 32] {
        let mut digest = Self::default();
        serde_json::to_writer(&mut digest.0, value).expect("serializable routing projection");
        digest.finish()
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LanguageCapabilities, LanguageMaturity, LanguageMeta};

    const fn dummy_meta(
        id: &'static str,
        ext: &'static [&'static str],
        roots: bool,
    ) -> LanguageMeta {
        LanguageMeta {
            id: LanguageId::new(id),
            display_name: id,
            code_fence_tag: id,
            extensions: ext,
            exact_filenames: &[],
            dir_entry_suffixes: &[],
            accepts_dot_anchor_separator: false,
            accepts_source_roots: roots,
            collapse_build_variants: false,
            label_comment_forms: &[],
            notes: &[],
            capabilities: LanguageCapabilities {
                imports: crate::ImportSupport::File,
                test_detection: crate::TestDetection::PathOrNaming,
                known_limits: &[],
                flat_namespace: false,
                precedent_requires_all_names: false,
                recheck_direct_callers_on_provider_edit: false,
            },
            maturity: LanguageMaturity::Stable,
        }
    }

    static RUST_META: LanguageMeta = dummy_meta("rust", &["rs"], false);
    static PY_META: LanguageMeta = dummy_meta("python", &["py"], true);
    static C_META: LanguageMeta = dummy_meta("c", &["c", "h"], true);

    fn test_schema() -> CatalogSchema {
        let languages = vec![&RUST_META, &PY_META, &C_META];
        let language_models = BTreeMap::new();
        let manifests = Vec::new();
        let fingerprint = crate::core::hash_schema(&languages, &language_models, &manifests);
        CatalogSchema {
            languages,
            language_models,
            manifests,
            fingerprint,
        }
    }

    #[test]
    fn fingerprint_tracks_scope_and_root_order() {
        let schema = test_schema();
        let base = IndexConfig::new(&schema);
        let rust = EnabledLanguages {
            catalog: crate::core::select_enabled(&schema, [LanguageId::new("rust")].into())
                .unwrap(),
        };
        let limited = base.clone().with_languages(rust);
        let excluded = limited.with_exclude(IgnoreFilter::new(["fixtures/**".into()]));
        let tracked = limited.clone().with_track_assets(vec!["src/**".into()]);
        let roots = |paths: [&str; 2]| {
            let raw = [("python".into(), paths.map(String::from).to_vec())].into();
            base.clone().try_with_source_roots(&raw).unwrap()
        };
        let ordered = roots(["src", "lib"]);
        let reversed = roots(["lib", "src"]);
        let configs = [&base, &limited, &excluded, &tracked, &ordered, &reversed];
        let hashes = std::collections::BTreeSet::from(configs.map(IndexConfig::fingerprint));
        assert_eq!(hashes.len(), configs.len());
        let cleared = ordered.try_with_source_roots(&BTreeMap::new()).unwrap();
        assert_eq!(base.fingerprint(), cleared.fingerprint());

        let invalid = ["", "/etc", "C:a", "./D:/b", "a\\b", "a\0b", "a/../b", ".."];
        for path in invalid.into_iter().chain(["*", "?", "[", "]", "{", "}"]) {
            assert!(normalize_source_root(path).is_err());
        }
        let paths = ["././lib//./x/", ".", "lib/x", "./"].map(String::from);
        let raw = [("python".into(), paths.to_vec()), ("c".into(), vec![])].into();
        let result = validate_source_roots(&raw, base.languages());
        let expected = ["lib/x", "."].map(RepoPath::new);
        assert_eq!(result.valid.get("python").unwrap(), expected);
        use SourceRootError::{DisabledResolver, DuplicateRoot};
        let duplicate = |path: &str| DuplicateRoot {
            resolver: "python".into(),
            normalized: path.into(),
        };
        assert_eq!(result.errors, ["lib/x", "."].map(duplicate));
        let disabled = validate_source_roots(&raw, &limited.languages);
        assert!(disabled.valid.is_empty());
        let errors = ["c", "python"].map(|id| DisabledResolver {
            resolver: id.into(),
        });
        assert_eq!(disabled.errors, errors);
    }
}
