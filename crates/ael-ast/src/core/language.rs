//! Typed parsing, project context, and incremental import resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use derive_more::Deref;

use crate::RepoPath;
use crate::core::id::{LanguageId, ProjectModelId};
use crate::core::import::{ExternalImport, ImportRef};
use crate::core::project_model::{ModelLoad, ModelStore, ProjectModel};
use crate::core::registry::LanguageMeta;
use crate::model::{DeclKind, SignatureMode, SourceRootHint, SymbolSpan, TypeOnlyOrigin};
use crate::resolve::{FileChange, FileFlags, ProbeStatus, ResolutionOutcome, Role};

/// Read-only view of loaded project models exposed to path classification and advisory hooks.
#[derive(Clone, Copy)]
pub struct ModelViews<'a>(Option<&'a ModelStore>);

impl<'a> ModelViews<'a> {
    pub const fn empty() -> Self {
        Self(None)
    }

    pub const fn new(models: &'a ModelStore) -> Self {
        Self(Some(models))
    }

    pub fn get<M: ProjectModel>(&self) -> Option<&ModelLoad<M::Loaded>> {
        self.0?.try_get::<M>()
    }
}

/// Language-owned Tree-sitter comment, label-scope, hidden-literal, and contract-signature rules.
pub struct SyntaxRules {
    pub comment_kinds: &'static [&'static str],
    pub label_scope_kinds: &'static [&'static str],
    pub anonymous_scope_kinds: &'static [&'static str],
    pub hidden_literal_kinds: &'static [&'static str],
    pub signature_mode: fn(DeclKind) -> SignatureMode,
    pub hash_contract: Option<fn(tree_sitter::Node<'_>, &[u8]) -> String>,
}

impl SyntaxRules {
    pub const DEFAULT: Self = Self {
        comment_kinds: &["comment"],
        label_scope_kinds: &[],
        anonymous_scope_kinds: &[],
        hidden_literal_kinds: &[],
        signature_mode: |_| SignatureMode::Header,
        hash_contract: None,
    };
}

/// Single-file Tree-sitter extraction output returned by [`Language::extract`].
pub struct Extracted<F> {
    pub spans: Vec<SymbolSpan>,
    pub data: F,
    pub flags: FileFlags,
}

impl<F> Extracted<F> {
    pub fn new(spans: Vec<SymbolSpan>, data: F) -> Self {
        Self {
            spans,
            data,
            flags: FileFlags::EMPTY,
        }
    }
}

/// Conservative invalidation scope computed across two index generations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Impact {
    None,
    Files(BTreeSet<RepoPath>),
    Language(LanguageId),
    All,
}

/// Per-language delta passed to [`Language::impact_since`].
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct LanguageDelta {
    pub files: BTreeMap<RepoPath, FileChange>,
    pub probes: BTreeSet<RepoPath>,
    pub models: BTreeSet<ProjectModelId>,
    pub config_changed: bool,
}

impl LanguageDelta {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.probes.is_empty()
            && self.models.is_empty()
            && !self.config_changed
    }
}

/// Read-only repository file view exposed to [`Language::resolve`].
pub trait CoreFileView {
    fn role(&self, path: &str) -> Option<Role>;
    fn contains_production(&self, path: &str) -> bool;
    fn has_indexed(&self, path: &str) -> bool;
    fn probe(&self, path: &str) -> ProbeStatus;
    fn dir_files<'a>(&'a self, dir: &'a str) -> Box<dyn Iterator<Item = &'a str> + 'a>;
    fn production_files_for(&self, lang: LanguageId) -> Box<dyn Iterator<Item = &str> + '_>;
    fn production_files(&self) -> Box<dyn Iterator<Item = &str> + '_>;
    fn files_with_suffix(&self, suffix: &str) -> Vec<String>;
    fn file_spans(&self, path: &str) -> &[SymbolSpan];
    fn file_verification_spans(&self, path: &str) -> &[SymbolSpan];
    fn resolve<'a>(&'a self, name: &str) -> Box<dyn Iterator<Item = &'a SymbolSpan> + 'a>;
}

/// Typed resolution context giving a [`Language`] access to its cross-file `State`,
/// per-file `FileData`, registered project models, and configured `source_roots`.
#[derive(Deref)]
pub struct ResolveCx<'a, L: Language + ?Sized> {
    #[deref]
    pub state: &'a L::State,
    pub file_data: &'a BTreeMap<RepoPath, (Role, Arc<L::FileData>)>,
    pub files: &'a dyn CoreFileView,
    pub models: &'a ModelStore,
    pub roots: &'a [RepoPath],
    pub checkout_root: Option<&'a Path>,
}

impl<'a, L: Language + ?Sized> ResolveCx<'a, L> {
    /// Borrow the cached typed `FileData` for an indexed `file` in this language's slot.
    pub fn file_data(&self, file: &str) -> Option<&'a L::FileData> {
        self.file_data.get(file).map(|(_, data)| data.as_ref())
    }

    /// True if `file` is indexed in this language's slot (production or test).
    pub fn has_slot_file(&self, file: &str) -> bool {
        self.file_data.contains_key(file)
    }

    /// Iterate all indexed files in this language's slot with their role and cached `FileData`.
    pub fn slot_files(&self) -> impl Iterator<Item = (&'a str, Role, &'a L::FileData)> {
        self.file_data
            .iter()
            .map(|(path, (role, data))| (path.as_str(), *role, data.as_ref()))
    }

    /// Search importer-relative directory first, then configured `source_roots` (recording provenance),
    /// then default fallback roots, deduplicating by first occurrence.
    pub fn search_roots<'b, 'p>(
        &'b self,
        first: Option<&'p str>,
        defaults: impl IntoIterator<Item = &'p str>,
    ) -> impl Iterator<Item = (&'p str, Option<&'a RepoPath>)>
    where
        'a: 'p,
        'b: 'p,
    {
        let mut seen = BTreeSet::new();
        first
            .into_iter()
            .map(|dir| (dir, None))
            .chain(self.roots.iter().map(|root| (root.as_str(), Some(root))))
            .chain(defaults.into_iter().map(|dir| (dir, None)))
            .filter(move |(dir, _)| seen.insert(*dir))
    }
}

/// Language pack contract registered into a [`Registry`](crate::core::Registry).
///
/// The registry owns the single-pass Tree-sitter lowering pipeline: UTF-8 lossy decoding (emitting
/// a `LowerIssue` on invalid bytes), `FileFlags::TEST` initialization via
/// [`Self::classify_path`], parsing with [`Self::grammar`], `@ael-label` extraction using
/// [`Self::syntax`], binding each returned [`SymbolSpan`] to [`Self::meta`], hashing the source
/// bytes, and caching the typed result across revisions.
///
/// Implementations supply metadata, pure AST extraction, optional incremental per-repo lookup
/// state, and import resolution hooks.
pub trait Language: Send + Sync + 'static {
    /// Typed per-file output produced by [`Self::extract`] and cached across revisions by content
    /// hash. [`Default`] is used if Tree-sitter returns no syntax tree.
    type FileData: Default + PartialEq + Send + Sync + 'static;

    /// Per-repository lookup state maintained incrementally via [`Self::insert`] and
    /// [`Self::remove`], with optional cache invalidation hooks. Use `()` when stateless.
    type State: Default + Clone + Send + Sync + 'static;

    /// Static descriptor declaring the language ID, file extensions, capabilities, and maturity.
    fn meta(&self) -> &'static LanguageMeta;

    /// Classify a repo-relative path for this language using loaded project models (e.g. Cargo,
    /// Foundry) and language-idiomatic path rules. Works for both indexed and prospective paths,
    /// keeping `extract()` and `LoweringCache` pure and model-independent.
    fn classify_path(&self, _path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        Role::Production
    }

    /// Optional advisory hook for `ael init` / `ael scan`: suggest an explicit `[ael] ignore`
    /// glob for generated, tool-config, or vendored files owned by this ecosystem.
    fn suggested_ignore(&self, _path: &RepoPath, _models: &ModelViews<'_>) -> Option<String> {
        None
    }

    /// Whether this pack implements [`Self::suggested_ignore`]. Used by `ael doc manifest`.
    fn suggests_ignores(&self) -> bool {
        false
    }

    /// Tree-sitter comment, label-scope, hidden-literal, and contract-signature rules.
    ///
    /// Used by the registry for `@ael-label` extraction; packs with custom rules should also pass
    /// `self.syntax()` to their `SpanBuilder`.
    fn syntax(&self) -> &'static SyntaxRules {
        &SyntaxRules::DEFAULT
    }

    /// Project models whose manifests this pack reads through [`ResolveCx::models`].
    ///
    /// Changes to any listed model's fingerprint appear in [`LanguageDelta::models`] and trigger
    /// [`Self::invalidate`].
    fn models(&self) -> &'static [ProjectModelId] {
        &[]
    }

    /// Whether edits to files owned by `provider` (`None` for unrecognized files) should be
    /// included in [`LanguageDelta::files`] when computing [`Self::impact_since`].
    ///
    /// Defaults to watching only this language's own files.
    fn watches_provider(&self, provider: Option<LanguageId>) -> bool {
        provider == Some(self.meta().id)
    }

    /// Tree-sitter grammar used to parse `path`.
    ///
    /// Receives the repository-relative path so multi-grammar packs (such as TypeScript vs. TSX)
    /// can pick the right grammar by extension.
    fn grammar(&self, path: &Path) -> tree_sitter::Language;

    /// Pure single-file extraction from an already-parsed Tree-sitter tree.
    ///
    /// Return symbols, typed [`Self::FileData`], and any language-specific `FileFlags` (such as
    /// `GENERATED` or `DECLARATION`). The registry ORs those flags with `FileFlags::TEST`, extracts
    /// `@ael-label` anchors, and binds each span's language metadata automatically.
    fn extract(
        &self,
        file: &RepoPath,
        source: &str,
        tree: &tree_sitter::Tree,
    ) -> Extracted<Self::FileData>;

    /// Incorporate an indexed file's [`Self::FileData`] into [`Self::State`] for `role`.
    ///
    /// Updating an existing file always calls [`Self::remove`] for the previous entry first.
    fn insert(
        &self,
        _state: &mut Self::State,
        _file: &RepoPath,
        _role: Role,
        _data: &Self::FileData,
    ) {
    }

    /// Remove a previously inserted file's [`Self::FileData`] from [`Self::State`].
    fn remove(
        &self,
        _state: &mut Self::State,
        _file: &RepoPath,
        _role: Role,
        _data: &Self::FileData,
    ) {
    }

    /// Clear or rebuild derived caches in [`Self::State`] after a model in [`Self::models`] or the
    /// set of production files changes.
    fn invalidate(&self, _state: &mut Self::State) {}

    /// Resolve an import span against repository files, models, and configured `source_roots`.
    fn resolve(
        &self,
        _cx: &ResolveCx<'_, Self>,
        _span: &SymbolSpan,
        _import: &ImportRef,
    ) -> ResolutionOutcome {
        ResolutionOutcome::default()
    }

    /// Resolve an import span for scan reporting when it differs from semantic resolution.
    ///
    /// Defaults to [`Self::resolve`].
    fn resolve_for_scan(
        &self,
        cx: &ResolveCx<'_, Self>,
        span: &SymbolSpan,
        import: &ImportRef,
    ) -> ResolutionOutcome {
        self.resolve(cx, span, import)
    }

    /// Extra repository-relative paths to probe on disk for `span` during probe discovery.
    fn probe_candidates(&self, _cx: &ResolveCx<'_, Self>, _span: &SymbolSpan) -> Vec<String> {
        Vec::new()
    }

    /// Optional set of symbol names imported by `span`, when the language tracks symbol-level
    /// imports.
    fn import_names(
        &self,
        _cx: &ResolveCx<'_, Self>,
        _span: &SymbolSpan,
    ) -> Option<BTreeSet<String>> {
        None
    }

    /// Classify whether `span` is an ordinary or type-only import.
    ///
    /// Also compared by the default [`Self::impact_since`] implementation to detect routing drift.
    fn import_type_only_origin(
        &self,
        _cx: &ResolveCx<'_, Self>,
        _span: &SymbolSpan,
    ) -> TypeOnlyOrigin {
        TypeOnlyOrigin::Ordinary
    }

    /// Suggest a missing `[ael.source_roots]` entry for an unresolved external import.
    fn unresolved_source_root_hint(
        &self,
        _cx: &ResolveCx<'_, Self>,
        _ext: &ExternalImport,
    ) -> Option<SourceRootHint> {
        None
    }
}

pub fn impact_since<L: Language + ?Sized>(
    lang: &L,
    before: &ResolveCx<'_, L>,
    after: &ResolveCx<'_, L>,
    delta: &LanguageDelta,
) -> Impact {
    let id = lang.meta().id;
    if before.roots != after.roots {
        return Impact::Language(id);
    }
    let callers = after
        .files
        .production_files_for(id)
        .filter(|file| import_routes_changed(lang, before, after, delta, file))
        .map(RepoPath::new)
        .collect();
    Impact::Files(callers)
}

fn import_routes_changed<L: Language + ?Sized>(
    lang: &L,
    before: &ResolveCx<'_, L>,
    after: &ResolveCx<'_, L>,
    delta: &LanguageDelta,
    file: &str,
) -> bool {
    fn imports<'a>(
        files: &'a dyn CoreFileView,
        file: &str,
    ) -> impl Iterator<Item = &'a SymbolSpan> {
        files
            .file_spans(file)
            .iter()
            .filter(|span| span.is_import() && span.is_production())
    }
    let mut previous = imports(before.files, file);
    for span in imports(after.files, file) {
        let Some(old_span) = previous.next() else {
            return true;
        };
        let relative = span
            .import_ref()
            .is_some_and(|c| c.flags.contains(crate::core::ImportFlags::RELATIVE));
        if delta.is_empty() && !relative {
            continue;
        }
        let (Some(import), Some(old_import)) = (span.import_ref(), old_span.import_ref()) else {
            return true;
        };
        let current = lang.resolve(after, span, import);
        let resolved = &current.resolution;
        if lang
            .meta()
            .capabilities
            .recheck_direct_callers_on_provider_edit
            && resolved
                .files
                .iter()
                .any(|target| delta.files.contains_key(target.file.as_str()))
        {
            return true;
        }
        if relative && resolved.files.is_empty() && resolved.external.is_empty() {
            return true;
        }
        if !delta.is_empty()
            && (current != lang.resolve(before, old_span, old_import)
                || lang.import_type_only_origin(after, span)
                    != lang.import_type_only_origin(before, old_span))
        {
            return true;
        }
    }
    previous.next().is_some()
}
