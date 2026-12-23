//! Language registry, static metadata schema, and opaque per-language slots.

use std::any::Any;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use crate::RepoPath;
use crate::core::id::{LanguageId, ProjectModelId};
use crate::core::import::{ExternalImport, ImportRef};
use crate::core::language::{
    CoreFileView, Impact, Language, LanguageDelta, ModelViews, ResolveCx, SyntaxRules,
};
use crate::core::project_model::{ManifestPattern, ModelStore, ProjectModel};
use crate::model::{
    LabelSpan, LanguageCapabilities, LanguageMaturity, SourceRootHint, SymbolSpan, TypeOnlyOrigin,
};
use crate::query::{NodeExt, extract_comment_labels_from_tree, parse_tree};
use crate::resolve::{FileFlags, LowerIssue, ParseRecoverySummary, ResolutionOutcome, Role};

/// Static descriptor for a language pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageMeta {
    pub id: LanguageId,
    pub display_name: &'static str,
    pub code_fence_tag: &'static str,
    pub extensions: &'static [&'static str],
    pub exact_filenames: &'static [&'static str],
    pub dir_entry_suffixes: &'static [&'static str],
    pub accepts_dot_anchor_separator: bool,
    pub accepts_source_roots: bool,
    pub collapse_build_variants: bool,
    pub label_comment_forms: &'static [&'static str],
    pub notes: &'static [&'static str],
    pub capabilities: LanguageCapabilities,
    pub maturity: LanguageMaturity,
}

impl LanguageMeta {
    pub const fn is_default_enabled(&self) -> bool {
        matches!(self.maturity, LanguageMaturity::Stable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogBindError {
    #[error("unknown experimental language `lang:{0}`")]
    UnknownLanguage(String),
    #[error("extension `.{extension}` is claimed by both `{first}` and `{second}`")]
    DuplicateExtension {
        extension: &'static str,
        first: LanguageId,
        second: LanguageId,
    },
    #[error("exact filename `{filename}` is claimed by both `{first}` and `{second}`")]
    DuplicateFilename {
        filename: &'static str,
        first: LanguageId,
        second: LanguageId,
    },
}

/// Content-hashable single-file parse output cached across revisions.
///
/// `data` holds the owning language's opaque [`Language::FileData`] token; only that language's
/// slot ever downcasts it.
#[derive(Clone)]
pub struct ParsedFile {
    pub file: RepoPath,
    pub language: LanguageId,
    pub flags: FileFlags,
    pub digest: blake3::Hash,
    pub spans: Arc<[SymbolSpan]>,
    pub labels: Arc<[LabelSpan]>,
    pub issues: Vec<LowerIssue>,
    pub parse_recovery: Option<ParseRecoverySummary>,
    pub data: Arc<dyn Any + Send + Sync>,
}

/// Pure metadata describing a registry's languages and manifest patterns.
#[derive(Debug, Clone)]
pub struct CatalogSchema {
    pub languages: Vec<&'static LanguageMeta>,
    pub language_models: BTreeMap<LanguageId, &'static [ProjectModelId]>,
    pub manifests: Vec<ManifestPattern>,
    pub fingerprint: [u8; 32],
}

impl CatalogSchema {
    pub fn language_for_path(&self, path: &Path) -> Option<&'static LanguageMeta> {
        language_for_path_in(&self.languages, path)
    }

    pub fn recognizes_path(&self, path: &Path) -> bool {
        self.language_for_path(path).is_some()
    }

    pub fn matches_manifest(&self, path: &str) -> bool {
        self.manifests.iter().any(|p| p.matches(path))
    }

    pub fn meta(&self, id: LanguageId) -> Option<&'static LanguageMeta> {
        self.languages.iter().copied().find(|m| m.id == id)
    }

    pub fn language_id(&self, raw: &str) -> Option<LanguageId> {
        self.languages
            .iter()
            .map(|m| m.id)
            .find(|id| id.as_str() == raw)
    }
}

/// Read-only view passed to slot resolution hooks.
#[derive(Clone, Copy)]
pub struct SlotCx<'a> {
    pub models: &'a ModelStore,
    pub files: &'a dyn CoreFileView,
    pub roots: &'a [RepoPath],
    pub checkout_root: Option<&'a Path>,
}

pub(crate) trait LangSlot: Send + Sync {
    fn clone_box(&self) -> Box<dyn LangSlot>;
    fn insert(&mut self, file: &RepoPath, role: Role, data: &Arc<dyn Any + Send + Sync>);
    fn remove(&mut self, file: &RepoPath);
    fn invalidate(&mut self);
    fn as_any(&self) -> &dyn Any;
    fn same(&self, other: &dyn LangSlot) -> bool;
    fn classify_path(&self, path: &RepoPath, models: ModelViews<'_>) -> Role;
    fn suggested_ignore(&self, path: &RepoPath, models: ModelViews<'_>) -> Option<String>;
    fn impact_since(
        &self,
        before: &dyn LangSlot,
        bcx: SlotCx<'_>,
        acx: SlotCx<'_>,
        delta: &LanguageDelta,
    ) -> Impact;
    fn resolve(&self, cx: SlotCx<'_>, span: &SymbolSpan, import: &ImportRef) -> ResolutionOutcome;
    fn resolve_for_scan(
        &self,
        cx: SlotCx<'_>,
        span: &SymbolSpan,
        import: &ImportRef,
    ) -> ResolutionOutcome;
    fn probe_candidates(&self, cx: SlotCx<'_>, span: &SymbolSpan) -> Vec<String>;
    fn import_names(&self, cx: SlotCx<'_>, span: &SymbolSpan) -> Option<BTreeSet<String>>;
    fn import_type_only_origin(&self, cx: SlotCx<'_>, span: &SymbolSpan) -> TypeOnlyOrigin;
    fn unresolved_source_root_hint(
        &self,
        cx: SlotCx<'_>,
        ext: &ExternalImport,
    ) -> Option<SourceRootHint>;
}

impl Clone for Box<dyn LangSlot> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

struct TypedSlot<L: Language> {
    lang: Arc<L>,
    state: L::State,
    data: BTreeMap<RepoPath, (Role, Arc<L::FileData>)>,
}

impl<L: Language> TypedSlot<L> {
    fn new(lang: Arc<L>) -> Self {
        Self {
            lang,
            state: L::State::default(),
            data: BTreeMap::new(),
        }
    }

    fn cx<'a>(&'a self, cx: SlotCx<'a>) -> ResolveCx<'a, L> {
        ResolveCx {
            state: &self.state,
            file_data: &self.data,
            files: cx.files,
            models: cx.models,
            roots: cx.roots,
            checkout_root: cx.checkout_root,
        }
    }
}

impl<L: Language> LangSlot for TypedSlot<L> {
    fn clone_box(&self) -> Box<dyn LangSlot> {
        Box::new(Self {
            lang: self.lang.clone(),
            state: self.state.clone(),
            data: self.data.clone(),
        })
    }

    fn insert(&mut self, file: &RepoPath, role: Role, data: &Arc<dyn Any + Send + Sync>) {
        self.remove(file);
        let typed = Arc::clone(data)
            .downcast::<L::FileData>()
            .unwrap_or_else(|_| {
                panic!(
                    "ParsedFile data type mismatch for `{}`",
                    self.lang.meta().id
                )
            });
        self.lang.insert(&mut self.state, file, role, &typed);
        self.data.insert(file.clone(), (role, typed));
    }

    fn remove(&mut self, file: &RepoPath) {
        if let Some((role, data)) = self.data.remove(file) {
            self.lang.remove(&mut self.state, file, role, &data);
        }
    }

    fn invalidate(&mut self) {
        self.lang.invalidate(&mut self.state);
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn same(&self, other: &dyn LangSlot) -> bool {
        let Some(other) = other.as_any().downcast_ref::<Self>() else {
            return false;
        };
        self.data.len() == other.data.len()
            && self
                .data
                .iter()
                .zip(&other.data)
                .all(|((pa, (ta, da)), (pb, (tb, db)))| {
                    pa == pb && ta == tb && (Arc::ptr_eq(da, db) || da == db)
                })
    }

    fn classify_path(&self, path: &RepoPath, models: ModelViews<'_>) -> Role {
        self.lang.classify_path(path, &models)
    }

    fn suggested_ignore(&self, path: &RepoPath, models: ModelViews<'_>) -> Option<String> {
        self.lang.suggested_ignore(path, &models)
    }

    fn impact_since(
        &self,
        before: &dyn LangSlot,
        bcx: SlotCx<'_>,
        acx: SlotCx<'_>,
        delta: &LanguageDelta,
    ) -> Impact {
        let Some(before) = before.as_any().downcast_ref::<Self>() else {
            return Impact::Language(self.lang.meta().id);
        };
        super::language::impact_since(&*self.lang, &before.cx(bcx), &self.cx(acx), delta)
    }

    fn resolve(&self, cx: SlotCx<'_>, span: &SymbolSpan, import: &ImportRef) -> ResolutionOutcome {
        self.lang.resolve(&self.cx(cx), span, import)
    }

    fn resolve_for_scan(
        &self,
        cx: SlotCx<'_>,
        span: &SymbolSpan,
        import: &ImportRef,
    ) -> ResolutionOutcome {
        self.lang.resolve_for_scan(&self.cx(cx), span, import)
    }

    fn probe_candidates(&self, cx: SlotCx<'_>, span: &SymbolSpan) -> Vec<String> {
        self.lang.probe_candidates(&self.cx(cx), span)
    }

    fn import_names(&self, cx: SlotCx<'_>, span: &SymbolSpan) -> Option<BTreeSet<String>> {
        self.lang.import_names(&self.cx(cx), span)
    }

    fn import_type_only_origin(&self, cx: SlotCx<'_>, span: &SymbolSpan) -> TypeOnlyOrigin {
        self.lang.import_type_only_origin(&self.cx(cx), span)
    }

    fn unresolved_source_root_hint(
        &self,
        cx: SlotCx<'_>,
        ext: &ExternalImport,
    ) -> Option<SourceRootHint> {
        self.lang.unresolved_source_root_hint(&self.cx(cx), ext)
    }
}

trait LangEntry: Send + Sync {
    fn meta(&self) -> &'static LanguageMeta;
    fn models(&self) -> &'static [ProjectModelId];
    fn watches_provider(&self, provider: Option<LanguageId>) -> bool;
    fn classify_path(&self, path: &RepoPath, models: ModelViews<'_>) -> Role;
    fn suggests_ignores(&self) -> bool;
    fn parse(&self, file: &RepoPath, bytes: &[u8]) -> ParsedFile;
    fn grammar(&self, path: &Path) -> tree_sitter::Language;
    fn syntax(&self) -> &'static SyntaxRules;
    fn new_slot(&self) -> Box<dyn LangSlot>;
    #[cfg(feature = "test-support")]
    fn assert_valid_syntax_rules(&self);
}

struct TypedEntry<L: Language>(Arc<L>);

impl<L: Language> LangEntry for TypedEntry<L> {
    fn meta(&self) -> &'static LanguageMeta {
        self.0.meta()
    }
    fn models(&self) -> &'static [ProjectModelId] {
        self.0.models()
    }
    fn watches_provider(&self, provider: Option<LanguageId>) -> bool {
        self.0.watches_provider(provider)
    }
    fn classify_path(&self, path: &RepoPath, models: ModelViews<'_>) -> Role {
        self.0.classify_path(path, &models)
    }
    fn suggests_ignores(&self) -> bool {
        self.0.suggests_ignores()
    }
    fn parse(&self, file: &RepoPath, bytes: &[u8]) -> ParsedFile {
        lower_file(&*self.0, file, bytes)
    }
    fn grammar(&self, path: &Path) -> tree_sitter::Language {
        self.0.grammar(path)
    }
    fn syntax(&self) -> &'static SyntaxRules {
        self.0.syntax()
    }
    fn new_slot(&self) -> Box<dyn LangSlot> {
        Box::new(TypedSlot::new(self.0.clone()))
    }
    #[cfg(feature = "test-support")]
    fn assert_valid_syntax_rules(&self) {
        let meta = self.0.meta();
        let syntax = self.0.syntax();
        let paths: Vec<String> = meta
            .extensions
            .iter()
            .map(|ext| format!("probe.{ext}"))
            .chain(meta.exact_filenames.iter().map(|name| (*name).to_owned()))
            .collect();
        let grammars: Vec<_> = paths
            .iter()
            .map(|path| self.0.grammar(Path::new(path)))
            .collect();
        assert!(
            !grammars.is_empty(),
            "language `{}` declares neither extensions nor exact_filenames",
            meta.id
        );
        assert!(
            !syntax.comment_kinds.is_empty(),
            "language `{}` SyntaxRules.comment_kinds must not be empty",
            meta.id
        );
        assert!(
            !syntax.label_scope_kinds.is_empty(),
            "language `{}` SyntaxRules.label_scope_kinds must not be empty",
            meta.id
        );
        let named_scopes: BTreeSet<&str> = syntax.label_scope_kinds.iter().copied().collect();
        let anon_scopes: BTreeSet<&str> = syntax.anonymous_scope_kinds.iter().copied().collect();
        assert!(
            named_scopes.is_disjoint(&anon_scopes),
            "language `{}` SyntaxRules.label_scope_kinds and anonymous_scope_kinds overlap",
            meta.id
        );
        for (field, kinds) in [
            ("comment_kinds", syntax.comment_kinds),
            ("label_scope_kinds", syntax.label_scope_kinds),
            ("anonymous_scope_kinds", syntax.anonymous_scope_kinds),
            ("hidden_literal_kinds", syntax.hidden_literal_kinds),
        ] {
            let mut seen = BTreeSet::new();
            for &kind in kinds {
                assert!(
                    seen.insert(kind),
                    "language `{}` SyntaxRules.{field} contains duplicate `{kind}`",
                    meta.id
                );
                assert!(
                    grammars
                        .iter()
                        .any(|lang| lang.id_for_node_kind(kind, true) != 0),
                    "language `{}` SyntaxRules.{field} contains unknown named node kind `{kind}` across {paths:?}",
                    meta.id
                );
            }
        }
    }
}

fn lower_file<L: Language + ?Sized>(lang: &L, file: &RepoPath, bytes: &[u8]) -> ParsedFile {
    let meta = lang.meta();
    let source = String::from_utf8_lossy(bytes);
    let path = Path::new(file.as_str());
    let mut flags = if lang.classify_path(file, &ModelViews::empty()) == Role::Test {
        FileFlags::TEST
    } else {
        FileFlags::EMPTY
    };
    let mut issues = Vec::new();
    if matches!(source, Cow::Owned(_)) {
        issues.push(LowerIssue {
            file: file.clone(),
            message: "Invalid UTF-8 bytes were replaced during source analysis".into(),
        });
    }
    let mut parse_recovery = None;
    let (mut spans, labels, data) = if let Some(tree) = parse_tree(&lang.grammar(path), &source) {
        let has_error = tree.root_node().has_error();
        if has_error {
            flags.insert(FileFlags::RECOVERED_SYNTAX_ERROR);
        }
        let extracted = lang.extract(file, &source, &tree);
        flags.insert(extracted.flags);
        let labels =
            extract_comment_labels_from_tree(tree.root_node(), path, &source, lang.syntax());
        if has_error {
            parse_recovery = Some(parse_recovery_summary(
                tree.root_node(),
                &source,
                &extracted.spans,
            ));
        }
        (extracted.spans, labels, extracted.data)
    } else {
        flags.insert(FileFlags::PARSE_FAILED);
        (Vec::new(), Vec::new(), L::FileData::default())
    };
    for span in &mut spans {
        span.lang = Some(crate::model::SpanLanguage {
            id: meta.id,
            dot_anchors: meta.accepts_dot_anchor_separator,
            collapse_variants: meta.collapse_build_variants,
        });
    }
    ParsedFile {
        file: file.clone(),
        language: meta.id,
        flags,
        digest: blake3::hash(bytes),
        spans: spans.into(),
        labels: labels.into(),
        issues,
        parse_recovery,
        data: Arc::new(data),
    }
}

fn parse_recovery_summary(
    root: tree_sitter::Node<'_>,
    source: &str,
    spans: &[SymbolSpan],
) -> ParseRecoverySummary {
    let mut first_error_line = 0usize;
    let mut error_nodes = 0usize;
    let mut missing_nodes = 0usize;
    let mut error_ranges = Vec::new();
    root.walk_preorder(|node| {
        if node.is_error() || node.is_missing() {
            let line = node.start_position().row + 1;
            first_error_line = if first_error_line == 0 {
                line
            } else {
                first_error_line.min(line)
            };
            error_nodes += usize::from(node.is_error());
            missing_nodes += usize::from(node.is_missing());
            error_ranges.push((node.start_byte(), node.end_byte()));
        }
        true
    });
    let decls: Vec<_> = spans
        .iter()
        .filter_map(|span| span.as_decl().map(|decl| (span, decl)))
        .collect();
    let intersects_declaration_header = decls.iter().any(|(span, decl)| {
        let start = span.bytes.start.min(source.len());
        let end = decl
            .body
            .map_or(span.bytes.end, |body| body.start)
            .clamp(start, source.len());
        error_ranges
            .iter()
            .any(|&(e_start, e_end)| byte_ranges_overlap(e_start, e_end, start, end))
    });
    ParseRecoverySummary {
        first_error_line: first_error_line.max(1),
        error_nodes,
        missing_nodes,
        retained_declarations: decls.len(),
        intersects_declaration_header,
    }
}

fn byte_ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    if a_start == a_end {
        return b_start <= a_start && a_start <= b_end;
    }
    if b_start == b_end {
        return a_start <= b_start && b_start <= a_end;
    }
    a_start < b_end && b_start < a_end
}

/// Builder for constructing a [`Registry`] from independent language and project-model packs.
#[derive(Default)]
pub struct RegistryBuilder {
    languages: BTreeMap<LanguageId, Box<dyn LangEntry>>,
    models: ModelStore,
    manifests: Vec<ManifestPattern>,
}

impl RegistryBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn language<L: Language>(&mut self, lang: L) -> &mut Self {
        let id = lang.meta().id;
        self.languages
            .insert(id, Box::new(TypedEntry(Arc::new(lang))));
        self
    }

    pub fn model<M: ProjectModel>(&mut self, model: M) -> &mut Self {
        if !self.models.contains(model.id()) {
            self.manifests.extend_from_slice(model.manifests());
            self.models.register(model);
        }
        self
    }

    #[must_use]
    pub fn build(self) -> Registry {
        let languages: Vec<&'static LanguageMeta> =
            self.languages.values().map(|e| e.meta()).collect();
        let language_models: BTreeMap<LanguageId, &'static [ProjectModelId]> = self
            .languages
            .iter()
            .filter_map(|(&id, e)| {
                let ms = e.models();
                (!ms.is_empty()).then_some((id, ms))
            })
            .collect();
        let fingerprint = hash_schema(&languages, &language_models, &self.manifests);
        let schema = CatalogSchema {
            languages,
            language_models,
            manifests: self.manifests,
            fingerprint,
        };
        Registry {
            entries: self.languages,
            models: self.models,
            schema,
        }
    }
}

/// Immutable registry of language packs and empty project-model slot templates.
pub struct Registry {
    entries: BTreeMap<LanguageId, Box<dyn LangEntry>>,
    models: ModelStore,
    schema: CatalogSchema,
}

impl Registry {
    pub fn schema(&self) -> &CatalogSchema {
        &self.schema
    }

    pub(crate) fn new_slots(&self) -> BTreeMap<LanguageId, Box<dyn LangSlot>> {
        self.entries
            .iter()
            .map(|(&id, entry)| (id, entry.new_slot()))
            .collect()
    }

    pub(crate) fn new_models(&self) -> ModelStore {
        self.models.clone()
    }

    pub(crate) fn watches_provider(&self, lang: LanguageId, provider: Option<LanguageId>) -> bool {
        self.entries
            .get(&lang)
            .is_some_and(|e| e.watches_provider(provider))
    }

    /// Construct an empty in-memory [`crate::SymbolIndex`].
    #[must_use]
    pub fn new_index(&'static self) -> crate::SymbolIndex {
        crate::SymbolIndex::new(self)
    }

    /// Build a [`crate::SymbolIndex`] from `repo_root` with `exclude_paths`.
    #[must_use]
    pub fn build_index(
        &'static self,
        repo_root: &Path,
        exclude_paths: &[String],
    ) -> crate::SymbolIndex {
        let config = self.config_from_exclude_patterns(exclude_paths);
        crate::SymbolIndex::build_with_registry(repo_root, &config, self)
    }

    #[must_use]
    pub fn default_config(&self) -> crate::IndexConfig {
        crate::IndexConfig::new(&self.schema)
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn all_registered_config(&self, exclude: &[&str]) -> crate::IndexConfig {
        let all = self.languages().map(|m| m.id).collect();
        let enabled = self
            .select_languages(all)
            .expect("registered languages must form a valid catalog");
        crate::IndexConfig::new(self.schema())
            .with_languages(enabled)
            .with_exclude(crate::IgnoreFilter::new(
                exclude.iter().map(|p| (*p).to_owned()),
            ))
    }

    /// Assert every named node kind referenced in `SyntaxRules` for `id` exists in at least one
    /// grammar returned across its extensions and exact filenames.
    #[cfg(feature = "test-support")]
    pub fn assert_valid_syntax_rules_for(&self, id: LanguageId) {
        self.entries
            .get(&id)
            .unwrap_or_else(|| panic!("unknown language `{id}`"))
            .assert_valid_syntax_rules();
    }

    #[must_use]
    pub fn config_from_exclude_filter(&self, exclude: crate::IgnoreFilter) -> crate::IndexConfig {
        crate::IndexConfig::from_exclude_filter_in(&self.schema, exclude)
    }

    #[must_use]
    pub fn config_from_exclude_patterns(&self, patterns: &[String]) -> crate::IndexConfig {
        crate::IndexConfig::from_exclude_patterns_in(&self.schema, patterns)
    }

    #[must_use]
    pub fn default_languages(&self) -> crate::EnabledLanguages {
        crate::EnabledLanguages {
            catalog: self.bind(&BTreeSet::new()).expect("valid stable catalog"),
        }
    }

    pub fn bind_languages(
        &self,
        requested: &BTreeSet<String>,
    ) -> Result<crate::EnabledLanguages, CatalogBindError> {
        self.bind(requested)
            .map(|catalog| crate::EnabledLanguages { catalog })
    }

    pub fn select_languages(
        &self,
        selected: BTreeSet<LanguageId>,
    ) -> Result<crate::EnabledLanguages, CatalogBindError> {
        self.select(selected)
            .map(|catalog| crate::EnabledLanguages { catalog })
    }

    #[must_use]
    pub fn manifests_only(&'static self, root: &Path) -> (crate::SymbolIndex, crate::RepoFiles) {
        crate::SymbolIndex::manifests_only_in(root, self)
    }

    #[must_use]
    pub fn root_project_name(&'static self, source: &crate::DirSource) -> Option<String> {
        crate::SymbolIndex::root_project_name_in(source, self)
    }

    pub fn inventory_entry(
        &self,
        bytes: &[u8],
    ) -> Result<Option<RepoPath>, crate::InvalidRepoPath> {
        RepoPath::inventory_entry_in(bytes, &self.schema)
    }

    #[must_use]
    pub fn classify_repo_path(&self, file: &str) -> crate::RepoFileKind {
        let path = Path::new(file);
        let Some(meta) = self.language_for_path(path) else {
            return crate::RepoFileKind::Other;
        };
        let norm = crate::normalize_repo_path(file);
        let repo_path = RepoPath::new(&norm);
        let models = ModelViews::new(&self.models);
        match self
            .entries
            .get(&meta.id)
            .map_or(Role::Production, |e| e.classify_path(&repo_path, models))
        {
            Role::Production => crate::RepoFileKind::Source(meta.id),
            Role::Test => crate::RepoFileKind::Test(meta.id),
            Role::Irrelevant => crate::RepoFileKind::Irrelevant(meta.id),
        }
    }

    #[must_use]
    pub fn suggests_ignores(&self, id: LanguageId) -> bool {
        self.entries
            .get(&id)
            .is_some_and(|entry| entry.suggests_ignores())
    }

    #[must_use]
    pub fn repo_files(&'static self, repo_root: &Path) -> crate::RepoFiles {
        use crate::SourceSet as _;
        crate::DirSource::with_schema(repo_root, self.schema.clone())
            .repo_files()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn supported_source(&self, file: &str) -> bool {
        crate::in_repo_scope(file)
            && self
                .language_for_path(Path::new(file))
                .is_some_and(LanguageMeta::is_default_enabled)
    }

    #[must_use]
    pub fn meta_expect(&self, id: LanguageId) -> &'static LanguageMeta {
        self.meta(id)
            .unwrap_or_else(|| panic!("unknown language `{id}`"))
    }

    pub fn lower(&self, path: &RepoPath, bytes: &[u8]) -> Option<ParsedFile> {
        let meta = self.language_for_path(Path::new(path.as_str()))?;
        Some(self.parse(meta.id, path, bytes))
    }

    pub fn languages(&self) -> impl Iterator<Item = &'static LanguageMeta> + '_ {
        self.schema.languages.iter().copied()
    }

    pub fn meta(&self, id: LanguageId) -> Option<&'static LanguageMeta> {
        self.schema.meta(id)
    }

    pub fn language_id(&self, raw: &str) -> Option<LanguageId> {
        self.schema.language_id(raw)
    }

    pub fn matches_manifest(&self, path: &str) -> bool {
        self.schema.matches_manifest(path)
    }

    pub fn matches_manifest_for(&self, path: &str, enabled: &crate::EnabledLanguages) -> bool {
        enabled
            .catalog
            .enabled_models()
            .iter()
            .any(|id| self.models.matches(*id, path))
    }

    pub fn recognizes_path(&self, path: &Path) -> bool {
        self.schema.recognizes_path(path)
    }

    pub fn language_for_path(&self, path: &Path) -> Option<&'static LanguageMeta> {
        self.schema.language_for_path(path)
    }

    /// Grammar selected by the language pack that owns `path`.
    pub fn grammar_for_path(&self, path: &Path) -> Option<tree_sitter::Language> {
        let meta = self.language_for_path(path)?;
        self.entries.get(&meta.id).map(|entry| entry.grammar(path))
    }

    /// Syntax rules declared by the language pack that owns `path`.
    pub fn syntax_for_path(&self, path: &Path) -> Option<&'static SyntaxRules> {
        let meta = self.language_for_path(path)?;
        self.entries.get(&meta.id).map(|entry| entry.syntax())
    }

    pub fn bind(
        &self,
        experimental: &BTreeSet<String>,
    ) -> Result<EnabledCatalog, CatalogBindError> {
        let mut ids: BTreeSet<_> = self
            .languages()
            .filter(|m| m.maturity == LanguageMaturity::Stable)
            .map(|m| m.id)
            .collect();
        for name in experimental {
            ids.insert(
                self.language_id(name)
                    .ok_or_else(|| CatalogBindError::UnknownLanguage(name.clone()))?,
            );
        }
        self.select(ids)
    }

    pub fn select(&self, ids: BTreeSet<LanguageId>) -> Result<EnabledCatalog, CatalogBindError> {
        select_enabled(&self.schema, ids)
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.schema.fingerprint
    }

    pub fn parse(&self, lang: LanguageId, path: &RepoPath, bytes: &[u8]) -> ParsedFile {
        self.entries
            .get(&lang)
            .unwrap_or_else(|| panic!("unknown language `{lang}`"))
            .parse(path, bytes)
    }

    pub fn extract_file(&self, path: &Path, source: &str) -> (Vec<SymbolSpan>, Vec<LabelSpan>) {
        let Some(meta) = self.language_for_path(path) else {
            return Default::default();
        };
        let parsed = self.parse(meta.id, &RepoPath::from_path(path), source.as_bytes());
        (parsed.spans.to_vec(), parsed.labels.to_vec())
    }

    pub fn extract_symbols(&self, path: &Path, source: &str) -> Vec<SymbolSpan> {
        self.extract_file(path, source).0
    }

    pub fn extract_labels(&self, path: &Path, source: &str) -> Vec<LabelSpan> {
        self.extract_file(path, source).1
    }
}

pub fn select_enabled(
    schema: &CatalogSchema,
    ids: BTreeSet<LanguageId>,
) -> Result<EnabledCatalog, CatalogBindError> {
    if let Some(id) = ids.iter().find(|&&id| schema.meta(id).is_none()) {
        return Err(CatalogBindError::UnknownLanguage(id.to_string()));
    }
    let mut catalog = EnabledCatalog {
        registry_fingerprint: schema.fingerprint,
        all_languages: schema.languages.clone(),
        active: ids,
        ..Default::default()
    };
    for &meta in &schema.languages {
        let second = meta.id;
        if !catalog.contains(second) {
            continue;
        }
        catalog.metadata.insert(second, meta);
        if let Some(&models) = schema.language_models.get(&second) {
            catalog.models.extend(models);
        }
        for &extension in meta.extensions {
            let key = extension.to_ascii_lowercase();
            if let Some(first) = catalog.by_extension.insert(key, second) {
                return Err(CatalogBindError::DuplicateExtension {
                    extension,
                    first,
                    second,
                });
            }
        }
        for &filename in meta.exact_filenames {
            if let Some(first) = catalog.by_filename.insert(filename, second) {
                return Err(CatalogBindError::DuplicateFilename {
                    filename,
                    first,
                    second,
                });
            }
        }
    }
    Ok(catalog)
}

/// Pure, non-generic snapshot of enabled language metadata.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct EnabledCatalog {
    pub(crate) registry_fingerprint: [u8; 32],
    pub(crate) all_languages: Vec<&'static LanguageMeta>,
    pub(crate) metadata: BTreeMap<LanguageId, &'static LanguageMeta>,
    active: BTreeSet<LanguageId>,
    by_filename: BTreeMap<&'static str, LanguageId>,
    by_extension: BTreeMap<String, LanguageId>,
    models: BTreeSet<ProjectModelId>,
}

impl EnabledCatalog {
    pub fn contains(&self, id: LanguageId) -> bool {
        self.active.contains(&id)
    }

    pub fn registered_meta(&self, raw: &str) -> Option<&'static LanguageMeta> {
        self.all_languages
            .iter()
            .copied()
            .find(|m| m.id.as_str() == raw)
    }

    pub fn registered_for_path(&self, path: &Path) -> Option<&'static LanguageMeta> {
        language_for_path_in(&self.all_languages, path)
    }

    pub fn for_path(&self, path: &Path) -> Option<LanguageId> {
        self.by_filename
            .get(path.file_name()?.to_str()?)
            .or_else(|| self.by_extension.get(&extension(path)?))
            .copied()
    }

    pub fn languages(&self) -> &BTreeSet<LanguageId> {
        &self.active
    }

    pub fn enabled_models(&self) -> &BTreeSet<ProjectModelId> {
        &self.models
    }
}

fn extension(path: &Path) -> Option<String> {
    Some(path.extension()?.to_str()?.to_ascii_lowercase())
}

fn language_for_path_in(
    languages: &[&'static LanguageMeta],
    path: &Path,
) -> Option<&'static LanguageMeta> {
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && let Some(&meta) = languages.iter().find(|m| m.exact_filenames.contains(&name))
    {
        return Some(meta);
    }
    let ext = extension(path)?;
    languages
        .iter()
        .copied()
        .find(|m| m.extensions.iter().any(|x| x.eq_ignore_ascii_case(&ext)))
}

/// Hash a catalog's language descriptors and manifest patterns into a deterministic fingerprint.
pub fn hash_schema(
    languages: &[&'static LanguageMeta],
    language_models: &BTreeMap<LanguageId, &'static [ProjectModelId]>,
    manifests: &[ManifestPattern],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for meta in languages {
        let models = language_models.get(&meta.id).copied().unwrap_or(&[]);
        h.update(format!("{meta:?}{models:?}").as_bytes());
    }
    h.update(format!("{manifests:?}").as_bytes());
    *h.finalize().as_bytes()
}

/// Collect root manifest filenames from a slice of [`ManifestPattern`]s.
pub fn root_filenames_of(patterns: &[ManifestPattern]) -> BTreeSet<&'static str> {
    patterns
        .iter()
        .filter_map(|pattern| match *pattern {
            ManifestPattern::Exact(name) | ManifestPattern::RootExact(name) => Some(name),
            ManifestPattern::PrefixSuffix { .. } => None,
        })
        .collect()
}
