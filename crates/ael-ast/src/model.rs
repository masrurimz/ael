//! Graph-agnostic symbol, import, label, language, and source-span data model.

use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::path::Path;
use std::str::FromStr;

use derive_more::{AsRef, Deref, Display};
use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::paths::{dir_of, normalize_repo_path};
use crate::resolve::Role;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportSupport {
    None,
    File,
    Symbol,
    SymbolReexport,
    TransitiveInclude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestDetection {
    Attribute,
    BlockOrNaming,
    PathOrNaming,
}

/// Limits that matter when interpreting empty or partial index results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Display)]
pub enum LanguageLimit {
    #[display("flat header/link namespace (no symbol-level imports)")]
    FlatHeaderNamespace,
    #[display("preprocessor macros and conditional #ifdef")]
    ConditionalMacros,
    #[display("heuristic test-path entries")]
    HeuristicTestPaths,
    #[display("namespace-wide `using` directives (file-level)")]
    NamespaceImports,
    #[display("same-namespace references and interface dispatch")]
    NamespaceDispatch,
    #[display("#include resolution unsupported")]
    UnsupportedIncludes,
    #[display("preprocessor macros")]
    PreprocessorMacros,
    #[display("dynamic load()/preload() paths")]
    DynamicLoads,
    #[display("signal and scene-tree dispatch")]
    SceneDispatch,
    #[display("same-package references (no import statement)")]
    SamePackageReferences,
    #[display("interface dispatch")]
    InterfaceDispatch,
    #[display("interface/virtual dispatch and reflection")]
    VirtualDispatchAndReflection,
    #[display("dynamic require() expressions")]
    DynamicRequire,
    #[display("metatable/dynamic dispatch")]
    MetatableDispatch,
    #[display("dynamic attribute access and monkey-patching")]
    DynamicAttributes,
    #[display("wildcard or runtime imports")]
    RuntimeImports,
    #[display("trait dispatch")]
    TraitDispatch,
    #[display("macros and macro-generated tests")]
    MacroGeneratedTests,
    #[display("cfg-gated modules")]
    ConditionalModules,
    #[display("file-level import routing")]
    FileLevelRouting,
    #[display("overloaded functions share one qualified symbol")]
    OverloadedFunctions,
    #[display("dynamic imports and require()")]
    DynamicImports,
    #[display("callbacks and framework/middleware dispatch")]
    MiddlewareDispatch,
    #[display("mixed type-only barrel nuances")]
    TypeOnlyBarrels,
}

/// Language-level behavioral capabilities consumed by the engine without matching language variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanguageCapabilities {
    pub imports: ImportSupport,
    pub test_detection: TestDetection,
    pub known_limits: &'static [LanguageLimit],
    /// Whether declarations live in a flat global namespace (so anchor recipes qualify with `file = ...`).
    pub flat_namespace: bool,
    /// Whether forbidden-import precedent matching requires the candidate package to declare every symbol read.
    pub precedent_requires_all_names: bool,
    /// Whether edits to a directly imported file force callers to be re-checked during impact diffing.
    pub recheck_direct_callers_on_provider_edit: bool,
}

impl LanguageCapabilities {
    pub const fn symbol_level_imports(self) -> bool {
        matches!(
            self.imports,
            ImportSupport::Symbol | ImportSupport::SymbolReexport
        )
    }

    pub const fn has_transitive_includes(self) -> bool {
        matches!(self.imports, ImportSupport::TransitiveInclude)
    }
}

/// Lifecycle maturity of a built-in language adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LanguageMaturity {
    Experimental,
    Preview,
    Stable,
    Deprecated,
}

pub use crate::core::{CatalogBindError, LanguageId, LanguageMeta};

/// Adapters selected for a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnabledLanguages {
    pub(crate) catalog: crate::core::EnabledCatalog,
}

impl EnabledLanguages {
    pub fn catalog(&self) -> &crate::core::EnabledCatalog {
        &self.catalog
    }

    pub fn contains(&self, lang: LanguageId) -> bool {
        self.catalog.contains(lang)
    }

    pub fn languages(&self) -> &BTreeSet<LanguageId> {
        self.catalog.languages()
    }
}

/// Slash-normalized path. Source boundaries must validate repository confinement.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    serde::Deserialize,
    Deref,
    AsRef,
    Display,
)]
#[deref(forward)]
#[as_ref(str, Path)]
#[serde(try_from = "String")]
pub struct RepoPath(String);

#[derive(Debug, thiserror::Error)]
#[error("invalid repository path {0:?}")]
pub struct InvalidRepoPath(String);

impl TryFrom<String> for RepoPath {
    type Error = InvalidRepoPath;
    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl RepoPath {
    /// Whether `path` is a lossless, normalized repository-relative file path.
    #[must_use]
    pub fn is_valid(path: &str) -> bool {
        !path.contains(['\0', '\\'])
            && !path.split('/').any(|p| {
                matches!(p, "" | "." | "..")
                    || matches!(p.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
            })
    }

    /// Preserve invalid spellings for manifest diagnostics, without aliasing a valid file.
    pub(crate) fn manifest_key(raw: &str) -> Self {
        Self(raw.to_owned())
    }

    /// Parse an inventory key without changing its spelling.
    pub fn parse(raw: &str) -> Result<Self, InvalidRepoPath> {
        if Self::is_valid(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidRepoPath(raw.into()))
        }
    }

    /// Unrepresentable assets are omitted. Source and manifest names must be
    /// reversible so two inventory keys cannot select the same input.
    pub fn inventory_entry_in(
        bytes: &[u8],
        schema: &crate::core::CatalogSchema,
    ) -> Result<Option<Self>, InvalidRepoPath> {
        if let Ok(path) = std::str::from_utf8(bytes)
            && let Ok(path) = Self::parse(path)
        {
            return Ok(Some(path));
        }
        let raw = String::from_utf8_lossy(bytes);
        let path = normalize_repo_path(&raw);
        if schema.recognizes_path(Path::new(path.as_ref())) || schema.matches_manifest(&path) {
            return Err(InvalidRepoPath(format!("{bytes:?}")));
        }
        Ok(None)
    }

    pub fn parse_normalized(raw: &str) -> Result<Self, InvalidRepoPath> {
        Self::parse(&Self::new(raw))
    }

    pub fn new(raw: &str) -> Self {
        // Preserve rooted input so a filesystem boundary can reject it.
        if raw.starts_with(['/', '\\']) {
            return Self(raw.replace('\\', "/"));
        }
        Self(normalize_repo_path(raw).into_owned())
    }

    pub fn from_path(path: &Path) -> Self {
        Self::new(&path.to_string_lossy())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RepoPath {
    type Err = InvalidRepoPath;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Borrow<str> for RepoPath {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for RepoPath {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for RepoPath {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for RepoPath {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Validated 1-based inclusive line span (`1 <= start <= end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LineSpan {
    pub start: NonZeroUsize,
    pub end: NonZeroUsize,
}

/// Half-open byte range `[start, end)` within a source file (`start <= end`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ByteSpan {
    pub start: usize,
    pub end: usize,
}

impl ByteSpan {
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        let end = if end < start { start } else { end };
        Self { start, end }
    }

    #[must_use]
    pub fn from_node(node: Node<'_>) -> Self {
        Self::new(node.start_byte(), node.end_byte())
    }
}

impl LineSpan {
    /// Construct a validated 1-based inclusive line span, clamping `start` to `>= 1` and `end >= start`.
    pub fn new(start: usize, end: usize) -> Self {
        let start = NonZeroUsize::new(start).unwrap_or(NonZeroUsize::MIN);
        let end = NonZeroUsize::new(end).unwrap_or(start).max(start);
        Self { start, end }
    }

    pub fn from_node(node: Node<'_>) -> Self {
        Self::new(node.start_position().row + 1, node.end_position().row + 1)
    }

    pub const fn start_line(self) -> usize {
        self.start.get()
    }

    pub const fn end_line(self) -> usize {
        self.end.get()
    }

    pub fn intersects(self, lines: &BTreeSet<usize>) -> bool {
        lines
            .range(self.start.get()..=self.end.get())
            .next()
            .is_some()
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.start.get() <= other.end.get() && other.start.get() <= self.end.get()
    }

    pub fn union(self, other: Self) -> Self {
        Self::new(
            self.start.min(other.start).get(),
            self.end.max(other.end).get(),
        )
    }
}

/// Parsed code/verification anchor (`file#name` or bare `name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorTarget<'a> {
    FileScoped { file: &'a str, name: &'a str },
    Unscoped(&'a str),
}

impl<'a> AnchorTarget<'a> {
    pub fn parse(raw: &'a str) -> Self {
        if let Some((file, name)) = raw.split_once('#') {
            let file = file.trim_start_matches("./").trim_start_matches('/');
            Self::FileScoped { file, name }
        } else {
            Self::Unscoped(raw)
        }
    }
}

pub use crate::core::{ExternalImport, ImportRef};

// Keep declaration variants and wire names in the same order in both enums.
macro_rules! symbol_kinds {
    ($($kind:ident => $wire:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum SymbolKind {
            Module,
            $($kind,)+
            Import,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum DeclKind {
            $($kind,)+
        }

        impl DeclKind {
            pub(crate) const fn as_symbol_kind(self) -> SymbolKind {
                match self {
                    $(Self::$kind => SymbolKind::$kind,)+
                }
            }
        }

        impl SymbolKind {
            pub const fn as_str(self) -> &'static str {
                match self {
                    Self::Module => "module",
                    $(Self::$kind => $wire,)+
                    Self::Import => "import",
                }
            }
        }
    };
}

symbol_kinds! {
    Function => "function",
    Method => "method",
    Struct => "struct",
    Enum => "enum",
    Trait => "trait",
    Interface => "interface",
    Class => "class",
    TypeAlias => "typealias",
    Const => "const",
    Static => "static",
}

impl SymbolKind {
    pub const fn is_type(self) -> bool {
        matches!(
            self,
            Self::Struct
                | Self::Enum
                | Self::Trait
                | Self::Interface
                | Self::Class
                | Self::TypeAlias
        )
    }

    pub const fn is_callable(self) -> bool {
        matches!(self, Self::Function | Self::Method)
    }

    /// Constants and statics remain anchorable but do not require coverage.
    pub const fn is_coverage_symbol(self) -> bool {
        self.is_type() || self.is_callable()
    }
}

impl DeclKind {
    pub const fn is_type(self) -> bool {
        self.as_symbol_kind().is_type()
    }

    pub const fn is_coverage_symbol(self) -> bool {
        self.as_symbol_kind().is_coverage_symbol()
    }
}

/// Signature projection used by the second pin scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureMode {
    Header,
    Contract,
    TypeExpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PinScheme {
    Legacy = 1,
    Contract = 2,
}

impl TryFrom<u32> for PinScheme {
    type Error = ();
    fn try_from(value: u32) -> Result<Self, ()> {
        match value {
            1 => Ok(Self::Legacy),
            2 => Ok(Self::Contract),
            _ => Err(()),
        }
    }
}

/// Digests carried together so cached declarations can serve either pin scheme.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeHashes {
    legacy: Option<blake3::Hash>,
    contract_override: Option<blake3::Hash>,
}

impl Ord for SchemeHashes {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        [self.legacy, self.contract_override]
            .map(|h| h.map(|h| *h.as_bytes()))
            .cmp(&[other.legacy, other.contract_override].map(|h| h.map(|h| *h.as_bytes())))
    }
}
impl PartialOrd for SchemeHashes {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl SchemeHashes {
    pub fn for_scheme(&self, scheme: PinScheme) -> Option<&blake3::Hash> {
        match scheme {
            PinScheme::Legacy => self.legacy.as_ref(),
            PinScheme::Contract => self.contract_override.as_ref().or(self.legacy.as_ref()),
        }
    }
}

/// Declaration signature text normalized so wrapping and cosmetic commas are ignored
/// while single-element tuples and string literals are preserved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NormalizedSignature(String);

impl NormalizedSignature {
    #[must_use]
    pub fn new(raw: &str) -> Self {
        let collapsed = crate::query::normalize_whitespace(raw);
        let mut chars = collapsed.chars().peekable();
        let mut out = String::with_capacity(collapsed.len());
        // Each group tracks its closing delimiter and whether a trailing comma is cosmetic.
        let mut groups = Vec::new();
        while let Some(ch) = chars.next() {
            match ch {
                '"' | '\'' | '`' => {
                    out.push(ch);
                    while let Some(token) = chars.next() {
                        out.push(token);
                        if token == ch {
                            break;
                        }
                        if token == '\\'
                            && let Some(escaped) = chars.next()
                        {
                            out.push(escaped);
                        }
                    }
                    continue;
                }
                ' ' if out.ends_with(['(', '['])
                    || matches!(chars.peek(), Some(')' | ']' | ',')) =>
                {
                    continue;
                }
                '(' => groups.push((')', false)),
                '[' => groups.push((']', false)),
                ')' | ']' => {
                    if let Some((_, true)) = groups.pop_if(|(close, _)| *close == ch)
                        && out.ends_with(',')
                    {
                        out.pop();
                    }
                }
                ' ' | ':' | '=' | ',' => {
                    if let Some((_, cosmetic)) = groups.last_mut() {
                        *cosmetic |= ch != ','
                            || !matches!(chars.clone().find(|&c| c != ' '), Some(')' | ']') | None);
                    }
                }
                _ => {}
            }
            out.push(ch);
        }
        Self(out)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for NormalizedSignature {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for NormalizedSignature {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Signature {
    text: Option<NormalizedSignature>,
    mode: SignatureMode,
    hashes: SchemeHashes,
}

impl Signature {
    pub(crate) fn new(
        text: Option<NormalizedSignature>,
        mode: SignatureMode,
        contract: impl FnOnce() -> String,
    ) -> Self {
        let contract_override =
            (mode != SignatureMode::Header).then(|| blake3::Hash::from_hex(contract()).unwrap());
        Self::from_hash(text, mode, contract_override)
    }

    fn from_hash(
        text: Option<NormalizedSignature>,
        mode: SignatureMode,
        contract_override: Option<blake3::Hash>,
    ) -> Self {
        let legacy = text.as_ref().map(|text| blake3::hash(text.as_bytes()));
        Self {
            text,
            mode,
            hashes: SchemeHashes {
                legacy,
                contract_override,
            },
        }
    }
}

impl DeclDetails {
    pub fn replace_header(&mut self, text: Option<NormalizedSignature>) {
        self.signature = Signature::from_hash(text, SignatureMode::Header, None);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeclDetails {
    pub kind: DeclKind,
    pub is_public: bool,
    pub restricted_visibility: bool,
    pub role: Role,
    /// Whether this span is a concrete definition (`false` for C prototypes, `extern`
    /// declarations, or bodyless `struct`/`union`/`enum` forward declarations).
    pub is_definition: bool,
    pub(crate) signature: Signature,
    /// Exact body range, when the grammar exposes one separately from the header.
    pub body: Option<ByteSpan>,
    /// Deterministic 256-bit BLAKE3 hex digest of non-comment AST tokens across the declaration node.
    pub body_hash: Option<String>,
    /// Module paths that also name the declaration, used when no name matches through
    /// [`SymbolSpan::module_path`]: a Go declaration is named through its package
    /// (`binding::Binding`, `gin::Context`) as well as its file (`binding::binding::Binding`).
    pub package_paths: Vec<String>,
    /// Source identity before any project or search-root mapping.
    pub canonical: String,
    pub verifier_eligible: bool,
    /// True only for pack-recognized runnable test entry points (e.g. `#[test]`, `#[tokio::test]`,
    /// `it("...")`), distinct from `Role::Test` helper functions inside test files or `#[cfg(test)]`.
    pub is_test_entry: bool,
    /// Discontiguous declaration ranges. Empty when the enclosing span suffices.
    pub parts: Vec<LineSpan>,
}

/// Local-alias and re-export binding metadata attached to an import statement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportBinding {
    /// Local identifier bound inside the declaring module (e.g. an alias name, or `"*"` for a
    /// wildcard import; `None` for discarded or inline paths).
    pub local_name: Option<String>,
    pub is_reexport: bool,
}

/// First re-export hop traversed when resolving an import, for diagnostic explanation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReexportHop {
    pub file: String,
    pub line: usize,
}

impl ReexportHop {
    #[must_use]
    pub fn new(file: impl Into<String>, line: usize) -> Self {
        Self {
            file: file.into(),
            line,
        }
    }
}

/// Resolved import destination file plus optional first re-export hop for diagnostic explanation
/// when an import traversed a re-export.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedImportTarget {
    pub file: String,
    pub via_reexport: Option<ReexportHop>,
}

/// Origin-level type-only evidence for an import (never conflated with forwarding hops).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeOnlyOrigin {
    /// No evidence that this import is restricted to types.
    Ordinary,
    /// The entire declaration explicitly imports or exports types.
    ExplicitTypeDeclaration,
    /// The import occurs in the type-checking branch of a recognized guard.
    ProvenTypingGuard,
}

/// Whether an import mentions a specific symbol name and at what precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportMention {
    pub matches: bool,
    pub precise: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedImport<'a> {
    pub span: &'a SymbolSpan,
    pub specifier: String,
    /// Name in the exporting module, before any local alias.
    pub symbol: String,
}

/// External destination with the first forwarding hop, when reached through a workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExternalImport {
    pub import: ExternalImport,
    pub via_reexport: Option<ReexportHop>,
}

/// A configured directory satisfied a request that could also name an external component.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MappingProvenance {
    pub root: RepoPath,
    pub import: ExternalImport,
}

/// A possible search directory, never evidence of a resolved dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRootHint {
    pub resolver: &'static str,
    pub suggested_root: String,
    pub candidate_file: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportResolution {
    /// Multiple forwarding paths can reach the same configured mapping.
    pub mappings: BTreeSet<MappingProvenance>,
    pub files: Vec<ResolvedImportTarget>,
    pub external: Vec<ResolvedExternalImport>,
    /// Qualified declarations selected by the import in each file. A file missing
    /// here can supply any name: a star import, a dot import, a module object used whole, or a
    /// language that does not track names.
    pub names: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ImportDestination {
    File(String),
    External(ExternalImport),
}

/// Re-exports contribute direct architectural edges. Transitive textual includes only
/// contribute to reachability, even though both retain a forwarding hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRoute {
    Direct,
    Reexport,
    TransitiveInclude,
}

impl ImportRoute {
    fn classify(span: &SymbolSpan, forwarded: bool) -> Self {
        if !forwarded {
            Self::Direct
        } else if span.import_ref().is_some_and(|c| {
            c.flags
                .contains(crate::core::ImportFlags::TRANSITIVE_INCLUDE)
        }) {
            Self::TransitiveInclude
        } else {
            Self::Reexport
        }
    }
}

impl ImportResolution {
    pub fn reachable_files<'a>(
        &'a self,
        span: &'a SymbolSpan,
    ) -> impl Iterator<Item = (&'a ResolvedImportTarget, ImportRoute)> {
        self.files.iter().map(move |target| {
            (
                target,
                ImportRoute::classify(span, target.via_reexport.is_some()),
            )
        })
    }

    pub fn direct_files<'a>(
        &'a self,
        span: &'a SymbolSpan,
    ) -> impl Iterator<Item = &'a ResolvedImportTarget> {
        self.reachable_files(span).filter_map(|(target, route)| {
            (route != ImportRoute::TransitiveInclude).then_some(target)
        })
    }

    pub fn direct_external<'a>(
        &'a self,
        span: &'a SymbolSpan,
    ) -> impl Iterator<Item = &'a ResolvedExternalImport> {
        self.external.iter().filter(move |target| {
            ImportRoute::classify(span, target.via_reexport.is_some())
                != ImportRoute::TransitiveInclude
        })
    }

    pub fn files_or_external(
        files: impl IntoIterator<Item = String>,
        external: ExternalImport,
    ) -> Self {
        let mut resolution = Self::default();
        for file in files {
            resolution.add(ImportDestination::File(file), None);
        }
        if resolution.files.is_empty() {
            resolution.add(ImportDestination::External(external), None);
        }
        resolution
    }

    pub fn add(&mut self, destination: ImportDestination, via_reexport: Option<ReexportHop>) {
        match destination {
            ImportDestination::File(file) => {
                self.files.push(ResolvedImportTarget { file, via_reexport });
            }
            ImportDestination::External(import) => {
                self.external.push(ResolvedExternalImport {
                    import,
                    via_reexport,
                });
            }
        }
    }
}

/// Import metadata attached to an import span, including its per-symbol role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportDetails {
    pub import_ref: ImportRef,
    pub binding: Option<ImportBinding>,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolDetails {
    Module { is_public: bool, role: Role },
    Import(ImportDetails),
    Decl(DeclDetails),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SpanLanguage {
    pub id: LanguageId,
    pub dot_anchors: bool,
    pub collapse_variants: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SymbolSpan {
    pub file: RepoPath,
    pub module_path: String,
    pub name: String,
    pub qualified: String,
    pub span: LineSpan,
    pub bytes: ByteSpan,
    pub details: SymbolDetails,
    pub(crate) lang: Option<SpanLanguage>,
}

impl SymbolSpan {
    /// Choose the shortest path, breaking ties lexically, for build variants of one declaration
    /// in packs whose [`LanguageMeta::collapse_build_variants`] flag is enabled.
    pub fn collapse_build_variant<'a>(matches: &[&'a Self]) -> Option<&'a Self> {
        let first = matches.first()?;
        let decl = first.as_decl()?;
        let same_package = |span: &&Self| {
            span.lang.is_some_and(|l| l.collapse_variants)
                && span.qualified == first.qualified
                && span.kind() == first.kind()
                && dir_of(span.file.as_str()) == dir_of(first.file.as_str())
                && span
                    .as_decl()
                    .is_some_and(|other| other.package_paths == decl.package_paths)
        };
        let files: BTreeSet<&str> = matches.iter().map(|span| span.file.as_str()).collect();
        if files.len() != matches.len() || !matches.iter().all(same_package) {
            return None;
        }
        matches
            .iter()
            .copied()
            .min_by_key(|span| (span.file.as_str().len(), span.file.as_str()))
    }

    /// True when `inner` lies strictly inside `self`'s lines in the same file with a distinct name.
    pub fn contains_member(&self, inner: &Self) -> bool {
        self.file == inner.file
            && self.start_line() < inner.start_line()
            && inner.end_line() < self.end_line()
            && self.canonical_name() != inner.canonical_name()
    }

    /// Whether `self` is the symbol pinned as `pinned_canonical` in `pinned_file`, moved to
    /// another file: its qualified name equals the pinned name or is a `::`-aligned suffix of it.
    pub fn is_relocated_from(&self, pinned_canonical: &str, pinned_file: &str) -> bool {
        pinned_file != self.file.as_str()
            && (pinned_canonical == self.qualified
                || pinned_canonical
                    .strip_suffix(self.qualified.as_str())
                    .is_some_and(|prefix| prefix.ends_with("::")))
    }

    pub const fn kind(&self) -> SymbolKind {
        match &self.details {
            SymbolDetails::Module { .. } => SymbolKind::Module,
            SymbolDetails::Import { .. } => SymbolKind::Import,
            SymbolDetails::Decl(decl) => decl.kind.as_symbol_kind(),
        }
    }

    pub const fn is_module(&self) -> bool {
        matches!(self.details, SymbolDetails::Module { .. })
    }

    pub const fn is_import(&self) -> bool {
        matches!(self.details, SymbolDetails::Import { .. })
    }

    /// The module an import names as diagnostics print it, falling back to [`Self::qualified`].
    pub fn imported_module(&self) -> Cow<'_, str> {
        Cow::Borrowed(
            self.import_ref()
                .and_then(|c| c.display_module.as_deref())
                .unwrap_or(&self.qualified),
        )
    }

    pub const fn as_decl(&self) -> Option<&DeclDetails> {
        match &self.details {
            SymbolDetails::Decl(decl) => Some(decl),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => None,
        }
    }

    /// Mutably borrow declaration-specific metadata if this span is a concrete declaration.
    pub const fn as_decl_mut(&mut self) -> Option<&mut DeclDetails> {
        match &mut self.details {
            SymbolDetails::Decl(decl) => Some(decl),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => None,
        }
    }

    pub const fn is_public(&self) -> bool {
        match &self.details {
            SymbolDetails::Module { is_public, .. } => *is_public,
            SymbolDetails::Decl(decl) => decl.is_public,
            SymbolDetails::Import(_) => false,
        }
    }

    /// Role of this symbol, independent of the enclosing file's default role.
    pub const fn role(&self) -> Role {
        match &self.details {
            SymbolDetails::Module { role, .. } => *role,
            SymbolDetails::Import(details) => details.role,
            SymbolDetails::Decl(decl) => decl.role,
        }
    }

    pub const fn is_production(&self) -> bool {
        matches!(self.role(), Role::Production)
    }

    pub const fn is_test(&self) -> bool {
        matches!(self.role(), Role::Test)
    }

    /// True iff this span is a pack-recognized runnable test entry point (distinct from helpers
    /// that merely share `Role::Test`).
    pub const fn is_test_entry(&self) -> bool {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.is_test_entry,
            SymbolDetails::Module { .. } | SymbolDetails::Import(_) => false,
        }
    }

    /// True iff this span is a concrete definition (`false` for forward declarations/prototypes
    /// and imports).
    pub const fn is_definition(&self) -> bool {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.is_definition,
            SymbolDetails::Module { .. } => true,
            SymbolDetails::Import(_) => false,
        }
    }

    pub fn signature_mode(&self) -> Option<SignatureMode> {
        self.as_decl().map(|d| d.signature.mode)
    }

    pub fn signature_hashes(&self) -> Option<&SchemeHashes> {
        self.as_decl().map(|d| &d.signature.hashes)
    }

    pub fn signature_hash_for_scheme(&self, scheme: PinScheme) -> Option<String> {
        let hash = self.signature_hashes()?.for_scheme(scheme)?;
        Some(hash.to_hex().to_string())
    }

    pub fn signature(&self) -> Option<&str> {
        self.as_decl()?.signature.text.as_deref()
    }

    /// Deterministic 256-bit BLAKE3 hex digest of non-comment AST tokens for concrete declarations
    /// (`None` for modules and imports).
    pub fn body_hash(&self) -> Option<&str> {
        self.as_decl()?.body_hash.as_deref()
    }

    pub const fn import_ref(&self) -> Option<&ImportRef> {
        match &self.details {
            SymbolDetails::Import(details) => Some(&details.import_ref),
            SymbolDetails::Module { .. } | SymbolDetails::Decl(_) => None,
        }
    }

    pub const fn import_binding(&self) -> Option<&ImportBinding> {
        match &self.details {
            SymbolDetails::Import(details) => details.binding.as_ref(),
            SymbolDetails::Module { .. } | SymbolDetails::Decl(_) => None,
        }
    }

    /// True for a top-level `pub use`-style re-export import binding.
    pub fn is_reexport(&self) -> bool {
        self.import_binding()
            .is_some_and(|binding| binding.is_reexport)
    }

    /// Gaps between declarations of the same symbol belong to neither declaration.
    pub fn intersects_lines(&self, lines: &BTreeSet<usize>) -> bool {
        match self.as_decl() {
            Some(decl) if !decl.parts.is_empty() => {
                decl.parts.iter().any(|part| part.intersects(lines))
            }
            _ => self.span.intersects(lines),
        }
    }

    /// Whether this declaration has limited visibility (neither fully public nor strictly private).
    pub fn is_restricted(&self) -> bool {
        self.as_decl()
            .is_some_and(|d| !d.is_public && d.restricted_visibility)
    }

    /// Match a source name, treating wildcard and file-level imports as possible matches.
    pub fn import_mentions(&self, name: &str) -> ImportMention {
        self.import_ref().map_or(
            ImportMention {
                matches: true,
                precise: false,
            },
            |c| c.mentions(name),
        )
    }
    pub fn is_inline_import(&self) -> bool {
        self.import_ref()
            .is_some_and(|c| c.flags.contains(crate::core::ImportFlags::INLINE))
    }

    pub fn is_verifier_eligible(&self) -> bool {
        self.as_decl().is_some_and(|decl| decl.verifier_eligible)
    }

    /// Candidate paths in resolution order for a relative import missing from the index.
    pub fn unindexed_import_candidates(&self) -> Vec<String> {
        self.import_ref()
            .map_or_else(Vec::new, ImportRef::probe_candidates)
    }
    pub const fn start_line(&self) -> usize {
        self.span.start_line()
    }

    pub const fn end_line(&self) -> usize {
        self.span.end_line()
    }

    pub const fn is_public_declaration(&self) -> bool {
        matches!(self.as_decl(), Some(decl) if decl.is_public && decl.kind.is_coverage_symbol())
    }

    pub fn canonical_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.as_decl().map_or(&self.qualified, |d| &d.canonical))
    }

    pub fn canonical_name_eq(&self, candidate: &str) -> bool {
        self.canonical_name() == candidate
    }

    /// All `::`-aligned suffixes of [`Self::canonical_name`] at least as specific as
    /// [`Self::qualified`], ordered shortest-to-longest.
    pub fn anchor_suffixes(&self) -> Vec<String> {
        use itertools::Itertools;
        let packages = self.package_names();
        let canonical = self.canonical_name();
        std::iter::once(canonical.as_ref())
            .chain(packages.iter().map(String::as_str))
            .flat_map(|name| suffixes(name, self.qualified.len()))
            .unique()
            .sorted_by_key(|name| name.len())
            .map(str::to_owned)
            .collect()
    }

    /// Full names through [`DeclDetails::package_paths`], such as `binding::Binding`.
    pub fn package_names(&self) -> Vec<String> {
        match &self.details {
            SymbolDetails::Decl(decl) => decl
                .package_paths
                .iter()
                .map(|path| format!("{path}::{}", self.qualified))
                .collect(),
            SymbolDetails::Module { .. } | SymbolDetails::Import(_) => Vec::new(),
        }
    }

    /// True iff `sym` names this declaration through one of its package paths, as a
    /// `::`-aligned suffix of a package name longer than [`Self::qualified`]. Resolution uses
    /// this only when no symbol matches by [`Self::matches_anchor`].
    pub fn matches_package_anchor(&self, sym: &str) -> bool {
        sym != self.qualified
            && self.package_names().iter().any(|name| {
                matches_name_suffix(
                    name,
                    &self.qualified,
                    self.accepts_dot_anchor_separator(),
                    sym,
                )
            })
    }

    pub fn language(&self) -> Option<LanguageId> {
        self.lang.map(|l| l.id)
    }

    /// Whether `.` is accepted as an anchor separator alias for `::` on this symbol.
    pub fn accepts_dot_anchor_separator(&self) -> bool {
        self.lang.is_some_and(|l| l.dot_anchors)
    }

    /// Match non-imports by qualified name or a canonical suffix at least as specific.
    pub fn matches_anchor(&self, sym: &str) -> bool {
        let dots = self.accepts_dot_anchor_separator();
        !self.is_import()
            && (self.qualified == sym
                || (dots && sym.contains('.') && eq_with_dot_alias(&self.qualified, sym))
                || matches_name_suffix(&self.canonical_name(), &self.qualified, dots, sym))
    }
}

fn suffixes(name: &str, min_len: usize) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), move |rest| {
        let (_, tail) = rest.split_once("::")?;
        (tail.len() >= min_len).then_some(tail)
    })
}

fn matches_name_suffix(name: &str, qualified: &str, dot_alias: bool, candidate: &str) -> bool {
    let dots = dot_alias && candidate.contains('.');
    suffixes(name, qualified.len()).any(|suffix| {
        (suffix.len() >= qualified.len() && suffix == candidate)
            || (dots && eq_with_dot_alias(suffix, candidate))
    })
}

// A literal dot inside a canonical component is not a separator.
fn eq_with_dot_alias(canonical: &str, candidate: &str) -> bool {
    let mut parts = canonical.split("::");
    let Some(rest) = candidate.strip_prefix(parts.next().unwrap()) else {
        return false;
    };
    parts.try_fold(rest, |rest, part| {
        rest.strip_prefix("::")
            .or_else(|| rest.strip_prefix('.'))?
            .strip_prefix(part)
    }) == Some("")
}

/// `@ael-label <tag>` comment anchor extracted from source syntax trees.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LabelSpan {
    pub file: RepoPath,
    pub tag: String,
    pub line: usize,
    /// Deterministic 256-bit BLAKE3 hex digest of non-comment AST tokens in the labeled scope
    /// (enclosing callable, or the immediately following declaration/statement when placed
    /// above a top-level item). Used to detect modifications to labeled critical sections.
    pub scope_hash: Option<String>,
}
