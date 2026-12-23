use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use ael_ast::{ByteSpan, SymbolIndex, SymbolSpan};
use ael_model::{EntityKey, Pinfile, SymbolRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Findings;
use crate::TargetSpec;
use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::fidelity::IndexFidelity;

#[derive(Clone, Copy)]
pub(crate) enum AnchorScope<'a> {
    Code(&'a BTreeSet<String>),
    Verification,
}

fn same_declaration(a: &SymbolSpan, b: &SymbolSpan) -> bool {
    a.file.as_str() == b.file.as_str()
        && a.canonical_name() == b.canonical_name()
        && a.start_line() == b.start_line()
        && a.end_line() == b.end_line()
        && a.bytes == b.bytes
}

impl AnchorScope<'_> {
    fn resolve<'a>(
        self,
        index: &'a SymbolIndex,
        reference: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        match self {
            Self::Code(files) => AnchorResolution::resolve_scoped_ref(index, files, reference),
            Self::Verification => AnchorResolution::resolve_verification(index, reference),
        }
    }

    pub(crate) fn recipe(self, index: &SymbolIndex, span: &SymbolSpan) -> Option<String> {
        let flat_namespace = span.language().is_some_and(|lang| {
            ael_langs::builtins()
                .meta_expect(lang)
                .capabilities
                .flat_namespace
        });
        if !flat_namespace {
            let (_, matches) = self.resolve(index, &SymbolRef::new(&span.name));
            if let [found] = matches.as_slice()
                && same_declaration(found, span)
            {
                return Some(format!("impl.symbol({})", quoted(&span.name)));
            }
        }
        for name in [&span.name, &span.qualified] {
            let scoped = SymbolRef::in_file(name, span.file.as_str());
            if let (AnchorResolution::Unique(found), _) = self.resolve(index, &scoped)
                && same_declaration(found, span)
            {
                return Some(format!(
                    "impl.symbol({}, file={})",
                    quoted(name),
                    quoted(span.file.as_str())
                ));
            }
        }
        None
    }

    pub(crate) fn near_symbols(self, index: &SymbolIndex, missing: &SymbolRef) -> Vec<String> {
        match self {
            Self::Code(files) => self.rank_symbols(
                index,
                missing,
                files.iter().flat_map(|file| index.file(file)),
            ),
            Self::Verification => self.rank_symbols(
                index,
                missing,
                index
                    .verification_files()
                    .flat_map(|file| index.file_verification_spans(file)),
            ),
        }
    }

    pub(crate) fn near_files(self, index: &SymbolIndex, missing: &str) -> Vec<String> {
        match self {
            Self::Code(files) => near_files(missing, files.iter().map(String::as_str)),
            Self::Verification => near_files(missing, index.verification_files()),
        }
    }

    fn rank_symbols<'a>(
        self,
        index: &SymbolIndex,
        missing: &SymbolRef,
        spans: impl IntoIterator<Item = &'a SymbolSpan>,
    ) -> Vec<String> {
        let name = missing.name.rsplit([':', '.']).next().expect("symbol name");
        let declarations: Vec<&SymbolSpan> = spans
            .into_iter()
            .filter(|span| span.as_decl().is_some())
            .collect();
        // When the name exists but is ambiguous, a near name would point at a different
        // declaration; only the exact name's own recipes are useful.
        let exact = declarations.iter().any(|span| span.name == name);
        let declarations = declarations
            .into_iter()
            .filter(|span| !exact || span.name == name);
        rank_recipes(
            name,
            declarations.map(|span| (span.name.as_str(), span)),
            |span| {
                let other_file = missing.file.as_deref() != Some(span.file.as_str());
                self.recipe(index, span).map(|recipe| (other_file, recipe))
            },
        )
    }
}

fn near_files<'a>(missing: &str, paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    rank_recipes(
        missing,
        paths.into_iter().map(|path| (path, path)),
        |path| Some((false, file_recipe(path))),
    )
}

pub(crate) fn near_labels(
    index: &SymbolIndex,
    files: &BTreeSet<String>,
    missing: &str,
) -> Vec<String> {
    let labels = files.iter().flat_map(|file| index.file_labels(file));
    rank_recipes(
        missing,
        labels.map(|label| (label.tag.as_str(), label.tag.as_str())),
        |tag| Some((false, label_recipe(tag))),
    )
}

fn rank_recipes<'a, T>(
    missing: &str,
    candidates: impl IntoIterator<Item = (&'a str, T)>,
    recipe: impl Fn(T) -> Option<(bool, String)>,
) -> Vec<String> {
    let length = missing.chars().count();
    let max_distance = (length / 3 + 1).min(3);
    let mut closest = BTreeSet::new();
    for (name, value) in candidates {
        if length.abs_diff(name.chars().count()) > max_distance {
            continue;
        }
        let distance = strsim::osa_distance(missing, name);
        if distance <= max_distance
            && let Some((other_file, recipe)) = recipe(value)
        {
            closest.insert((distance, other_file, recipe));
            if closest.len() > 2 {
                closest.pop_last();
            }
        }
    }
    closest.into_iter().map(|(_, _, recipe)| recipe).collect()
}

pub(crate) fn recipe_guidance(candidates: &[String]) -> String {
    let Some(first) = candidates.first() else {
        return String::new();
    };
    format!("\n    near: {}\n    fix: {first}", candidates.join(", "))
}

/// Options controlling structured `ael scan --anchors`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorScanOptions {
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub match_name: Option<String>,
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub internal: bool,
}

/// Role of an existing spec binding referencing a symbol or label.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AnchorBindingKind {
    Code,
    Verifier,
}

/// Pin state for an anchored symbol or label in `ael scan --anchors`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AnchorPinStatus {
    Unavailable,
    Match,
    Unpinned,
    Drifted,
}

impl AnchorPinStatus {
    pub(crate) const fn into_pin_state(self) -> ael_model::PinState {
        match self {
            Self::Unavailable => ael_model::PinState::Unavailable,
            Self::Match => ael_model::PinState::Match,
            Self::Unpinned => ael_model::PinState::Unpinned,
            Self::Drifted => ael_model::PinState::SignatureChanged,
        }
    }
}

pub(crate) fn span_visibility(span: &SymbolSpan) -> &'static str {
    if span.is_test() {
        "test"
    } else if span.is_public() {
        "pub"
    } else if span.is_restricted() {
        "internal"
    } else {
        "private"
    }
}

/// Existing entity binding referencing an indexed declaration or label.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct BoundByEntry {
    pub entity: EntityKey,
    pub kind: AnchorBindingKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_state: Option<AnchorPinStatus>,
}

/// Uniqueness of an indexed declaration for `impl.symbol(...)` binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnchorResolutionStatus {
    Unique,
    Ambiguous,
    Unbindable,
}

/// One indexed declaration candidate returned by `ael scan --anchors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AnchorDeclRow {
    pub file: String,
    pub qualified: String,
    pub name: String,
    pub kind: String,
    pub line_start: usize,
    pub line_end: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub visibility: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub is_test_entry: bool,
    pub resolution_status: AnchorResolutionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub colliding_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_by: Vec<BoundByEntry>,
}

/// One `@ael-label` anchor candidate in scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AnchorLabelRow {
    pub file: String,
    pub tag: String,
    pub line_start: usize,
    pub line_end: usize,
    pub recipe: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_by: Vec<BoundByEntry>,
}

/// Test-role file with zero indexed test entries (e.g. macro-generated test suites).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MacroTestSuiteRow {
    pub file: String,
    pub note: String,
    pub recipe: String,
}

impl MacroTestSuiteRow {
    fn new(file: &str) -> Self {
        Self {
            file: file.to_owned(),
            note: "0 indexed test entries (macro-generated or unindexed suite). Bind in `verifiers` with `impl.file` (never `@ael-label` in test-role files)".to_owned(),
            recipe: suite_recipe(file),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, strum::Display,
)]
#[strum(serialize_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum AnchorTargetStatus {
    Resolved,
    Ambiguous,
    NotFound,
    InvalidTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AnchorTargetResult {
    pub target: String,
    pub status: AnchorTargetStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_recipe: Option<String>,
    pub declarations: Vec<AnchorDeclRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Structured report returned by `ael scan --anchors`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AnchorScanReport {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<AnchorTargetResult>,
    pub total: usize,
    pub scope: String,
    pub files_scanned: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbound_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_ast_recipes: Vec<String>,
    pub declarations: Findings<AnchorDeclRow>,
    #[serde(default)]
    pub hidden_internal_declarations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<AnchorLabelRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macro_suites: Vec<MacroTestSuiteRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<IndexFidelity>,
}

#[derive(Default)]
struct Bindings<'a> {
    symbols: BTreeMap<(&'a str, ByteSpan), BTreeSet<BoundByEntry>>,
    labels: BTreeMap<(String, String), BTreeSet<BoundByEntry>>,
}

impl<'a> Bindings<'a> {
    fn build(bound: Option<&BoundWorkspace<'a>>, pin: Option<&Pinfile>) -> Self {
        let mut bindings = Self::default();
        let Some(bound) = bound else {
            return bindings;
        };
        for (entity, binding) in &bound.graph().impl_bindings {
            let code_files = bound.owned_files_for_entity(entity);
            let mut record_symbol = |scope: AnchorScope<'_>, reference: &SymbolRef| {
                let (AnchorResolution::Unique(span), _) = scope.resolve(bound.index(), reference)
                else {
                    return;
                };
                let (kind, pin_state) = match scope {
                    AnchorScope::Code(_) => (
                        AnchorBindingKind::Code,
                        crate::drift::pin::compare_code_symbol_pin(pin, entity, span),
                    ),
                    AnchorScope::Verification => (
                        AnchorBindingKind::Verifier,
                        crate::drift::pin::compare_verifier_symbol_pin(pin, entity, span),
                    ),
                };
                bindings
                    .symbols
                    .entry((span.file.as_str(), span.bytes))
                    .or_default()
                    .insert(BoundByEntry {
                        entity: entity.clone(),
                        kind,
                        pin_state,
                    });
            };
            let mut record_label = |kind, files: &BTreeSet<String>, tag: &str| {
                let matches = bound.index().resolve_label(files, tag);
                let pin_state = crate::drift::pin::compare_label_pin(pin, entity, tag, &matches);
                for span in matches {
                    bindings
                        .labels
                        .entry((span.file.to_string(), tag.to_owned()))
                        .or_default()
                        .insert(BoundByEntry {
                            entity: entity.clone(),
                            kind,
                            pin_state,
                        });
                }
            };
            for symbol in binding.symbol_refs() {
                record_symbol(AnchorScope::Code(code_files), symbol);
            }
            for label in binding.code_label_refs() {
                record_label(AnchorBindingKind::Code, code_files, &label.tag);
            }
            for verifier in &binding.verifiers {
                match verifier {
                    ael_model::VerifierRef::Symbol(symbol) => {
                        record_symbol(AnchorScope::Verification, symbol);
                    }
                    ael_model::VerifierRef::Label(label) => record_label(
                        AnchorBindingKind::Verifier,
                        &bound.verifier_scoped_files(entity),
                        &label.tag,
                    ),
                    _ => {}
                }
            }
        }
        bindings
    }

    fn for_span<'b>(&'b self, span: &'b SymbolSpan) -> impl Iterator<Item = &'b BoundByEntry> {
        self.symbols
            .get(&(span.file.as_str(), span.bytes))
            .into_iter()
            .flatten()
    }

    fn for_label(&self, file: &str, tag: &str) -> Vec<BoundByEntry> {
        self.labels
            .get(&(file.to_owned(), tag.to_owned()))
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }
}

impl AnchorDeclRow {
    fn from_span(index: &SymbolIndex, span: &SymbolSpan, bindings: &Bindings<'_>) -> AnchorDeclRow {
        let empty_files = BTreeSet::new();
        let scope = if span.is_test() || !index.contains_file(span.file.as_str()) {
            AnchorScope::Verification
        } else {
            AnchorScope::Code(&empty_files)
        };
        let recipe = scope.recipe(index, span);
        let matches: Vec<_> = match scope {
            AnchorScope::Verification => index.resolve_verification_target_in(None, &span.name),
            AnchorScope::Code(_) => index.resolve(&span.name).collect(),
        };
        let colliding_files: Vec<_> = matches
            .into_iter()
            .filter(|other| !same_declaration(other, span))
            .map(|other| format!("{}:{}", other.file, other.start_line()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let resolution_status = match (&recipe, colliding_files.is_empty()) {
            (Some(_), true) => AnchorResolutionStatus::Unique,
            (Some(_), false) => AnchorResolutionStatus::Ambiguous,
            (None, _) => AnchorResolutionStatus::Unbindable,
        };
        AnchorDeclRow {
            file: span.file.to_string(),
            qualified: span.qualified.clone(),
            name: span.name.clone(),
            kind: format!("{:?}", span.kind()).to_ascii_lowercase(),
            line_start: span.start_line(),
            line_end: span.end_line(),
            byte_start: span.bytes.start,
            byte_end: span.bytes.end,
            visibility: span_visibility(span).to_owned(),
            signature: span.signature().map(str::to_owned),
            is_test_entry: span.is_test_entry(),
            resolution_status,
            colliding_files,
            recipe,
            bound_by: bindings.for_span(span).cloned().collect(),
        }
    }
}

impl AnchorScanOptions {
    fn name(&self) -> Option<&str> {
        self.match_name.as_deref().filter(|name| !name.is_empty())
    }

    fn matches(&self, span: &SymbolSpan) -> bool {
        self.name().is_none_or(|name| {
            if self.exact {
                is_exact(span, name)
            } else {
                name_rank(span, name).is_some()
            }
        })
    }
}

fn name_rank(span: &SymbolSpan, name: &str) -> Option<u8> {
    if span.qualified == name || (span.name != name && span.matches_anchor(name)) {
        Some(0)
    } else if span.name == name {
        Some(1)
    } else if span.matches_package_anchor(name)
        || span
            .qualified
            .strip_suffix(name)
            .is_some_and(|p| p.ends_with("::") || p.ends_with('.'))
    {
        Some(2)
    } else if span.qualified.contains(name) || span.name.contains(name) {
        Some(3)
    } else {
        None
    }
}

fn is_exact(span: &SymbolSpan, name: &str) -> bool {
    span.name == name || span.matches_anchor(name) || span.matches_package_anchor(name)
}

fn file_declarations<'a>(
    index: &'a SymbolIndex,
    file: &str,
    name: Option<&str>,
) -> impl Iterator<Item = &'a SymbolSpan> + Clone {
    let production = index.contains_file(file);
    let spans = if production {
        index.file(file)
    } else {
        index.file_verification_spans(file)
    };
    let include_tests = !production || name.is_some();
    spans
        .iter()
        .filter(move |s| s.as_decl().is_some() && (include_tests || !s.is_test()))
}

fn rank_declarations(decls: &mut [&SymbolSpan], name: Option<&str>) {
    decls.sort_by_key(|s| {
        (
            name.and_then(|n| name_rank(s, n)),
            !s.kind().is_callable(),
            s.file.as_str(),
            !s.is_public(),
            s.bytes.start,
            &s.qualified,
        )
    });
}

fn exact_matches<'a>(index: &'a SymbolIndex, name: &str) -> impl Iterator<Item = &'a SymbolSpan> {
    index
        .exact_name_candidates(name)
        .filter(move |s| s.as_decl().is_some() && is_exact(s, name))
}

fn resolve_target<'a>(
    index: &'a SymbolIndex,
    repo_files: &ael_ast::RepoFiles,
    spec: &str,
) -> (AnchorTargetStatus, Option<String>, Vec<&'a SymbolSpan>) {
    use AnchorTargetStatus::{Ambiguous, InvalidTarget, NotFound, Resolved};
    let invalid = (InvalidTarget, None, Vec::new());
    if spec.trim().is_empty() {
        return invalid;
    }
    let target = TargetSpec::parse_with_index(spec, |path| repo_files.contains(path), Some(index));
    let (file, name) = match &target {
        TargetSpec::File(file) => (Some(file.as_str()), None),
        TargetSpec::FileSymbol { file, symbol } => {
            if symbol.is_empty() {
                return invalid;
            }
            (Some(file.as_str()), Some(symbol.as_str()))
        }
        TargetSpec::Symbol(name) => (None, Some(name.as_str())),
    };
    let Ok(file) = file.map(ael_ast::RepoPath::parse_normalized).transpose() else {
        return invalid;
    };
    if let Some(path) = &file
        && name.is_none()
        && repo_files.contains(path.as_str())
        && ael_langs::builtins()
            .language_for_path(Path::new(path.as_str()))
            .is_none()
    {
        return (Resolved, Some(path.to_string()), Vec::new());
    }
    let mut decls: Vec<_> = match (&file, name) {
        (Some(path), name) => file_declarations(index, path.as_str(), name)
            .filter(|s| name.is_none_or(|n| is_exact(s, n)))
            .collect(),
        (None, Some(name)) => exact_matches(index, name).collect(),
        (None, None) => unreachable!(),
    };
    rank_declarations(&mut decls, name);
    if file.is_none() {
        decls.dedup_by(|a, b| same_declaration(a, b));
    }
    let status = match decls.len() {
        0 => NotFound,
        1 => Resolved,
        _ if name.is_none() => Resolved,
        _ => Ambiguous,
    };
    (status, None, decls)
}

pub(crate) fn batch_report(
    index: &SymbolIndex,
    repo_files: &ael_ast::RepoFiles,
    specs: &[String],
    bound: Option<&BoundWorkspace<'_>>,
    pin: Option<&Pinfile>,
    fidelity: IndexFidelity,
) -> AnchorScanReport {
    let bindings = Bindings::build(bound, pin);
    let mut total = 0;
    let mut files = BTreeSet::new();
    let mut targets = Vec::with_capacity(specs.len());
    for spec in specs {
        let (status, non_ast, decls) = resolve_target(index, repo_files, spec);
        files.extend(non_ast.iter().cloned());
        files.extend(decls.iter().map(|s| s.file.to_string()));
        total += decls.len().max(1);
        targets.push(AnchorTargetResult {
            target: spec.clone(),
            status,
            file_recipe: non_ast.as_deref().map(file_recipe),
            declarations: decls
                .iter()
                .map(|s| AnchorDeclRow::from_span(index, s, &bindings))
                .collect(),
            error: match status {
                AnchorTargetStatus::InvalidTarget => {
                    Some("expected a repository file, file#symbol or symbol".to_owned())
                }
                AnchorTargetStatus::NotFound => Some("no indexed declaration found".to_owned()),
                _ => None,
            },
        });
    }
    AnchorScanReport {
        total,
        targets,
        files_scanned: files.len(),
        scope: "batch".to_owned(),
        fidelity: Some(fidelity),
        ..AnchorScanReport::default()
    }
}

pub(crate) fn scoped_report(
    index: &SymbolIndex,
    scoped_path: Option<(String, bool)>,
    opts: &AnchorScanOptions,
    bound: Option<&BoundWorkspace<'_>>,
    pin: Option<&Pinfile>,
    fidelity: IndexFidelity,
) -> AnchorScanReport {
    let (scope, scope_label, single_file) = match scoped_path {
        Some((file, false)) => (vec![file.clone()], file, true),
        other => {
            let prefix = other.map(|(path, _)| path);
            let scope: Vec<String> = index
                .all_indexed_files()
                .map(|(f, _)| f)
                .filter(|file| {
                    prefix.as_ref().is_none_or(|p| {
                        file.strip_prefix(p)
                            .is_some_and(|rest| rest.starts_with('/'))
                    })
                })
                .map(str::to_owned)
                .collect();
            (
                scope,
                prefix.unwrap_or_else(|| "repo-wide".to_owned()),
                false,
            )
        }
    };
    let hits = opts
        .match_name
        .as_deref()
        .filter(|_| opts.exact && !single_file)
        .map(|name| {
            exact_matches(index, name)
                .map(|s| s.file.as_str())
                .chain(
                    index
                        .resolve_label(&BTreeSet::new(), name)
                        .into_iter()
                        .map(|l| l.file.as_str()),
                )
                .collect::<BTreeSet<_>>()
        });
    let target_files = scope
        .iter()
        .filter(|file| hits.as_ref().is_none_or(|h| h.contains(file.as_str())));
    let mut decls = Vec::new();
    let mut hidden_internal_declarations = 0;
    let mut labels = Vec::new();
    let mut non_ast = Vec::new();
    let mut suites = BTreeSet::new();
    let name = opts.name();
    for file in target_files {
        if ael_langs::builtins()
            .language_for_path(Path::new(file))
            .is_none()
        {
            non_ast.push(file);
            continue;
        }
        let prod = index.contains_file(file);
        let spans = file_declarations(index, file, name);
        if name.is_none()
            && index.role(file) == Some(ael_ast::Role::Test)
            && !spans.clone().any(SymbolSpan::is_test_entry)
        {
            suites.insert(file.as_str());
        }
        for span in spans.filter(|s| opts.matches(s)) {
            if prod && !opts.internal && !opts.exact && span.is_restricted() {
                hidden_internal_declarations += 1;
            } else {
                decls.push(span);
            }
        }
        labels.extend(index.file_labels(file).iter().filter(|l| {
            name.is_none_or(|n| {
                if opts.exact {
                    l.tag == n
                } else {
                    l.tag.contains(n)
                }
            })
        }));
    }

    let mut owners = BTreeSet::new();
    let mut unbound_symbols = BTreeSet::new();
    if let Some(bound) = bound {
        for file in &scope {
            if !single_file
                || index.contains_file(file)
                || index.verification_files().any(|f| f == file)
            {
                owners.extend(
                    bound
                        .file_components(file)
                        .into_iter()
                        .map(ToString::to_string),
                );
            }
            if name.is_none() && single_file && index.contains_file(file) {
                unbound_symbols.extend(crate::contract::unbound_symbols(bound, file));
            }
        }
    }
    rank_declarations(&mut decls, name);
    labels.sort_by_key(|l| (l.file.as_str(), l.line, &l.tag));
    let bindings = Bindings::build(bound, pin);

    let non_ast_recipes = non_ast.iter().map(|f| file_recipe(f)).collect();
    let declarations = decls
        .iter()
        .map(|s| AnchorDeclRow::from_span(index, s, &bindings))
        .collect();
    let labels: Vec<AnchorLabelRow> = labels
        .iter()
        .map(|l| AnchorLabelRow {
            file: l.file.to_string(),
            tag: l.tag.clone(),
            line_start: l.line,
            line_end: l.line,
            recipe: label_recipe(&l.tag),
            bound_by: bindings.for_label(l.file.as_str(), &l.tag),
        })
        .collect();
    let total = non_ast.len() + decls.len() + labels.len() + suites.len();
    AnchorScanReport {
        targets: Vec::new(),
        total,
        scope: scope_label,
        files_scanned: scope.len(),
        owners: owners.into_iter().collect(),
        unbound_symbols: unbound_symbols.into_iter().collect(),
        non_ast_recipes,
        declarations,
        hidden_internal_declarations,
        labels,
        macro_suites: suites.into_iter().map(MacroTestSuiteRow::new).collect(),
        fidelity: Some(fidelity),
    }
}

impl AnchorScanReport {
    fn render_banner(&self, out: &mut String) {
        if let Some(banner) = self
            .fidelity
            .as_ref()
            .and_then(IndexFidelity::warning_banner)
        {
            let _ = writeln!(out, "{banner}");
        }
    }

    fn render_targets(&self, out: &mut String, compact: bool) {
        for result in &self.targets {
            let _ = writeln!(out, "# {} ({})", result.target, result.status);
            if let Some(error) = &result.error {
                let _ = writeln!(out, "# {error}");
            }
            if let Some(recipe) = &result.file_recipe {
                let _ = writeln!(out, "{recipe}");
            }
            for row in &result.declarations {
                if compact {
                    write_recipe(out, row.recipe.as_deref(), &row.qualified);
                } else {
                    let _ = writeln!(
                        out,
                        "{}  # {}:{} {} ({})",
                        row.recipe.as_deref().unwrap_or("(unbindable)"),
                        row.file,
                        row.line_start,
                        row.qualified,
                        row.visibility
                    );
                }
            }
        }
    }

    /// Render each recipe on its own line, marking misses as comments.
    #[must_use]
    pub fn render_compact(&self) -> String {
        let mut out = String::new();
        self.render_banner(&mut out);
        if self.hidden_internal_declarations > 0 {
            let _ = writeln!(
                out,
                "# {} hidden, use `--internal` to include them.",
                self.hidden_internal_declarations
            );
        } else if self.total == 0 {
            out.push_str("# no matching indexed declaration\n");
        }

        for recipe in &self.non_ast_recipes {
            let _ = writeln!(out, "{recipe}");
        }
        for row in &self.declarations.items {
            write_recipe(&mut out, row.recipe.as_deref(), &row.qualified);
        }
        for label in &self.labels {
            let _ = writeln!(out, "{}", label.recipe);
        }
        for suite in &self.macro_suites {
            let _ = writeln!(out, "{}", suite.recipe);
        }
        self.render_targets(&mut out, true);
        out
    }
}

fn write_recipe(out: &mut String, recipe: Option<&str>, name: &str) {
    if let Some(recipe) = recipe {
        let _ = writeln!(out, "{recipe}");
    } else {
        let _ = writeln!(out, "# unbindable: {name}");
    }
}

/// Render a structured [`AnchorScanReport`] as Markdown.
#[must_use]
pub fn render_anchor_scan_markdown(report: &AnchorScanReport) -> String {
    let mut out = String::new();
    report.render_banner(&mut out);
    if !report.targets.is_empty() {
        report.render_targets(&mut out, false);
        return out;
    }
    let owner = if report.owners.is_empty() {
        "unavailable".to_owned()
    } else {
        report.owners.join(", ")
    };
    let decls = &report.declarations;
    let _ = writeln!(
        out,
        "Scope: {} ({} file{} scanned, {} declarations)",
        report.scope,
        report.files_scanned,
        if report.files_scanned == 1 { "" } else { "s" },
        decls.total
    );
    let _ = writeln!(out, "owner: {owner}");
    if report.hidden_internal_declarations > 0 {
        let _ = writeln!(
            out,
            "note: {} internal declaration{} hidden; pass `--internal` to include them.",
            report.hidden_internal_declarations,
            if report.hidden_internal_declarations == 1 {
                ""
            } else {
                "s"
            }
        );
    }
    if !report.unbound_symbols.is_empty() {
        let _ = writeln!(
            out,
            "unbound symbols (bind/unbound-symbol): {}",
            report.unbound_symbols.join(", ")
        );
    }
    for recipe in &report.non_ast_recipes {
        let _ = writeln!(out, "{recipe}  # non-AST file");
    }

    if report.declarations.items.is_empty() {
        if report.declarations.total == 0
            && report.hidden_internal_declarations == 0
            && report.non_ast_recipes.is_empty()
        {
            out.push_str("# no matching indexed declaration\n");
        }
    } else {
        out.push_str("\n# declarations:\n");
        for row in &report.declarations.items {
            let status = match row.resolution_status {
                AnchorResolutionStatus::Unique => "unique".to_owned(),
                AnchorResolutionStatus::Ambiguous => {
                    format!(
                        "ambiguous (collides with {})",
                        row.colliding_files.join(", ")
                    )
                }
                AnchorResolutionStatus::Unbindable => "unbindable".to_owned(),
            };
            let sig = row
                .signature
                .as_deref()
                .map(|s| format!("  {s}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- {}:{} {} `{}` ({}){sig}",
                row.file, row.line_start, row.kind, row.qualified, row.visibility
            );
            let mut meta = vec![format!("status: {status}")];
            if row.is_test_entry {
                meta.push("candidate test entry".to_owned());
            }
            if !row.bound_by.is_empty() {
                let bindings: Vec<String> = row
                    .bound_by
                    .iter()
                    .map(|b| {
                        let kind = match b.kind {
                            AnchorBindingKind::Code => "code",
                            AnchorBindingKind::Verifier => "verifier",
                        };
                        match b.pin_state {
                            Some(pin) => format!("{} ({kind}, pin: {pin:?})", b.entity),
                            None => format!("{} ({kind})", b.entity),
                        }
                    })
                    .collect();
                meta.push(format!("bound by: {}", bindings.join(", ")));
            }
            let _ = writeln!(out, "  {}", meta.join(" | "));
            if let Some(recipe) = &row.recipe {
                let _ = writeln!(out, "  {recipe}");
            }
        }
    }

    if !report.labels.is_empty() {
        out.push_str("\n# labels:\n");
        for lbl in &report.labels {
            let _ = writeln!(out, "{}  # {}:{}", lbl.recipe, lbl.file, lbl.line_start);
        }
    }

    if !report.macro_suites.is_empty() {
        out.push_str("\n# macro / unindexed test suites:\n");
        for suite in &report.macro_suites {
            let _ = writeln!(out, "- {} — {}", suite.file, suite.note);
            let _ = writeln!(out, "  {}", suite.recipe);
        }
    }
    out
}

pub(crate) fn suite_recipe(file: &str) -> String {
    format!(
        "impl.file({}, purpose = \"<name the assertion>\")",
        quoted(file)
    )
}

pub(crate) fn file_recipe(path: &str) -> String {
    format!("impl.file({})", quoted(path))
}

fn label_recipe(tag: &str) -> String {
    format!("impl.label({})", quoted(tag))
}

fn quoted(value: &str) -> Value {
    Value::String(value.to_owned())
}
