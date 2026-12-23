//! Import-level reference and re-export resolver (`ael scan --refs`).
//!
//! Operates strictly on AEL's deterministic import and re-export resolvers without fabricating
//! an LSP call graph. Surfaces resolution precision, first forwarding hops, and honest
//! language-level blind spots on every query — including empty results.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use ael_ast::{
    IgnoreFilter, ImportMention, ImportRoute, Role, SymbolIndex, SymbolKind, SymbolSpan,
    TypeOnlyOrigin, normalize_repo_path,
};
use ael_model::ImportPrecisionKind;
use ael_model::views::ObservedImportersSummaryDto;
use serde::{Deserialize, Serialize};

use crate::Findings;
use crate::anchor_recipe::span_visibility;
use crate::bound::BoundWorkspace;
use crate::error::{EngineError, EngineResult};
use crate::features::language_capabilities;
use crate::fidelity::{ResolutionIssueCounts, import_selects_symbols};
use crate::shell::quote;
use crate::{ResolvedTarget, TargetSpec};

/// Traversal direction for `ael scan --refs`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RefsDirection {
    #[default]
    In,
    Out,
    Both,
}

/// Options controlling `Engine::scan_refs_report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefsScanOptions {
    pub target: String,
    #[serde(default)]
    pub direction: RefsDirection,
}

/// Kind of queried target in `ael scan --refs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RefTargetKind {
    File,
    Symbol,
}

/// Resolved target metadata for `ael scan --refs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RefTargetInfo {
    pub canonical: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    pub kind: RefTargetKind,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_precision: Option<ImportPrecisionKind>,
}

/// Architectural route kind preserved independently of symbol/file precision.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RefRouteKind {
    Direct,
    Reexport,
    TransitiveInclude,
}

impl From<ImportRoute> for RefRouteKind {
    fn from(route: ImportRoute) -> Self {
        match route {
            ImportRoute::Direct => Self::Direct,
            ImportRoute::Reexport => Self::Reexport,
            ImportRoute::TransitiveInclude => Self::TransitiveInclude,
        }
    }
}

/// Precision at which an import site matched the queried target.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RefPrecision {
    Symbol,
    EnclosingType,
    FileFallback,
    DirectInclude,
    TransitiveInclude,
}

/// First forwarding hop traversed by a re-export or transitive include.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct RefFirstHop {
    pub file: String,
    pub line: usize,
}

/// One incoming or outgoing import site returned by `ael scan --refs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RefSiteRow {
    pub file: String,
    pub line: usize,
    pub is_test: bool,
    #[serde(default)]
    pub is_ignored_test: bool,
    pub imported_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_hop: Option<RefFirstHop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_only: Option<bool>,
    pub route_kind: RefRouteKind,
    pub precision: RefPrecision,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    /// True on outgoing symbol queries when imports are attributed to the enclosing file rather
    /// than individual function bodies.
    #[serde(default)]
    pub file_scoped: bool,
}

/// Mandatory honesty and resolution-uncertainty block attached to every `ael scan --refs` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RefsHonesty {
    pub scope_note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_language_precision: Option<ImportPrecisionKind>,
    #[serde(default)]
    pub known_limits: Vec<String>,
    pub resolution_counts: ResolutionIssueCounts,
    pub unsupported_language: bool,
}

/// Structured report returned by `ael scan --refs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RefsScanReport {
    pub target: RefTargetInfo,
    pub direction: RefsDirection,
    pub incoming_production: Findings<RefSiteRow>,
    pub incoming_tests: Findings<RefSiteRow>,
    #[serde(default)]
    pub file_leads: Findings<RefSiteRow>,
    pub outgoing: Findings<RefSiteRow>,
    pub honesty: RefsHonesty,
}

fn owners_for_file(bound: Option<&BoundWorkspace<'_>>, file: &str) -> Vec<String> {
    let Some(bound) = bound else {
        return Vec::new();
    };
    bound
        .file_components(file)
        .into_iter()
        .map(ToString::to_string)
        .collect()
}

fn owners_for_span(bound: Option<&BoundWorkspace<'_>>, span: &SymbolSpan) -> Vec<String> {
    let Some(bound) = bound else {
        return Vec::new();
    };
    let owners: Vec<String> = bound
        .symbol_owners(span)
        .into_iter()
        .map(ToString::to_string)
        .collect();
    if owners.is_empty() {
        bound
            .file_components(span.file.as_str())
            .into_iter()
            .map(ToString::to_string)
            .collect()
    } else {
        owners
    }
}

fn lang_meta_for_file(index: &SymbolIndex, file: &str) -> Option<&'static ael_ast::LanguageMeta> {
    index
        .language_for_file(file)
        .map(|id| ael_langs::builtins().meta_expect(id))
}

fn file_import_caps(index: &SymbolIndex, file: &str) -> (bool, bool) {
    lang_meta_for_file(index, file).map_or((false, false), |m| {
        (
            m.capabilities.symbol_level_imports(),
            m.capabilities.has_transitive_includes(),
        )
    })
}

fn file_precision(
    imp: &SymbolSpan,
    resolution: &ael_ast::ImportResolution,
    route: ImportRoute,
    has_transitive_includes: bool,
) -> RefPrecision {
    match route {
        ImportRoute::TransitiveInclude => RefPrecision::TransitiveInclude,
        _ if has_transitive_includes => RefPrecision::DirectInclude,
        _ if import_selects_symbols(imp, resolution) => RefPrecision::Symbol,
        _ => RefPrecision::FileFallback,
    }
}

fn type_only_flag(index: &SymbolIndex, imp: &SymbolSpan) -> Option<bool> {
    matches!(
        index.import_type_only_origin(imp),
        TypeOnlyOrigin::ExplicitTypeDeclaration | TypeOnlyOrigin::ProvenTypingGuard
    )
    .then_some(true)
}

fn imported_name(imp: &SymbolSpan) -> String {
    imp.import_ref()
        .map(|r| r.specifier.to_string())
        .unwrap_or_else(|| imp.name.clone())
}

fn first_hop(dest: &ael_ast::ResolvedImportTarget) -> Option<RefFirstHop> {
    dest.via_reexport.as_ref().map(|hop| RefFirstHop {
        file: hop.file.clone(),
        line: hop.line,
    })
}

fn import_outcome(
    index: &SymbolIndex,
    counts: &mut ResolutionIssueCounts,
    counted: &mut BTreeSet<(String, usize, usize)>,
    file: &str,
    imp: &SymbolSpan,
) -> ael_ast::resolve::ResolutionOutcome {
    let outcome = index.resolve_import_for_scan_outcome(imp);
    if counted.insert((file.to_owned(), imp.start_line(), imp.bytes.start)) {
        counts.record_outcome(imp, &outcome);
    }
    outcome
}

fn alias_for_import(imp: &SymbolSpan, imported_name: &str) -> Option<String> {
    let local = imp.import_binding()?.local_name.as_deref()?;
    let base = imported_name
        .rsplit([':', '.', '/'])
        .next()
        .unwrap_or(imported_name);
    (local != "*" && local != base && local != imported_name).then(|| local.to_owned())
}

fn match_symbol_precision(
    imp: &SymbolSpan,
    names: Option<&BTreeSet<String>>,
    decl: &SymbolSpan,
    supports_symbol_imports: bool,
    has_transitive_includes: bool,
    route: ImportRoute,
) -> Option<RefPrecision> {
    if route == ImportRoute::TransitiveInclude {
        return Some(RefPrecision::TransitiveInclude);
    }
    if !supports_symbol_imports {
        return Some(if has_transitive_includes {
            RefPrecision::DirectInclude
        } else {
            RefPrecision::FileFallback
        });
    }
    let (mention, precise) = if decl.kind() == SymbolKind::Method {
        let (parent, _) = decl.qualified.rsplit_once("::")?;
        let leaf = parent.rsplit("::").next().unwrap();
        let mention = names.map_or_else(
            || imp.import_mentions(leaf),
            |names| ImportMention {
                matches: names.contains(parent) || names.contains(leaf),
                precise: true,
            },
        );
        (mention, RefPrecision::EnclosingType)
    } else {
        let mention = names.map_or_else(
            || imp.import_mentions(&decl.name),
            |names| ImportMention {
                matches: names.contains(&decl.qualified),
                precise: true,
            },
        );
        (mention, RefPrecision::Symbol)
    };
    mention.matches.then_some(if mention.precise {
        precise
    } else {
        RefPrecision::FileFallback
    })
}

/// Production files include inline tests. Standalone tests may also be ignored by the workspace.
fn import_sources(index: &SymbolIndex) -> impl Iterator<Item = (&str, bool, &[SymbolSpan])> {
    let tests: BTreeSet<_> = index
        .verification_files()
        .chain(index.test_role_files())
        .filter(|file| !index.contains_file(file))
        .collect();
    index
        .parsed_files()
        .map(|file| (file, false, index.file(file)))
        .chain(
            tests
                .into_iter()
                .map(|file| (file, true, index.file_verification_imports(file))),
        )
}

#[derive(Clone)]
struct ImporterSite {
    source_file: String,
    line: usize,
    is_test: bool,
    imp: SymbolSpan,
    resolution: ael_ast::ImportResolution,
    route: ImportRoute,
    file_supports_symbol: bool,
    file_has_transitive_includes: bool,
}

/// Reverse import-site map built once per snapshot for bounded importer summaries.
pub(crate) struct ImporterIndex {
    sites: BTreeMap<String, Vec<ImporterSite>>,
    same_file_tests: BTreeMap<String, usize>,
    issues: ResolutionIssueCounts,
}

impl ImporterIndex {
    fn file_capabilities(index: &SymbolIndex, file: &str) -> (bool, bool) {
        let meta = index
            .language_for_file(file)
            .map(|id| ael_langs::builtins().meta_expect(id));
        (
            meta.is_some_and(|m| m.capabilities.symbol_level_imports()),
            meta.is_some_and(|m| m.capabilities.has_transitive_includes()),
        )
    }

    fn record_imports<'a>(
        sites: &mut BTreeMap<String, Vec<ImporterSite>>,
        issues: &mut ResolutionIssueCounts,
        index: &SymbolIndex,
        source_file: &str,
        is_test: bool,
        imps: impl Iterator<Item = &'a SymbolSpan>,
        (file_supports_symbol, file_has_transitive_includes): (bool, bool),
    ) {
        for imp in imps {
            let outcome = index.resolve_import_for_scan_outcome(imp);
            issues.record_outcome(imp, &outcome);
            let resolution = outcome.resolution;
            for (dest, route) in resolution.reachable_files(imp) {
                sites
                    .entry(normalize_repo_path(&dest.file).into_owned())
                    .or_default()
                    .push(ImporterSite {
                        source_file: source_file.to_owned(),
                        line: imp.start_line(),
                        is_test,
                        imp: imp.clone(),
                        resolution: resolution.clone(),
                        route,
                        file_supports_symbol,
                        file_has_transitive_includes,
                    });
            }
        }
    }

    /// Scan every indexed import once, keyed by resolved destination file.
    #[must_use]
    pub(crate) fn build(index: &SymbolIndex) -> Self {
        let mut sites: BTreeMap<String, Vec<ImporterSite>> = BTreeMap::new();
        let mut same_file_tests = BTreeMap::new();
        let mut issues = ResolutionIssueCounts::default();
        let mut prod_files: Vec<&str> = index.parsed_files().collect();
        prod_files.sort_unstable();
        for file in prod_files {
            let caps = Self::file_capabilities(index, file);
            Self::record_imports(
                &mut sites,
                &mut issues,
                index,
                file,
                false,
                index.file_imports(file),
                caps,
            );
            Self::record_imports(
                &mut sites,
                &mut issues,
                index,
                file,
                true,
                index.file_inline_test_imports(file),
                caps,
            );
            if let Some(first_test) = index.file_test_entries(file).first() {
                same_file_tests.insert(file.to_owned(), first_test.start_line());
            }
        }
        let test_files: BTreeSet<&str> = index
            .verification_files()
            .chain(index.test_role_files())
            .filter(|f| !index.contains_file(f))
            .collect();
        for test_file in test_files {
            Self::record_imports(
                &mut sites,
                &mut issues,
                index,
                test_file,
                true,
                index.file_verification_imports(test_file).iter(),
                Self::file_capabilities(index, test_file),
            );
        }
        Self {
            sites,
            same_file_tests,
            issues,
        }
    }

    /// Bounded summary of import-level consumers for one symbol or file.
    #[must_use]
    pub(crate) fn summary(
        &self,
        index: &SymbolIndex,
        target_file: &str,
        target_decl: Option<&SymbolSpan>,
    ) -> ObservedImportersSummaryDto {
        let lang_meta = index
            .language_for_file(target_file)
            .map(|id| ael_langs::builtins().meta_expect(id))
            .or_else(|| ael_langs::builtins().language_for_path(Path::new(target_file)));
        let caps = lang_meta.map(|m| language_capabilities(m.capabilities));
        let unsupported = caps
            .as_ref()
            .is_some_and(|c| c.import_precision == ImportPrecisionKind::None);
        let known_limits = caps
            .as_ref()
            .map(|c| c.known_limits.clone())
            .unwrap_or_default();
        let limits_note = if known_limits.is_empty() {
            String::new()
        } else {
            format!(" Known limits: {}.", known_limits.join("; "))
        };
        if unsupported {
            return ObservedImportersSummaryDto {
                production_count: 0,
                test_count: 0,
                samples: Vec::new(),
                note: format!(
                    "Import resolution is unsupported for this language pack; results are empty because imports are not resolved, not because no references exist.{limits_note}"
                ),
                availability: Some("unsupported".to_owned()),
            };
        }
        let target_supports_symbol =
            lang_meta.is_some_and(|m| m.capabilities.symbol_level_imports());
        let mut production_count = 0usize;
        let mut test_count = 0usize;
        let mut samples = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(sites) = self.sites.get(target_file) {
            for site in sites {
                if site.source_file == target_file && !site.is_test {
                    continue;
                }
                if let Some(decl) = target_decl
                    && match_symbol_precision(
                        &site.imp,
                        site.resolution.names.get(target_file),
                        decl,
                        target_supports_symbol && site.file_supports_symbol,
                        site.file_has_transitive_includes,
                        site.route,
                    )
                    .is_none()
                {
                    continue;
                }
                let key = (site.source_file.clone(), site.line, site.is_test);
                if !seen.insert(key) {
                    continue;
                }
                if site.is_test {
                    test_count += 1;
                } else {
                    production_count += 1;
                }
                if samples.len() < 5 {
                    samples.push(format!("{}:{}", site.source_file, site.line));
                }
            }
        }
        if let Some(&first_line) = self.same_file_tests.get(target_file) {
            test_count += 1;
            if samples.len() < 5 {
                samples.push(format!("{target_file}:{first_line}"));
            }
        }
        let partial = self.issues.any_issues();
        let availability = if partial {
            Some("partial".to_owned())
        } else {
            Some("available".to_owned())
        };
        let mut note = "Import-level only — does not prove runtime invocation, trait/dynamic dispatch, macros, or out-of-repo consumers.".to_owned();
        if partial {
            note.push_str(" Resolution issues were observed; counts are a lower bound.");
        }
        note.push_str(&limits_note);
        ObservedImportersSummaryDto {
            production_count,
            test_count,
            samples,
            note,
            availability,
        }
    }
}

/// Build an honest import-level reference report for `opts.target`.
pub(crate) fn build_refs_report(
    root: &Path,
    index: &SymbolIndex,
    bound: Option<&BoundWorkspace<'_>>,
    ignore: &IgnoreFilter,
    opts: &RefsScanOptions,
) -> EngineResult<RefsScanReport> {
    let mut spec = TargetSpec::parse_with_index(
        &opts.target,
        |path| root.join(path).symlink_metadata().is_ok(),
        Some(index),
    );
    if let TargetSpec::File(file) | TargetSpec::FileSymbol { file, .. } = &mut spec {
        *file = crate::target::resolve_workspace_path(root, None, file)
            .map_err(|error| EngineError::InvalidInput(error.message))?
            .0;
    }
    let resolved = spec
        .resolve(index)
        .map_err(|error| EngineError::InvalidInput(error.message))?;
    if !index.contains_file(&resolved.file)
        && index
            .role(&resolved.file)
            .is_none_or(|r| r == Role::Irrelevant)
    {
        return Err(EngineError::InvalidInput(format!(
            "File `{}` is not indexed. Check `ael scan --section fidelity`.",
            resolved.file
        )));
    }
    let ResolvedTarget {
        file: target_file,
        symbol: target_decl,
        canonical,
        resolution_note,
    } = resolved;
    let is_symbol_target = target_decl.is_some();
    let is_method = target_decl.is_some_and(|s| s.kind() == SymbolKind::Method);

    let lang_meta = lang_meta_for_file(index, &target_file)
        .or_else(|| ael_langs::builtins().language_for_path(Path::new(&target_file)));
    let caps = lang_meta.map(|m| language_capabilities(m.capabilities));
    let unsupported_language = caps
        .as_ref()
        .is_some_and(|c| c.import_precision == ImportPrecisionKind::None);
    let target_supports_symbol = lang_meta.is_some_and(|m| m.capabilities.symbol_level_imports());
    let target_has_transitive = lang_meta.is_some_and(|m| m.capabilities.has_transitive_includes());

    let target_info = RefTargetInfo {
        kind: if is_symbol_target {
            RefTargetKind::Symbol
        } else {
            RefTargetKind::File
        },
        canonical,
        resolution_note,
        file: target_file.clone(),
        qualified: target_decl.map(|s| s.qualified.clone()),
        symbol_kind: target_decl.map(|s| format!("{:?}", s.kind()).to_ascii_lowercase()),
        line_start: target_decl.map(SymbolSpan::start_line),
        line_end: target_decl.map(SymbolSpan::end_line),
        visibility: target_decl.map(|s| span_visibility(s).to_owned()),
        owners: target_decl.map_or_else(
            || owners_for_file(bound, &target_file),
            |s| owners_for_span(bound, s),
        ),
        language: lang_meta.map(|m| m.id.to_string()),
        import_precision: caps.as_ref().map(|c| c.import_precision),
    };

    let mut counts = ResolutionIssueCounts::default();
    let mut counted_imports = BTreeSet::new();
    let mut file_leads = Vec::new();
    let mut incoming_prod = Vec::new();
    let mut incoming_tests = Vec::new();
    let mut outgoing = Vec::new();

    if matches!(opts.direction, RefsDirection::In | RefsDirection::Both) && !unsupported_language {
        for (file, standalone_test, spans) in import_sources(index) {
            let (file_supports_symbol, file_has_transitive) = file_import_caps(index, file);
            let file_owners = if standalone_test {
                Vec::new()
            } else {
                owners_for_file(bound, file)
            };
            let is_ignored_test = standalone_test && ignore.is_ignored(file);
            for imp in spans.iter().filter(|span| span.is_import()) {
                let is_test_import = standalone_test || imp.is_test();
                let outcome = import_outcome(index, &mut counts, &mut counted_imports, file, imp);
                for (dest, route) in outcome.resolution.reachable_files(imp) {
                    if normalize_repo_path(&dest.file) != target_file {
                        continue;
                    }
                    if file == target_file && !is_test_import {
                        continue;
                    }
                    let matched = match target_decl {
                        Some(decl) => match_symbol_precision(
                            imp,
                            outcome.resolution.names.get(&dest.file),
                            decl,
                            target_supports_symbol && file_supports_symbol,
                            file_has_transitive,
                            route,
                        ),
                        None => Some(file_precision(
                            imp,
                            &outcome.resolution,
                            route,
                            file_has_transitive,
                        )),
                    };
                    let (precision, rows) = match matched {
                        Some(precision) => (
                            precision,
                            if is_test_import {
                                &mut incoming_tests
                            } else {
                                &mut incoming_prod
                            },
                        ),
                        None if is_method => (RefPrecision::FileFallback, &mut file_leads),
                        None => continue,
                    };
                    let imported = imported_name(imp);
                    rows.push(RefSiteRow {
                        file: file.to_owned(),
                        line: imp.start_line(),
                        is_test: is_test_import,
                        is_ignored_test,
                        local_alias: alias_for_import(imp, &imported),
                        imported_name: imported,
                        first_hop: first_hop(dest),
                        type_only: type_only_flag(index, imp),
                        route_kind: route.into(),
                        precision,
                        owners: file_owners.clone(),
                        file_scoped: false,
                    });
                }
            }
        }
    }

    if matches!(opts.direction, RefsDirection::Out | RefsDirection::Both) && !unsupported_language {
        let file_imps: Vec<(&SymbolSpan, bool)> = if index.contains_file(&target_file) {
            index
                .file_imports(&target_file)
                .map(|s| (s, false))
                .chain(
                    index
                        .file_inline_test_imports(&target_file)
                        .map(|s| (s, true)),
                )
                .collect()
        } else {
            index
                .file_verification_imports(&target_file)
                .iter()
                .map(|s| (s, true))
                .collect()
        };
        for (imp, is_test_import) in file_imps {
            let outcome =
                import_outcome(index, &mut counts, &mut counted_imports, &target_file, imp);
            let imported = imported_name(imp);
            for (dest, route) in outcome.resolution.reachable_files(imp) {
                let precision =
                    file_precision(imp, &outcome.resolution, route, target_has_transitive);
                outgoing.push(RefSiteRow {
                    file: dest.file.clone(),
                    line: imp.start_line(),
                    is_test: is_test_import,
                    is_ignored_test: false,
                    local_alias: alias_for_import(imp, &imported),
                    imported_name: imported.clone(),
                    first_hop: first_hop(dest),
                    type_only: type_only_flag(index, imp),
                    route_kind: route.into(),
                    precision,
                    owners: owners_for_file(bound, &dest.file),
                    file_scoped: is_symbol_target,
                });
            }
        }
    }

    let sort_rows = |rows: &mut Vec<RefSiteRow>| {
        rows.sort_by(|a, b| {
            (&a.file, a.line, &a.imported_name, a.route_kind, a.precision).cmp(&(
                &b.file,
                b.line,
                &b.imported_name,
                b.route_kind,
                b.precision,
            ))
        });
        rows.dedup();
    };
    sort_rows(&mut file_leads);
    sort_rows(&mut incoming_prod);
    sort_rows(&mut incoming_tests);
    sort_rows(&mut outgoing);

    let import_precision = target_info.import_precision;
    let known_limits = caps.map(|c| c.known_limits).unwrap_or_default();
    let scope_note = if unsupported_language {
        "Import resolution is unsupported for this language pack; results are empty because imports are not resolved, not because no references exist.".to_owned()
    } else {
        "Import-level only — does not prove runtime invocation, trait/dynamic dispatch, macros, or out-of-repo consumers.".to_owned()
    };

    Ok(RefsScanReport {
        target: target_info,
        direction: opts.direction,
        incoming_production: incoming_prod.into(),
        file_leads: file_leads.into(),
        incoming_tests: incoming_tests.into(),
        outgoing: outgoing.into(),
        honesty: RefsHonesty {
            scope_note,
            target_language_precision: import_precision,
            known_limits,
            resolution_counts: counts,
            unsupported_language,
        },
    })
}

/// Render a structured [`RefsScanReport`] as concise Markdown.
#[must_use]
pub fn render_refs_markdown(report: &RefsScanReport) -> String {
    let mut out = String::new();
    match report.target.kind {
        RefTargetKind::Symbol => {
            let _ = writeln!(
                out,
                "Target: {} ({}, {}) — {}:{}-{}",
                report.target.qualified.as_deref().unwrap_or(""),
                report.target.symbol_kind.as_deref().unwrap_or("symbol"),
                report.target.visibility.as_deref().unwrap_or(""),
                report.target.file,
                report.target.line_start.unwrap_or(1),
                report.target.line_end.unwrap_or(1),
            );
        }
        RefTargetKind::File => {
            let _ = writeln!(out, "Target: {} (file)", report.target.file);
        }
    }
    let _ = writeln!(
        out,
        "Contract: `ael contract {}`",
        quote(&report.target.canonical)
    );
    if let Some(note) = &report.target.resolution_note {
        let _ = writeln!(out, "{note}");
    }
    if !report.target.owners.is_empty() {
        let _ = writeln!(out, "Owner: {}", report.target.owners.join(", "));
    }
    if let Some(precision) = report.target.import_precision {
        let _ = writeln!(
            out,
            "Language: {} (import precision: `{precision}`)",
            report.target.language.as_deref().unwrap_or("unknown")
        );
    }

    let write_section = |out: &mut String, title: &str, rows: &Findings<RefSiteRow>| {
        let _ = writeln!(out, "\n{title} ({})", rows.total);
        if rows.items.is_empty() {
            out.push_str("- None observed.\n");
            return;
        }
        for row in &rows.items {
            let mut tags = vec![match row.precision {
                RefPrecision::EnclosingType => "enclosing type".to_owned(),
                RefPrecision::FileFallback => "file only".to_owned(),
                other => format!("{other:?}").to_ascii_lowercase(),
            }];
            if row.route_kind != RefRouteKind::Direct {
                tags.push(format!("{:?}", row.route_kind).to_ascii_lowercase());
            }
            if row.type_only == Some(true) {
                tags.push("type_only".to_owned());
            }
            if row.is_ignored_test {
                tags.push("ignored_test".to_owned());
            }
            if row.file_scoped {
                tags.push("file_scoped".to_owned());
            }
            if !row.owners.is_empty() {
                tags.push(format!("owner: {}", row.owners.join(", ")));
            }
            let alias = row
                .local_alias
                .as_deref()
                .map(|a| format!(" (alias `{a}`)"))
                .unwrap_or_default();
            let hop = row
                .first_hop
                .as_ref()
                .map(|h| format!(" via {}:{}", h.file, h.line))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- {}:{} import `{}`{alias}{hop} [{}]",
                row.file,
                row.line,
                row.imported_name,
                tags.join(", ")
            );
        }
    };

    if matches!(report.direction, RefsDirection::In | RefsDirection::Both) {
        write_section(
            &mut out,
            "Production importers",
            &report.incoming_production,
        );
        write_section(&mut out, "Test importers", &report.incoming_tests);
        if report.file_leads.total > 0 {
            write_section(
                &mut out,
                "Other imports of this file (leads only)",
                &report.file_leads,
            );
        }
    }
    if matches!(report.direction, RefsDirection::Out | RefsDirection::Both) {
        write_section(&mut out, "Outgoing imports", &report.outgoing);
    }

    let c = &report.honesty.resolution_counts;
    out.push_str("\nResolution honesty\n");
    let _ = writeln!(
        out,
        "- Resolved: {} symbol, {} file | Unresolved internal: {} | Ambiguous: {} | Truncated: {} | Unsupported: {}",
        c.resolved_symbol,
        c.resolved_file,
        c.unresolved_internal,
        c.ambiguous,
        c.truncated,
        c.unsupported
    );
    if !report.honesty.known_limits.is_empty() {
        let _ = writeln!(
            out,
            "- Language limits: {}",
            report.honesty.known_limits.join("; ")
        );
    }
    let _ = writeln!(out, "- Scope: {}", report.honesty.scope_note);
    out
}
