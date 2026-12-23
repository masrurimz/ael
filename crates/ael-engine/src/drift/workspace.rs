//! Live workspace code-to-spec verification and unified two-snapshot [`CodeDriftComparer`].

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ael_ast::model::{ImportResolution, TypeOnlyOrigin};
use ael_ast::{IgnoreFilter, NamedImport, Role, SymbolIndex, SymbolSpan};
use ael_model::{
    Diagnostic, EdgeRel, EntityKey, EntityKind, ForbiddenOrigin, GoverningDecision, Graph, Pinfile,
    Rule, Severity, SourceLoc,
};
use anyhow::Result;

use crate::bound::{BoundWorkspace, CleanSources, ImportComponentHit, ImportPrecedence};
use crate::drift::anchors::governing_decision;
use crate::drift::git_drift::RevisionPins;
use crate::drift::pin::{PinnedCoverage, SignatureGroups};
use crate::drift::pipeline::ChangeEvidence;
use crate::git::{DiffTarget, GitRepo, GitRev};
use crate::spec_fs::PINS_REL_PATH;

/// Comparison base for live signature and `@ael-label` critical-section drift checks.
#[derive(Debug, Clone, Copy)]
pub struct DriftBase<'a> {
    pub rev: &'a GitRev,
    pub display_rev: &'a GitRev,
    pub cached_index: Option<&'a SymbolIndex>,
}

impl<'a> DriftBase<'a> {
    /// Construct a comparison base against `rev`.
    #[must_use]
    pub const fn new(rev: &'a GitRev) -> Self {
        Self {
            rev,
            display_rev: rev,
            cached_index: None,
        }
    }
}

#[derive(Default)]
struct ImportAudit {
    unavailable: BTreeSet<String>,
    source_root_warnings: Vec<Diagnostic>,
}

pub(super) fn unavailable_probe(path: &str) -> Diagnostic {
    Diagnostic::with_severity(
        Severity::Warning,
        Rule::SpecSchema,
        format!("Cannot probe import candidate `{path}`. Boundary evidence is incomplete."),
    )
}

/// Detailed code-verification output including the forbidden-import boundaries behind
/// `arch/forbidden-dep` diagnostics.
#[derive(Debug, Default)]
pub(crate) struct CodeVerifyOutcome {
    pub source_checked: bool,
    pub groups: SignatureGroups,
    pub source_root_warnings: Vec<Diagnostic>,
    pub diagnostics: Vec<Diagnostic>,
    pub forbidden_imports: ForbiddenImports,
}

/// Mode distinguishing live-workspace drift checks against a base `SymbolIndex` + `PinnedCoverage`
/// from two-revision `ael diff` checks that already hold a bound `before` workspace.
pub(crate) enum DriftMode<'a> {
    Workspace {
        before: &'a SymbolIndex,
        pinned_coverage: &'a PinnedCoverage,
    },
    Revisions {
        before: &'a BoundWorkspace<'a>,
        pins: RevisionPins,
        trusted_index: &'a SymbolIndex,
    },
}

/// Two-snapshot drift comparator unifying live workspace drift checks against `base` and
/// revision-to-revision `ael diff` code drift checks.
pub struct CodeDriftComparer<'a> {
    pub(crate) repo_root: &'a Path,
    pub(crate) base: &'a GitRev,
    pub(crate) mode: DriftMode<'a>,
    pub(crate) after: &'a BoundWorkspace<'a>,
}

impl<'a> CodeDriftComparer<'a> {
    /// Construct a comparator for live workspace drift checks against `base`.
    pub(crate) const fn for_workspace(
        repo_root: &'a Path,
        base: &'a GitRev,
        before: &'a SymbolIndex,
        after: &'a BoundWorkspace<'a>,
        pinned_coverage: &'a PinnedCoverage,
    ) -> Self {
        Self {
            repo_root,
            base,
            mode: DriftMode::Workspace {
                before,
                pinned_coverage,
            },
            after,
        }
    }

    /// Construct a comparator for two-revision `diff` analysis with pre-built `before` and
    /// `after` bound workspaces.
    pub(crate) const fn for_revisions(
        repo_root: &'a Path,
        base: &'a GitRev,
        before_bound: &'a BoundWorkspace<'a>,
        after_bound: &'a BoundWorkspace<'a>,
        pins: RevisionPins,
        trusted_index: &'a SymbolIndex,
    ) -> Self {
        Self {
            repo_root,
            base,
            mode: DriftMode::Revisions {
                before: before_bound,
                pins,
                trusted_index,
            },
            after: after_bound,
        }
    }

    pub(crate) const fn before_index(&self) -> &'a SymbolIndex {
        match self.mode {
            DriftMode::Workspace { before, .. } => before,
            DriftMode::Revisions { before, .. } => before.index(),
        }
    }

    /// Run live workspace signature and `@ael-label` drift checks for `changed_files` relative
    /// to `self.base`.
    pub(crate) fn check_base_drift(
        &self,
        changed_files: Vec<String>,
        pin: Option<&Pinfile>,
        diagnostics: &mut Vec<Diagnostic>,
        groups: &mut SignatureGroups,
    ) {
        let DriftMode::Workspace {
            before,
            pinned_coverage,
        } = self.mode
        else {
            unreachable!("workspace drift requires pin coverage")
        };
        let evidence = ChangeEvidence::for_workspace(self.base, before, self.after, changed_files);
        evidence
            .semantic_changes(&pinned_coverage.labels)
            .apply_check_policy(evidence.base, pin, diagnostics, groups);
    }

    fn has_potential_base_drift(&self, ignore: &IgnoreFilter, pin: Option<&Pinfile>) -> bool {
        let has_labels = self.after.graph().impl_bindings.values().any(|binding| {
            binding.code_label_refs().next().is_some()
                || binding
                    .verifiers
                    .iter()
                    .any(|check| matches!(check, ael_model::VerifierRef::Label(_)))
        });
        let mut files: BTreeSet<_> = self.after.concrete_files().collect();
        if has_labels {
            files.extend(
                self.before_index()
                    .labels()
                    .iter()
                    .chain(self.after.index().labels())
                    .map(|label| label.file.as_str()),
            );
        }
        let files: Vec<_> = files
            .into_iter()
            .filter(|file| {
                self.after.index().is_enabled_source(file)
                    && self.after.index().classify_path(file) == Role::Production
                    && !ignore.is_ignored(file)
            })
            .map(str::to_owned)
            .collect();
        if files.is_empty() {
            return false;
        }
        let mut potential = Vec::new();
        self.check_base_drift(files, pin, &mut potential, &mut SignatureGroups::default());
        !potential.is_empty()
    }
}

pub(super) fn primary_symbol_owner<'a>(owners: &BTreeSet<&'a EntityKey>) -> &'a EntityKey {
    owners
        .iter()
        .copied()
        .find(|key| key.kind != EntityKind::Component)
        .unwrap_or_else(|| {
            *owners
                .first()
                .expect("concretely anchored symbol has an owner")
        })
}

pub(super) fn append_other_bindings(diagnostic: &mut Diagnostic, owners: BTreeSet<&EntityKey>) {
    let extra: Vec<_> = owners
        .into_iter()
        .filter(|key| Some(*key) != diagnostic.entity.as_ref())
        .map(ToString::to_string)
        .collect();
    if !extra.is_empty() {
        diagnostic
            .message
            .push_str(&format!(" (also bound to {})", extra.join(", ")));
    }
}

/// What the forbidden-import precedent search reads about each file and import, kept across
/// diagnostics so that many forbidden imports do not each reread the whole repository. A cache
/// holds for one workspace and one set of violating files.
#[derive(Default)]
pub(crate) struct PrecedentCache<'a> {
    /// The named imports of each file that imports nothing forbidden.
    named: Option<BTreeMap<&'a str, Vec<NamedImport<'a>>>>,
    /// Each lowercased imported symbol's positions in `named`, in path order.
    by_symbol: BTreeMap<String, Vec<(&'a str, usize)>>,
    owners: BTreeMap<&'a str, BTreeSet<&'a EntityKey>>,
    components: BTreeMap<*const SymbolSpan, BTreeMap<&'a EntityKey, ImportPrecedence>>,
}

/// Boundary metadata survives waiver evaluation without changing the diagnostic wire format.
#[derive(Debug, Default)]
pub(crate) struct ForbiddenImports(BTreeMap<SourceLoc, Vec<(Diagnostic, ForbiddenBoundary)>>);

impl ForbiddenImports {
    pub(super) fn insert(&mut self, diagnostic: &Diagnostic, boundary: ForbiddenBoundary) {
        let loc = diagnostic
            .loc
            .clone()
            .expect("forbidden import has a location");
        self.0
            .entry(loc)
            .or_default()
            .push((diagnostic.clone(), boundary));
    }

    pub(crate) fn boundary(&self, diagnostic: &Diagnostic) -> Option<&ForbiddenBoundary> {
        if diagnostic.rule != Rule::ArchForbiddenDep {
            return None;
        }
        self.0
            .get(diagnostic.loc.as_ref()?)?
            .iter()
            .find_map(|(candidate, boundary)| (candidate == diagnostic).then_some(boundary))
    }

    pub(crate) fn files(&self) -> BTreeSet<&Path> {
        self.0.keys().map(|loc| loc.file.as_path()).collect()
    }

    pub(crate) fn dedup(&self, graph: &Graph, diagnostics: &mut Vec<Diagnostic>) {
        let mut selected = BTreeMap::new();
        for diag in diagnostics.extract_if(.., |diag| self.boundary(diag).is_some()) {
            let boundary = self.boundary(&diag).expect("known forbidden import");
            let loc = diag.loc.clone().expect("forbidden import has a location");
            let source = diag.entity.as_ref().expect("forbidden import has an owner");
            let rank = (
                Reverse(graph.component_ancestors(source).len()),
                source.clone(),
            );
            let key = (
                loc,
                &boundary.origin.declared_by,
                boundary.origin.entry.key(),
            );
            match selected.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert((rank, diag));
                }
                Entry::Occupied(mut entry) if rank < entry.get().0 => {
                    entry.insert((rank, diag));
                }
                Entry::Occupied(_) => {}
            }
        }
        diagnostics.extend(selected.into_values().map(|(_, diag)| diag));
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ForbiddenBoundary {
    origin: ForbiddenOrigin,
    target: EntityKey,
}

impl ForbiddenBoundary {
    /// The concrete target can be a descendant of the prohibited component. A different
    /// forwarding route to that same target changes only the diagnostic explanation.
    pub(super) fn violation_key<'a>(
        &'a self,
        diagnostic: &'a Diagnostic,
    ) -> (Rule, &'a EntityKey, &'a EntityKey, &'a SourceLoc) {
        (
            diagnostic.rule,
            diagnostic
                .entity
                .as_ref()
                .expect("forbidden import has an owner"),
            &self.target,
            diagnostic
                .loc
                .as_ref()
                .expect("forbidden import has a location"),
        )
    }

    pub(crate) fn governing_decisions(&self, graph: &Graph) -> Vec<GoverningDecision> {
        let per: Vec<_> = self
            .origin
            .entry
            .per
            .iter()
            .map(ael_model::ForbidRule::key)
            .collect();
        let mut keys: BTreeSet<_> = per
            .iter()
            .flat_map(|target| graph.incoming(target))
            .filter(|edge| {
                matches!(edge.rel, EdgeRel::Affects | EdgeRel::MotivatedBy)
                    && edge.src.kind == EntityKind::Decision
            })
            .map(|edge| &edge.src)
            .chain(per.iter().filter(|key| key.kind == EntityKind::Decision))
            .collect();
        if per.is_empty() {
            // A bare forbid has no cited policy. A decision governing its declared target
            // can explain the boundary when the decision is itself motivated by a constraint.
            keys.extend(
                graph
                    .incoming(&self.origin.entry.key())
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Affects && edge.src.kind == EntityKind::Decision
                    })
                    .filter(|edge| {
                        graph.outgoing(&edge.src).iter().any(|motivation| {
                            motivation.rel == EdgeRel::MotivatedBy
                                && motivation.dst.kind == EntityKind::Constraint
                        })
                    })
                    .map(|edge| &edge.src),
            );
        }
        keys.into_iter()
            .filter_map(|key| governing_decision(graph, key))
            .collect()
    }
}

struct ForbiddenHit<'a> {
    first_line: usize,
    imported: Cow<'a, str>,
    target: EntityKey,
    import: ImportComponentHit,
    lines: BTreeSet<usize>,
    conservative: bool,
}

impl<'a> ForbiddenHit<'a> {
    fn record<K: Ord>(
        entry: Entry<'_, K, Self>,
        span: &'a SymbolSpan,
        target: &EntityKey,
        import: ImportComponentHit,
        conservative: bool,
    ) {
        let line = span.start_line();
        match entry {
            Entry::Occupied(mut entry) => {
                let hit = entry.get_mut();
                hit.lines.insert(line);
                hit.conservative |= conservative;
                if (line, Reverse(import.precedence), target)
                    < (hit.first_line, Reverse(hit.import.precedence), &hit.target)
                {
                    hit.first_line = line;
                    hit.imported = span.imported_module();
                    hit.target = target.clone();
                    hit.import = import;
                    hit.conservative = conservative;
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(Self {
                    first_line: line,
                    imported: span.imported_module(),
                    target: target.clone(),
                    import,
                    lines: BTreeSet::from([line]),
                    conservative,
                });
            }
        }
    }
}

fn unbound_file_diag(file: &str, message: String) -> Diagnostic {
    Diagnostic::new(Rule::BindUnboundFile, message).with_loc(Some(SourceLoc {
        file: PathBuf::from(file),
        line: 1,
    }))
}

fn unowned_asset(file: &str, prefix: &str) -> Diagnostic {
    unbound_file_diag(
        file,
        format!(
            "{prefix}tracked asset file `{file}` has no component ownership glob (matched `[ael] track_assets` in `.ael/kcl.mod`)"
        ),
    )
}

#[derive(Default)]
pub(crate) struct MixedFileCache {
    max_line: Option<usize>,
    loaded: bool,
    declarations: Option<Vec<MixedDeclaration>>,
}

struct MixedDeclaration {
    span: SymbolSpan,
    reach: BTreeSet<String>,
}

impl<'a> BoundWorkspace<'a> {
    pub(crate) fn attribute_mixed_import(
        &self,
        file: &str,
        span: &SymbolSpan,
        all_owners: &BTreeSet<&'a EntityKey>,
        cache: &mut MixedFileCache,
    ) -> (BTreeSet<&'a EntityKey>, bool) {
        self.attribute_mixed_import_with_bytes(file, span, all_owners, None, cache)
    }

    pub(crate) fn attribute_mixed_import_with_bytes(
        &self,
        file: &str,
        span: &SymbolSpan,
        all_owners: &BTreeSet<&'a EntityKey>,
        source_bytes: Option<&[u8]>,
        cache: &mut MixedFileCache,
    ) -> (BTreeSet<&'a EntityKey>, bool) {
        // 1. Scoped imports attribute strictly to the narrowest enclosing production declaration.
        let max_line = *cache.max_line.get_or_insert_with(|| {
            self.index()
                .file(file)
                .iter()
                .map(SymbolSpan::end_line)
                .max()
                .unwrap_or(0)
        });
        let mut best_width = usize::MAX;
        let mut enclosing: Vec<&'a SymbolSpan> = Vec::new();
        for decl in self.index().file(file) {
            if !decl.is_production() || decl.is_import() {
                continue;
            }
            if decl.is_module() && decl.start_line() == 1 && decl.end_line() >= max_line {
                continue;
            }
            if decl.start_line() < span.start_line() && span.end_line() < decl.end_line() {
                let width = decl.end_line().saturating_sub(decl.start_line());
                if width < best_width {
                    best_width = width;
                    enclosing.clear();
                    enclosing.push(decl);
                } else if width == best_width {
                    enclosing.push(decl);
                }
            }
        }
        if !enclosing.is_empty() {
            let mut owners = BTreeSet::new();
            for decl in enclosing {
                owners.extend(self.symbol_owners(decl));
            }
            if !owners.is_empty() {
                return (owners, false);
            }
        }

        // 2. Top-level re-exports belong to the file default owners.
        if span.is_reexport() {
            let defaults = self.file_default_owners(file);
            if !defaults.is_empty() {
                return (defaults, false);
            }
            return (all_owners.clone(), true);
        }

        // 3. Top-level named imports use the lazy mixed-file identifier closure.
        let Some(local_names) = self.import_local_names(span) else {
            return (all_owners.clone(), true);
        };
        if !cache.loaded {
            cache.loaded = true;
            cache.declarations = self.load_mixed_declarations(file, source_bytes);
        }
        let Some(declarations) = cache.declarations.as_ref() else {
            return (self.mixed_default_fallback(file, all_owners), true);
        };
        let candidates: Vec<usize> = (0..declarations.len())
            .filter(|&index| {
                local_names
                    .iter()
                    .any(|name| declarations[index].reach.contains(name))
            })
            .collect();
        if candidates.is_empty() {
            return (self.mixed_default_fallback(file, all_owners), true);
        }
        let keep: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&callee| {
                !candidates.iter().any(|&caller| {
                    caller != callee
                        && declarations[caller]
                            .reach
                            .contains(&declarations[callee].span.name)
                })
            })
            .collect();
        let keep = if keep.is_empty() { candidates } else { keep };
        let mut owners = BTreeSet::new();
        for index in keep {
            owners.extend(self.symbol_owners(&declarations[index].span));
        }
        if owners.is_empty() {
            return (self.mixed_default_fallback(file, all_owners), true);
        }
        (owners, false)
    }

    fn mixed_default_fallback(
        &self,
        file: &str,
        all_owners: &BTreeSet<&'a EntityKey>,
    ) -> BTreeSet<&'a EntityKey> {
        let defaults = self.file_default_owners(file);
        if defaults.is_empty() {
            all_owners.clone()
        } else {
            defaults
        }
    }

    fn import_local_names(&self, span: &SymbolSpan) -> Option<Vec<String>> {
        if let Some(binding) = span.import_binding() {
            return binding
                .local_name
                .as_deref()
                .filter(|name| *name != "*")
                .map(|name| vec![name.to_owned()]);
        }
        let named = self.import_named_symbols(span);
        if !named.is_empty() {
            return Some(named);
        }
        let names: Vec<String> = self.dynamic_import_names(span)?.into_iter().collect();
        (!names.is_empty()).then_some(names)
    }

    fn load_mixed_declarations(
        &self,
        file: &str,
        source_bytes: Option<&[u8]>,
    ) -> Option<Vec<MixedDeclaration>> {
        let owned;
        let bytes = if let Some(bytes) = source_bytes {
            bytes
        } else if let Some(bytes) = self.snapshot.bytes.get(file) {
            bytes.as_slice()
        } else {
            let root = self.repo_root()?;
            owned = std::fs::read(root.join(file)).ok()?;
            owned.as_slice()
        };
        let source = std::str::from_utf8(bytes).ok()?;
        let decls: Vec<SymbolSpan> = self
            .index()
            .file(file)
            .iter()
            .filter(|span| span.is_production() && span.as_decl().is_some())
            .cloned()
            .collect();
        if decls.is_empty() {
            return Some(Vec::new());
        }
        let ranges: Vec<_> = decls.iter().map(|decl| decl.span).collect();
        let mut reach =
            ael_ast::declaration_identifiers(self.index().registry(), file, source, &ranges)?;
        let names: Vec<String> = decls.iter().map(|decl| decl.name.clone()).collect();
        let mut to_add = Vec::new();
        loop {
            let mut changed = false;
            for index in 0..reach.len() {
                to_add.clear();
                for (other, name) in names.iter().enumerate() {
                    if other != index && reach[index].contains(name) {
                        to_add.extend(
                            reach[other]
                                .iter()
                                .filter(|tok| !reach[index].contains(*tok))
                                .cloned(),
                        );
                    }
                }
                if !to_add.is_empty() {
                    reach[index].extend(to_add.drain(..));
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Some(
            decls
                .into_iter()
                .zip(reach)
                .map(|(span, reach)| MixedDeclaration { span, reach })
                .collect(),
        )
    }
}

impl BoundWorkspace<'_> {
    /// Check ownership of non-AST tracked assets, returning true if any tracked assets matched.
    pub(crate) fn check_unowned_tracked_assets(
        &self,
        track_assets: &[String],
        ignore: &IgnoreFilter,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> crate::EngineResult<bool> {
        let assets = self.tracked_asset_files(track_assets, ignore)?;
        for file in &assets {
            if self.file_default_owners(file).is_empty() {
                diagnostics.push(unowned_asset(file, ""));
            }
        }
        Ok(!assets.is_empty())
    }

    pub(crate) fn changed_unowned_assets(
        &self,
        before: &BoundWorkspace<'_>,
        assets: Vec<&str>,
        changed: &BTreeSet<&str>,
    ) -> Vec<Diagnostic> {
        assets
            .into_iter()
            .filter(|file| {
                (changed.contains(*file) || !before.repo_files().contains(file))
                    && self.file_default_owners(file).is_empty()
                    && before.file_default_owners(file).is_empty()
            })
            .map(|file| unowned_asset(file, "changed "))
            .collect()
    }

    /// Verify workspace source anchors, `.ael/ael.pins`, ownership/drift rules, forbidden source
    /// imports, and signature/label drift relative to `base`.
    #[must_use]
    pub fn verify_code(&self, base: &DriftBase<'_>, ignore: &IgnoreFilter) -> Vec<Diagnostic> {
        let pins = self.spec_dir().map_or(Ok(None), |dir| dir.read_pins());
        let mut outcome = self.verify_code_detailed(base, ignore, pins, false, None);
        outcome.groups.dedup(&mut outcome.diagnostics);
        outcome
            .forbidden_imports
            .dedup(self.graph(), &mut outcome.diagnostics);
        outcome.diagnostics.extend(outcome.source_root_warnings);
        outcome.diagnostics
    }

    /// Like [`Self::verify_code`], returning the forbidden-import boundaries alongside
    /// diagnostics.
    #[must_use]
    pub(crate) fn verify_code_detailed(
        &self,
        base: &DriftBase<'_>,
        ignore: &IgnoreFilter,
        pins: Result<Option<Pinfile>>,
        checks_resolve: bool,
        mut clean: Option<&mut CleanSources>,
    ) -> CodeVerifyOutcome {
        let loaded_pin = pins.as_ref().ok().and_then(Option::as_ref);
        let pin_has_source = loaded_pin.is_some_and(Pinfile::requires_source);
        let expect_source = self.index().has_source()
            || base.cached_index.is_some_and(SymbolIndex::has_source)
            || pin_has_source;

        let mut diagnostics = if expect_source && checks_resolve && self.anchors_resolve() {
            Vec::new()
        } else {
            self.verify_anchors_expecting_source(expect_source)
        };
        let (pinned_coverage, mut groups) = if let Some(pin) = loaded_pin {
            let outcome = self.verify_pins(pin);
            diagnostics.extend(outcome.diagnostics);
            (outcome.coverage, outcome.groups)
        } else {
            if let Err(err) = &pins {
                let is_legacy = crate::spec_fs::SpecDir::is_legacy_lock_error(err);
                let (file, msg) = if is_legacy {
                    (crate::spec_fs::LEGACY_PINS_REL_PATH, format!("{err:#}"))
                } else {
                    (
                        PINS_REL_PATH,
                        format!("failed to load `{PINS_REL_PATH}`: {err:#}"),
                    )
                };
                diagnostics.push(Diagnostic::new(Rule::PinInvalid, msg).with_loc(Some(
                    SourceLoc {
                        file: PathBuf::from(file),
                        line: 1,
                    },
                )));
            } else if self.spec_dir().is_some() {
                diagnostics.extend(self.missing_pin_diagnostic());
            }
            (PinnedCoverage::default(), SignatureGroups::default())
        };

        let mut forbidden_imports = ForbiddenImports::default();
        let mut audit = ImportAudit::default();
        if expect_source {
            if !clean.as_ref().is_some_and(|cache| cache.imports) {
                let prior_count = diagnostics.len();
                self.check_unbound_code(&mut diagnostics);
                self.check_forbidden_imports(
                    &mut forbidden_imports,
                    &mut diagnostics,
                    Some(&mut audit),
                );
                diagnostics.extend(audit.unavailable.iter().map(|path| unavailable_probe(path)));
                if let Some(clean) = clean.as_deref_mut() {
                    clean.imports =
                        prior_count == diagnostics.len() && audit.source_root_warnings.is_empty();
                }
            }
            if self.repo_root().is_some()
                && !pins
                    .as_ref()
                    .is_err_and(anyhow::Error::is::<crate::spec_fs::UnsupportedPinScheme>)
                && let Err(err) = self.check_base_code_drift(
                    base,
                    ignore,
                    loaded_pin,
                    (&pinned_coverage, &mut groups),
                    clean,
                    &mut diagnostics,
                )
            {
                diagnostics.push(Diagnostic::with_severity(
                    Severity::Error,
                    Rule::BindBrokenAnchor,
                    format!(
                        "failed to compare source against Git base `{}`: {err:#}",
                        base.display_rev
                    ),
                ));
            }
        }

        CodeVerifyOutcome {
            source_checked: expect_source,
            groups,
            source_root_warnings: audit.source_root_warnings,
            diagnostics,
            forbidden_imports,
        }
    }

    /// One `pin/needs-update` warning when `.ael/ael.pins` is missing but the spec binds
    /// signatures, verifiers, or labels that it would record.
    fn missing_pin_diagnostic(&self) -> Option<Diagnostic> {
        let unpinned = self.verify_pins(&Pinfile::new()).diagnostics.len();
        (unpinned > 0).then(|| {
            Diagnostic::new(
                Rule::PinNeedsUpdate,
                format!(
                    "`{PINS_REL_PATH}` is missing. The spec binds {unpinned} signature(s), verifier(s), or label(s) that are not pinned. Run `ael pin`."
                ),
            )
        })
    }

    pub(crate) fn check_unbound_code(&self, diagnostics: &mut Vec<Diagnostic>) {
        for file in self.index().parsed_files() {
            if !self.file_default_owners(file).is_empty() {
                continue;
            }
            let spans = self.index().file(file);
            let declarations: Vec<&SymbolSpan> = spans
                .iter()
                .filter(|span| span.as_decl().is_some() && span.is_production())
                .collect();
            if declarations.is_empty() {
                let has_any_decl = spans.iter().any(|span| span.as_decl().is_some());
                let message = if has_any_decl {
                    format!(
                        "source file `{file}` has no component ownership glob, file, or symbol binding"
                    )
                } else {
                    format!(
                        "source file `{file}` has no component ownership glob (pure re-export/barrel file with no concrete declarations; exclude via `[ael] ignore` in `.ael/kcl.mod` if intentional)"
                    )
                };
                diagnostics.push(unbound_file_diag(file, message));
                continue;
            }
            let unbound: Vec<&SymbolSpan> = declarations
                .iter()
                .copied()
                .filter(|span| self.symbol_owners(span).is_empty())
                .collect();
            if unbound.len() == declarations.len() {
                diagnostics.push(unbound_file_diag(
                    file,
                    format!(
                        "source file `{file}` has no component ownership glob, file, or symbol binding"
                    ),
                ));
                continue;
            }
            for span in &unbound {
                if unbound
                    .iter()
                    .any(|outer| !std::ptr::eq(*outer, *span) && outer.contains_member(span))
                {
                    continue;
                }
                diagnostics.push(
                    Diagnostic::new(
                        Rule::BindUnboundSymbol,
                        format!(
                            "declaration `{}` in `{file}` is not claimed by any component",
                            span.canonical_name()
                        ),
                    )
                    .with_loc(Some(SourceLoc {
                        file: PathBuf::from(file),
                        line: span.start_line() as u64,
                    })),
                );
            }
        }
    }

    /// Return deduplicated, unwaived forbidden-import violations `(from_component, to_component, loc)`
    /// using the exact same rules, transitive resolution, and active `Change` waivers as `ael check`.
    #[must_use]
    pub(crate) fn forbidden_import_violations(
        &self,
        ws: &ael_model::Workspace,
    ) -> Vec<(String, String, SourceLoc)> {
        let mut imports = ForbiddenImports::default();
        let mut diagnostics = Vec::new();
        self.check_forbidden_imports(&mut imports, &mut diagnostics, None);
        let _ = ws.apply_waivers(&mut diagnostics);
        imports.dedup(self.graph(), &mut diagnostics);
        diagnostics
            .iter()
            .filter_map(|diag| {
                let boundary = imports.boundary(diag)?;
                let from = diag
                    .entity
                    .as_ref()
                    .map(|k| k.id.as_str().to_owned())
                    .unwrap_or_else(|| boundary.origin.declared_by.id.as_str().to_owned());
                let to = boundary.origin.entry.target.key().id.as_str().to_owned();
                let loc = diag.loc.clone()?;
                Some((from, to, loc))
            })
            .collect()
    }

    fn check_forbidden_imports(
        &self,
        imports: &mut ForbiddenImports,
        diagnostics: &mut Vec<Diagnostic>,
        mut audit: Option<&mut ImportAudit>,
    ) {
        let files: Vec<&str> = self.index().parsed_files().collect();
        let want_audit = audit.is_some();
        let per_file = crate::maybe_par_map(&files, |&file| {
            let mut unavailable = want_audit.then(BTreeSet::new);
            let mut advice = want_audit.then(Vec::new);
            let findings = self.file_forbidden_imports(file, unavailable.as_mut(), advice.as_mut());
            (findings, unavailable, advice)
        });
        for (findings, unavailable, advice) in per_file {
            if let Some(audit) = audit.as_deref_mut() {
                if let Some(u) = unavailable {
                    audit.unavailable.extend(u);
                }
                if let Some(a) = advice {
                    audit.source_root_warnings.extend(a);
                }
            }
            for (diagnostic, boundary) in findings {
                imports.insert(&diagnostic, boundary);
                diagnostics.push(diagnostic);
            }
        }
    }

    fn source_root_diagnostics(
        &self,
        span: &SymbolSpan,
        resolution: &ImportResolution,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        let mut warn = |message| {
            diagnostics.push(
                Diagnostic::with_severity(Severity::Warning, Rule::SpecSchema, message).with_loc(
                    Some(SourceLoc {
                        file: PathBuf::from(span.file.as_str()),
                        line: span.start_line() as u64,
                    }),
                ),
            );
        };
        for mapping in &resolution.mappings {
            for component in self.external_components(&mapping.import) {
                warn(format!(
                    "Configured source root `{}` resolves `{}` locally and shadows external `{component}`",
                    mapping.root,
                    mapping.import.specifier()
                ));
            }
        }
        if resolution.files.is_empty()
            && let [target] = resolution.external.as_slice()
            && target.via_reexport.is_none()
            && let Some(hint) = self.index().unresolved_source_root_hint(&target.import)
            && self.external_components(&target.import).next().is_none()
        {
            warn(format!(
                "No local match for `{}`. Found `{}`. Consider adding `{}` to [ael.source_roots].{}",
                span.imported_module(),
                hint.candidate_file,
                hint.suggested_root,
                hint.resolver
            ));
        }
    }

    pub(super) fn file_forbidden_imports(
        &self,
        file: &str,
        mut unavailable: Option<&mut BTreeSet<String>>,
        mut advice: Option<&mut Vec<Diagnostic>>,
    ) -> Vec<(Diagnostic, ForbiddenBoundary)> {
        let all_owners = self.primary_file_components(file);
        let all_sources: Vec<_> = all_owners
            .iter()
            .copied()
            .map(|owner| (owner, self.graph().component_forbids(owner)))
            .filter(|(_, forbids)| !forbids.is_empty())
            .collect();
        let mixed = all_owners.len() > 1 && !self.file_all_symbol_owners(file).is_empty();
        let advise = advice.is_some()
            && ael_langs::builtins()
                .language_for_path(Path::new(file))
                .is_some_and(|meta| meta.accepts_source_roots);
        if all_sources.is_empty() && !advise {
            return Vec::new();
        }

        // Explicit imports emit per line. Inline paths collapse per prohibition and are
        // suppressed when an explicit import already reported that prohibition.
        let mut explicit_pairs = BTreeSet::new();
        let mut explicit_hits = BTreeMap::new();
        let mut inline_hits = BTreeMap::new();
        let mut mixed_cache = MixedFileCache::default();
        for span in self.index().file_imports(file) {
            // A proven typing guard is type-only: it never runs at runtime, so it
            // cannot violate a runtime dependency firewall.
            if self.index().import_type_only_origin(span) == TypeOnlyOrigin::ProvenTypingGuard {
                continue;
            }
            let inline = span.is_inline_import();
            let resolution = self.index().resolve_import(span);
            if advise && let Some(warnings) = &mut advice {
                self.source_root_diagnostics(span, &resolution, warnings);
            }
            if all_sources.is_empty() {
                continue;
            }
            let (attributed, conservative) = if mixed {
                let (owners, conservative) =
                    self.attribute_mixed_import(file, span, &all_owners, &mut mixed_cache);
                (Some(owners), conservative)
            } else {
                (None, false)
            };
            for (target, hit) in self.project_import(span, resolution, unavailable.as_deref_mut()) {
                for (source, forbids) in &all_sources {
                    if let Some(owners) = &attributed
                        && !owners.iter().any(|owner| *owner == *source)
                    {
                        continue;
                    }
                    if *source == target {
                        continue;
                    }
                    let Some((declared_by, entry)) = forbids.origin(target) else {
                        continue;
                    };
                    let pair = (*source, declared_by, entry);
                    if inline {
                        ForbiddenHit::record(
                            inline_hits.entry(pair),
                            span,
                            target,
                            hit.clone(),
                            conservative,
                        );
                    } else {
                        explicit_pairs.insert(pair);
                        ForbiddenHit::record(
                            explicit_hits.entry((pair, span.start_line())),
                            span,
                            target,
                            hit.clone(),
                            conservative,
                        );
                    }
                }
            }
        }

        let explicit = explicit_hits
            .into_iter()
            .map(|((pair, _), hit)| (pair, hit));
        let inline = inline_hits
            .into_iter()
            .filter(|(pair, _)| !explicit_pairs.contains(pair));
        let mut findings = Vec::new();
        for ((source, declared_by, entry), hit) in explicit.chain(inline) {
            let target = &hit.target;
            let origin = ForbiddenOrigin::from((declared_by, entry));
            let via_suffix = hit.import.route.map_or_else(String::new, |route| {
                format!(
                    ", re-exported at `{}:{}` from `{}`",
                    route.reexport_file, route.reexport_line, route.origin_file
                )
            });
            let extra = hit.lines.len() - 1;
            let count_suffix = if extra > 0 {
                format!(" (+{extra} more in file)")
            } else {
                String::new()
            };
            let conservative_suffix = if hit.conservative {
                " (mixed-file conservative attribution)"
            } else {
                ""
            };
            let detail = origin.format_detail(source);
            let diagnostic = Diagnostic::new(
                    Rule::ArchForbiddenDep,
                    format!(
                        "`{file}` ({source}) imports `{}` ({target}{via_suffix}), which is forbidden by `{source}`{detail}{count_suffix}{conservative_suffix}",
                        hit.imported
                    ),
                )
                .with_entity(source.clone())
                .with_loc(Some(SourceLoc {
                    file: PathBuf::from(file),
                    line: hit.first_line as u64,
                }));
            let boundary = ForbiddenBoundary {
                origin,
                target: hit.target,
            };
            findings.push((diagnostic, boundary));
        }
        findings
    }

    /// Find a production import in the source component's family that uses the same named
    /// symbol through a permitted dependency. Eligible files are considered in path order.
    #[must_use]
    pub fn forbidden_dep_precedent(&self, diagnostic: &Diagnostic) -> Option<String> {
        if diagnostic.rule != Rule::ArchForbiddenDep {
            return None;
        }
        let mut imports = ForbiddenImports::default();
        self.check_forbidden_imports(&mut imports, &mut Vec::new(), None);
        self.forbidden_dep_precedent_excluding(
            diagnostic,
            &imports.files(),
            &mut PrecedentCache::default(),
        )
    }

    /// [`Self::forbidden_dep_precedent`] skipping `violating_files`. Pass one `cache` to every
    /// call for the same violating files, so each file's imports are read once.
    pub(crate) fn forbidden_dep_precedent_excluding<'s>(
        &'s self,
        diagnostic: &Diagnostic,
        violating_files: &BTreeSet<&Path>,
        cache: &mut PrecedentCache<'s>,
    ) -> Option<String> {
        if diagnostic.rule != Rule::ArchForbiddenDep {
            return None;
        }
        let source = diagnostic.entity.as_ref()?;
        let loc = diagnostic.loc.as_ref()?;
        let file = loc.file.to_str()?;
        let graph = self.graph();
        let PrecedentCache {
            named,
            by_symbol,
            owners,
            components,
        } = cache;
        let forbids = graph.component_forbids(source);
        let forbidden = |target: &&EntityKey| *target != source && forbids.origin(target).is_some();
        let violating: Vec<_> = self
            .index()
            .file_named_imports(file)
            .into_iter()
            .filter(|import| import.span.start_line() as u64 == loc.line)
            .filter(|import| self.import_components(import.span).keys().any(forbidden))
            .collect();
        let matching_names: BTreeSet<_> = violating
            .iter()
            .map(|import| import.symbol.to_lowercase())
            .collect();
        if matching_names.is_empty() {
            return None;
        }
        // Short names such as `New` recur across packages. A substitute package may
        // need to declare every name read through the forbidden import.
        let requires_all_names = ael_langs::builtins()
            .language_for_path(Path::new(file))
            .is_some_and(|meta| meta.capabilities.precedent_requires_all_names);
        let facade_names: BTreeSet<&str> = violating
            .iter()
            .filter(|_| requires_all_names)
            .map(|import| import.symbol.as_str())
            .collect();

        let named = named.get_or_insert_with(|| {
            let mut named = BTreeMap::new();
            for candidate in self.index().parsed_files() {
                if violating_files.contains(Path::new(candidate)) {
                    continue;
                }
                let imports = self.index().file_named_imports(candidate);
                for (position, import) in imports.iter().enumerate() {
                    by_symbol
                        .entry(import.symbol.to_lowercase())
                        .or_default()
                        .push((candidate, position));
                }
                named.insert(candidate, imports);
            }
            named
        });
        // Candidates in path order, then in import order, as a walk of every file would meet them.
        let mut candidates: Vec<(&str, usize)> = matching_names
            .iter()
            .filter_map(|name| by_symbol.get(name))
            .flatten()
            .copied()
            .collect();
        candidates.sort_unstable();
        candidates.dedup();

        let mut family = graph.component_subtree(source);
        family.extend(graph.component_ancestors(source));
        for (candidate, position) in candidates {
            if candidate == file {
                continue;
            }
            let owners = owners
                .entry(candidate)
                .or_insert_with(|| self.primary_file_components(candidate));
            if !owners.iter().any(|key| family.contains(*key)) {
                continue;
            }
            let import = &named[candidate][position];
            let targets = components
                .entry(std::ptr::from_ref(import.span))
                .or_insert_with(|| self.import_components(import.span));
            if targets.keys().any(forbidden) || !self.declares_all(import.span, &facade_names) {
                continue;
            }
            if let Some((target, _)) = targets.iter().find(|(target, precedence)| {
                **target != source && !owners.contains(**target) && precedence.is_primary()
            }) {
                return Some(format!(
                    "precedent: {candidate}:{} imports `{}` from `{}` ({target}).",
                    import.span.start_line(),
                    import.symbol,
                    import.specifier
                ));
            }
        }
        None
    }

    /// Whether the files `import` reaches declare each of `names` at package level.
    fn declares_all(&self, import: &SymbolSpan, names: &BTreeSet<&str>) -> bool {
        if names.is_empty() {
            return true;
        }
        let index = self.index();
        let declared: BTreeSet<&str> = index
            .resolve_import(import)
            .files
            .iter()
            .flat_map(|target| index.file(&target.file))
            .filter(|span| !span.is_module() && span.is_definition() && span.qualified == span.name)
            .map(|span| span.name.as_str())
            .collect();
        names.is_subset(&declared)
    }

    fn check_base_code_drift(
        &self,
        base: &DriftBase<'_>,
        ignore: &IgnoreFilter,
        pin: Option<&Pinfile>,
        (pinned_coverage, groups): (&PinnedCoverage, &mut SignatureGroups),
        clean: Option<&mut CleanSources>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<()> {
        let repo_root = self.repo_root().expect("drift check has a worktree");
        let git = GitRepo::new(repo_root);
        if base.rev.as_str() == "HEAD" && base.cached_index.is_none() && !git.has_drift_head()? {
            return Ok(());
        }
        let owned_before;
        let before = match base.cached_index {
            Some(idx) => idx,
            None => {
                owned_before = GitRepo::new(repo_root).index_revision(
                    &ael_langs::builtins().config_from_exclude_patterns(ignore.patterns()),
                    base.rev.as_str(),
                )?;
                &owned_before
            }
        };

        let comparer = CodeDriftComparer::for_workspace(
            repo_root,
            base.display_rev,
            before,
            self,
            pinned_coverage,
        );
        // A worktree status can only select which source files to compare. When the complete
        // set of relevant anchor files cannot produce drift, no subset from Git can produce it.
        if base.cached_index.is_some() {
            if clean
                .as_ref()
                .and_then(|cache| cache.base_drift.as_ref())
                .is_some_and(|(rev, cached_pin)| rev == base.rev && cached_pin.as_ref() == pin)
            {
                return Ok(());
            }
            if !comparer.has_potential_base_drift(ignore, pin) {
                if let Some(clean) = clean {
                    clean.base_drift = Some((base.rev.clone(), pin.cloned()));
                }
                return Ok(());
            }
        }
        let changed_files: Vec<String> = git
            .changed_files_in(base.rev, &DiffTarget::Worktree, Some((before, self)))?
            .into_iter()
            .filter(|file| {
                self.index().is_enabled_source(file)
                    && self.index().classify_path(file) == Role::Production
                    && !ignore.is_ignored(file)
            })
            .collect();
        if changed_files.is_empty() {
            return Ok(());
        }

        comparer.check_base_drift(changed_files, pin, diagnostics, groups);
        Ok(())
    }
}
