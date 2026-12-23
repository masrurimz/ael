//! Structural pinfile (`.ael/ael.pins`) computation and verification using BLAKE3 on
//! [`BoundWorkspace`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use ael_ast::{LabelSpan, SignatureMode, SymbolSpan};
use ael_model::{
    CURRENT_PIN_SCHEME, Diagnostic, EdgeRel, Entity, EntityKey, EntityKind, GoverningDecision,
    Pinfile, PinnedEntity, PinnedFile, PinnedLabel, PinnedSignature, PinnedSymbol, Rule, SourceLoc,
    SymbolRef, VerifierRef,
};
use itertools::Itertools;

use crate::anchor_recipe::AnchorPinStatus;
use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::drift::PinnedChangeKind;
use crate::drift::anchors::{diff_label_scope_hashes, governing_decision};
use crate::drift::workspace::{append_other_bindings, primary_symbol_owner};
use crate::spec_fs::PINS_REL_PATH;

pub(crate) fn ast_pin_scheme(scheme: u32) -> Option<ael_ast::PinScheme> {
    match ael_model::PinScheme::try_from(scheme).ok()? {
        ael_model::PinScheme::V1 => Some(ael_ast::PinScheme::Legacy),
        ael_model::PinScheme::V2 => Some(ael_ast::PinScheme::Contract),
    }
}

pub(crate) fn signature_hash(span: &SymbolSpan, scheme: u32) -> Option<String> {
    ast_pin_scheme(scheme).and_then(|s| span.signature_hash_for_scheme(s))
}

/// Identity of a pinned `@ael-label` entry scoped to an entity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct LabelKey {
    pub(crate) entity: EntityKey,
    pub(crate) label: String,
}

impl LabelKey {
    pub(crate) fn new(entity: EntityKey, label: String) -> Self {
        Self { entity, label }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct DiagnosticKey {
    entity: Option<EntityKey>,
    loc: Option<SourceLoc>,
    message: String,
}

impl DiagnosticKey {
    fn from_diagnostic(d: &Diagnostic) -> Self {
        Self {
            entity: d.entity.clone(),
            loc: d.loc.clone(),
            message: d.message.clone(),
        }
    }
}

/// Coverage record returned by [`BoundWorkspace::verify_pins`] so `HEAD`-based drift checks do
/// not duplicate diagnostics for labels already governed by `.ael/ael.pins`.
#[derive(Debug, Default)]
pub(crate) struct PinnedCoverage {
    pub labels: BTreeSet<LabelKey>,
}

/// Full pin verification result.
#[derive(Debug, Default)]
pub(crate) struct PinVerifyOutcome {
    pub diagnostics: Vec<Diagnostic>,
    pub coverage: PinnedCoverage,
    pub groups: SignatureGroups,
}

/// A member can stand in for its container only while both diagnostics survive waivers.
#[derive(Debug, Default)]
pub(crate) struct SignatureGroups {
    containers: Vec<(Diagnostic, Diagnostic)>,
    names: BTreeMap<DiagnosticKey, String>,
}

impl SignatureGroups {
    /// Each entity has its own waiver scope, even for symbols in the same file.
    fn record_entity(&mut self, changes: &[(&SymbolSpan, bool, Diagnostic)]) {
        let mut ordered: Vec<_> = changes.iter().collect();
        ordered.sort_unstable_by_key(|(span, _, _)| (&span.file, span.start_line()));
        for (i, (outer, unchanged_header, container)) in ordered.iter().enumerate() {
            if !unchanged_header {
                continue;
            }
            for (inner, _, member) in &ordered[i + 1..] {
                if inner.file != outer.file || inner.start_line() >= outer.end_line() {
                    break;
                }
                if outer.contains_member(inner) {
                    self.containers.push((container.clone(), member.clone()));
                }
            }
        }
    }

    /// Keep the canonical symbol alongside its diagnostic across waiver filtering.
    pub(super) fn record(
        &mut self,
        (diag, name): (Diagnostic, String),
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        if self
            .names
            .insert(DiagnosticKey::from_diagnostic(&diag), name)
            .is_none()
        {
            diagnostics.push(diag);
        }
    }

    pub(crate) fn dedup(&self, diagnostics: &mut Vec<Diagnostic>) {
        self.suppress_containers(diagnostics);
        let mut signatures = BTreeMap::<_, (usize, Vec<&Diagnostic>)>::new();
        for (idx, diag) in diagnostics.iter().enumerate() {
            if diag.rule == Rule::DriftSignatureChanged {
                let key = DiagnosticKey::from_diagnostic(diag);
                let name = &self.names[&key];
                signatures
                    .entry((&diag.loc, name))
                    .or_insert_with(|| (idx, Vec::new()))
                    .1
                    .push(diag);
            }
        }
        let mut replacements = BTreeMap::new();
        for (idx, group) in signatures.into_values() {
            let owners: BTreeSet<_> = group.iter().filter_map(|d| d.entity.as_ref()).collect();
            let primary = primary_symbol_owner(&owners);
            let mut diagnostic = (*group
                .into_iter()
                .find(|d| d.entity.as_ref() == Some(primary))
                .unwrap())
            .clone();
            append_other_bindings(&mut diagnostic, owners);
            replacements.insert(idx, diagnostic);
        }
        let mut idx = 0;
        diagnostics.retain_mut(|diag| {
            let position = idx;
            idx += 1;
            if diag.rule != Rule::DriftSignatureChanged {
                return true;
            }
            if let Some(merged) = replacements.remove(&position) {
                *diag = merged;
                return true;
            }
            false
        });
    }

    fn suppress_containers(&self, diagnostics: &mut Vec<Diagnostic>) {
        if self.containers.is_empty() {
            return;
        }
        let present: BTreeSet<_> = diagnostics
            .iter()
            .map(DiagnosticKey::from_diagnostic)
            .collect();
        let covered: BTreeSet<_> = self
            .containers
            .iter()
            .filter(|(_, member)| present.contains(&DiagnosticKey::from_diagnostic(member)))
            .map(|(container, _)| DiagnosticKey::from_diagnostic(container))
            .collect();
        diagnostics.retain(|d| !covered.contains(&DiagnosticKey::from_diagnostic(d)));
    }
}

pub(crate) fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// A pinned symbol entry that records the file it was found in.
pub(crate) trait PinnedInFile {
    fn pinned_file(&self) -> &str;
}

impl PinnedInFile for PinnedSymbol {
    fn pinned_file(&self) -> &str {
        &self.file
    }
}

impl PinnedInFile for PinnedSignature {
    fn pinned_file(&self) -> &str {
        &self.file
    }
}

/// Look up a pinned symbol by exact canonical name, falling back to a unique relocated entry
/// matching `span.qualified` in a different file so cross-file moves are reported as moves
/// rather than as missing pin entries.
pub(crate) fn find_pinned_symbol<'a, V: PinnedInFile>(
    pinned_map: &'a BTreeMap<String, V>,
    canonical: &str,
    span: &SymbolSpan,
) -> Option<(&'a String, &'a V)> {
    if let Some(exact) = pinned_map.get_key_value(canonical) {
        return Some(exact);
    }
    pinned_map
        .iter()
        .filter(|(pinned_canonical, pinned_sym)| {
            span.is_relocated_from(pinned_canonical, pinned_sym.pinned_file())
        })
        .exactly_one()
        .ok()
}

/// Shared pin-state comparison for a `code` symbol binding. Uses canonical names and the
/// same relocation fallback as [`find_pinned_symbol`] so short-name bindings (`impl.symbol("reload")`)
/// compare against the canonical pin entry rather than reporting a false `Unpinned`.
pub(crate) fn compare_code_symbol_pin(
    pin: Option<&Pinfile>,
    entity: &EntityKey,
    span: &SymbolSpan,
) -> Option<AnchorPinStatus> {
    if entity.kind == EntityKind::Component {
        return None;
    }
    let Some(pin) = pin else {
        return Some(AnchorPinStatus::Unavailable);
    };
    let Some(entry) = pin.entities.get(entity) else {
        return Some(AnchorPinStatus::Unpinned);
    };
    let canonical = span.canonical_name();
    let Some((_, pinned)) = find_pinned_symbol(&entry.signatures, canonical.as_ref(), span) else {
        return Some(AnchorPinStatus::Unpinned);
    };
    let live_sig = signature_hash(span, pin.scheme);
    Some(if live_sig != pinned.signature_hash {
        AnchorPinStatus::Drifted
    } else if pinned.file != span.file.as_str() {
        AnchorPinStatus::Unpinned
    } else {
        AnchorPinStatus::Match
    })
}

/// Shared pin-state comparison for a verifier symbol binding (canonical name, relocation,
/// signature and AST body token hashes).
pub(crate) fn compare_verifier_symbol_pin(
    pin: Option<&Pinfile>,
    entity: &EntityKey,
    span: &SymbolSpan,
) -> Option<AnchorPinStatus> {
    let Some(pin) = pin else {
        return Some(AnchorPinStatus::Unavailable);
    };
    let Some(entry) = pin.entities.get(entity) else {
        return Some(AnchorPinStatus::Unpinned);
    };
    let canonical = span.canonical_name();
    let Some((_, pinned)) = find_pinned_symbol(&entry.verifier_symbols, canonical.as_ref(), span)
    else {
        return Some(AnchorPinStatus::Unpinned);
    };
    let live_sig = signature_hash(span, pin.scheme);
    let live_body = span.body_hash();
    let sig_changed = live_sig != pinned.signature_hash;
    let file_moved = pinned.file != span.file.as_str();
    let body_changed = pinned.body_hash.is_none() || live_body != pinned.body_hash.as_deref();
    Some(if sig_changed || file_moved || body_changed {
        AnchorPinStatus::Drifted
    } else {
        AnchorPinStatus::Match
    })
}

/// Shared multiset pin-state comparison for an `@ael-label` anchor.
pub(crate) fn compare_label_pin(
    pin: Option<&Pinfile>,
    entity: &EntityKey,
    tag: &str,
    live_labels: &[&LabelSpan],
) -> Option<AnchorPinStatus> {
    let Some(pin) = pin else {
        return Some(AnchorPinStatus::Unavailable);
    };
    let Some(pinned) = pin.entities.get(entity).and_then(|e| e.labels.get(tag)) else {
        return Some(AnchorPinStatus::Unpinned);
    };
    if pinned.scope_hashes.is_empty() && live_labels.iter().any(|label| label.scope_hash.is_some())
    {
        return Some(AnchorPinStatus::Drifted);
    }
    let diff = diff_label_scope_hashes(pinned.scope_hashes.iter().map(String::as_str), live_labels);
    Some(
        if diff.modified.is_empty() && !diff.has_missing_occurrences {
            AnchorPinStatus::Match
        } else {
            AnchorPinStatus::Drifted
        },
    )
}

/// Shared pin-state comparison for an `impl.file(...)` verifier.
pub(crate) fn compare_verifier_file_pin(
    bound: &BoundWorkspace<'_>,
    pin: Option<&Pinfile>,
    entity: &EntityKey,
    rel_path: &str,
) -> Option<AnchorPinStatus> {
    let Some(pin) = pin else {
        return Some(AnchorPinStatus::Unavailable);
    };
    let Some(entry) = pin
        .entities
        .get(entity)
        .and_then(|e| e.verifier_files.get(rel_path))
    else {
        return Some(AnchorPinStatus::Unpinned);
    };
    Some(match bound.file_content_hash(rel_path) {
        Some(hash) if hash == entry.content_hash => AnchorPinStatus::Match,
        Some(_) => AnchorPinStatus::Drifted,
        None => AnchorPinStatus::Unpinned,
    })
}

pub(crate) fn pin_symbol(span: &SymbolSpan, scheme: u32) -> (String, PinnedSymbol) {
    let canonical = span.canonical_name().into_owned();
    let signature_hash = signature_hash(span, scheme);
    let body_hash = span.body_hash().map(str::to_owned);
    (
        canonical,
        PinnedSymbol {
            file: span.file.as_str().to_string(),
            signature_hash,
            body_hash,
        },
    )
}

pub(crate) fn pin_signature(span: &SymbolSpan, scheme: u32) -> (String, PinnedSignature) {
    let canonical = span.canonical_name().into_owned();
    let header_hash =
        if scheme == CURRENT_PIN_SCHEME && span.signature_mode() == Some(SignatureMode::Contract) {
            span.signature_hash_for_scheme(ael_ast::PinScheme::Legacy)
        } else {
            None
        };
    (
        canonical,
        PinnedSignature {
            header_hash,
            file: span.file.as_str().to_string(),
            signature_hash: signature_hash(span, scheme),
        },
    )
}

pub(super) fn pin_targets(
    pin: &Pinfile,
) -> impl Iterator<Item = (&EntityKey, PinnedChangeKind, &str)> {
    use PinnedChangeKind::{Label, Signature, VerifierFile, VerifierSymbol};
    pin.entities.iter().flat_map(|(entity, entry)| {
        entry
            .signatures
            .keys()
            .map(move |k| (entity, Signature, k.as_str()))
            .chain(
                entry
                    .verifier_symbols
                    .keys()
                    .map(move |k| (entity, VerifierSymbol, k.as_str())),
            )
            .chain(
                entry
                    .verifier_files
                    .keys()
                    .map(move |k| (entity, VerifierFile, k.as_str())),
            )
            .chain(
                entry
                    .labels
                    .keys()
                    .map(move |k| (entity, Label, k.as_str())),
            )
    })
}

struct PinVerifier<'a> {
    scheme: u32,
    changed: Vec<(&'a SymbolSpan, bool, Diagnostic)>,
    bound: &'a BoundWorkspace<'a>,
    coverage: PinnedCoverage,
    diagnostics: Vec<Diagnostic>,
    /// Pin entries the live bindings matched, so leftover entries can be reported.
    matched: BTreeSet<(EntityKey, PinnedChangeKind, String)>,
    /// Entities with a symbol anchor that did not resolve; their leftover signature and verifier
    /// symbol entries are not reported because `bind/broken-anchor` already is.
    unresolved: BTreeSet<EntityKey>,
    /// Bound signatures missing from the pin file, grouped by `(file, canonical_name)` so a symbol
    /// bound by several entities yields one `pin/needs-update` warning.
    unpinned_signatures: BTreeMap<(String, String), BTreeMap<EntityKey, (String, usize)>>,
}

impl<'a> PinVerifier<'a> {
    fn new(bound: &'a BoundWorkspace<'a>, scheme: u32) -> Self {
        Self {
            bound,
            scheme,
            changed: Vec::new(),
            coverage: PinnedCoverage::default(),
            diagnostics: Vec::new(),
            matched: BTreeSet::new(),
            unresolved: BTreeSet::new(),
            unpinned_signatures: BTreeMap::new(),
        }
    }

    fn loc_for(rel_path: &str, line: u64) -> Option<SourceLoc> {
        Some(SourceLoc {
            file: PathBuf::from(rel_path),
            line,
        })
    }

    fn mismatch(
        &mut self,
        rule: Rule,
        entity: &EntityKey,
        message: String,
        loc: Option<SourceLoc>,
    ) {
        self.diagnostics.push(
            Diagnostic::new(rule, message)
                .with_entity(entity.clone())
                .with_loc(loc),
        );
    }

    fn needs_pin(&mut self, entity: &EntityKey, message: String, loc: Option<SourceLoc>) {
        self.mismatch(Rule::PinNeedsUpdate, entity, message, loc);
    }

    fn verify_all(mut self, pin: &Pinfile) -> PinVerifyOutcome {
        let graph = self.bound.graph();
        let has_source = self.bound.index().has_source();
        let mut groups = SignatureGroups::default();

        for entity in graph.entities.values() {
            let entity_key = &entity.key;
            let pinned = pin.entities.get(entity_key);

            if entity_key.kind.is_anchorable()
                && entity_key.kind != EntityKind::Component
                && has_source
            {
                for sym in graph.symbol_refs(entity_key) {
                    let (AnchorResolution::Unique(span), _) =
                        self.bound.resolve_symbol_for(entity_key, sym)
                    else {
                        self.unresolved.insert(entity_key.clone());
                        continue;
                    };
                    self.verify_signature(entity, sym, span, pinned.map(|e| &e.signatures));
                }
                groups.record_entity(&self.changed);
                for (span, _, diag) in self.changed.drain(..) {
                    groups.record(
                        (diag, span.canonical_name().into_owned()),
                        &mut self.diagnostics,
                    );
                }
            }

            for check in graph.verifier_refs(entity_key) {
                match check {
                    VerifierRef::File(file_ref) => {
                        self.verify_verifier_file(
                            entity,
                            &file_ref.path,
                            pinned.map(|e| &e.verifier_files),
                        );
                    }
                    VerifierRef::Symbol(sym) => {
                        if !has_source {
                            continue;
                        }
                        let (AnchorResolution::Unique(span), _) =
                            self.bound.resolve_verification_symbol(sym)
                        else {
                            self.unresolved.insert(entity_key.clone());
                            continue;
                        };
                        self.verify_verifier_symbol(
                            entity,
                            sym,
                            span,
                            pinned.map(|e| &e.verifier_symbols),
                        );
                    }
                    VerifierRef::Label(_) => {}
                }
            }

            if has_source {
                self.verify_labels(entity, pinned);
            }
        }

        self.report_unpinned_signatures();
        self.report_leftover_entries(pin, has_source);

        PinVerifyOutcome {
            diagnostics: self.diagnostics,
            coverage: self.coverage,
            groups,
        }
    }

    fn report_unpinned_signatures(&mut self) {
        for ((file, _), bindings) in std::mem::take(&mut self.unpinned_signatures) {
            let owners: BTreeSet<&EntityKey> = bindings.keys().collect();
            let primary = primary_symbol_owner(&owners);
            let (sym, line) = &bindings[primary];
            let mut diag = Diagnostic::new(
                Rule::PinNeedsUpdate,
                format!(
                    "signature of `{sym}` on {primary} is not in `{PINS_REL_PATH}`. Run `ael pin`."
                ),
            )
            .with_entity(primary.clone())
            .with_loc(Self::loc_for(&file, *line as u64));
            append_other_bindings(&mut diag, owners);
            self.diagnostics.push(diag);
        }
    }

    /// Report pin entries that no live binding matched.
    fn report_leftover_entries(&mut self, pin: &Pinfile, has_source: bool) {
        for (entity, kind, key) in pin_targets(pin) {
            let skip = match kind {
                PinnedChangeKind::Signature | PinnedChangeKind::VerifierSymbol => {
                    !has_source || self.unresolved.contains(entity)
                }
                PinnedChangeKind::VerifierFile => false,
                PinnedChangeKind::Label => !has_source,
            };
            if skip
                || self
                    .matched
                    .contains(&(entity.clone(), kind, key.to_owned()))
            {
                continue;
            }
            let target = match kind {
                PinnedChangeKind::Label => format!("`@ael-label {key}`"),
                _ => format!("`{key}`"),
            };
            let loc = self
                .bound
                .graph()
                .entities
                .get(entity)
                .and_then(|e| e.loc.clone());
            self.needs_pin(
                entity,
                format!(
                    "`{PINS_REL_PATH}` records the {} {target} for {entity}, but the spec no longer binds it. Run `ael pin`.",
                    kind.noun()
                ),
                loc,
            );
        }
    }

    fn verify_verifier_file(
        &mut self,
        entity: &Entity,
        rel_path: &str,
        pinned_files: Option<&BTreeMap<String, PinnedFile>>,
    ) {
        let entity_key = &entity.key;
        self.matched.insert((
            entity_key.clone(),
            PinnedChangeKind::VerifierFile,
            rel_path.to_string(),
        ));
        let Some(live) = self.bound.pin_file_entry(rel_path) else {
            if !self.bound.snapshot.missing_verifiers.contains(rel_path)
                && pinned_files.is_some_and(|files| files.contains_key(rel_path))
            {
                self.mismatch(
                    Rule::DriftVerifierModified,
                    entity_key,
                    format!("cannot read pinned verifier file `{rel_path}` for {entity_key}"),
                    Self::loc_for(rel_path, 1),
                );
            }
            return;
        };
        match pinned_files.and_then(|files| files.get(rel_path)) {
            Some(pinned_file) => {
                if live.content_hash != pinned_file.content_hash {
                    self.mismatch(
                        Rule::DriftVerifierModified,
                        entity_key,
                        format!(
                            "verifier file `{rel_path}` for {entity_key} changed since `{PINS_REL_PATH}`"
                        ),
                        Self::loc_for(rel_path, 1),
                    );
                }
            }
            None => self.needs_pin(
                entity_key,
                format!(
                    "verifier file `{rel_path}` on {entity_key} is not in `{PINS_REL_PATH}`. Run `ael pin`."
                ),
                entity.loc.clone(),
            ),
        }
    }

    fn verify_signature(
        &mut self,
        entity: &Entity,
        sym: &SymbolRef,
        span: &'a SymbolSpan,
        pinned_signatures: Option<&BTreeMap<String, PinnedSignature>>,
    ) {
        let entity_key = &entity.key;
        let canonical = span.canonical_name().into_owned();
        let loc = Self::loc_for(span.file.as_str(), span.start_line() as u64);
        let Some((pinned_key, pinned)) =
            pinned_signatures.and_then(|sigs| find_pinned_symbol(sigs, &canonical, span))
        else {
            self.unpinned_signatures
                .entry((span.file.as_str().to_string(), canonical))
                .or_default()
                .insert(entity_key.clone(), (sym.to_string(), span.start_line()));
            return;
        };
        self.matched.insert((
            entity_key.clone(),
            PinnedChangeKind::Signature,
            pinned_key.clone(),
        ));

        let live_sig = signature_hash(span, self.scheme);
        if live_sig != pinned.signature_hash {
            let unchanged_header = self.scheme == CURRENT_PIN_SCHEME
                && span.signature_mode() == Some(SignatureMode::Contract)
                && pinned.header_hash.is_some()
                && pinned.header_hash == span.signature_hash_for_scheme(ael_ast::PinScheme::Legacy);
            let diagnostic = Diagnostic::new(
                Rule::DriftSignatureChanged,
                format!(
                    "signature of anchored symbol `{sym}` for {entity_key} changed since `{PINS_REL_PATH}` in `{}`",
                    span.file
                ),
            )
            .with_entity(entity_key.clone())
            .with_loc(loc);
            self.changed.push((span, unchanged_header, diagnostic));
        } else if span.file.as_str() != pinned.file {
            self.needs_pin(
                entity_key,
                format!(
                    "anchored symbol `{sym}` for {entity_key} moved from `{}` to `{}` since `{PINS_REL_PATH}`. Its signature is unchanged. Run `ael pin`.",
                    pinned.file, span.file
                ),
                loc,
            );
        }
    }

    fn verify_verifier_symbol(
        &mut self,
        entity: &Entity,
        sym: &SymbolRef,
        span: &SymbolSpan,
        pinned_symbols: Option<&BTreeMap<String, PinnedSymbol>>,
    ) {
        let entity_key = &entity.key;
        let canonical = span.canonical_name().into_owned();
        let Some((pinned_key, pinned_sym)) =
            pinned_symbols.and_then(|symbols| find_pinned_symbol(symbols, &canonical, span))
        else {
            self.needs_pin(
                entity_key,
                format!(
                    "verifier symbol `{sym}` on {entity_key} is not in `{PINS_REL_PATH}`. Run `ael pin`."
                ),
                entity.loc.clone(),
            );
            return;
        };
        self.matched.insert((
            entity_key.clone(),
            PinnedChangeKind::VerifierSymbol,
            pinned_key.clone(),
        ));

        let live_sig = signature_hash(span, self.scheme);
        let live_body = span.body_hash();
        let sig_changed = live_sig != pinned_sym.signature_hash;
        let file_moved = span.file.as_str() != pinned_sym.file;
        let body_changed =
            pinned_sym.body_hash.is_none() || live_body != pinned_sym.body_hash.as_deref();
        if sig_changed || file_moved || body_changed {
            let detail = if file_moved {
                format!("moved from `{}` to `{}`", pinned_sym.file, span.file)
            } else {
                format!("modified in `{}`", span.file)
            };
            self.mismatch(
                Rule::DriftVerifierModified,
                entity_key,
                format!("verifier `{sym}` for {entity_key} {detail} since `{PINS_REL_PATH}`"),
                Self::loc_for(span.file.as_str(), span.start_line() as u64),
            );
        }
    }

    fn verify_labels(&mut self, entity: &Entity, pinned: Option<&PinnedEntity>) {
        let entity_key = &entity.key;
        let local_labels = self.bound.graph().label_refs(entity_key);
        if local_labels.is_empty() {
            return;
        }
        let scoped_files = self.bound.verifier_scoped_files(entity_key);
        for label in local_labels {
            self.matched.insert((
                entity_key.clone(),
                PinnedChangeKind::Label,
                label.tag.clone(),
            ));
            let live_labels = self
                .bound
                .index()
                .resolve_label(&scoped_files, label.as_str());
            if live_labels.is_empty() {
                continue;
            }

            let Some(pinned_label) = pinned.and_then(|e| e.labels.get(&label.tag)) else {
                self.needs_pin(
                    entity_key,
                    format!(
                        "label `@ael-label {}` on {entity_key} is not in `{PINS_REL_PATH}`. Run `ael pin`.",
                        label.tag
                    ),
                    entity.loc.clone(),
                );
                continue;
            };

            if pinned_label.scope_hashes.is_empty()
                && live_labels.iter().any(|l| l.scope_hash.is_some())
            {
                self.mismatch(
                    Rule::PinInvalid,
                    entity_key,
                    format!(
                        "missing scope hashes for label {} in {PINS_REL_PATH}",
                        label.tag
                    ),
                    entity.loc.clone(),
                );
                continue;
            }

            self.coverage
                .labels
                .insert(LabelKey::new(entity_key.clone(), label.tag.clone()));

            let diff = diff_label_scope_hashes(
                pinned_label.scope_hashes.iter().map(String::as_str),
                &live_labels,
            );
            for live_label in &diff.modified {
                let change = if live_label.scope_hash.is_none() {
                    "lost its protected AST scope"
                } else {
                    "modified"
                };
                self.mismatch(
                    Rule::DriftLabelModified,
                    entity_key,
                    format!(
                        "labeled critical section `@ael-label {}` for {entity_key} {change} since `{PINS_REL_PATH}` in `{}`",
                        live_label.tag, live_label.file
                    ),
                    Self::loc_for(live_label.file.as_str(), live_label.line as u64),
                );
            }
            if diff.modified.is_empty() && diff.has_missing_occurrences {
                let loc_label = live_labels[0];
                self.mismatch(
                    Rule::DriftLabelModified,
                    entity_key,
                    format!(
                        "labeled critical section `@ael-label {}` for {entity_key} has fewer occurrences than recorded in `{PINS_REL_PATH}`",
                        loc_label.tag
                    ),
                    Self::loc_for(loc_label.file.as_str(), loc_label.line as u64),
                );
            }
        }
    }
}

/// Incomplete evidence must never compare equal to a stored snapshot or be written to disk.
pub(crate) struct PinProjection {
    pub pin: Pinfile,
    pub errors: Vec<String>,
}

impl PinProjection {
    fn insert<V: PinnedInFile>(
        &mut self,
        entity: &EntityKey,
        map: &mut BTreeMap<String, V>,
        (name, value): (String, V),
    ) {
        use std::collections::btree_map::Entry;
        match map.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(value);
            }
            Entry::Occupied(slot) => {
                let prior = slot.get().pinned_file();
                if prior != value.pinned_file() {
                    self.errors.push(format!(
                        "  - {entity} pin key `{}` collides across `{prior}` and `{}`",
                        slot.key(),
                        value.pinned_file()
                    ));
                }
            }
        }
    }

    fn label(&mut self, occurrences: &[&ael_ast::LabelSpan]) -> Option<PinnedLabel> {
        let mut scope_hashes = Vec::with_capacity(occurrences.len());
        for occurrence in occurrences {
            match &occurrence.scope_hash {
                Some(hash) => scope_hashes.push(hash.clone()),
                None => self.errors.push(format!(
                    "  - label `{}` has no pinnable scope at {}:{}",
                    occurrence.tag, occurrence.file, occurrence.line
                )),
            }
        }
        if scope_hashes.is_empty() || scope_hashes.len() != occurrences.len() {
            return None;
        }
        scope_hashes.sort();
        Some(PinnedLabel { scope_hashes })
    }

    pub(crate) fn matches(&self, pin: &Pinfile) -> bool {
        self.errors.is_empty() && self.pin == *pin
    }
}

impl BoundWorkspace<'_> {
    /// Compute a deterministic [`Pinfile`] snapshot (BLAKE3 digests) for all currently bound
    /// local `code` symbol signatures, verifier files and symbols, and `@ael-label` anchors, reusing
    /// memoized component ownership tables. Use [`crate::Engine::pin`] to validate
    /// that every binding has complete, unambiguous evidence before writing.
    #[must_use]
    pub fn compute_pins(&self) -> Pinfile {
        self.live_pins(CURRENT_PIN_SCHEME).pin
    }

    pub(super) fn pin_file_entry(&self, rel_path: &str) -> Option<PinnedFile> {
        self.file_content_hash(rel_path)
            .map(|content_hash| PinnedFile { content_hash })
    }

    pub(crate) fn file_content_hash(&self, rel_path: &str) -> Option<String> {
        let path = ael_ast::RepoPath::new(rel_path);
        self.snapshot
            .bytes
            .get(path.as_str())
            .map(|bytes| blake3_hex(bytes))
    }

    pub(crate) fn live_pins(&self, scheme: u32) -> PinProjection {
        self.project_pins(scheme, |_, path| {
            Ok::<_, std::convert::Infallible>(self.pin_file_entry(path))
        })
        .unwrap()
    }

    /// Change the signature projection while keeping file evidence from the
    /// same snapshot. The binding graph and index must be unchanged.
    pub(crate) fn reproject_pins(&self, snapshot: &Pinfile, scheme: u32) -> Pinfile {
        self.project_pins(scheme, |key, path| {
            Ok::<_, std::convert::Infallible>(
                snapshot
                    .entities
                    .get(key)
                    .and_then(|entry| entry.verifier_files.get(path))
                    .cloned(),
            )
        })
        .unwrap()
        .pin
    }

    pub(super) fn project_pins<E>(
        &self,
        scheme: u32,
        read_file: impl Fn(&EntityKey, &str) -> Result<Option<PinnedFile>, E>,
    ) -> Result<PinProjection, E> {
        let mut projection = PinProjection {
            pin: Pinfile::with_scheme(scheme),
            errors: Vec::new(),
        };
        let graph = self.graph();
        let index = self.index();

        for entity in graph.entities.values() {
            let mut entry = PinnedEntity::default();

            if entity.key.kind.is_anchorable()
                && entity.key.kind != EntityKind::Component
                && index.has_source()
            {
                for sym in graph.symbol_refs(&entity.key) {
                    if let (AnchorResolution::Unique(span), _) =
                        self.resolve_symbol_for(&entity.key, sym)
                    {
                        projection.insert(
                            &entity.key,
                            &mut entry.signatures,
                            pin_signature(span, scheme),
                        );
                    } else {
                        projection
                            .errors
                            .push(format!("  - {} unresolved symbol {sym}", entity.key));
                    }
                }
            }

            for check in graph.verifier_refs(&entity.key) {
                match check {
                    VerifierRef::File(file_ref) => {
                        if let Some(pinned_file) = read_file(&entity.key, &file_ref.path)? {
                            entry
                                .verifier_files
                                .insert(file_ref.path.clone(), pinned_file);
                        } else {
                            projection.errors.push(format!(
                                "  - {} missing verifier file {}",
                                entity.key, file_ref.path
                            ));
                        }
                    }
                    VerifierRef::Symbol(sym) => {
                        if index.has_source() {
                            if let (AnchorResolution::Unique(span), _) =
                                self.resolve_verification_symbol(sym)
                            {
                                projection.insert(
                                    &entity.key,
                                    &mut entry.verifier_symbols,
                                    pin_symbol(span, scheme),
                                );
                            } else {
                                projection
                                    .errors
                                    .push(format!("  - {} unresolved verifier {sym}", entity.key));
                            }
                        }
                    }
                    VerifierRef::Label(_) => {}
                }
            }

            let labels = graph.label_refs(&entity.key);
            if !labels.is_empty() && index.has_source() {
                let scoped = self.verifier_scoped_files(&entity.key);
                for label in labels {
                    let live = index.resolve_label(&scoped, label.as_str());
                    if live.is_empty() {
                        projection
                            .errors
                            .push(format!("  - {} missing label {}", entity.key, label.tag));
                    } else if let Some(pinned) = projection.label(&live) {
                        entry.labels.insert(label.tag.clone(), pinned);
                    }
                }
            }

            if !entry.is_empty() {
                projection.pin.entities.insert(entity.key.clone(), entry);
            }
        }

        Ok(projection)
    }

    /// Verify the live workspace against a loaded [`Pinfile`] (pass an empty one when
    /// `.ael/ael.pins` is missing).
    ///
    /// - `code` symbol `signature_hash` mismatch → [`Rule::DriftSignatureChanged`] (error).
    /// - verifier symbol (`file`, `signature_hash`, or `body_hash`) or verifier file
    ///   (`content_hash`) mismatch → [`Rule::DriftVerifierModified`] (error).
    /// - Label `scope_hashes` multiset mismatch → [`Rule::DriftLabelModified`] (error).
    /// - Bound signature, verifier, or label absent from the pin file, a `code` symbol that moved
    ///   files with an unchanged signature, or a pin entry the spec no longer binds →
    ///   [`Rule::PinNeedsUpdate`] (warning; fails `--strict`).
    pub(crate) fn verify_pins(&self, pin: &Pinfile) -> PinVerifyOutcome {
        PinVerifier::new(self, pin.scheme).verify_all(pin)
    }

    pub(crate) fn anchor_governing_decisions(&self, entity: &EntityKey) -> Vec<GoverningDecision> {
        let graph = self.graph();
        let invariants = graph.outgoing(entity).iter().filter_map(|edge| {
            (edge.rel == EdgeRel::Preserves && edge.dst.kind == EntityKind::Invariant)
                .then_some(&edge.dst)
        });
        let keys: BTreeSet<_> = std::iter::once(entity)
            .chain(invariants)
            .flat_map(|key| graph.incoming(key))
            .filter(|edge| {
                (edge.rel == EdgeRel::Affects
                    || (edge.rel == EdgeRel::MotivatedBy && edge.dst.kind == EntityKind::Invariant))
                    && edge.src.kind == EntityKind::Decision
            })
            .map(|edge| &edge.src)
            .collect();
        keys.into_iter()
            .filter_map(|key| governing_decision(graph, key))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ael_testkit::{TestRepo, kcl};

    fn verifier_repo() -> TestRepo {
        let repo = TestRepo::non_git();
        repo.with_kcl_mod("repo", &[])
            .spec(
                "system.k",
                &kcl(r#"
ael.Component("api") { title = "API", statement = "Serves requests." }
ael.Invariant("safe") {
    category = "safety", title = "Safe", statement = "Safe.", scope = [ref.component("api")]
}
impl.Bind(ref.invariant("safe")) { verifiers = [impl.file("proof.txt")] }
"#),
            )
            .write("proof.txt", "original");
        repo
    }

    #[test]
    fn verifier_pins_use_captured_non_source_bytes() {
        let repo = verifier_repo();
        let graph = ael_kcl::load_workspace(repo.root()).unwrap().graph;
        let index = ael_langs::builtins().build_index(repo.root(), &[]);
        let bound = BoundWorkspace::new(repo.root(), &graph, &index);
        let pin = bound.compute_pins();
        assert!(
            pin.entities
                .values()
                .any(|entry| entry.verifier_files.contains_key("proof.txt"))
        );
        repo.write("proof.txt", "changed");
        assert_eq!(bound.compute_pins(), pin);
        assert!(bound.verify_pins(&pin).diagnostics.is_empty());
        let next = BoundWorkspace::new(repo.root(), &graph, &index);
        assert!(!next.verify_pins(&pin).diagnostics.is_empty());
        repo.remove("proof.txt");
        assert_eq!(next.verifier_counts(), (1, 1));
        let missing = BoundWorkspace::new(repo.root(), &graph, &index);
        assert_eq!(missing.verifier_counts(), (0, 1));
        assert!(missing.verify_pins(&pin).diagnostics.is_empty());
        assert!(
            missing
                .verify_anchors()
                .iter()
                .any(|d| d.rule == Rule::BindMissingVerifier)
        );
    }

    #[cfg(unix)]
    #[test]
    fn verifier_capture_rejects_an_escaping_file() {
        let repo = verifier_repo();
        let graph = ael_kcl::load_workspace(repo.root()).unwrap().graph;
        let index = ael_langs::builtins().build_index(repo.root(), &[]);
        let outside = TestRepo::non_git();
        outside.write("other", "original");
        repo.remove("proof.txt");
        std::os::unix::fs::symlink(outside.path("other"), repo.path("proof.txt")).unwrap();
        assert!(BoundWorkspace::try_new(repo.root(), &graph, &index).is_err());
    }
}
