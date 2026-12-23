//! Compact, non-interactive post-edit review attached to [`crate::CheckReport`].
//!
//! The review summarizes worktree changes, directly affected operations, declared gaps,
//! and protected verifier fan-out without executing bound tests. Advisory review data never
//! changes the structural check verdict.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ael_ast::Role;
use ael_model::{
    AgentDiagnostic, EdgeRel, EntityKey, EntityKind, Graph, Rule, Severity, VerifierRef,
};
use serde::{Deserialize, Serialize};

use crate::bound::BoundWorkspace;
use crate::git::{DiffTarget, GitRepo, GitRev};
use crate::session::CheckReport;

const MAX_CHANGED_PATHS: usize = 20;
const MAX_REVIEWED_GAPS: usize = 20;
const MAX_RENDERED_GAPS: usize = 3;
const MAX_RENDERED_DIAGNOSTICS: usize = 6;
const MAX_RENDERED_CLAIMS: usize = 12;
const CLEAN_REVIEW_BUDGET: usize = 400;
const GAP_REVIEW_BUDGET: usize = 600;
const CLEAN_FOOTER: &str = "Verifier references resolved; bound tests were not executed by AEL.";
const NO_TESTS_FOOTER: &str = "Bound tests were not executed by AEL.";

/// Compact review attached to a [`CheckReport`] when `--review` is requested.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CheckReview {
    pub changed_files: usize,
    pub changed_paths: Vec<String>,
    pub affected_operations: Vec<ReviewedOperation>,
    pub touched_obligations: usize,
    pub relevant_gaps: Vec<ReviewedGap>,
    pub verifier_fanout: Vec<VerifierFanout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_note: Option<String>,
}

impl CheckReview {
    fn empty(impact_note: Option<String>, verifier_fanout: Vec<VerifierFanout>) -> Self {
        Self {
            changed_files: 0,
            changed_paths: Vec::new(),
            affected_operations: Vec::new(),
            touched_obligations: 0,
            relevant_gaps: Vec::new(),
            verifier_fanout,
            impact_note,
        }
    }
}

/// One operation directly affected by the changed worktree files.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReviewedOperation {
    pub entity: String,
    pub title: String,
    pub gaps: Vec<String>,
}

/// One declared `impl.Gap` relevant to the touched operations or obligations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReviewedGap {
    pub entity: String,
    pub reason: String,
}

/// Protected verifier fan-out for one modified verifier file.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VerifierFanout {
    pub file: String,
    pub whole_file: bool,
    pub claim_count: usize,
    pub claims: Vec<String>,
}

/// Minimal review for a read-only `.ael/` violation without running impact analysis.
#[must_use]
pub fn readonly_check_review() -> CheckReview {
    CheckReview::empty(
        Some(
            "spec/readonly: protected .ael/ specification changed; impact computation skipped"
                .to_owned(),
        ),
        Vec::new(),
    )
}

/// Build a compact review for `report`, summarizing impact only when the worktree has changes
/// against `pinned_base`.
///
/// A clean worktree against the base returns immediately without inspecting the workspace.
/// If the worktree diff is unavailable, the reason is disclosed in [`CheckReview::impact_note`]
/// and the structural check verdict is preserved.
pub fn build_check_review(
    report: &CheckReport,
    repo_root: &Path,
    pinned_base: Option<&GitRev>,
    bound: Option<&BoundWorkspace<'_>>,
) -> CheckReview {
    let git = GitRepo::new(repo_root);
    let (mut changed_paths, impact_note) = match pinned_base {
        Some(base) => match git.changed_files(base, &DiffTarget::Worktree) {
            Ok(paths) => (paths, None),
            Err(err) => (
                Vec::new(),
                Some(format!(
                    "worktree diff unavailable: {}",
                    concise_error(&err)
                )),
            ),
        },
        None => (
            Vec::new(),
            Some("no Git base revision; impact computation skipped".to_owned()),
        ),
    };
    changed_paths.sort();
    changed_paths.dedup();
    let graph = bound.map(BoundWorkspace::graph);
    let verifier_fanout = compute_verifier_fanout(report, graph);
    if changed_paths.is_empty() {
        return CheckReview::empty(impact_note, verifier_fanout);
    }
    let changed_files = changed_paths.len();
    let (affected_operations, touched_obligations, relevant_gaps) =
        collect_impact_summary(&changed_paths, bound);
    let impact_note = impact_note.or_else(|| {
        bound
            .is_none()
            .then(|| "workspace graph unavailable; impact summary skipped".to_owned())
    });
    CheckReview {
        changed_files,
        changed_paths: changed_paths.into_iter().take(MAX_CHANGED_PATHS).collect(),
        affected_operations,
        touched_obligations,
        relevant_gaps,
        verifier_fanout,
        impact_note,
    }
}

fn collect_impact_summary(
    changed_paths: &[String],
    bound: Option<&BoundWorkspace<'_>>,
) -> (Vec<ReviewedOperation>, usize, Vec<ReviewedGap>) {
    let Some(bound) = bound else {
        return (Vec::new(), 0, Vec::new());
    };
    let graph = bound.graph();
    let index = bound.index();
    let mut direct_entities: BTreeSet<EntityKey> = BTreeSet::new();
    let mut component_entities: BTreeSet<EntityKey> = BTreeSet::new();

    for raw_path in changed_paths {
        let norm = ael_ast::normalize_repo_path(raw_path);
        let path = norm.as_ref();
        if path == ".ael" || path.starts_with(".ael/") {
            continue;
        }
        let is_test_file = index.role(path) == Some(Role::Test) || index.is_test_file(path);
        let mut direct: BTreeSet<EntityKey> = BTreeSet::new();
        let mut seen_spans = BTreeSet::new();
        for span in index
            .file(path)
            .iter()
            .chain(index.file_verification_spans(path))
        {
            if span.as_decl().is_none() || !seen_spans.insert((&span.file, span.bytes)) {
                continue;
            }
            if let Some(bindings) = bound.concrete_bindings(span) {
                direct.extend(bindings.owners().cloned());
            }
        }
        if let Some(bindings) = bound.file_bindings(path) {
            direct.extend(bindings.entities.iter().map(|key| (*key).clone()));
        }
        for (entity_key, binding) in &graph.impl_bindings {
            let matches_file = binding.verifiers.iter().any(|verifier| match verifier {
                VerifierRef::File(file_ref) => {
                    ael_ast::normalize_repo_path(&file_ref.path).as_ref() == path
                }
                VerifierRef::Symbol(sym) => {
                    let (_, matches) = bound.resolve_verification_symbol(sym);
                    matches.iter().any(|span| span.file.as_str() == path)
                }
                VerifierRef::Label(label_ref) => {
                    let scoped = bound.verifier_scoped_files(entity_key);
                    index
                        .resolve_label(&scoped, label_ref.as_str())
                        .iter()
                        .any(|label| label.file.as_str() == path)
                }
            });
            if matches_file {
                direct.insert(entity_key.clone());
            }
        }
        if !is_test_file {
            for component in bound.file_components(path) {
                component_entities.insert(component.clone());
            }
        }
        for entity in &direct {
            direct_entities.insert(entity.clone());
            if !is_test_file && let Some(component) = graph.owning_component(entity) {
                component_entities.insert(component);
            }
        }
    }

    let mut scoped_entities = BTreeSet::new();
    for component in &component_entities {
        scoped_entities.insert(component.clone());
        for rule in graph.incoming(component) {
            if rule.rel == EdgeRel::Scope
                && matches!(
                    rule.src.kind,
                    EntityKind::Invariant | EntityKind::Constraint
                )
            {
                scoped_entities.insert(rule.src.clone());
            }
        }
    }

    let mut affected_operations = Vec::new();
    let mut gap_tiers: BTreeMap<(String, String), u8> = BTreeMap::new();
    let mut add_gap = |tier: u8, entity: String, reason: String| {
        let current = gap_tiers.entry((entity, reason)).or_insert(tier);
        *current = (*current).min(tier);
    };
    for key in direct_entities
        .iter()
        .filter(|key| key.kind == EntityKind::Operation)
    {
        let entity = key.to_string();
        let title = graph
            .entities
            .get(key)
            .map(|e| e.title.clone())
            .unwrap_or_else(|| entity.clone());
        let gaps: BTreeSet<String> = graph
            .impl_bindings
            .get(key)
            .map(|binding| binding.gaps.iter().map(|gap| gap.reason.clone()).collect())
            .unwrap_or_default();
        for gap in &gaps {
            add_gap(0, entity.clone(), gap.clone());
        }
        affected_operations.push(ReviewedOperation {
            entity,
            title,
            gaps: gaps.into_iter().collect(),
        });
    }

    for (tier, keys) in [(1u8, &direct_entities), (2u8, &scoped_entities)] {
        for key in keys {
            if let Some(binding) = graph.impl_bindings.get(key) {
                for gap in &binding.gaps {
                    add_gap(tier, key.to_string(), gap.reason.clone());
                }
            }
        }
    }
    let mut ranked_gaps: Vec<(u8, String, String)> = gap_tiers
        .into_iter()
        .map(|((entity, reason), tier)| (tier, entity, reason))
        .collect();
    ranked_gaps.sort();
    let relevant_gaps: Vec<ReviewedGap> = ranked_gaps
        .into_iter()
        .take(MAX_REVIEWED_GAPS)
        .map(|(_, entity, reason)| ReviewedGap { entity, reason })
        .collect();
    (affected_operations, direct_entities.len(), relevant_gaps)
}

fn compute_verifier_fanout(report: &CheckReport, graph: Option<&Graph>) -> Vec<VerifierFanout> {
    let mut claims_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut whole_file_by_file: BTreeMap<String, bool> = BTreeMap::new();
    for diag in report.diagnostics() {
        if diag.rule != Rule::DriftVerifierModified {
            continue;
        }
        let Some(loc) = &diag.loc else {
            continue;
        };
        let file = loc.file.to_string_lossy().replace('\\', "/");
        let claims = claims_by_file.entry(file.clone()).or_default();
        if let Some(entity) = &diag.entity {
            claims.insert(entity.to_string());
        }
        if diag.message.contains("verifier file") || diag.message.contains("whole-file") {
            whole_file_by_file.insert(file, true);
        }
    }
    if claims_by_file.is_empty() {
        return Vec::new();
    }
    if let Some(graph) = graph {
        for (entity, binding) in &graph.impl_bindings {
            for verifier in &binding.verifiers {
                let (file, whole_file) = match verifier {
                    VerifierRef::File(file) => {
                        (ael_ast::normalize_repo_path(&file.path).into_owned(), true)
                    }
                    VerifierRef::Symbol(symbol) => {
                        let Some(file) = symbol.file.as_deref() else {
                            continue;
                        };
                        (ael_ast::normalize_repo_path(file).into_owned(), false)
                    }
                    VerifierRef::Label(_) => continue,
                };
                if let Some(claims) = claims_by_file.get_mut(&file) {
                    claims.insert(entity.to_string());
                    whole_file_by_file
                        .entry(file)
                        .and_modify(|existing| *existing |= whole_file)
                        .or_insert(whole_file);
                }
            }
        }
    }
    claims_by_file
        .into_iter()
        .filter_map(|(file, claims)| {
            if claims.is_empty() {
                return None;
            }
            let claims: Vec<String> = claims.into_iter().collect();
            let claim_count = claims.len();
            Some(VerifierFanout {
                whole_file: whole_file_by_file.get(&file).copied().unwrap_or(false),
                file,
                claim_count,
                claims,
            })
        })
        .collect()
}

/// Render a compact, evidence-honest Markdown review for the terminal.
#[must_use]
pub fn render_check_review_markdown(report: &CheckReport, review: &CheckReview) -> String {
    if report.is_readonly_spec_violation() {
        return render_readonly(report);
    }
    if report.passed() {
        let limit = if review.relevant_gaps.is_empty() {
            CLEAN_REVIEW_BUDGET
        } else {
            GAP_REVIEW_BUDGET
        };
        return render_clean(review, limit);
    }
    render_failure(report, review)
}

fn render_clean(review: &CheckReview, limit: usize) -> String {
    let mut lines = vec![clean_heading(review)];
    if let Some(note) = &review.impact_note {
        let note = one_line(note);
        let note = if review.relevant_gaps.is_empty() {
            truncate_bytes(&note, 180)
        } else {
            truncate_words(&note, 180)
        };
        lines.push(format!("Impact note: {note}"));
    }
    if review.relevant_gaps.is_empty() {
        lines.push("No new findings or protected changes.".to_owned());
        lines.push(CLEAN_FOOTER.to_owned());
        return enforce_limit(lines, limit);
    }
    let total_gaps = review.relevant_gaps.len();
    let mut rendered = 0usize;
    let footer_overhead = CLEAN_FOOTER.len() + 2;
    let mut used = lines_len(&lines);
    const RESERVE_MORE: usize = 24;
    for gap in review.relevant_gaps.iter().take(MAX_RENDERED_GAPS) {
        let candidate = format!(
            "Gap: `{}` — {}",
            gap.entity,
            truncate_words(&one_line(&gap.reason), 140)
        );
        let remaining_after = total_gaps.saturating_sub(rendered + 1);
        let needed = used
            + candidate.len()
            + 1
            + footer_overhead
            + if remaining_after > 0 { RESERVE_MORE } else { 0 };
        if needed > limit && rendered > 0 {
            break;
        }
        used += candidate.len() + 1;
        lines.push(candidate);
        rendered += 1;
    }
    let omitted = total_gaps.saturating_sub(rendered);
    if omitted > 0 {
        let more = format!(
            "(+{omitted} more declared {})",
            plural(omitted, "gap", "gaps")
        );
        if used + more.len() + 1 + footer_overhead <= limit {
            lines.push(more);
        }
    }
    lines.push(CLEAN_FOOTER.to_owned());
    enforce_limit(lines, limit)
}

fn clean_heading(review: &CheckReview) -> String {
    let mut heading = format!(
        "AEL clean · {} {}",
        review.changed_files,
        plural(review.changed_files, "changed file", "changed files")
    );
    if !review.affected_operations.is_empty() {
        let count = review.affected_operations.len();
        let mut names = review
            .affected_operations
            .iter()
            .take(3)
            .map(|op| format!("`{}`", op.entity))
            .collect::<Vec<_>>()
            .join(", ");
        if count > 3 {
            names.push_str(&format!(", +{} more", count - 3));
        }
        heading.push_str(&format!(
            " · {count} {} ({names})",
            plural(
                count,
                "directly affected operation",
                "directly affected operations"
            )
        ));
    }
    heading
}

fn render_readonly(report: &CheckReport) -> String {
    let mut lines =
        vec!["Review required · protected .ael/ specification changed (exit 3)".to_owned()];
    let (readonly_diags, other_diags): (Vec<&AgentDiagnostic>, Vec<&AgentDiagnostic>) = report
        .diagnostics()
        .iter()
        .partition(|diag| diag.rule == Rule::SpecReadonly);
    for diag in readonly_diags.iter().take(MAX_RENDERED_DIAGNOSTICS) {
        let message = truncate_words(&one_line(&diag.message), 180);
        let line = match &diag.loc {
            Some(loc) => format!(
                "- spec/readonly {}:{} — {message}",
                loc.file.display(),
                loc.line
            ),
            None => format!("- spec/readonly — {message}"),
        };
        lines.push(line);
    }
    if readonly_diags.len() > MAX_RENDERED_DIAGNOSTICS {
        lines.push(format!(
            "... (+{} more spec/readonly diagnostics)",
            readonly_diags.len() - MAX_RENDERED_DIAGNOSTICS
        ));
    } else if readonly_diags.is_empty() {
        lines.push("- spec/readonly — `.ael/` differs from the base.".to_owned());
    }
    if !other_diags.is_empty() {
        lines.push(format!("Additional diagnostics ({}):", other_diags.len()));
        for diag in other_diags.iter().take(MAX_RENDERED_DIAGNOSTICS) {
            lines.push(format_diagnostic(diag));
        }
        if other_diags.len() > MAX_RENDERED_DIAGNOSTICS {
            lines.push(format!(
                "... (+{} more additional diagnostics)",
                other_diags.len() - MAX_RENDERED_DIAGNOSTICS
            ));
        }
    }
    if report.evaluated().is_none() {
        lines.push(
            "Verification incomplete: workspace check stopped before full evaluation.".to_owned(),
        );
    } else if other_diags.is_empty() {
        lines.push(
            "No other diagnostics remain. Ask the user to review intentional `.ael/` changes before accepting them."
                .to_owned(),
        );
    } else {
        lines.push(
            "Resolve additional diagnostics above. Ask the user to review intentional `.ael/` changes before accepting them."
                .to_owned(),
        );
    }
    lines.push(NO_TESTS_FOOTER.to_owned());
    join_lines(&lines)
}

fn render_failure(report: &CheckReport, review: &CheckReview) -> String {
    let errors = report.error_count();
    let mut lines = vec![format!(
        "AEL check failed · {errors} {}",
        plural(errors, "error", "errors")
    )];
    let diagnostics = report.diagnostics();
    let error_diagnostics: Vec<&AgentDiagnostic> = diagnostics
        .iter()
        .filter(|diag| diag.severity == Severity::Error)
        .collect();
    let selected = if error_diagnostics.is_empty() {
        diagnostics.iter().collect::<Vec<_>>()
    } else {
        error_diagnostics
    };
    for diag in selected.iter().take(MAX_RENDERED_DIAGNOSTICS) {
        lines.push(format_diagnostic(diag));
    }
    if selected.len() > MAX_RENDERED_DIAGNOSTICS {
        lines.push(format!(
            "... (+{} more diagnostics)",
            selected.len() - MAX_RENDERED_DIAGNOSTICS
        ));
    }
    if let Some(note) = &review.impact_note {
        lines.push(format!(
            "Impact note: {}",
            truncate_bytes(&one_line(note), 180)
        ));
    }
    if !review.verifier_fanout.is_empty() {
        lines.push("Protected verifier fan-out:".to_owned());
        for fanout in &review.verifier_fanout {
            let kind = if fanout.whole_file {
                "whole-file verifier"
            } else {
                "verifier"
            };
            let mut claims = fanout
                .claims
                .iter()
                .take(MAX_RENDERED_CLAIMS)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if fanout.claims.len() > MAX_RENDERED_CLAIMS {
                claims.push_str(&format!(
                    ", ... (+{} more)",
                    fanout.claims.len() - MAX_RENDERED_CLAIMS
                ));
            }
            lines.push(format!(
                "  {} — {kind} shared by {} {} ({claims}).",
                fanout.file,
                fanout.claim_count,
                plural(fanout.claim_count, "claim", "claims")
            ));
            lines.push(
                "  Place new regressions in a separate test file or escalate to ael-edit."
                    .to_owned(),
            );
        }
    }
    lines.push(NO_TESTS_FOOTER.to_owned());
    join_lines(&lines)
}

fn format_diagnostic(diag: &AgentDiagnostic) -> String {
    let severity = match diag.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    let message = truncate_bytes(&one_line(&diag.message), 180);
    match &diag.loc {
        Some(loc) => format!(
            "- {severity} {} {}:{} — {message}",
            diag.rule,
            loc.file.display(),
            loc.line
        ),
        None => format!("- {severity} {} — {message}", diag.rule),
    }
}

fn plural<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

fn join_lines(lines: &[String]) -> String {
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn lines_len(lines: &[String]) -> usize {
    lines.iter().map(|line| line.len() + 1).sum()
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_words(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    if max <= 3 {
        return truncate_bytes(text, max);
    }
    let slice = truncate_bytes(text, max - 3);
    let cut = slice
        .rfind(char::is_whitespace)
        .filter(|&pos| pos >= slice.len() / 2)
        .unwrap_or(slice.len());
    format!("{}...", slice[..cut].trim_end())
}

fn truncate_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    text[..text.floor_char_boundary(max)].to_owned()
}

fn enforce_limit(mut lines: Vec<String>, limit: usize) -> String {
    loop {
        let out = join_lines(&lines);
        if out.len() <= limit {
            return out;
        }
        let last_idx = lines.len().saturating_sub(1);
        if lines.len() > 3 {
            lines.remove(last_idx - 1);
            continue;
        }
        if let Some(index) = (0..last_idx).max_by_key(|&index| lines[index].len())
            && lines[index].len() > 16
        {
            let excess = out.len() - limit;
            let target = lines[index].len().saturating_sub(excess).max(8);
            lines[index] = truncate_words(&lines[index], target);
            continue;
        }
        if lines.len() > 2 {
            lines.remove(1);
            continue;
        }
        if let Some(last) = lines.last_mut() {
            let target = limit.saturating_sub(1).max(1);
            if last.len() > target {
                *last = truncate_words(last, target);
            }
        }
        return truncate_bytes(&join_lines(&lines), limit);
    }
}

fn concise_error(err: &impl std::fmt::Display) -> String {
    truncate_bytes(&one_line(&err.to_string()), 160)
}
