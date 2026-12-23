//! Native CLI and daemon report presentation.

mod check;
mod context;
mod contract;
mod diff;
mod features;
mod history;
mod map;
mod mermaid;
mod pin;
mod sarif;
mod scan;
mod show;
#[cfg(test)]
mod tests;
mod vet;

pub use check::check;
pub(crate) use check::error_reason;
pub use context::{compact_context, context};
pub use contract::contract;
pub use diff::{diff, pr_comment};
pub use features::features;
pub use history::history;
pub use map::map;
pub use mermaid::{MermaidOptions, render_architecture_mermaid};
pub use pin::{pin, pin_preview};
#[cfg(test)]
pub use sarif::render_check_sarif;
pub use sarif::render_check_sarif_string;
pub use scan::scan;
pub use show::show;
pub use vet::vet;

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::path::Path;

use ael_model::{
    ComponentForbid, ComponentUse, ConfigGateSpec, EntityKind, ParsedBound, ParsedTradeoff,
};
use askama::Template;
use itertools::Itertools as _;

pub(crate) use ael_engine::render::{code_list, md_cell};

/// Capitalized singular schema name for an [`EntityKind`] (e.g. `"State"`, `"Component"`).
#[must_use]
pub(crate) const fn kind_label(kind: EntityKind) -> &'static str {
    match kind {
        EntityKind::Requirement => "Requirement",
        EntityKind::Constraint => "Constraint",
        EntityKind::Invariant => "Invariant",
        EntityKind::Measure => "Measure",
        EntityKind::Component => "Component",
        EntityKind::Interface => "Interface",
        EntityKind::State => "State",
        EntityKind::Operation => "Operation",
        EntityKind::Flow => "Flow",
        EntityKind::Config => "Config",
        EntityKind::Decision => "Decision",
        EntityKind::Tradeoff => "Tradeoff",
        EntityKind::Assumption => "Assumption",
    }
}

fn render_with_newline(template: impl Template) -> String {
    let mut rendered = template.render().expect("template renders to a String");
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

/// Write a prominent partial-compile warning banner when `.ael/` had compilation errors.
///
/// Emits nothing when `compile_errors` is empty so healthy Markdown outputs remain byte-identical.
fn write_compile_warning_banner(out: &mut String, compile_errors: &[String]) {
    CompileWarningTemplate { compile_errors }
        .render_into(out)
        .expect("compile_warning.md renders to a String");
}

/// The banner `inspect.md` and `history.md` also include.
#[derive(Template)]
#[template(path = "compile_warning.md", escape = "none")]
struct CompileWarningTemplate<'a> {
    compile_errors: &'a [String],
}

/// Format a [`ConfigGateSpec`] with optional default and timing metadata.
#[must_use]
fn format_config_gate(gate: &ConfigGateSpec) -> String {
    let mut meta = Vec::new();
    if let Some(default_val) = &gate.default_value {
        meta.push(format!("default: {default_val}"));
    }
    if let Some(set_at) = &gate.set_at {
        meta.push(format!("set_at: {set_at}"));
    }
    let values = gate.gate.any_of.join(", ");
    if meta.is_empty() {
        format!("`{}` in [{values}]", gate.gate.config)
    } else {
        format!("`{}` in [{values}] ({})", gate.gate.config, meta.join(", "))
    }
}

/// Format a slice of [`ConfigGateSpec`] entries joined by ` && `.
#[must_use]
fn format_config_gates(gates: &[ConfigGateSpec]) -> String {
    gates.iter().map(format_config_gate).join(" && ")
}

fn threshold(bound: &ParsedBound) -> String {
    let mut text = format!("{} {}", bound.bound.op, bound.bound.limit);
    if let Some(unit) = &bound.unit {
        let _ = write!(text, " {unit}");
    }
    if let Some(workload) = &bound.bound.workload {
        let _ = write!(text, " (workload: {workload})");
    }
    text
}

fn format_bound_inline(bound: &ParsedBound, show_owner: bool) -> String {
    let expression = format!("`{}` {}", bound.bound.measure, threshold(bound));
    if show_owner {
        format!("`{}` bounds {expression}", bound.owner)
    } else {
        expression
    }
}

fn format_measure_bound_inline(bound: &ParsedBound) -> String {
    format!("`{}` {}", bound.owner, threshold(bound))
}

/// Format a set of items distinguishing direct members from transitive members.
#[must_use]
fn format_direct_and_transitive<T: Ord + fmt::Display>(
    direct: &BTreeSet<T>,
    all: &BTreeSet<T>,
    backtick: bool,
) -> String {
    let formatted: Vec<String> = all
        .iter()
        .map(|item| {
            let base = if backtick {
                format!("`{item}`")
            } else {
                item.to_string()
            };
            if direct.contains(item) {
                base
            } else {
                format!("{base} (transitive)")
            }
        })
        .collect();
    formatted.join(", ")
}

/// Structured bullet item with optional nested unordered or numbered sub-items.
pub(super) struct DetailItem {
    pub(super) text: String,
    pub(super) children: Vec<String>,
    pub(super) ordered: bool,
}

impl DetailItem {
    pub(super) fn line(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            children: Vec::new(),
            ordered: false,
        }
    }

    pub(super) fn unordered(text: impl Into<String>, children: Vec<String>) -> Self {
        Self {
            text: text.into(),
            children,
            ordered: false,
        }
    }

    pub(super) fn ordered(text: impl Into<String>, children: Vec<String>) -> Self {
        Self {
            text: text.into(),
            children,
            ordered: true,
        }
    }
}

/// Build plain-label detail items for a [`ParsedTradeoff`] shared by `inspect` and `show`.
pub(super) fn tradeoff_details(trd: &ParsedTradeoff) -> Vec<DetailItem> {
    let mut details = Vec::new();
    if let Some(rationale) = trd.rationale.as_deref()
        && !rationale.is_empty()
    {
        details.push(DetailItem::line(format!("rationale: {rationale}")));
    }
    if !trd.spec.via.is_empty() {
        details.push(DetailItem::line(format!(
            "via: {}",
            code_list(&trd.spec.via)
        )));
    }
    for side in &trd.spec.sides {
        let children = if side.measures.is_empty() {
            Vec::new()
        } else {
            vec![format!("measures: {}", code_list(&side.measures))]
        };
        details.push(DetailItem::unordered(
            format!(
                "side `{}` [{}]: {}",
                side.item, side.direction, side.explanation
            ),
            children,
        ));
    }
    if !trd.spec.assumes.is_empty() {
        details.push(DetailItem::line(format!(
            "assumes: {}",
            code_list(&trd.spec.assumes)
        )));
    }
    if !trd.citing_decisions.is_empty() {
        details.push(DetailItem::line(format!(
            "citing_decisions: {}",
            code_list(&trd.citing_decisions)
        )));
    }
    details
}

/// Render a [`ParsedTradeoff`] as an indented bullet list using [`tradeoff_details`].
pub(super) fn write_tradeoff_bullet(out: &mut String, trd: &ParsedTradeoff, base_indent: &str) {
    let _ = writeln!(out, "{base_indent}- `{}` — {}", trd.key, trd.statement);
    for detail in tradeoff_details(trd) {
        let _ = writeln!(out, "{base_indent}  - {}", detail.text);
        for (idx, child) in detail.children.iter().enumerate() {
            if detail.ordered {
                let _ = writeln!(out, "{base_indent}    {}. {child}", idx + 1);
            } else {
                let _ = writeln!(out, "{base_indent}    - {child}");
            }
        }
    }
}

/// Render the body bullets of a [`ParsedTradeoff`] in narrative style (`history`).
pub(super) fn render_tradeoff_body(
    out: &mut String,
    trd: &ParsedTradeoff,
    include_rationale: bool,
) {
    if include_rationale
        && let Some(rationale) = trd.rationale.as_deref()
        && !rationale.is_empty()
    {
        let _ = writeln!(out, "- **Rationale:** {rationale}");
    }
    if !trd.spec.via.is_empty() {
        let _ = writeln!(out, "- **Via:** {}", code_list(&trd.spec.via));
    }
    out.push_str("- **Sides:**\n");
    for side in &trd.spec.sides {
        let _ = writeln!(
            out,
            "  - `{}` (**{}**): {}",
            side.item, side.direction, side.explanation
        );
        if !side.measures.is_empty() {
            let _ = writeln!(out, "    - **Measures:** {}", code_list(&side.measures));
        }
    }
    if !trd.spec.assumes.is_empty() {
        let _ = writeln!(out, "- **Assumes:** {}", code_list(&trd.spec.assumes));
    }
    if !trd.citing_decisions.is_empty() {
        let _ = writeln!(
            out,
            "- **Citing Decisions:** {}",
            code_list(&trd.citing_decisions)
        );
    }
}

/// Render a [`ParsedTradeoff`] heading section for narrative reports (`history`).
pub(super) fn render_tradeoff_heading(out: &mut String, trd: &ParsedTradeoff) {
    let _ = writeln!(out, "### `{}` — {}\n", trd.key, trd.statement);
    render_tradeoff_body(out, trd, true);
    out.push('\n');
}

/// Format a [`ComponentUse`] dependency context suffix (`[via: ...; parts: ...] — purpose`).
///
/// Returns an empty string when the entry has no annotations (`is_bare()`).
#[must_use]
fn format_component_use_context(entry: &ComponentUse, backtick: bool) -> String {
    let mut meta = Vec::new();
    if !entry.via.is_empty() {
        let via = format_ref_list(&entry.via, backtick);
        meta.push(format!("via: {via}"));
    }
    if !entry.parts.is_empty() {
        let parts = format_ref_list(&entry.parts, backtick);
        meta.push(format!("parts: {parts}"));
    }
    let mut out = String::new();
    if !meta.is_empty() {
        let _ = write!(out, " [{}]", meta.join("; "));
    }
    if let Some(purpose) = entry.purpose.as_deref()
        && !purpose.is_empty()
    {
        let _ = write!(out, " — {purpose}");
    }
    out
}

/// Format a [`ComponentUse`] entry as a single compact line (`` `target` [via: ...; parts: ...] — purpose``).
#[must_use]
fn format_component_use_inline(entry: &ComponentUse) -> String {
    format!(
        "`{}`{}",
        entry.target,
        format_component_use_context(entry, true)
    )
}

fn format_ref_list<T: fmt::Display>(items: &[T], backtick: bool) -> String {
    if backtick {
        code_list(items)
    } else {
        items.iter().join(", ")
    }
}

/// Format a [`ComponentForbid`] prohibition context suffix (`[per: ...] — reason`).
///
/// Returns an empty string when the entry has no annotations (`is_bare()`).
#[must_use]
fn format_component_forbid_context(entry: &ComponentForbid, backtick: bool) -> String {
    let mut out = String::new();
    if !entry.per.is_empty() {
        let rules = format_ref_list(&entry.per, backtick);
        let _ = write!(out, " [per: {rules}]");
    }
    if let Some(reason) = entry.reason.as_deref()
        && !reason.is_empty()
    {
        let _ = write!(out, " — {reason}");
    }
    out
}

/// Format a [`ComponentForbid`] entry as a single compact line (`` `target` [per: ...] — reason``).
#[must_use]
fn format_component_forbid_inline(entry: &ComponentForbid) -> String {
    format!(
        "`{}`{}",
        entry.target,
        format_component_forbid_context(entry, true)
    )
}

/// Resolve a Markdown fenced-code language tag from a repository file path.
#[must_use]
fn code_fence_lang(file: &str) -> &'static str {
    let path = Path::new(file);
    if let Some(tag) = ael_engine::code_fence_tag(path) {
        return tag;
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("k") => "kcl",
        Some("js" | "jsx") => "js",
        Some("sql") => "sql",
        Some("proto") => "protobuf",
        Some("toml") => "toml",
        Some("md") => "markdown",
        _ => "",
    }
}

/// Join rendered batch items with `---` rules, ending in one newline.
fn join_items(items: impl Iterator<Item = String>) -> String {
    let mut body = items
        .map(|mut markdown| {
            markdown.truncate(markdown.trim_end_matches('\n').len());
            markdown
        })
        .join("\n\n---\n\n");
    body.push('\n');
    body
}

fn git_status(git: &ael_engine::GitHistoryStatus) -> String {
    if git.disabled {
        "disabled".into()
    } else if !git.git_available {
        "unavailable".into()
    } else if git.shallow {
        format!("shallow ({} commits)", git.commits_scanned)
    } else {
        format!("{} commits", git.commits_scanned)
    }
}

fn cycle_marker(in_cycle: bool) -> &'static str {
    if in_cycle { "yes" } else { "—" }
}

fn alternatives(values: &[String]) -> String {
    values.iter().map(|value| format!("`{value}`")).join(" or ")
}
