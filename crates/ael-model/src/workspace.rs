//! Active change, waiver, and compiled workspace types: [`WaiverRule`], [`Waiver`],
//! [`Change`], and [`Workspace`].

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use serde_with::{DefaultOnNull, DeserializeFromStr, SerializeDisplay, serde_as};

use crate::context::WorkspaceContext;
use crate::diagnostics::{Diagnostic, Severity, SourceLoc};
use crate::entity::{EntityKey, PackId};
use crate::graph::Graph;
use crate::rule::Rule;

fn default_base() -> String {
    "main".to_string()
}

fn deserialize_null_base<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_else(default_base))
}

/// Target of a scoped rule waiver: must be a single explicit waivable [`Rule`] slug.
///
/// Unrecognized strings (including category names like `"drift"` or wildcards like `"*"`) are
/// preserved as [`WaiverRule::Unknown`] so validation emits a structured `spec/invalid-waiver`
/// diagnostic instead of aborting deserialization.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    derive_more::Display,
    SerializeDisplay,
    DeserializeFromStr,
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub enum WaiverRule {
    Rule(Rule),
    Unknown(String),
}

impl WaiverRule {
    /// Validate a single waiver rule and return a `spec/invalid-waiver` diagnostic when invalid.
    #[must_use]
    pub fn validate(&self, change_id: &str, loc: Option<SourceLoc>) -> Option<Diagnostic> {
        match self {
            Self::Rule(r) if r.is_waivable() => None,
            Self::Rule(r) => Some(
                Diagnostic::new(
                    Rule::SpecInvalidWaiver,
                    format!("{change_id} declares waiver for non-waivable rule `{r}`"),
                )
                .with_loc(loc),
            ),
            Self::Unknown(raw) => Some(
                Diagnostic::new(
                    Rule::SpecInvalidWaiver,
                    format!(
                        "{change_id} declares waiver for unknown or overly broad rule `{raw}` (waivers must name a single explicit waivable rule slug)"
                    ),
                )
                .with_loc(loc),
            ),
        }
    }
}

impl FromStr for WaiverRule {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match Rule::from_str(s) {
            Ok(rule) => Self::Rule(rule),
            Err(_) => Self::Unknown(s.to_string()),
        })
    }
}

/// Scoped, self-expiring rule exemption declared on an active [`Change`].
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Waiver {
    pub rule: WaiverRule,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub scope: Vec<EntityKey>,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub reason: String,
}

/// Active multi-PR migration envelope loaded from `.ael/changes/<slug>.k`.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Change {
    pub id: String,
    pub title: String,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub description: Option<String>,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub rationale: String,
    #[serde(default = "default_base", deserialize_with = "deserialize_null_base")]
    pub base: String,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub motivated_by: Vec<EntityKey>,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub deprecates: Vec<EntityKey>,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub waivers: Vec<Waiver>,
    #[serde(skip)]
    pub source_file: Option<PathBuf>,
}

/// Portable, unvalidated indexing settings parsed from `.ael/kcl.mod`.
///
/// `ael-engine` converts these per revision into a validated `ael_ast::IndexConfig`
/// so the model and compiler stay independent of native language adapters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSettings {
    /// Additional repo-relative ignore globs from `[ael] ignore`.
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Requested experimental feature gates from `[ael] experimental`.
    #[serde(default)]
    pub experimental: BTreeSet<crate::FeatureGate>,
    /// Ordered per-resolver source roots from `[ael.source_roots]`.
    #[serde(default)]
    pub source_roots: BTreeMap<String, Vec<String>>,
    /// Additional tracked non-source asset globs from `[ael] track_assets`.
    #[serde(default)]
    pub track_assets: Vec<String>,
}

/// Compiled workspace context, semantic graph, active changes, enabled packs and indexing settings.
#[derive(Debug, Clone, Default)]
pub struct Workspace {
    pub context: WorkspaceContext,
    pub graph: Graph,
    pub active_changes: Vec<Change>,
    /// Enabled built-in opt-in packs from `[ael] packs = [...]` in `.ael/kcl.mod`.
    pub packs: BTreeSet<PackId>,
    pub settings: IndexSettings,
}

impl Workspace {
    /// True when the workspace declares at least one entity or Context declaration (`ael.System`
    /// or `ael.Term`).
    #[must_use]
    pub fn has_declarations(&self) -> bool {
        !self.graph.entities.is_empty() || !self.context.is_empty()
    }

    /// Manifest settings before resolving language adapters or paths.
    #[must_use]
    pub fn index_settings(&self) -> &IndexSettings {
        &self.settings
    }

    /// Construct an empty workspace carrying only pre-evaluation diagnostics.
    #[must_use]
    pub fn from_diagnostics(diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            graph: Graph::build(Vec::new(), diagnostics),
            ..Self::default()
        }
    }

    /// Error-severity compilation diagnostics (`spec/schema`, `spec/import-isolation`) that
    /// indicate one or more `.ael/` directories or files failed to compile cleanly.
    #[must_use]
    pub fn compile_errors(&self) -> Vec<&Diagnostic> {
        self.graph
            .diagnostics
            .iter()
            .filter(|d| {
                d.severity == Severity::Error
                    && matches!(d.rule, Rule::SpecSchema | Rule::SpecImportIsolation)
            })
            .collect()
    }

    /// Concise one-line formatted descriptions of each error-severity compilation diagnostic.
    #[must_use]
    pub fn compile_error_messages(&self) -> Vec<String> {
        self.compile_errors()
            .into_iter()
            .map(Diagnostic::compile_error_line)
            .collect()
    }

    /// Multi-line summary of error-severity compilation diagnostics, or `None` when `.ael/`
    /// compiled cleanly.
    #[must_use]
    pub fn compile_error_summary(&self) -> Option<String> {
        const MAX_SHOWN: usize = 5;
        let errors = self.compile_errors();
        if errors.is_empty() {
            return None;
        }
        let mut lines: Vec<String> = errors
            .iter()
            .take(MAX_SHOWN)
            .map(|d| format!("  - {}", d.compile_error_line()))
            .collect();
        if errors.len() > MAX_SHOWN {
            lines.push(format!(
                "  - ... and {} more compile error(s)",
                errors.len() - MAX_SHOWN
            ));
        }
        Some(lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_errors_filters_schema_and_import_isolation_errors_only() {
        let diags = vec![
            Diagnostic::new(Rule::SpecSchema, "bad schema").with_loc(Some(SourceLoc {
                file: PathBuf::from(".ael/broken/bad.k"),
                line: 12,
            })),
            Diagnostic::new(Rule::SpecImportIsolation, "disallowed import"),
            Diagnostic::with_severity(Severity::Warning, Rule::SpecSchema, "warn only"),
            Diagnostic::new(Rule::SpecInvalidWaiver, "invalid waiver"),
        ];
        let ws = Workspace::from_diagnostics(diags);

        let errs = ws.compile_errors();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].rule, Rule::SpecSchema);
        assert_eq!(errs[1].rule, Rule::SpecImportIsolation);

        let msgs = ws.compile_error_messages();
        assert_eq!(
            msgs,
            vec![
                "spec/schema (.ael/broken/bad.k:12): bad schema".to_string(),
                "spec/import-isolation: disallowed import".to_string(),
            ]
        );

        let summary = ws.compile_error_summary().expect("summary expected");
        assert!(summary.contains("spec/schema (.ael/broken/bad.k:12): bad schema"));
        assert!(summary.contains("spec/import-isolation: disallowed import"));
    }

    #[test]
    fn compile_error_summary_is_none_when_clean_and_truncates_after_five() {
        let clean = Workspace::from_diagnostics(vec![Diagnostic::new(
            Rule::SpecInvalidWaiver,
            "not a compile error",
        )]);
        assert!(clean.compile_errors().is_empty());
        assert!(clean.compile_error_summary().is_none());

        let many: Vec<Diagnostic> = (1..=7)
            .map(|i| Diagnostic::new(Rule::SpecSchema, format!("err {i}")))
            .collect();
        let ws = Workspace::from_diagnostics(many);
        let summary = ws.compile_error_summary().expect("summary expected");
        assert!(summary.contains("err 5"));
        assert!(!summary.contains("err 6"));
        assert!(summary.contains("... and 2 more compile error(s)"));
    }
}
