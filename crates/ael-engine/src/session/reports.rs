//! Typed session configuration, query enums, and report ADTs for [`crate::Engine`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use ael_model::{
    AgentDiagnostic, Change, ChangeReport, Entity, EntityKey, EntityKind, Rule, RuleCategory,
    Severity,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::drift::CoverageSummary;
use crate::git::GitRev;

/// Configuration for constructing an [`crate::Engine`] session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    pub repo_root: PathBuf,
    /// Default base revision for checks and diffs. `None` means `HEAD`, and a repository
    /// without commits then has no base.
    pub base: Option<GitRev>,
}

impl EngineConfig {
    /// Create a new [`EngineConfig`] targeting `repo_root` with the default base (`HEAD`).
    #[must_use]
    pub fn new(repo_root: impl Into<PathBuf>) -> Self {
        Self {
            repo_root: repo_root.into(),
            base: None,
        }
    }

    /// Set the default base revision for checks and diffs.
    #[must_use]
    pub fn with_base(mut self, base: Option<GitRev>) -> Self {
        self.base = base;
        self
    }
}

/// Cache invalidation result returned by [`crate::Engine::refresh_if_stale`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshStatus {
    pub spec_reloaded: bool,
    pub source_reloaded: bool,
}

impl RefreshStatus {
    /// True if any cache layer was reloaded.
    #[must_use]
    pub const fn any_reloaded(self) -> bool {
        self.spec_reloaded || self.source_reloaded
    }
}

/// Options controlling [`crate::Engine::check`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOptions {
    /// When true, any warning (in addition to errors) fails [`CheckReport::passed`].
    pub strict: bool,
    /// Base revision to compare against. `None` uses the engine's default base, or `HEAD`.
    /// `.ael/` is read-only when the base contains `.ael/`.
    pub base: Option<GitRev>,
    /// Accept a `.ael/` change against the base: skip `spec/readonly` and nothing else.
    #[serde(default)]
    pub allow_spec_edit: bool,
    /// Report and evaluate only diagnostics absent from the base.
    #[serde(default)]
    pub incremental: bool,
    /// Emit a compact post-edit verification and change review.
    #[serde(default)]
    pub review: bool,
}

/// Workspace evaluation with phase state independent of incremental filtering.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EvaluatedCheck {
    pub phases: ael_model::CheckPhases,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental_base: Option<String>,
    pub entities: usize,
    pub active_changes: Vec<Change>,
    #[serde(flatten)]
    pub change_report: ChangeReport,
    pub diagnostics: Vec<AgentDiagnostic>,
    pub coverage: CoverageSummary,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coverage_label: String,
    #[serde(default)]
    pub resolved_verifiers: usize,
    #[serde(default)]
    pub total_verifiers: usize,
}

/// Mutually exclusive outcome of [`crate::Engine::check`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CheckOutcome {
    /// Read-only `.ael/` check failed before/instead of full workspace evaluation.
    ReadonlySpecBlocked { diagnostics: Vec<AgentDiagnostic> },
    /// The workspace was evaluated, possibly with blocked source checks.
    // Embed the payload so a flattened report closes over both the payload and envelope fields.
    #[schemars(with = "EvaluatedCheck")]
    Evaluated(Box<EvaluatedCheck>),
}

/// What makes two diagnostics the same finding. Line numbers and fix guidance can change while
/// the finding stays the same.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FindingId {
    pub rule: Rule,
    pub severity: Severity,
    pub entity: Option<EntityKey>,
    pub file: Option<PathBuf>,
    pub message: String,
}

impl FindingId {
    /// The identity of `diag`.
    #[must_use]
    pub fn of(diag: &AgentDiagnostic) -> Self {
        Self {
            rule: diag.rule,
            severity: diag.severity,
            entity: diag.entity.clone(),
            file: diag.loc.as_ref().map(|loc| loc.file.clone()),
            message: match diag.rule {
                Rule::ArchForbiddenDep => normalize_reexport_location(&diag.message),
                Rule::BindBrokenAnchor | Rule::BindMissingVerifier => {
                    binding_guidance(diag).0.to_owned()
                }
                _ => diag.message.clone(),
            },
        }
    }
}

/// Complete verification report returned by [`crate::Engine::check`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CheckReport {
    pub strict: bool,
    #[serde(flatten)]
    pub outcome: CheckOutcome,
    /// Counts of the diagnostics the base already had, omitted by `--incremental`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<KnownFindings>,
    /// Compact post-edit review, present only when `--review` was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<crate::review::CheckReview>,
}

/// Diagnostics left out of a [`CheckReport`] because the base already had them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KnownFindings {
    pub errors: usize,
    pub warnings: usize,
    /// Errors in `.ael/` itself. While `.ael/` has errors, the code checks do not run.
    pub spec_errors: usize,
}

/// Separate an anchor diagnostic from its optional repair suggestions.
#[must_use]
pub fn binding_guidance(diag: &AgentDiagnostic) -> (&str, Option<&str>) {
    if matches!(
        diag.rule,
        Rule::BindBrokenAnchor | Rule::BindMissingVerifier
    ) && let Some((message, guidance)) = diag.message.split_once("\n    ")
    {
        return (message, Some(guidance));
    }
    (&diag.message, None)
}

/// Split a routed import into prefix, re-export file, line and suffix.
#[must_use]
pub fn split_reexport_location(message: &str) -> Option<(&str, &str, &str, &str)> {
    const PREFIX: &str = ", re-exported at `";
    let (before, location) = message.split_once(PREFIX)?;
    let (file_and_line, after) = location.split_once("` from `")?;
    let (file, line) = file_and_line.rsplit_once(':')?;
    (!line.is_empty() && line.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some((before, file, line, after))
}

fn normalize_reexport_location(message: &str) -> String {
    split_reexport_location(message).map_or_else(
        || message.to_owned(),
        |(before, file, _, after)| format!("{before}, re-exported at `{file}` from `{after}"),
    )
}

impl CheckReport {
    /// True if this report reflects a read-only `.ael/` specification violation
    /// (`CheckOutcome::ReadonlySpecBlocked` or any `spec/readonly` diagnostic).
    #[must_use]
    pub fn is_readonly_spec_violation(&self) -> bool {
        matches!(self.outcome, CheckOutcome::ReadonlySpecBlocked { .. })
            || self
                .diagnostics()
                .iter()
                .any(|d| d.rule == Rule::SpecReadonly)
    }

    /// Borrow full evaluation details when the check evaluated the workspace.
    #[must_use]
    pub fn evaluated(&self) -> Option<&EvaluatedCheck> {
        match &self.outcome {
            CheckOutcome::Evaluated(eval) => Some(eval),
            CheckOutcome::ReadonlySpecBlocked { .. } => None,
        }
    }

    /// Borrow emitted diagnostics across any outcome variant.
    #[must_use]
    pub fn diagnostics(&self) -> &[AgentDiagnostic] {
        match &self.outcome {
            CheckOutcome::ReadonlySpecBlocked { diagnostics } => diagnostics,
            CheckOutcome::Evaluated(eval) => &eval.diagnostics,
        }
    }

    pub(crate) fn into_diagnostics(self) -> Vec<AgentDiagnostic> {
        match self.outcome {
            CheckOutcome::ReadonlySpecBlocked { diagnostics } => diagnostics,
            CheckOutcome::Evaluated(eval) => eval.diagnostics,
        }
    }

    /// Leave out the diagnostics `baseline` also has, and count them in [`Self::known`].
    pub fn retain_new_diagnostics(&mut self, baseline: &[AgentDiagnostic]) {
        let diagnostics = match &mut self.outcome {
            CheckOutcome::ReadonlySpecBlocked { diagnostics } => diagnostics,
            CheckOutcome::Evaluated(eval) => &mut eval.diagnostics,
        };
        let known = self.known.get_or_insert_default();
        let mut remaining = BTreeMap::new();
        for diag in baseline {
            *remaining.entry(FindingId::of(diag)).or_insert(0usize) += 1;
        }
        diagnostics.retain(|diag| match remaining.get_mut(&FindingId::of(diag)) {
            Some(count) if *count > 0 => {
                *count -= 1;
                match diag.severity {
                    Severity::Error => known.errors += 1,
                    Severity::Warning => known.warnings += 1,
                }
                if diag.severity == Severity::Error
                    && diag.rule.category() == RuleCategory::Spec
                    && diag.rule != Rule::SpecReadonly
                {
                    known.spec_errors += 1;
                }
                false
            }
            _ => true,
        });
    }

    /// Earlier errors prevented verification, even if the baseline also had those errors.
    #[must_use]
    pub fn verification_blocked(&self) -> bool {
        self.evaluated().is_some_and(|eval| eval.phases.blocked())
    }

    /// Whether all required phases completed and the findings pass under the current strictness.
    #[must_use]
    pub fn passed(&self) -> bool {
        match &self.outcome {
            CheckOutcome::ReadonlySpecBlocked { .. } => false,
            CheckOutcome::Evaluated(eval) => {
                let has_errors = eval
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == Severity::Error);
                !eval.phases.blocked()
                    && !has_errors
                    && (!self.strict || eval.diagnostics.is_empty())
            }
        }
    }

    /// Count of `Severity::Error` diagnostics.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.count_severity(Severity::Error)
    }

    /// Count of `Severity::Warning` diagnostics.
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.count_severity(Severity::Warning)
    }

    fn count_severity(&self, severity: Severity) -> usize {
        self.diagnostics()
            .iter()
            .filter(|d| d.severity == severity)
            .count()
    }
}
/// Mutually exclusive query modes for [`crate::Engine::show`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShowQuery {
    ByKind(EntityKind),
    /// Every entity, with its bindings and edges.
    All,
}

pub use ael_model::views::ShowEntityDetail;

/// Structured output returned by [`crate::Engine::show`].
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "view", rename_all = "snake_case")]
pub enum ShowReport {
    ByKind {
        kind: EntityKind,
        entities: Vec<Entity>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        compile_errors: Vec<String>,
    },
    Query {
        query: String,
        matches: Vec<ShowEntityDetail>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        compile_errors: Vec<String>,
    },
}

impl ShowReport {
    /// Any `.ael/` compilation errors present when this view was generated.
    #[must_use]
    pub fn compile_errors(&self) -> &[String] {
        match self {
            Self::ByKind { compile_errors, .. } | Self::Query { compile_errors, .. } => {
                compile_errors
            }
        }
    }
}

/// Bounded 1-based inclusive line slice of a workspace source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SourceSlice {
    pub file: String,
    pub start: usize,
    pub end: usize,
    pub total: usize,
    pub lines: Vec<String>,
}

/// Changes between the prior `.ael/ael.pins` and the newly written one: every added, removed,
/// or updated signature, verifier, and label, each of which needs review.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinDelta {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
}

/// Structured report returned by [`crate::Engine::pin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinReport {
    pub path: String,
    pub entities: usize,
    pub signatures: usize,
    pub verifiers: usize,
    pub labels: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<PinDelta>,
}
