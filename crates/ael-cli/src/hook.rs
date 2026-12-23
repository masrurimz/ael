mod install;

use crate::install::resolve_state_path;
use crate::render::error_reason;
pub use install::Manage;
pub(crate) use install::{HookStatus, State, pi_status, statuses};

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::DirBuilder;
#[cfg(unix)]
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use ael_engine::{CheckReport, FindingId};
use ael_model::{AgentDiagnostic, Severity};
use anyhow::{Context, Result, ensure};
use itertools::Itertools as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;

#[derive(Debug, Deserialize)]
pub struct ClaudeHookInput {
    pub session_id: String,
    pub cwd: Option<String>,
    #[serde(default)]
    pub stop_hook_active: bool,
}

impl ClaudeHookInput {
    pub fn read(reader: impl Read) -> Result<Self> {
        serde_json::from_reader(reader).context("reading Claude Code hook input")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookSessionState {
    #[serde(with = "error_counts")]
    open_errors: BTreeMap<FindingId, usize>,
    last_stop_blocked: bool,
}

mod error_counts {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::FindingId;

    // JSON object keys cannot represent structured diagnostic fingerprints.
    pub fn serialize<S: serde::Serializer>(
        counts: &BTreeMap<FindingId, usize>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(counts)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<FindingId, usize>, D::Error> {
        Vec::<(FindingId, usize)>::deserialize(deserializer)
            .map(|counts| counts.into_iter().collect())
    }
}

/// Resolve the worktree's XDG session file, rejecting a state directory inside the worktree.
pub fn session_state_path(worktree_root: &Path, session_id: &str) -> Result<PathBuf> {
    let base = match env::var_os("XDG_STATE_HOME").map(PathBuf::from) {
        Some(path) if path.is_absolute() => path,
        _ => {
            let home = env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .context("an absolute HOME is required when XDG_STATE_HOME is unset or relative")?;
            home.join(".local/state")
        }
    };
    scoped_session_file(&base.join("ael/sessions"), worktree_root, session_id)
}

fn scoped_session_file(path: &Path, worktree_root: &Path, session_id: &str) -> Result<PathBuf> {
    let root = worktree_root
        .canonicalize()
        .context("resolving worktree root")?;
    let dir = resolve_state_path(path).context("resolving hook state directory")?;
    ensure!(
        !dir.starts_with(&root),
        "hook state directory is inside the worktree: {}",
        dir.display()
    );
    let workspace = blake3::hash(root.as_os_str().as_encoded_bytes());
    let session = safe_session_name(session_id);
    Ok(dir.join(format!("{workspace}-{session}.json")))
}

/// Serialize updates for this session across concurrent hook processes.
pub fn with_session_state<T>(
    path: &Path,
    update: impl FnOnce(&mut HookSessionState) -> Result<T>,
) -> Result<T> {
    update_session_file(path, update)
        .with_context(|| format!("hook session state {}", path.display()))
}

fn safe_session_name(session_id: &str) -> String {
    if !session_id.is_empty()
        && session_id.len() <= 128
        && session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        session_id.into()
    } else {
        format!("~{}", blake3::hash(session_id.as_bytes()))
    }
}

#[cfg(unix)]
fn session_file(path: &Path, lock: bool) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(lock)
        .create(lock)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

#[cfg(windows)]
use ael_engine::spec_fs::windows::open_file as session_file;

fn update_session_file<T>(
    path: &Path,
    update: impl FnOnce(&mut HookSessionState) -> Result<T>,
) -> Result<T> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .recursive(true)
        .create(path.parent().expect("session file has a parent"))?;

    // Keep the lock on a separate file so it still protects the state after rename.
    let lock = session_file(&path.with_extension("lock"), true)?;
    lock.lock()?;
    let previous: HookSessionState = match session_file(path, false) {
        Ok(file) => serde_json::from_reader(file)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => HookSessionState::default(),
        Err(error) => return Err(error.into()),
    };

    let mut state = previous.clone();
    let result = update(&mut state)?;
    if state != previous {
        save_session_file(path, &state)?;
    }
    Ok(result)
}

fn save_session_file(path: &Path, state: &HookSessionState) -> Result<()> {
    // A private (0600) temporary file in the same directory, renamed over the state.
    let mut pending =
        tempfile::NamedTempFile::new_in(path.parent().expect("session file has a parent"))?;
    serde_json::to_writer(&mut pending, state)?;
    pending.persist(path)?;
    Ok(())
}

pub fn write_output(mut writer: impl Write, response: Option<Value>) -> Result<()> {
    if let Some(response) = response {
        serde_json::to_writer(&mut writer, &response).context("writing hook response")?;
        writer
            .write_all(b"\n")
            .context("terminating hook response")?;
    }
    Ok(())
}

#[cfg(test)]
pub fn handle_session_start(map_markdown: &str) -> Value {
    Response::Context(map_markdown.to_owned()).into_claude("SessionStart")
}

/// What an agent hook tells the agent, before an agent's wire format renders it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Errors the agent must address before it goes on.
    Block(String),
    /// Information for the agent's context.
    Context(String),
    /// A message for the person, not for the agent.
    Notice(String),
}

impl Response {
    /// Render this response in Claude Code's hook JSON wire format.
    pub fn into_claude(self, event: &str) -> Value {
        match self {
            Self::Block(reason) => block(reason),
            Self::Context(context) => additional_context(event, &context),
            Self::Notice(message) => json!({"systemMessage": message}),
        }
    }

    /// The one line `ael hook pi` prints: `{"decision", "message"}`.
    pub fn into_pi(self) -> Value {
        let (decision, message) = match self {
            Self::Block(message) => ("block", message),
            Self::Context(message) => ("context", message),
            Self::Notice(message) => ("notice", message),
        };
        json!({"decision": decision, "message": message})
    }
}

pub struct HookCheck {
    delta: CheckReport,
    total_errors: usize,
}

impl HookCheck {
    /// `report` comes from an incremental check: its diagnostics are the new ones.
    pub fn new(report: CheckReport) -> Self {
        let known = report.known.unwrap_or_default();
        let total_errors = report.error_count() + known.errors;
        Self {
            delta: report,
            total_errors,
        }
    }
}

/// Seed the session's open errors from the repository baseline at session start.
pub fn seed_session_start(check: &HookCheck, state: &mut HookSessionState) -> Option<Response> {
    let report = &check.delta;
    if report.verification_blocked() {
        return Some(Response::Context(crate::render::check(report)));
    }
    let mut current = BTreeMap::new();
    for diagnostic in errors(report) {
        *current.entry(FindingId::of(diagnostic)).or_insert(0) += 1;
    }
    state.open_errors = current;
    state.last_stop_blocked = false;
    if state.open_errors.is_empty() {
        return None;
    }
    let count: usize = state.open_errors.values().sum();
    let noun = if count == 1 { "error" } else { "errors" };
    Some(Response::Context(format!(
        "AEL protects this repository ({count} pre-existing {noun}; run `ael check` to inspect). Use `ael map` or `ael contract <file>` when exploring."
    )))
}

pub fn handle_post_tool_use(check: &HookCheck, state: &mut HookSessionState) -> Option<Value> {
    post_tool_use(check, state).map(|response| response.into_claude("PostToolUse"))
}

/// Report the errors an edit added or resolved since the session's last check.
pub fn post_tool_use(check: &HookCheck, state: &mut HookSessionState) -> Option<Response> {
    let report = &check.delta;
    if report.verification_blocked() {
        // An incomplete run cannot establish that previously open errors were resolved.
        return Some(Response::Block(crate::render::check(report)));
    }
    let mut current = BTreeMap::new();
    let mut added = Vec::new();
    for diagnostic in errors(report) {
        let fingerprint = FindingId::of(diagnostic);
        let previous_count = state
            .open_errors
            .get(&fingerprint)
            .copied()
            .unwrap_or_default();
        let count = current.entry(fingerprint).or_insert(0);
        *count += 1;
        if *count > previous_count {
            added.push(diagnostic);
        }
    }
    let previous = std::mem::replace(&mut state.open_errors, current);
    let resolved = previous
        .iter()
        .filter(|(error, count)| state.open_errors.get(*error).unwrap_or(&0) < *count)
        .map(|(error, _)| error.rule.to_string())
        .collect::<BTreeSet<_>>();
    let resolved = resolved.into_iter().join(", ");

    if !added.is_empty() {
        let (count, noun, _) = error_count(added.len());
        let heading = if resolved.is_empty() {
            format!("{count} new {noun}")
        } else {
            format!("resolved {resolved}; {count} new {noun}")
        };
        return Some(Response::Block(error_reason(heading, added)));
    }

    if state.open_errors.is_empty() && !resolved.is_empty() {
        let status = if check.total_errors > 0 {
            open_error_status(check.total_errors)
        } else if report.diagnostics().is_empty() {
            "No open findings.".into()
        } else {
            "No open errors (warnings remain).".into()
        };
        return Some(Response::Context(format!(
            "ael check: resolved {resolved}. {status}"
        )));
    }

    None
}

#[cfg(test)]
pub fn handle_stop(
    input: &ClaudeHookInput,
    check: &HookCheck,
    state: &mut HookSessionState,
) -> Option<Value> {
    stop(input.stop_hook_active, check, state).map(|response| response.into_claude("Stop"))
}

/// Block a first stop while errors remain open, and only report them after a blocked stop.
pub fn stop(
    stop_hook_active: bool,
    check: &HookCheck,
    state: &mut HookSessionState,
) -> Option<Response> {
    let report = &check.delta;
    if report.verification_blocked() {
        state.last_stop_blocked = !stop_hook_active;
        let message = crate::render::check(report);
        return Some(if stop_hook_active {
            Response::Notice(message)
        } else {
            Response::Block(message)
        });
    }
    let errors: Vec<_> = errors(report).collect();
    state.last_stop_blocked = !stop_hook_active && !errors.is_empty();

    if !errors.is_empty() {
        let (count, noun, verb) = error_count(errors.len());
        return Some(if state.last_stop_blocked {
            Response::Block(error_reason(format!("{count} {noun} {verb}"), errors))
        } else {
            Response::Notice(format!(
                "AEL: {count} {noun} {verb} after a blocked stop; not blocking again. Run `ael check` to see them."
            ))
        });
    }

    None
}

fn errors(report: &CheckReport) -> impl Iterator<Item = &AgentDiagnostic> {
    report
        .diagnostics()
        .iter()
        .filter(|diag| diag.severity == Severity::Error)
}

fn error_count(count: usize) -> (usize, &'static str, &'static str) {
    if count == 1 {
        (count, "error", "remains")
    } else {
        (count, "errors", "remain")
    }
}

fn open_error_status(count: usize) -> String {
    let (count, noun, _) = error_count(count);
    let verb = if count == 1 { "blocks" } else { "block" };
    format!("{count} open {noun} still {verb} `ael check`.")
}

fn block(reason: impl AsRef<str>) -> Value {
    json!({"decision": "block", "reason": reason.as_ref()})
}

fn additional_context(event: &str, context: &str) -> Value {
    json!({"hookSpecificOutput": {"hookEventName": event, "additionalContext": context}})
}

#[cfg(test)]
mod tests {
    use ael_engine::{CheckOutcome, EvaluatedCheck};
    use ael_model::{AgentDiagnostic, Diagnostic, EntityKey, Rule, Severity, SourceLoc};
    use std::fs;
    use tempfile::TempDir;

    use super::install::*;
    use super::*;

    #[test]
    fn git_hook_plan_rejects_a_swapped_verified_directory() {
        let repo = ael_testkit::TestRepo::new();
        repo.git(&["config", "core.hooksPath", ".git/hooks"]);
        fs::create_dir_all(repo.path(".git/hooks")).unwrap();
        let verified = git_hook_path(repo.root()).unwrap().unwrap();
        let hooks = verified.parent().unwrap();
        fs::rename(hooks, hooks.with_file_name("original-hooks")).unwrap();
        let outside = TempDir::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), hooks).unwrap();
        let edit = Edit::Install {
            bin: "ael".into(),
            base: None,
        };
        assert!(plan_git(verified, &edit).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    fn input(stop_hook_active: bool) -> ClaudeHookInput {
        let input: ClaudeHookInput = serde_json::from_value(json!({
            "session_id": "session-1",
            "cwd": "/repo",
            "stop_hook_active": stop_hook_active,
            "transcript_path": "/session.jsonl"
        }))
        .unwrap();
        assert_eq!(input.cwd.as_deref(), Some("/repo"));
        input
    }

    fn evaluated(diagnostics: Vec<AgentDiagnostic>) -> HookCheck {
        HookCheck::new(evaluated_report(diagnostics))
    }

    fn evaluated_report(diagnostics: Vec<AgentDiagnostic>) -> CheckReport {
        CheckReport {
            strict: false,
            outcome: CheckOutcome::Evaluated(Box::new(EvaluatedCheck {
                phases: ael_model::CheckPhases {
                    spec_compile: ael_model::PhaseState::Ran,
                    static_graph: ael_model::PhaseState::Ran,
                    code_boundaries: ael_model::PhaseState::Ran,
                    drift_and_pins: ael_model::PhaseState::Ran,
                },
                incremental_base: None,
                entities: 1,
                active_changes: Vec::new(),
                change_report: Default::default(),
                diagnostics,
                coverage: Default::default(),
                coverage_label: String::new(),
                resolved_verifiers: 0,
                total_verifiers: 0,
            })),
            known: None,
            review: None,
        }
    }

    fn diagnostic(rule: Rule, severity: Severity, message: &str, line: u64) -> AgentDiagnostic {
        Diagnostic::with_severity(severity, rule, message)
            .with_entity("operation.write".parse::<EntityKey>().unwrap())
            .with_loc(Some(SourceLoc {
                file: "src/lib.rs".into(),
                line,
            }))
            .enrich(Vec::new())
    }

    fn error() -> AgentDiagnostic {
        let mut diag = diagnostic(
            Rule::DriftSignatureChanged,
            Severity::Error,
            "The write signature changed.",
            12,
        );
        diag.fix_in_code
            .push_str("\nprecedent: src/repo.rs:20 follows this contract.");
        diag
    }

    fn needs_pin(line: u64) -> AgentDiagnostic {
        diagnostic(
            Rule::PinNeedsUpdate,
            Severity::Warning,
            "signature of `Writer::write` on operation.write is not in `.ael/ael.pins`. Run `ael pin`.",
            line,
        )
    }

    #[test]
    fn session_start_seeds_pre_existing_errors_so_the_first_edit_does_not_blame_them() {
        let mut state = HookSessionState::default();
        let pre_existing = evaluated(vec![error()]);
        let response = seed_session_start(&pre_existing, &mut state).expect("a baseline notice");
        assert_eq!(
            response,
            Response::Context(
                "AEL protects this repository (1 pre-existing error; run `ael check` to inspect). Use `ael map` or `ael contract <file>` when exploring."
                    .into()
            )
        );
        assert_eq!(state.open_errors.len(), 1);
        assert_eq!(state.open_errors.values().sum::<usize>(), 1);
        assert_eq!(post_tool_use(&pre_existing, &mut state), None);
    }

    #[test]
    fn post_tool_use_after_seeding_blocks_only_on_new_errors() {
        let mut state = HookSessionState::default();
        let pre_existing = evaluated(vec![error()]);
        assert!(seed_session_start(&pre_existing, &mut state).is_some());
        let mut new_error = error();
        new_error.message = "A second, distinct error.".into();
        new_error.loc.as_mut().unwrap().line = 30;
        let response = post_tool_use(&evaluated(vec![error(), new_error]), &mut state)
            .expect("a new error blocks");
        match response {
            Response::Block(reason) => {
                assert!(reason.starts_with("ael check: 1 new error."), "{reason}");
                assert!(reason.contains("A second, distinct error."), "{reason}");
                assert!(!reason.contains("The write signature changed."), "{reason}");
            }
            other => panic!("expected a block, got {other:?}"),
        }
        assert_eq!(state.open_errors.len(), 2);
    }

    #[test]
    fn fixing_a_seeded_pre_existing_error_reports_it_resolved() {
        let mut state = HookSessionState::default();
        let pre_existing = evaluated(vec![error()]);
        assert!(seed_session_start(&pre_existing, &mut state).is_some());
        let response = post_tool_use(&evaluated(vec![]), &mut state).expect("resolution notice");
        assert_eq!(
            response,
            Response::Context(
                "ael check: resolved drift/signature-changed. No open findings.".into()
            )
        );
        assert!(state.open_errors.is_empty());
    }

    #[test]
    fn hook_groups_forbidden_imports_with_optional_and_distinct_precedents() {
        let dynamic = diagnostic(
            Rule::ArchForbiddenDep,
            Severity::Error,
            "Dynamic import.",
            3,
        );
        let base_fix = dynamic.fix_in_code.clone();
        let escalation = dynamic.escalate_hint.clone();
        let first = "precedent: src/repo.rs:20 follows this contract.";
        let second = "precedent: src/other.rs:30 follows this contract.";
        let mut errors = vec![dynamic];
        for (line, precedent) in [(7, first), (9, first), (11, second)] {
            let mut named = diagnostic(
                Rule::ArchForbiddenDep,
                Severity::Error,
                "Named import.",
                line,
            );
            named.fix_in_code = format!("{base_fix}\n{precedent}");
            errors.push(named);
        }

        let response =
            handle_post_tool_use(&evaluated(errors), &mut HookSessionState::default()).unwrap();
        let reason = response["reason"].as_str().unwrap();
        for line in [3, 7, 9, 11] {
            assert!(reason.contains(&format!("src/lib.rs:{line}:")), "{reason}");
        }
        for advice in [&base_fix, &escalation, first, second] {
            assert_eq!(reason.matches(advice).count(), 1, "{reason}");
        }
    }

    #[test]
    fn hook_counts_a_moved_reexport_as_the_same_error() {
        let reexport = |line| {
            let message = format!(
                "Forbidden import, re-exported at `src/index.ts:{line}` from `src/adapter.ts`."
            );
            diagnostic(Rule::ArchForbiddenDep, Severity::Error, &message, 3)
        };
        let mut state = HookSessionState::default();
        assert!(handle_post_tool_use(&evaluated(vec![reexport(4)]), &mut state).is_some());
        assert_eq!(
            handle_post_tool_use(&evaluated(vec![reexport(9)]), &mut state),
            None
        );
    }

    #[test]
    fn hook_acknowledges_resolution_and_stays_quiet_about_warnings() {
        // A resolved error replaced by a new one leads with the resolution summary.
        let mut state = HookSessionState::default();
        handle_post_tool_use(
            &evaluated(vec![diagnostic(
                Rule::ArchForbiddenDep,
                Severity::Error,
                "Forbidden import.",
                3,
            )]),
            &mut state,
        )
        .unwrap();
        let blocked = handle_post_tool_use(&evaluated(vec![error()]), &mut state).unwrap();
        assert_eq!(blocked["decision"], "block");
        assert_eq!(
            blocked["reason"].as_str().unwrap().lines().next().unwrap(),
            "ael check: resolved arch/forbidden-dep; 1 new error."
        );

        // Resolution down to warnings still acknowledges the resolved rule.
        let mut state = HookSessionState::default();
        handle_post_tool_use(&evaluated(vec![error()]), &mut state).unwrap();
        let warning = evaluated(vec![needs_pin(12)]);
        let response = handle_post_tool_use(&warning, &mut state).unwrap();
        assert_eq!(
            response["hookSpecificOutput"]["additionalContext"],
            "ael check: resolved drift/signature-changed. No open errors (warnings remain)."
        );

        // Warnings alone never block and never speak.
        let mut state = HookSessionState::default();
        assert_eq!(handle_post_tool_use(&warning, &mut state), None);
        assert_eq!(handle_stop(&input(false), &warning, &mut state), None);
    }

    #[test]
    fn hook_edit_lifecycle() {
        let start_input: ClaudeHookInput = serde_json::from_value(json!({
            "session_id": "session-1",
            "hook_event_name": "SessionStart",
            "source": "startup"
        }))
        .unwrap();
        assert!(!start_input.stop_hook_active);
        assert_eq!(
            handle_session_start("# System map: demo\nFollow the contract."),
            json!({"hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": "# System map: demo\nFollow the contract."
            }})
        );

        let input = input(false);
        let mut state = HookSessionState::default();
        let clean = evaluated(vec![]);
        assert_eq!(handle_post_tool_use(&clean, &mut state), None);

        let mut error = error();
        let response = handle_post_tool_use(&evaluated(vec![error.clone()]), &mut state).unwrap();
        assert_eq!(response["decision"], "block");
        let reason = response["reason"].as_str().unwrap();
        for detail in [
            "1 new error",
            "drift/signature-changed",
            "src/lib.rs:12",
            &error.message,
            &error.fix_in_code,
            &error.escalate_hint,
            "Explain a rule with ael doc <rule>.",
        ] {
            assert!(reason.contains(detail), "{reason}");
        }

        error.loc.as_mut().unwrap().line = 22;
        assert_eq!(
            handle_post_tool_use(&evaluated(vec![error]), &mut state),
            None
        );
        assert_eq!(
            handle_post_tool_use(&clean, &mut state),
            Some(json!({"hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": "ael check: resolved drift/signature-changed. No open findings."
            }}))
        );
        assert_eq!(handle_post_tool_use(&clean, &mut state), None);
        assert_eq!(handle_stop(&input, &clean, &mut state), None);
    }

    #[test]
    fn hook_stop_loop_guard() {
        let report = evaluated(vec![error()]);
        let mut state = HookSessionState::default();
        let block = handle_stop(&input(false), &report, &mut state).unwrap();
        assert_eq!(block["decision"], "block");
        assert!(
            block["reason"]
                .as_str()
                .unwrap()
                .starts_with("ael check: 1 error remains")
        );
        assert_eq!(
            handle_stop(&input(true), &report, &mut state),
            Some(
                json!({"systemMessage": "AEL: 1 error remains after a blocked stop; not blocking again. Run `ael check` to see them."})
            )
        );
        assert_eq!(
            handle_stop(&input(true), &evaluated(vec![]), &mut state),
            None
        );
    }

    #[test]
    fn hook_session_state_round_trips_outside_repo() {
        let dirs = TempDir::new().unwrap();
        let repo = dirs.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        let state_dir = dirs.path().join("state/ael/sessions");
        let input = input(false);
        let path = scoped_session_file(&state_dir, &repo, &input.session_id).unwrap();
        let error_report = evaluated(vec![error()]);
        let clean_report = evaluated(vec![]);
        with_session_state(&path, |state| {
            assert!(handle_post_tool_use(&error_report, state).is_some());
            assert!(handle_stop(&input, &error_report, state).is_some());
            Ok(())
        })
        .unwrap();
        let saved = fs::read(&path).unwrap();
        let saved: Value = serde_json::from_slice(&saved).unwrap();
        assert_eq!(saved["open_errors"].as_array().unwrap().len(), 1);
        assert_eq!(saved["last_stop_blocked"], true);
        assert_eq!(repo.read_dir().unwrap().count(), 0);

        with_session_state(&path, |state| {
            assert_eq!(handle_post_tool_use(&error_report, state), None);
            assert!(handle_post_tool_use(&clean_report, state).is_some());
            assert_eq!(handle_post_tool_use(&clean_report, state), None);
            Ok(())
        })
        .unwrap();
        let path = scoped_session_file(&state_dir, &repo, "../../outside").unwrap();
        with_session_state(&path, |state| {
            assert_eq!(*state, HookSessionState::default());
            assert!(handle_stop(&input, &error_report, state).is_some());
            Ok(())
        })
        .unwrap();
        assert!(!dirs.path().join("state/outside.json").exists());
    }

    #[test]
    fn hook_state_rejects_worktree_through_symlink() {
        let dirs = TempDir::new().unwrap();
        let repo = dirs.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let alias = dirs.path().join("alias");
        std::os::unix::fs::symlink(&repo, &alias).unwrap();
        assert!(scoped_session_file(&alias.join("ael/sessions"), &repo, "session-1").is_err());
        assert_eq!(repo.read_dir().unwrap().count(), 0);
    }

    #[test]
    fn hook_stdio_uses_one_compact_line_and_silences_empty_output() {
        let input =
            ClaudeHookInput::read(br#"{"session_id":"stdio","unknown":true}"#.as_slice()).unwrap();
        assert_eq!(input.session_id, "stdio");
        let mut output = Vec::new();
        write_output(&mut output, None).unwrap();
        assert!(output.is_empty());

        let response = handle_session_start("# System map: demo\nRun the contract.");
        write_output(&mut output, Some(response.clone())).unwrap();
        assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
        assert_eq!(output.last(), Some(&b'\n'));
        assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), response);
    }
}
