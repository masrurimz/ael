//! End-to-end CLI, hook, daemon parity, and schema validation tests for Workspace Context
//! (`ael.System` and `ael.Term`).

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use ael_testkit::TestRepo;
use serde_json::{Value, json};

fn ael_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ael")
}

fn run_ael(root: &Path, args: &[&str], no_daemon: bool) -> Output {
    let mut cmd = Command::new(ael_bin());
    cmd.current_dir(root)
        .args(args)
        .env_remove("AEL_BASE")
        .env_remove("AEL_ALLOW_SPEC_EDIT");
    if no_daemon {
        cmd.env("AEL_NO_DAEMON", "1");
    } else {
        cmd.env_remove("AEL_NO_DAEMON");
    }
    cmd.output().expect("spawn ael")
}

fn run_ael_with_stdin(root: &Path, args: &[&str], stdin_data: &str) -> Output {
    let mut child = Command::new(ael_bin())
        .current_dir(root)
        .args(args)
        .env("AEL_NO_DAEMON", "1")
        .env_remove("AEL_BASE")
        .env_remove("AEL_ALLOW_SPEC_EDIT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ael");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_data.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait ael")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

#[test]
fn greenfield_system_only_and_terms_only_workspaces_pass_check_map_and_vet() {
    // 1. System-only greenfield workspace (before any code or components exist).
    let sys_repo = TestRepo::new();
    sys_repo.with_kcl_mod("gorilla_mux", &[]).spec(
        "system.k",
        r#"import ael

ael.System {
    title = "Gorilla Mux"
    statement = "HTTP request router and URL matcher for Go net/http services."
    description = """
    Matches incoming requests against ordered routes using path templates,
    hosts, headers, and query predicates, and builds URLs in reverse.
    """
}
"#,
    );

    let check = run_ael(sys_repo.root(), &["check", "--strict", "--json"], true);
    assert_eq!(
        check.status.code(),
        Some(0),
        "system-only greenfield check failed:\n{}\n{}",
        stdout(&check),
        stderr(&check)
    );
    let check_json: Value = serde_json::from_str(&stdout(&check)).unwrap();
    assert_eq!(check_json["phases"]["spec_compile"], "ran");
    assert_eq!(check_json["phases"]["code_boundaries"], "inapplicable");
    assert_eq!(check_json["entities"], 0);
    assert_eq!(check_json["diagnostics"], json!([]));

    let map_md = stdout(&run_ael(sys_repo.root(), &["map"], true));
    assert!(
        map_md.starts_with("# System map: Gorilla Mux\n\n## Context\n"),
        "{map_md}"
    );
    assert!(
        map_md.contains("HTTP request router and URL matcher for Go net/http services."),
        "{map_md}"
    );
    assert!(map_md.contains("path templates"), "{map_md}");
    let ctx_pos = map_md.find("## Context").unwrap();
    let count_pos = map_md.find("0 entities").unwrap();
    assert!(
        ctx_pos < count_pos,
        "Context must appear before facet counts:\n{map_md}"
    );

    let map_json: Value =
        serde_json::from_str(&stdout(&run_ael(sys_repo.root(), &["map", "--json"], true))).unwrap();
    assert_eq!(map_json["system"], "Gorilla Mux");
    assert_eq!(map_json["context"]["system"]["title"], "Gorilla Mux");
    assert_eq!(
        map_json["context"]["system"]["loc"]["file"],
        ".ael/system.k"
    );

    let vet = run_ael(sys_repo.root(), &["vet"], true);
    assert_eq!(vet.status.code(), Some(0), "vet failed:\n{}", stderr(&vet));

    // 2. Terms-only greenfield workspace preserves legacy `Repository` system fallback.
    let terms_repo = TestRepo::new();
    terms_repo.with_kcl_mod("glossary", &[]).spec(
        "terms.k",
        r#"import ael

ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route and parameter values."
    avoid = ["URL formatting", "link generation"]
}
"#,
    );

    let terms_check = run_ael(terms_repo.root(), &["check", "--strict"], true);
    assert_eq!(
        terms_check.status.code(),
        Some(0),
        "terms-only greenfield check failed:\n{}\n{}",
        stdout(&terms_check),
        stderr(&terms_check)
    );
    let terms_map = stdout(&run_ael(terms_repo.root(), &["map"], true));
    assert!(
        terms_map.starts_with("# System map: Repository\n\n## Context\n\n### Terms\n"),
        "{terms_map}"
    );
    assert!(
        terms_map.contains(
            "- **Reverse routing**: Building a concrete URL path from a named route and parameter values. (avoid: URL formatting, link generation)"
        ),
        "{terms_map}"
    );
}

#[test]
fn mixed_workspace_replaces_root_inference_keeps_readonly_protection_and_legacy_fallback() {
    // Legacy workspace without Context omits `context` in JSON and keeps root component ID.
    let legacy = TestRepo::new();
    legacy
        .with_kcl_mod("legacy_mux", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("mux") {
    title = "Mux"
    statement = "Routes HTTP requests."
}
impl.Bind(ref.component("mux")) { code = [impl.glob("src/**")] }
"#,
        )
        .write("src/mux.ts", "export function matchRoute() {}\n");

    let legacy_map_json: Value =
        serde_json::from_str(&stdout(&run_ael(legacy.root(), &["map", "--json"], true))).unwrap();
    assert_eq!(legacy_map_json["system"], "mux");
    assert!(
        legacy_map_json.get("context").is_none(),
        "legacy map JSON must omit empty context: {legacy_map_json}"
    );
    let legacy_map_md = stdout(&run_ael(legacy.root(), &["map"], true));
    assert!(
        legacy_map_md.starts_with("# System map: mux\n\n1 entities"),
        "{legacy_map_md}"
    );
    assert!(!legacy_map_md.contains("## Context"), "{legacy_map_md}");

    // Mixed workspace: System.title replaces root inference `mux`, and committed context is protected.
    let mut mixed = TestRepo::new();
    mixed
        .with_kcl_mod("gorilla_mux", &[])
        .spec(
            "context.k",
            r#"import ael

ael.System {
    title = "Gorilla Mux"
    statement = "HTTP request router and URL matcher."
}

ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route."
    avoid = ["URL formatting"]
}
"#,
        )
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("mux") {
    title = "Mux"
    statement = "Routes HTTP requests."
}
impl.Bind(ref.component("mux")) { code = [impl.glob("src/**")] }
"#,
        )
        .write("src/mux.ts", "export function matchRoute() {}\n");
    assert_eq!(run_ael(mixed.root(), &["pin"], true).status.code(), Some(0));
    mixed.commit("commit mixed spec with context");

    let clean_check = run_ael(mixed.root(), &["check", "--strict"], true);
    assert_eq!(
        clean_check.status.code(),
        Some(0),
        "{}\n{}",
        stdout(&clean_check),
        stderr(&clean_check)
    );

    let mixed_map_md = stdout(&run_ael(mixed.root(), &["map"], true));
    assert!(
        mixed_map_md.starts_with("# System map: Gorilla Mux\n\n## Context\n"),
        "{mixed_map_md}"
    );
    assert!(
        mixed_map_md.contains("### Terms\n- **Reverse routing**"),
        "{mixed_map_md}"
    );
    assert!(mixed_map_md.contains("## Components\n"), "{mixed_map_md}");
    assert!(
        mixed_map_md.find("## Context").unwrap() < mixed_map_md.find("## Components").unwrap(),
        "{mixed_map_md}"
    );

    // Editing `.ael/context.k` without acceptance trips existing `spec/readonly` protection (exit 3).
    mixed.spec(
        "context.k",
        r#"import ael
ael.System {
    title = "Unaccepted Edit"
    statement = "Should fail spec/readonly."
}
"#,
    );
    let readonly = run_ael(mixed.root(), &["check"], true);
    assert_eq!(
        readonly.status.code(),
        Some(3),
        "editing committed context.k must exit 3 (spec/readonly):\n{}\n{}",
        stdout(&readonly),
        stderr(&readonly)
    );
}

#[test]
fn claude_and_pi_hooks_deliver_context_on_onboarding_and_compaction_including_greenfield() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("gorilla_mux", &[]).spec(
        "context.k",
        r#"import ael

ael.System {
    title = "Gorilla Mux"
    statement = "HTTP request router and URL matcher for Go net/http services."
}

ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route."
    avoid = ["URL formatting"]
}
"#,
    );
    repo.commit("commit greenfield context-only spec");

    // Claude Code SessionStart fires on both startup and compaction (`source: "compact"`).
    for source in ["startup", "compact"] {
        let payload = json!({
            "session_id": format!("sess-{source}"),
            "cwd": repo.root().to_string_lossy(),
            "source": source,
        })
        .to_string();
        let out = run_ael_with_stdin(
            repo.root(),
            &["hook", "claude-code", "session-start"],
            &payload,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "claude session-start ({source}) failed:\n{}",
            stderr(&out)
        );
        let resp: Value = serde_json::from_str(&stdout(&out)).unwrap();
        let ctx = resp["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("additionalContext string");
        assert!(
            ctx.starts_with("# System map: Gorilla Mux\n\n## Context\n"),
            "{ctx}"
        );
        assert!(ctx.contains("Reverse routing"), "{ctx}");
        assert!(ctx.contains("(avoid: URL formatting)"), "{ctx}");
    }

    // Pi session-start hook emits the same Context-leading map as a single JSON line.
    let pi_out = run_ael(
        repo.root(),
        &["hook", "pi", "session-start", "--session-id", "pi-ctx-1"],
        true,
    );
    assert_eq!(pi_out.status.code(), Some(0), "{}", stderr(&pi_out));
    let pi_json: Value = serde_json::from_str(&stdout(&pi_out)).unwrap();
    assert_eq!(pi_json["decision"], "context");
    let pi_msg = pi_json["message"].as_str().unwrap();
    assert!(
        pi_msg.starts_with("# System map: Gorilla Mux\n\n## Context\n"),
        "{pi_msg}"
    );
    assert!(pi_msg.contains("Reverse routing"), "{pi_msg}");
}

#[test]
fn cold_and_daemon_modes_produce_identical_context_map_and_duplicate_diagnostics() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("parity_ctx", &[]).spec(
        "context.k",
        r#"import ael

ael.System {
    title = "Parity Service"
    statement = "Verifies cold and daemon parity for Context."
}

ael.Term {
    title = "Checkpoint"
    statement = "Durable recovery marker persisted to storage."
    avoid = ["snapshot"]
}
"#,
    );
    repo.commit("commit context");

    let cold_map = stdout(&run_ael(repo.root(), &["map", "--json"], true));
    let cold_md = stdout(&run_ael(repo.root(), &["map"], true));
    let cold_check = run_ael(repo.root(), &["check", "--json"], true);

    let daemon_map = stdout(&run_ael(repo.root(), &["map", "--json"], false));
    let daemon_md = stdout(&run_ael(repo.root(), &["map"], false));
    let daemon_check = run_ael(repo.root(), &["check", "--json"], false);

    // Always clean up the worktree daemon before assertions can fail.
    let _ = run_ael(repo.root(), &["daemon", "stop"], false);

    assert_eq!(cold_map, daemon_map, "map --json parity");
    assert_eq!(cold_md, daemon_md, "map Markdown parity");
    assert_eq!(cold_check.status.code(), Some(0));
    assert_eq!(daemon_check.status.code(), Some(0));
    let cold_check_json: Value = serde_json::from_str(&stdout(&cold_check)).unwrap();
    let daemon_check_json: Value = serde_json::from_str(&stdout(&daemon_check)).unwrap();
    assert_eq!(
        cold_check_json["diagnostics"],
        daemon_check_json["diagnostics"]
    );
}

#[test]
fn duplicate_context_causes_partial_map_and_check_failure_and_doc_topics_resolve() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("dup_cli", &[])
        .spec(
            "a.k",
            r#"import ael
ael.System { title = "Alpha", statement = "First system." }
"#,
        )
        .spec(
            "b.k",
            r#"import ael
ael.System { title = "Beta", statement = "Duplicate system." }
"#,
        );

    let check = run_ael(repo.root(), &["check", "--json"], true);
    assert_eq!(
        check.status.code(),
        Some(1),
        "duplicate System must fail check"
    );
    let check_json: Value = serde_json::from_str(&stdout(&check)).unwrap();
    assert!(
        check_json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "spec/schema"
                && d["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("duplicate ael.System")),
        "{check_json}"
    );

    let map_json: Value =
        serde_json::from_str(&stdout(&run_ael(repo.root(), &["map", "--json"], true))).unwrap();
    assert_eq!(map_json["corpus_status"], "partial");
    assert_eq!(map_json["system"], "Alpha");

    // Verify `ael doc` discovers System, Term, and context.
    for topic in ["System", "Term", "context"] {
        let doc = run_ael(repo.root(), &["doc", topic], true);
        assert_eq!(doc.status.code(), Some(0), "ael doc {topic} failed");
        let text = stdout(&doc);
        assert!(text.contains("ael.context"), "ael doc {topic}:\n{text}");
    }

    // Verify malformed Term (rejecting description/rationale) and duplicate Term fail `ael check`.
    let bad_term = TestRepo::new();
    bad_term.with_kcl_mod("bad_term", &[]).spec(
        "model.k",
        r#"import ael
ael.Term {
    title = "Route"
    statement = "Ordered matcher chain."
    description = "Disallowed on Term."
}
"#,
    );
    let bad_check = run_ael(bad_term.root(), &["check", "--json"], true);
    assert_eq!(
        bad_check.status.code(),
        Some(1),
        "Term with description must fail check"
    );
    let bad_json: Value = serde_json::from_str(&stdout(&bad_check)).unwrap();
    assert!(
        bad_json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "spec/schema"),
        "{bad_json}"
    );

    let dup_terms = TestRepo::new();
    dup_terms.with_kcl_mod("dup_terms", &[]).spec(
        "model.k",
        r#"import ael
ael.Term {
    title = "Reverse routing"
    statement = "First definition."
    avoid = ["URL formatting"]
}
ael.Term {
    title = "reverse   routing"
    statement = "Duplicate canonical title in same file."
}
"#,
    );
    let dup_term_check = run_ael(dup_terms.root(), &["check", "--json"], true);
    assert_eq!(
        dup_term_check.status.code(),
        Some(1),
        "duplicate Term must fail check"
    );
    let dup_term_json: Value = serde_json::from_str(&stdout(&dup_term_check)).unwrap();
    assert!(
        dup_term_json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "spec/schema"
                && d["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("duplicate ael.Term")),
        "{dup_term_json}"
    );
}
