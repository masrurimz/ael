//! End-to-end CLI, hook, daemon parity, and schema validation tests for Workspace Context
//! (`ael.System` and `ael.Term`).

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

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

fn run_ael_with_stdin(
    root: &Path,
    args: &[&str],
    stdin_data: &str,
    envs: &[(&str, &str)],
) -> Output {
    let mut command = Command::new(ael_bin());
    command
        .current_dir(root)
        .args(args)
        .env("AEL_NO_DAEMON", "1")
        .env_remove("AEL_BASE")
        .env_remove("AEL_ALLOW_SPEC_EDIT");
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut child = command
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
            &[("AEL_HOOK_MAP", "1")],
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
        &[
            "hook",
            "pi",
            "session-start",
            "--session-id",
            "pi-ctx-1",
            "--include-map",
        ],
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

struct DaemonStopGuard {
    root: PathBuf,
}

impl Drop for DaemonStopGuard {
    fn drop(&mut self) {
        let _ = run_ael(&self.root, &["serve", "--stop"], false);
    }
}

#[cfg(unix)]
fn uds_post_json(socket_path: &str, path: &str, body: &Value) -> Value {
    let payload = serde_json::to_string(body).expect("serialize rpc body");
    let mut stream = UnixStream::connect(socket_path).expect("connect daemon UDS");
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )
    .expect("write UDS request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read UDS response");
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response over UDS: {raw}"));
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK from {path}, got:\n{raw}"
    );
    serde_json::from_str(resp_body)
        .unwrap_or_else(|err| panic!("invalid JSON from {path}: {err}\n{resp_body}"))
}

#[test]
fn doctor_accepts_greenfield_context_specs_runs_spec_changes_and_rejects_empty_spec() {
    fn check_by_id<'a>(report: &'a Value, id: &str) -> Option<&'a Value> {
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
    }

    // 1. System-only greenfield workspace: doctor passes and checks uncommitted spec changes.
    let sys_repo = TestRepo::new();
    sys_repo.with_kcl_mod("sys_doc", &[]).spec(
        "system.k",
        r#"import ael
ael.System {
    title = "Gorilla Mux"
    statement = "HTTP request router and URL matcher."
}
"#,
    );
    let sys_out = run_ael(sys_repo.root(), &["doctor", "--json"], true);
    assert_eq!(
        sys_out.status.code(),
        Some(0),
        "doctor should accept System-only spec:\n{}\n{}",
        stdout(&sys_out),
        stderr(&sys_out)
    );
    let sys_report: Value = serde_json::from_str(&stdout(&sys_out)).unwrap();
    assert_eq!(sys_report["ok"], true);
    assert_eq!(check_by_id(&sys_report, "corpus").unwrap()["status"], "ok");
    let sys_changes = check_by_id(&sys_report, "spec_changes")
        .expect("doctor must run spec_changes check when Context spec is ready");
    assert_eq!(sys_changes["status"], "warn");

    // 2. Term-only greenfield workspace: doctor passes and checks uncommitted spec changes.
    let term_repo = TestRepo::new();
    term_repo.with_kcl_mod("term_doc", &[]).spec(
        "terms.k",
        r#"import ael
ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route."
}
"#,
    );
    let term_out = run_ael(term_repo.root(), &["doctor", "--json"], true);
    assert_eq!(
        term_out.status.code(),
        Some(0),
        "doctor should accept Term-only spec:\n{}\n{}",
        stdout(&term_out),
        stderr(&term_out)
    );
    let term_report: Value = serde_json::from_str(&stdout(&term_out)).unwrap();
    assert_eq!(term_report["ok"], true);
    assert_eq!(check_by_id(&term_report, "corpus").unwrap()["status"], "ok");
    assert!(
        check_by_id(&term_report, "spec_changes").is_some(),
        "doctor must run spec_changes check on Term-only spec: {term_report}"
    );

    // 3. Genuinely empty `.ael/` file (no entities and no Context): doctor still fails corpus.
    let empty_repo = TestRepo::new();
    empty_repo
        .with_kcl_mod("empty_doc", &[])
        .spec("empty.k", "# comment only, no declarations\n");
    let empty_out = run_ael(empty_repo.root(), &["doctor", "--json"], true);
    assert_eq!(
        empty_out.status.code(),
        Some(1),
        "doctor must still fail genuinely empty spec:\n{}",
        stdout(&empty_out)
    );
    let empty_report: Value = serde_json::from_str(&stdout(&empty_out)).unwrap();
    assert_eq!(empty_report["ok"], false);
    assert_eq!(
        check_by_id(&empty_report, "corpus").unwrap()["status"],
        "fail"
    );
    assert!(
        check_by_id(&empty_report, "spec_changes").is_none(),
        "spec_changes should stay skipped when corpus failed"
    );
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
    let _guard = DaemonStopGuard {
        root: repo.root().to_path_buf(),
    };

    // 1. Warm the daemon and verify it is actually running (not silently falling back to cold).
    let daemon_map_clean = stdout(&run_ael(repo.root(), &["map", "--json"], false));
    let status_out = run_ael(repo.root(), &["serve", "--status", "--json"], false);
    assert_eq!(
        status_out.status.code(),
        Some(0),
        "daemon must be running after warming:\n{}\n{}",
        stdout(&status_out),
        stderr(&status_out)
    );
    let status: Value = serde_json::from_str(&stdout(&status_out)).unwrap();
    assert_eq!(status["running"], true, "daemon status: {status}");
    let socket_path = status["socket"]
        .as_str()
        .expect("running daemon reports UDS socket path");

    let cold_map_clean = stdout(&run_ael(repo.root(), &["map", "--json"], true));
    assert_eq!(cold_map_clean, daemon_map_clean, "clean map --json parity");
    #[cfg(unix)]
    {
        let rpc_map_clean = uds_post_json(socket_path, "/_cli/map", &json!({}));
        let cold_map_val: Value = serde_json::from_str(&cold_map_clean).unwrap();
        assert_eq!(
            rpc_map_clean, cold_map_val,
            "clean direct UDS /_cli/map parity"
        );
    }

    // 2. Introduce and commit duplicate System and Term after warming the daemon so real edit
    //    protections stay enabled end-to-end.
    repo.spec(
        "dup.k",
        r#"import ael

ael.System {
    title = "Conflicting Service"
    statement = "Duplicate system added after daemon warmed."
}

ael.Term {
    title = "checkpoint"
    statement = "Duplicate term added after daemon warmed."
}
"#,
    );
    repo.commit("commit duplicate context fixture");

    let cold_map_dup_out = run_ael(repo.root(), &["map", "--json"], true);
    let daemon_map_dup_out = run_ael(repo.root(), &["map", "--json"], false);
    assert_eq!(cold_map_dup_out.status.code(), Some(0));
    assert_eq!(daemon_map_dup_out.status.code(), Some(0));
    let cold_map_dup: Value = serde_json::from_str(&stdout(&cold_map_dup_out)).unwrap();
    let daemon_map_dup: Value = serde_json::from_str(&stdout(&daemon_map_dup_out)).unwrap();
    assert_eq!(cold_map_dup["corpus_status"], "partial");
    assert_eq!(cold_map_dup["system"], "Parity Service");
    assert_eq!(
        daemon_map_dup, cold_map_dup,
        "partial map CLI daemon parity"
    );

    let check_args = ["check", "--json"];
    let cold_check_dup = run_ael(repo.root(), &check_args, true);
    let daemon_check_dup = run_ael(repo.root(), &check_args, false);
    assert_eq!(cold_check_dup.status.code(), Some(1));
    assert_eq!(daemon_check_dup.status.code(), Some(1));
    let cold_check_val: Value = serde_json::from_str(&stdout(&cold_check_dup)).unwrap();
    let daemon_check_val: Value = serde_json::from_str(&stdout(&daemon_check_dup)).unwrap();
    assert_eq!(
        daemon_check_val["status"], cold_check_val["status"],
        "check status parity"
    );
    assert_eq!(
        daemon_check_val["diagnostics"], cold_check_val["diagnostics"],
        "duplicate diagnostics & source locations must match cold execution"
    );
    let diags = cold_check_val["diagnostics"].as_array().unwrap();
    assert!(
        diags.iter().any(|d| d["rule"] == "spec/schema"
            && d["loc"]["file"] == ".ael/dup.k"
            && d["loc"]["line"] == 3
            && d["message"]
                .as_str()
                .unwrap_or("")
                .contains("duplicate ael.System")),
        "expected duplicate System loc at .ael/dup.k:3: {cold_check_val}"
    );
    assert!(
        diags.iter().any(|d| d["rule"] == "spec/schema"
            && d["loc"]["file"] == ".ael/dup.k"
            && d["loc"]["line"] == 8
            && d["message"]
                .as_str()
                .unwrap_or("")
                .contains("duplicate ael.Term")),
        "expected duplicate Term loc at .ael/dup.k:8: {cold_check_val}"
    );

    // 3. Verify direct daemon UDS RPC matches cold execution on partial map & duplicate check.
    #[cfg(unix)]
    {
        let rpc_map_dup = uds_post_json(socket_path, "/_cli/map", &json!({}));
        assert_eq!(
            rpc_map_dup, cold_map_dup,
            "partial direct UDS /_cli/map parity"
        );

        let rpc_check_dup = uds_post_json(socket_path, "/_cli/check", &json!({ "strict": false }));
        assert_eq!(
            rpc_check_dup["status"], cold_check_val["status"],
            "direct UDS /_cli/check status parity"
        );
        assert_eq!(
            rpc_check_dup["diagnostics"], cold_check_val["diagnostics"],
            "direct UDS /_cli/check diagnostics and locations parity"
        );
    }

    // 4. Verify daemon stayed alive throughout and stops cleanly via `serve --stop`.
    let still_running: Value = serde_json::from_str(&stdout(&run_ael(
        repo.root(),
        &["serve", "--status", "--json"],
        false,
    )))
    .unwrap();
    assert_eq!(still_running["running"], true);

    let stop = run_ael(repo.root(), &["serve", "--stop"], false);
    assert_eq!(
        stop.status.code(),
        Some(0),
        "serve --stop failed: {}",
        stderr(&stop)
    );
    let stopped = run_ael(repo.root(), &["serve", "--status", "--json"], false);
    assert_eq!(stopped.status.code(), Some(1));
    let stopped_val: Value = serde_json::from_str(&stdout(&stopped)).unwrap();
    assert_eq!(stopped_val["running"], false);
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
