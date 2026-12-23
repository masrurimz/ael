#[path = "support/http.rs"]
mod http;
mod support;

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use ael_testkit::TestRepo;
use serde_json::{Value, json};

use http::{
    http_raw_request, http_raw_request_with_host, spawn_http_server, spawn_http_server_with,
};

const PORTABLE_SYSTEM_K: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("fixture") {
    title = "Fixture", statement = "Portable fixture."
}

ael.Operation(ref.component("fixture"), "tick") {
    title = "Fixture", statement = "Run fixture tick."
}

impl.Bind(ref.component("fixture")) {
    code = [impl.glob("src/**")]
}

impl.Bind(ref.component("fixture").operation("tick")) {
    code = [
        impl.file("src/lib.rs")
        impl.symbol("tick", file = "src/lib.rs")
    ]
}
"#;

fn ael_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ael")
}

fn alternate_ael_binary() -> (tempfile::TempDir, std::path::PathBuf) {
    let original = Path::new(ael_bin());
    let dir = tempfile::tempdir_in(original.parent().unwrap()).unwrap();
    let binary = dir.path().join("ael");
    // The daemon ID includes the executable path. A hard link avoids writable executable
    // descriptors being inherited by parallel test children between fork and exec.
    fs::hard_link(original, &binary).unwrap();
    (dir, binary)
}

/// `ael` in `root`, run in process with no inherited `AEL_BASE`.
fn ael(root: &Path) -> Command {
    let mut command = Command::new(ael_bin());
    command
        .current_dir(root)
        .env("AEL_NO_DAEMON", "1")
        .env_remove("AEL_BASE");
    command
}

/// `ael` in `root`, allowed to start or reuse the worktree daemon, with no inherited `AEL_BASE`.
fn ael_daemon(root: &Path) -> Command {
    let mut command = Command::new(ael_bin());
    command
        .current_dir(root)
        .env_remove("AEL_NO_DAEMON")
        .env_remove("AEL_BASE");
    command
}

fn run_ael(root: &Path, args: &[&str]) -> Output {
    ael(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .args(args)
        .output()
        .expect("spawn ael")
}

fn ael_stdout(root: &Path, args: &[&str]) -> String {
    success_stdout(run_ael(root, args), args)
}

/// The stdout of `ael args`, which must have succeeded.
fn success_stdout(output: Output, args: &[&str]) -> String {
    assert!(
        output.status.success(),
        "{args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8 stdout")
}

fn rust_package_repo(name: &str, edition: &str) -> TestRepo {
    let repo = TestRepo::new();
    repo.write(
        "Cargo.toml",
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n"),
    );
    repo
}

fn portable_repo() -> TestRepo {
    let mut repo = rust_package_repo("portable_fixture", "2024");
    repo.write("src/lib.rs", "pub fn tick() {}\n")
        .with_kcl_mod("portable_fixture", &[])
        .spec("system.k", PORTABLE_SYSTEM_K);
    let pinned = run_ael(repo.root(), &["pin"]);
    assert!(pinned.status.success(), "{pinned:?}");
    repo.commit("feat: portable fixture");
    repo
}

#[test]
fn version_works_outside_a_workspace() {
    let repo = TestRepo::non_git();
    assert_eq!(
        ael_stdout(repo.root(), &["--version"]),
        concat!("ael ", env!("CARGO_PKG_VERSION"), "\n")
    );
}

#[test]
fn check_sarif_preserves_the_verdict_and_reports_diagnostics() {
    let repo = portable_repo();
    let root = repo.root();
    let clean = ael_stdout(root, &["check", "--sarif"]);
    assert_eq!(clean.lines().count(), 1);
    let clean: Value = serde_json::from_str(&clean).unwrap();
    assert_eq!(clean["version"], "2.1.0");
    assert_eq!(clean["runs"][0]["tool"]["driver"]["name"], "ael");
    assert_eq!(clean["runs"][0]["results"], json!([]));

    repo.write("loose/one.rs", "pub fn one() {}\n");
    let dirty = run_ael(root, &["check", "--sarif", "--pretty"]);
    assert_eq!(dirty.status.code(), Some(1), "{dirty:?}");
    assert!(dirty.stdout.starts_with(b"{\n"));
    let dirty: Value = serde_json::from_slice(&dirty.stdout).unwrap();
    assert_eq!(dirty["version"], "2.1.0");
    let finding = &dirty["runs"][0]["results"][0];
    assert_eq!(finding["ruleId"], "bind/unbound-file");
    assert_eq!(
        finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "loose/one.rs"
    );

    repo.spec(
        "system.k",
        &PORTABLE_SYSTEM_K.replace("Portable fixture.", "Updated fixture."),
    );
    let blocked = run_ael(root, &["check", "--sarif"]);
    assert_eq!(blocked.status.code(), Some(3), "{blocked:?}");
    let blocked: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked["version"], "2.1.0");
    let mut rules: Vec<_> = blocked["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["ruleId"].as_str().unwrap())
        .collect();
    rules.sort_unstable();
    assert_eq!(rules, ["bind/unbound-file", "spec/readonly"]);

    for conflicting in ["--json", "--ndjson"] {
        let out = run_ael(root, &["check", "--sarif", conflicting]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
    let out = run_ael(root, &["check", "--pretty"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let out = run_ael(root, &["check", "--json", "--pretty"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.starts_with(b"{\n"));
}

#[test]
fn diff_base_compile_error_leaves_no_clean_artifact() {
    let mut repo = portable_repo();
    repo.spec("broken.k", "invalid = [");
    repo.commit("broken base");
    repo.remove(".ael/broken.k");
    let out = run_ael(
        repo.root(),
        &[
            "diff",
            "--base",
            "HEAD",
            "--pr-comment-out",
            "review.md",
            "--fail-on-breaking",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!out.stderr.is_empty());
    assert!(!repo.path("review.md").exists());
}

#[test]
fn diff_pr_comment_preserves_the_breaking_gate() {
    let repo = portable_repo();
    let root = repo.root();
    let marker = "<!-- ael-diff-comment -->";
    assert!(ael_stdout(root, &["diff", "--base", "HEAD", "--pr-comment"]).is_empty());
    assert!(
        ael_stdout(
            root,
            &[
                "diff",
                "--base",
                "HEAD",
                "--pr-comment",
                "--fail-on-breaking"
            ]
        )
        .is_empty()
    );

    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref
ael.Component("fixture") { title = "Fixture", statement = "Portable fixture." }
impl.Bind(ref.component("fixture")) { code = [impl.glob("src/**")] }
"#,
    );
    assert!(ael_stdout(root, &["diff", "--base", "HEAD", "--pr-comment"]).starts_with(marker));
    let out = run_ael(
        root,
        &[
            "diff",
            "--base",
            "HEAD",
            "--pr-comment",
            "--fail-on-breaking",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).starts_with(marker));
    let out = run_ael(root, &["diff", "--base", "HEAD", "--pr-comment", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn doc_check_is_an_unknown_topic() {
    let repo = TestRepo::non_git();
    let out = run_ael(repo.root(), &["doc", "check"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "error: unknown doc topic `check`; run 'ael doc' for available topics\n"
    );
}

#[test]
fn doc_commands_topic_renders_markdown_and_json() {
    let repo = TestRepo::non_git();
    let root = repo.root();

    let markdown = ael_stdout(root, &["doc", "commands"]);
    assert!(markdown.starts_with("# Commands\n"), "{markdown}");
    assert!(markdown.contains("\n## `ael check`\n"), "{markdown}");
    assert!(markdown.contains("\n## Exit codes\n"), "{markdown}");

    let json: Value =
        serde_json::from_str(&ael_stdout(root, &["doc", "commands", "--json"])).unwrap();
    assert_eq!(json["topics"], json!(["commands"]));
    assert_eq!(json["sections"][0]["topic"], "commands");
    assert_eq!(json["sections"][0]["kind"], "commands");
    assert_eq!(
        json["sections"][0]["markdown"].as_str(),
        Some(markdown.as_str())
    );
}

#[test]
fn doc_command_works_outside_git_in_markdown_and_json() {
    let repo = TestRepo::non_git();
    let root = repo.root();

    let index_md = ael_stdout(root, &["doc"]);
    assert!(!index_md.trim().is_empty());
    assert!(
        index_md.len() < 3072,
        "compact `ael doc` index should be < 3 KB, got {} bytes:\n{index_md}",
        index_md.len()
    );
    assert!(index_md.contains("authoring"), "{index_md}");
    assert!(index_md.contains("schema"), "{index_md}");
    assert!(index_md.contains("rules"), "{index_md}");

    let authoring_md = ael_stdout(root, &["doc", "authoring"]);
    assert!(!authoring_md.trim().is_empty());
    assert_ne!(index_md, authoring_md);

    let multi_md = ael_stdout(root, &["doc", "Component", "impl.Bind", "kcl.mod"]);
    assert!(multi_md.contains("Component"), "{multi_md}");
    assert!(multi_md.contains("Bind"), "{multi_md}");
    assert!(multi_md.contains("kcl.mod"), "{multi_md}");

    let rules_compact = ael_stdout(root, &["doc", "rules"]);
    assert!(rules_compact.contains("security/taint"), "{rules_compact}");
    assert!(
        rules_compact.contains("verify/rerun-required"),
        "{rules_compact}"
    );
    let rules_full = ael_stdout(root, &["doc", "rules", "--full"]);
    assert!(
        rules_full.len() > rules_compact.len(),
        "expected `--full` rules output to be longer than compact table"
    );

    let schema_compact = ael_stdout(root, &["doc", "schema"]);
    assert!(schema_compact.contains("Component"), "{schema_compact}");
    let schema_full = ael_stdout(root, &["doc", "schema", "--full"]);
    assert!(
        schema_full.len() > schema_compact.len(),
        "expected `--full` schema output to be longer than compact index"
    );

    let doc_json: Value = serde_json::from_str(&ael_stdout(root, &["doc", "--json"])).unwrap();
    assert!(
        doc_json["sections"]
            .as_array()
            .is_some_and(|s| s.len() == 1),
        "{doc_json}"
    );
    let multi_json: Value = serde_json::from_str(&ael_stdout(
        root,
        &["doc", "Component", "verify/rerun-required", "--json"],
    ))
    .unwrap();
    assert_eq!(
        multi_json["topics"],
        json!(["Component", "verify/rerun-required"])
    );
    assert_eq!(multi_json["sections"].as_array().map(Vec::len), Some(2));

    let bad_doc = run_ael(root, &["doc", "DoesNotExist"]);
    assert_eq!(
        bad_doc.status.code(),
        Some(2),
        "unknown doc topic should exit 2: {bad_doc:?}"
    );
    let bad_doc_stderr = String::from_utf8_lossy(&bad_doc.stderr);
    assert!(
        bad_doc_stderr
            .contains("unknown doc topic `DoesNotExist`; run 'ael doc' for available topics"),
        "{bad_doc_stderr}"
    );

    // Removed legacy subcommands are rejected at parse time (exit code 2).
    for removed in ["guide", "rules", "show", "context", "why"] {
        let out = run_ael(root, &[removed]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "removed subcommand `{removed}` should fail with clap exit code 2: {out:?}"
        );
    }
}

#[test]
fn schema_command_works_without_a_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let list = ael_stdout(root, &["dev", "json-schema", "--list"]);
    assert!(list.contains("EditContractBatch"), "{list}");
    let index: Value = serde_json::from_str(&ael_stdout(
        root,
        &["dev", "json-schema", "--list", "--json"],
    ))
    .unwrap();
    assert_eq!(
        index["dialect"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    let compact = ael_stdout(root, &["dev", "json-schema", "EditContractBatch"]);
    assert_eq!(compact.lines().count(), 1);
    let schema: Value = serde_json::from_str(&compact).unwrap();
    assert_eq!(schema["$schema"], index["dialect"]);
    assert_eq!(schema["additionalProperties"], false);
    assert!(schema["properties"]["items"].is_object());
    let all: Value =
        serde_json::from_str(&ael_stdout(root, &["dev", "json-schema", "--all"])).unwrap();
    assert_eq!(all["EditContractBatch"], schema);
    assert_eq!(
        all.as_object().unwrap().len(),
        index["schemas"].as_array().unwrap().len()
    );
    let pretty = ael_stdout(
        root,
        &["dev", "json-schema", "EditContractBatch", "--pretty"],
    );
    assert!(pretty.lines().count() > 1);
    assert_eq!(serde_json::from_str::<Value>(&pretty).unwrap(), schema);
    assert_eq!(
        run_ael(root, &["dev", "json-schema", "Unknown"])
            .status
            .code(),
        Some(2)
    );
}

fn boundary_repo() -> TestRepo {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[])
        .write("src/caller/index.ts", "export const caller = true;\n")
        .write("src/legacy/index.ts", "export const legacy = true;\n")
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("app") { title = "Fixture", statement = "Application." }
ael.Component("legacy") { title = "Fixture", statement = "Legacy services." }
ael.Component("caller") {
    parent = ref.component("app")
    title = "Fixture", statement = "Independent caller."
    forbids = [ael.Forbid(ref.component("legacy")) {
        per = [ref.constraint("standalone")]
        reason = "Keep the caller independent."
    }]
}
ael.Constraint("standalone") {
    category = "platform"
    title = "Fixture", statement = "Use standalone services."
    scope = [ref.component("caller")]
}
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller/**")] }
impl.Bind(ref.component("legacy")) { code = [impl.glob("src/legacy/**")] }
"#,
        );
    repo.commit("initial architecture");
    repo
}

#[test]
fn map_accepts_repeated_global_no_daemon_flag() {
    let repo = portable_repo();
    for args in [
        ["--no-daemon", "--no-daemon", "map"],
        ["--no-daemon", "map", "--no-daemon"],
    ] {
        let out = run_ael(repo.root(), &args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
    }
}

#[test]
fn inspect_mermaid_renders_full_and_focused_architecture() {
    let repo = portable_repo();
    let root = repo.root();
    repo.spec(
        "unrelated.k",
        r#"import ael
ael.Component("unrelated") { title = "Fixture", statement = "An unrelated component." }
"#,
    );
    let full = ael_stdout(root, &["inspect", "--mermaid"]);
    assert!(full.starts_with("flowchart LR\n"), "{full}");
    assert!(full.contains("cmp_fixture[\"fixture\"]"), "{full}");
    assert!(full.contains("cmp_unrelated[\"unrelated\"]"), "{full}");

    let focused = ael_stdout(
        root,
        &["inspect", "component.fixture", "--mermaid", "--with-check"],
    );
    assert!(focused.starts_with("flowchart LR\n"), "{focused}");
    assert!(focused.contains("cmp_fixture[\"fixture\"]"), "{focused}");
    assert!(!focused.contains("cmp_unrelated"), "{focused}");

    for args in [
        &["inspect", "--with-check"][..],
        &["inspect", "--mermaid", "--json"],
        &["inspect", "component.unknown", "--mermaid"],
        &["inspect", "operation.fixture::tick", "--mermaid"],
    ] {
        let out = run_ael(root, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
    }
}

#[test]
fn inspect_mermaid_with_check_highlights_forbidden_imports() {
    let mut repo = boundary_repo();
    with_forbidden_import(&mut repo);
    let diagram = ael_stdout(repo.root(), &["inspect", "component.caller", "--mermaid"]);
    assert!(
        diagram.contains("cmp_caller -. \"forbids\" .-> cmp_legacy"),
        "{diagram}"
    );
    assert!(!diagram.contains("VIOLATION"), "{diagram}");

    let diagram = ael_stdout(
        repo.root(),
        &["inspect", "component.caller", "--mermaid", "--with-check"],
    );
    assert!(
        diagram.contains("cmp_caller == \"VIOLATION\" ==> cmp_legacy"),
        "{diagram}"
    );
}

#[test]
fn map_keeps_child_forbids_and_constraints() {
    let repo = boundary_repo();
    let root = repo.root();
    let markdown = ael_stdout(root, &["map"]);
    assert!(
        markdown.contains("caller (in app) [`src/caller/**`] !legacy — Independent caller."),
        "{markdown}"
    );
    assert!(markdown.contains("Use standalone services."), "{markdown}");
    let compact = ael_stdout(root, &["map", "--json"]);
    assert_eq!(compact.lines().count(), 1);
    let map: Value = serde_json::from_str(&compact).unwrap();
    let caller = map["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["id"] == "caller")
        .unwrap();
    assert_eq!(caller["parent"], "app");
    assert_eq!(caller["forbids"][0], "legacy");
    let [standalone] = map["constraints"].as_array().unwrap().as_slice() else {
        panic!("{map}");
    };
    assert_eq!(standalone["category"], "platform");
    assert_eq!(standalone["statement"], "Use standalone services.");
}

fn with_forbidden_import(repo: &mut TestRepo) {
    repo.write(
        "src/caller/index.ts",
        "import { legacy } from '../legacy/index';\nexport const caller = legacy;\n",
    );
}

#[test]
fn check_matches_external_packages_and_rejects_internal_package_bindings() {
    let repo = boundary_repo();
    repo.spec(
        "external.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("node_fs") {
    title = "Node filesystem"
    statement = "Node's filesystem module."
    external = True
}
ael.Component("adapter") {
    title = "Adapter"
    statement = "Runs without filesystem access."
    forbids = [ref.component("node_fs")]
}
impl.Bind(ref.component("node_fs")) { code = [impl.package("node:fs"), impl.package("fs")] }
impl.Bind(ref.component("adapter")) { code = [impl.glob("src/adapter/**")] }
"#,
    )
    .write("src/adapter/index.ts", "import 'node:fs/promises';\n");
    let result = run_ael(
        repo.root(),
        &["check", "--allow-spec-edit", "--strict", "--json"],
    );
    assert_eq!(result.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let [finding] = report["diagnostics"].as_array().unwrap().as_slice() else {
        panic!("{report}");
    };
    assert_eq!(finding["rule"], "arch/forbidden-dep");
    assert!(finding["message"].as_str().unwrap().contains("node_fs"));

    repo.spec(
        "invalid.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("standalone") {
    title = "Standalone"
    statement = "Third-party service."
    external = True
}
impl.Bind(ref.component("adapter")) { code = [impl.package("node:fs")] }
impl.Bind(ref.component("standalone")) { code = [impl.glob("src/**")] }
"#,
    );
    let result = run_ael(
        repo.root(),
        &["check", "--allow-spec-edit", "--strict", "--json"],
    );
    assert_eq!(result.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let invalid_targets: Vec<_> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "spec/invalid-bind")
        .map(|finding| finding["entity"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(invalid_targets, ["adapter", "standalone"]);
}

fn ael_with_stdin(root: &Path, args: &[&str], input: &[u8], state: Option<&Path>) -> Output {
    let mut command = ael(root);
    command.args(args);
    if let Some(state) = state {
        command.env("XDG_STATE_HOME", state);
    }
    pipe_ael(&mut command, input)
}

fn pipe_ael(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn contracts_pipe_check_diagnostics_and_keep_siblings_of_errors() {
    let mut repo = boundary_repo();
    with_forbidden_import(&mut repo);
    let root = repo.root();
    let check = run_ael(root, &["check", "--ndjson"]);
    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let diagnostics = String::from_utf8(check.stdout).unwrap();
    assert!(diagnostics.contains("arch/forbidden-dep"), "{diagnostics}");

    let mut producer = ael(root)
        .args(["check", "--ndjson"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let piped = ael(root)
        .args(["contract", "-", "--json"])
        .stdin(producer.stdout.take().unwrap())
        .output()
        .unwrap();
    assert_eq!(producer.wait().unwrap().code(), Some(1));
    assert!(piped.status.success(), "{piped:?}");
    let batch: Value = serde_json::from_slice(&piped.stdout).unwrap();
    assert_eq!(batch["items"][0]["file"], "src/caller/index.ts");
    assert_eq!(batch["items"][0]["status"], "ok");

    let mixed = format!("{diagnostics}{{\"file\":\"/tmp/escape.ts\"}}\n");
    let out = ael_with_stdin(root, &["contract", "-", "--json"], mixed.as_bytes(), None);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stderr).lines().count(), 1);
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(batch["items"][0]["status"], "ok");
    assert_eq!(batch["items"][1]["error"]["code"], "outside_repo");

    let markdown = ael_with_stdin(
        root,
        &["contract", "-"],
        b"src/caller/index.ts\n/tmp/escape.ts\n",
        None,
    );
    assert_eq!(markdown.status.code(), Some(4), "{markdown:?}");
    let markdown = String::from_utf8(markdown.stdout).unwrap();
    assert!(markdown.contains("src/caller/index.ts"), "{markdown}");
    assert!(
        markdown.contains("# Edit contract: /tmp/escape.ts"),
        "{markdown}"
    );
}

#[test]
fn contracts_accept_json_path_objects_and_strings() {
    let repo = boundary_repo();
    let args = ["contract", "-", "--stdin-format", "json", "--json"];
    let out = ael_with_stdin(
        repo.root(),
        &args,
        br#"[{"file":"src/caller/index.ts"}, "src/legacy/new file.ts", {"path":"src/legacy/index.ts"}]"#,
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(batch["items"][0]["file"], "src/caller/index.ts");
    assert_eq!(batch["items"][1]["file"], "src/legacy/new file.ts");
    assert_eq!(batch["items"][1]["contract"]["exists"], false);
    assert_eq!(batch["items"][2]["file"], "src/legacy/index.ts");
}

#[test]
fn empty_contract_batch_reports_actual_corpus_status() {
    let repo = portable_repo();
    let args = ["contract", "-", "--stdin-format", "json", "--json"];
    let out = ael_with_stdin(repo.root(), &args, b"[]", None);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        out.stdout,
        b"{\"corpus_status\":\"complete\",\"items\":[]}\n"
    );

    repo.spec(
        "broken/bad.k",
        "import ael\nael.Component(\"broken\") { invalid_field = True }\n",
    );
    let out = ael_with_stdin(repo.root(), &args, b"[]", None);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        out.stdout,
        b"{\"corpus_status\":\"partial\",\"items\":[]}\n"
    );

    let missing = TestRepo::non_git();
    let out = ael_with_stdin(missing.root(), &args, b"[]", None);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(".ael/"),
        "{out:?}"
    );
}

#[test]
fn contract_lines_trim_whitespace_and_decode_quoted_paths() {
    let repo = portable_repo();
    let out = ael_with_stdin(
        repo.root(),
        &["contract", "-", "--json"],
        b" \n  src/lib.rs  \r\n \"src/new file.rs\" \n",
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(batch["items"][0]["file"], "src/lib.rs");
    assert_eq!(batch["items"][0]["contract"]["exists"], true);
    assert_eq!(batch["items"][1]["file"], "src/new file.rs");
    assert_eq!(batch["items"].as_array().unwrap().len(), 2);
}

#[test]
fn contract_batch_stderr_names_first_three_failures() {
    let repo = portable_repo();
    let out = ael_with_stdin(
        repo.root(),
        &["contract", "-", "--json"],
        b"src/lib.rs\n../bad-a.rs\n../bad-b.rs\n../bad-c.rs\n../bad-d.rs\n",
        None,
    );
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "ael contract: 4 of 5 edit contracts failed (../bad-a.rs, ../bad-b.rs, ../bad-c.rs, ...)\n"
    );
}

#[test]
fn inspect_unknown_target_suggests_symbol_and_contract_queries() {
    let repo = portable_repo();
    for args in [
        &["inspect", "component.unknown"][..],
        &["inspect", "component.unknown", "--json"][..],
    ] {
        let out = run_ael(repo.root(), args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("hint: run 'ael scan --symbols'"),
            "{stderr}"
        );
        assert!(stderr.contains("'ael contract FILE'"), "{stderr}");
    }
}

#[test]
fn inspect_unknown_symbol_keeps_stdout_empty() {
    let repo = portable_repo();
    for args in [
        &["inspect", "UnknownSymbol"][..],
        &["inspect", "UnknownSymbol", "--json"][..],
    ] {
        let out = run_ael(repo.root(), args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("hint: run 'ael scan --symbols'"));
    }
}

#[test]
fn history_batches_piped_targets() {
    let repo = portable_repo();
    let args = ["history", "-", "--json"];
    let out = ael_with_stdin(
        repo.root(),
        &args,
        b"\n{\"entity\":\"component.fixture\"}\n{\"entity\":{\"kind\":\"operation\",\"id\":\"fixture::tick\"}}\n",
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        batch["items"][0]["history"]["entity"],
        json!({"kind": "component", "id": "fixture"})
    );
    assert_eq!(
        batch["items"][1]["history"]["entity"],
        json!({"kind": "operation", "id": "fixture::tick"})
    );

    let out = ael_with_stdin(repo.root(), &args, b"\n", None);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"{\"items\":[]}\n");
}

#[test]
fn history_accepts_json_target_objects() {
    let repo = portable_repo();
    let out = ael_with_stdin(
        repo.root(),
        &["history", "-", "--stdin-format", "json", "--json"],
        br#"[{"kind":"component","id":"fixture"},{"entity":"operation.fixture::tick"}]"#,
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        batch["items"][0]["history"]["entity"],
        json!({"kind": "component", "id": "fixture"})
    );
    assert_eq!(
        batch["items"][1]["history"]["entity"],
        json!({"kind": "operation", "id": "fixture::tick"})
    );
}

#[test]
fn history_batch_reports_partial_failure() {
    let repo = portable_repo();
    let out = ael_with_stdin(
        repo.root(),
        &["history", "-", "--json"],
        b"component.fixture\ncomponent.unknown\n",
        None,
    );
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        batch["items"][0]["history"]["entity"],
        json!({"kind": "component", "id": "fixture"})
    );
    assert_eq!(batch["items"][1]["error"]["code"], "unknown_target");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "ael history: 1 of 2 history lookups failed (component.unknown)\n"
    );
}

#[test]
fn history_all_unknown_targets_exit_2_with_error_items_intact() {
    let repo = portable_repo();
    let out = run_ael(repo.root(), &["history", "component.unknown", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(batch["items"][0]["error"]["code"], "unknown_target");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "ael history: 1 of 1 history lookups failed (component.unknown)\n"
    );

    let out = run_ael(
        repo.root(),
        &[
            "history",
            "component.unknown",
            "component.missing",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let batch: Value = serde_json::from_slice(&out.stdout).unwrap();
    let items = batch["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|item| item["error"]["code"] == "unknown_target")
    );
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "ael history: 2 of 2 history lookups failed (component.unknown, component.missing)\n"
    );
}

fn claude_hook(repo: &TestRepo, state: &Path, event: &str) -> Output {
    let input = json!({"session_id": "shared-session", "cwd": repo.root()});
    let out = ael_with_stdin(
        repo.root(),
        &["hook", "claude-code", event],
        &serde_json::to_vec(&input).unwrap(),
        Some(state),
    );
    assert!(out.status.success(), "{event}: {out:?}");
    out
}

#[test]
fn claude_hook_blocks_spec_edits_against_the_base() {
    let mut repo = portable_repo();
    repo.spec(
        "system.k",
        &PORTABLE_SYSTEM_K.replace("Portable fixture.", "Updated fixture."),
    );
    let state = tempfile::tempdir().unwrap();
    let blocked = claude_hook(&repo, state.path(), "post-tool-use");
    let blocked: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked["decision"], "block", "{blocked}");
    assert!(
        blocked["reason"]
            .as_str()
            .unwrap()
            .contains("spec/readonly"),
        "{blocked}"
    );

    repo.commit("accept the spec change");
    for (session, base, blocks) in [("head", None, false), ("parent", Some("HEAD~1"), true)] {
        let input = json!({"session_id": session, "cwd": repo.root()});
        let mut command = ael(repo.root());
        command
            .env("XDG_STATE_HOME", state.path())
            .args(["hook", "claude-code", "post-tool-use"]);
        if let Some(base) = base {
            command.env("AEL_BASE", base);
        }
        let out = pipe_ael(&mut command, &serde_json::to_vec(&input).unwrap());
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            stdout.contains("spec/readonly"),
            blocks,
            "{session}: {stdout}"
        );
    }
}

struct HookDaemon {
    root: std::path::PathBuf,
    dirs: tempfile::TempDir,
}

impl HookDaemon {
    fn new(repo: &TestRepo) -> Self {
        let dirs = tempfile::tempdir().unwrap();
        fs::create_dir(dirs.path().join("runtime")).unwrap();
        fs::create_dir(dirs.path().join("state")).unwrap();
        Self {
            root: repo.root().to_path_buf(),
            dirs,
        }
    }

    fn command(&self) -> Command {
        self.command_from(Path::new(ael_bin()))
    }

    fn command_from(&self, binary: &Path) -> Command {
        let mut command = Command::new(binary);
        command
            .current_dir(&self.root)
            .env("XDG_RUNTIME_DIR", self.dirs.path().join("runtime"))
            .env("XDG_STATE_HOME", self.dirs.path().join("state"))
            .env_remove("AEL_NO_DAEMON")
            .env_remove("AEL_BASE");
        command
    }

    fn invoke(&self, command: Command, event: &str) -> Output {
        self.invoke_at(command, event, &self.root)
    }

    fn invoke_at(&self, command: Command, event: &str, cwd: &Path) -> Output {
        use tokio::io::AsyncWriteExt as _;

        let input = serde_json::to_vec(&json!({"session_id": "daemon-hook", "cwd": cwd})).unwrap();
        let mut command = tokio::process::Command::from(command);
        command
            .args(["hook", "claude-code", event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let out = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    let mut child = command.spawn()?;
                    child.stdin.take().unwrap().write_all(&input).await?;
                    child.wait_with_output().await
                })
                .await
                .unwrap_or_else(|_| panic!("{event} did not close its output within 15 seconds"))
                .unwrap()
            });
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{event}: {out:?}"
        );
        out
    }

    fn hook(&self, event: &str) -> Output {
        self.invoke(self.command(), event)
    }

    fn status(&self, running: bool) -> Value {
        let out = self
            .command()
            .args(["serve", "--status", "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(i32::from(!running)), "{out:?}");
        let status: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(status["running"], running, "{status}");
        status
    }

    fn assert_never_started(&self) {
        self.status(false);
        assert!(!self.dirs.path().join("runtime/ael").exists());
    }
}

impl Drop for HookDaemon {
    fn drop(&mut self) {
        let _ = self.command().args(["serve", "--stop"]).output();
    }
}

fn assert_boundary_hook_output(event: &str, out: &Output) {
    let response: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|error| panic!("{event}: {error}: {out:?}"));
    if event == "session-start" {
        let context = &response["hookSpecificOutput"];
        assert_eq!(context["hookEventName"], "SessionStart");
        let hint = context["additionalContext"].as_str().unwrap();
        assert!(hint.contains("AEL protects this repository"), "{hint}");
        assert!(!hint.contains("# System map: "), "{hint}");
    } else {
        assert_eq!(response["decision"], "block", "{event}: {response}");
        assert!(
            response["reason"]
                .as_str()
                .unwrap()
                .contains("arch/forbidden-dep")
        );
    }
}

#[test]
fn hook_ecosystem_install_and_uninstall_preserve_user_configuration() {
    use std::os::unix::fs::PermissionsExt as _;

    let repo = boundary_repo();
    let root = repo.root();
    let settings_path = root.join(".claude/settings.json");
    let pre_commit = root.join(".git/hooks/pre-commit");
    let settings = json!({
        "permissions": {"allow": ["Bash(make lint)"], "deny": ["Read(.env)"]},
        "custom": {"enabled": true},
        "hooks": {
            "PostToolUse": [{"matcher": "Edit|Write|MultiEdit", "hooks": [
                {"type": "command", "command": "make lint"}
            ]}],
            "PreToolUse": [{"hooks": [{"type": "command", "command": "true"}]}]
        }
    });
    let user_script = "#!/bin/sh\nprintf '%s\\n' user-check\nexit 0";
    fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    fs::write(&settings_path, settings.to_string()).unwrap();
    fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o640)).unwrap();
    fs::create_dir_all(pre_commit.parent().unwrap()).unwrap();
    fs::write(&pre_commit, user_script).unwrap();
    fs::set_permissions(&pre_commit, fs::Permissions::from_mode(0o644)).unwrap();

    let args = ["hook", "install", "claude-code", "--json"];
    ael_stdout(root, &args);
    let installed = fs::read(&settings_path).unwrap();
    ael_stdout(root, &args);
    assert_eq!(installed, fs::read(&settings_path).unwrap());
    assert_eq!(
        fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let installed_settings: Value = serde_json::from_slice(&installed).unwrap();
    assert_eq!(installed_settings["permissions"], settings["permissions"]);
    assert_eq!(installed_settings["custom"], settings["custom"]);
    assert_eq!(
        installed_settings["hooks"]["PreToolUse"],
        settings["hooks"]["PreToolUse"]
    );
    let post = installed_settings["hooks"]["PostToolUse"]
        .as_array()
        .unwrap();
    assert_eq!(post[0], settings["hooks"]["PostToolUse"][0]);
    assert_eq!(post[1]["matcher"], "Edit|Write|MultiEdit");
    for (event, groups) in [("SessionStart", 1), ("PostToolUse", 2), ("Stop", 1)] {
        let entries = installed_settings["hooks"][event].as_array().unwrap();
        assert_eq!(entries.len(), groups, "{event}: {entries:?}");
        assert_eq!(
            entries.last().unwrap()["hooks"].as_array().unwrap().len(),
            1
        );
    }

    let git_install = ["hook", "install", "git-pre-commit", "--bin", ael_bin()];
    ael_stdout(root, &git_install);
    let script = fs::read_to_string(&pre_commit).unwrap();
    ael_stdout(root, &git_install);
    assert_eq!(fs::read_to_string(&pre_commit).unwrap(), script);
    assert!(script.contains(user_script.split_once('\n').unwrap().1));
    assert_ne!(
        fs::metadata(&pre_commit).unwrap().permissions().mode() & 0o100,
        0
    );

    let status: Value =
        serde_json::from_str(&ael_stdout(root, &["hook", "status", "--json"])).unwrap();
    for target in ["claude_code", "git_pre_commit"] {
        assert_eq!(status[target]["state"], "installed", "{status}");
    }
    for event in ["SessionStart", "PostToolUse", "Stop"] {
        assert_eq!(
            status["claude_code"]["events"][event], "installed",
            "{status}"
        );
    }

    let mut repo = repo;
    with_forbidden_import(&mut repo);
    repo.git(&["add", "src/caller/index.ts"]);
    let commit = |message| {
        Command::new("git")
            .current_dir(repo.root())
            .env("AEL_NO_DAEMON", "1")
            .env_remove("AEL_BASE")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["-c", "user.name=AEL Test", "-c", "user.email=test@ael.dev"])
            .args(["commit", "-m", message])
            .output()
            .unwrap()
    };
    let bad = commit("forbidden import");
    assert!(!bad.status.success(), "{bad:?}");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("arch/forbidden-dep"),
        "{bad:?}"
    );
    repo.git(&[
        "restore",
        "--source=HEAD",
        "--staged",
        "--worktree",
        "src/caller/index.ts",
    ]);
    fs::write(
        repo.root().join("src/caller/index.ts"),
        "export const caller = false;\n",
    )
    .unwrap();
    repo.git(&["add", "src/caller/index.ts"]);
    let good = commit("clean edit");
    assert!(good.status.success(), "{good:?}");
    assert!(
        String::from_utf8_lossy(&good.stderr).contains("user-check"),
        "{good:?}"
    );

    ael_stdout(repo.root(), &["hook", "uninstall", "all"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(settings_path).unwrap()).unwrap(),
        settings
    );
    assert_eq!(fs::read_to_string(pre_commit).unwrap(), user_script);
}

#[test]
fn installed_claude_hook_commands_deliver_map_and_block_forbidden_import() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    ael_stdout(
        repo.root(),
        &[
            "hook",
            "install",
            "claude-code",
            "--bin",
            ael_bin(),
            "--base",
            "HEAD",
        ],
    );
    let settings: Value =
        serde_json::from_slice(&fs::read(repo.root().join(".claude/settings.json")).unwrap())
            .unwrap();
    let run = |repo: &TestRepo, event, details: Value| {
        let command = settings["hooks"][event][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        let mut input = json!({
            "session_id": "installed-hooks",
            "cwd": repo.root(),
            "hook_event_name": event,
            "transcript_path": state.path().join("transcript.jsonl"),
            "permission_mode": "default"
        });
        input
            .as_object_mut()
            .unwrap()
            .extend(details.as_object().unwrap().clone());
        let out = pipe_ael(
            Command::new("sh")
                .args(["-c", command])
                .current_dir(repo.root())
                .env("AEL_NO_DAEMON", "1")
                .env("XDG_STATE_HOME", state.path())
                .env_remove("AEL_BASE"),
            &serde_json::to_vec(&input).unwrap(),
        );
        assert!(out.status.success(), "{out:?}");
        out
    };
    assert_boundary_hook_output(
        "session-start",
        &run(&repo, "SessionStart", json!({"source": "startup"})),
    );
    with_forbidden_import(&mut repo);
    let out = run(
        &repo,
        "PostToolUse",
        json!({
            "tool_name": "Edit",
            "tool_input": {"file_path": repo.root().join("src/caller/index.ts")},
            "tool_response": {"success": true}
        }),
    );
    assert_boundary_hook_output("post-tool-use", &out);
}

#[test]
fn hook_dry_run_does_not_create_directories_or_modify_files() {
    let repo = boundary_repo();
    let root = repo.root();
    let files = [".claude", ".git/hooks/pre-commit"];
    for operation in ["install", "uninstall"] {
        ael_stdout(root, &["hook", operation, "all", "--dry-run", "--json"]);
        assert!(files.iter().all(|file| !root.join(file).exists()));
    }
    ael_stdout(root, &["hook", "install", "all"]);
    let files = [".claude/settings.json", ".git/hooks/pre-commit"];
    let before = files.map(|file| fs::read(root.join(file)).unwrap());
    ael_stdout(root, &["hook", "uninstall", "all", "--dry-run"]);
    assert_eq!(before, files.map(|file| fs::read(root.join(file)).unwrap()));
}

#[test]
fn hook_status_tracks_global_partial_and_stale_settings() {
    let repo = boundary_repo();
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let out = ael(repo.root())
            .env("HOME", home.path())
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        out
    };
    let status = || -> Value {
        serde_json::from_slice(&run(&["hook", "status", "--global", "--json"]).stdout).unwrap()
    };
    assert_eq!(status()["claude_code"]["state"], "missing");
    // Both spaces and apostrophes must survive the shell hop.
    let bin = home.path().join("AEL's binary");
    std::os::unix::fs::symlink(ael_bin(), &bin).unwrap();
    run(&[
        "hook",
        "install",
        "claude-code",
        "--global",
        "--bin",
        bin.to_str().unwrap(),
    ]);
    assert!(!repo.root().join(".claude").exists());
    let path = home.path().join(".claude/settings.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let command = settings["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let out = pipe_ael(
        Command::new("sh")
            .env_remove("AEL_BASE")
            .args(["-c", command])
            .current_dir(repo.root())
            .env("AEL_NO_DAEMON", "1"),
        &serde_json::to_vec(&json!({"session_id": "global", "cwd": repo.root()})).unwrap(),
    );
    assert_boundary_hook_output("session-start", &out);
    settings["hooks"].as_object_mut().unwrap().remove("Stop");
    fs::write(&path, settings.to_string()).unwrap();
    assert_eq!(status()["claude_code"]["state"], "partial");
    settings["hooks"]["PostToolUse"][0]["matcher"] = json!("Write");
    fs::write(&path, settings.to_string()).unwrap();
    let stale = status();
    assert_eq!(stale["claude_code"]["state"], "stale");
    assert_eq!(stale["claude_code"]["events"]["PostToolUse"], "stale");
    assert_eq!(stale["claude_code"]["events"]["Stop"], "missing");
    run(&["hook", "uninstall", "claude-code", "--global"]);
    assert_eq!(status()["claude_code"]["state"], "missing");
}

#[test]
fn hook_install_rejects_ambiguous_json_before_writing_other_files() {
    let repo = boundary_repo();
    let root = repo.root();
    let path = root.join(".claude/settings.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    for contents in [
        r#"{"hooks": {"Stop": [], "Stop": []}}"#,
        r#"{"hooks": {}} // invalid JSON"#,
        r#"{"hooks": []}"#,
    ] {
        fs::write(&path, contents).unwrap();
        let out = run_ael(root, &["hook", "install", "all"]);
        assert!(!out.status.success(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("settings.json"),
            "{out:?}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);
        assert!(!root.join(".git/hooks/pre-commit").exists());
    }
}

const LEGACY: &str = ".claude/skills/ael/SKILL.md";

fn managed_skill(body: &str) -> String {
    let digest = blake3::hash(format!("claude-code-skill{body}").as_bytes()).to_hex();
    format!("{body}\n<!-- ael-managed-skill: {} -->\n", &digest[..16])
}

#[test]
fn skill_reference_and_project_lifecycle() {
    let repo = TestRepo::non_git();
    let run = |args: &[&str]| ael_stdout(repo.root(), args);
    let list = run(&["skill", "list"]);
    assert_eq!(list.lines().count(), 4);
    let auto_preview = run(&["skill", "install", "--dry-run"]);
    assert!(
        auto_preview.contains("Skipped .claude/skills/") && auto_preview.contains("--all"),
        "{auto_preview}"
    );
    assert!(auto_preview.contains(".agents/skills/ael-init/SKILL.md"));
    assert!(!auto_preview.contains(".claude/skills/ael-init/SKILL.md"));
    let preview = run(&["skill", "install", "--all", "--dry-run"]);
    assert!(!preview.contains("Skipped .claude/skills/"), "{preview}");
    assert!(!repo.path(".agents").exists());
    assert!(!repo.path(".claude").exists());
    run(&["skill", "install", "--all"]);
    for kind in ["understand", "init", "edit", "code"] {
        let name = format!("ael-{kind}");
        assert!(list.contains(&name));
        let source = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../skills/{name}/SKILL.md")),
        )
        .unwrap();
        assert_eq!(run(&["skill", "show", kind]), source);
        assert!(source.starts_with(&format!("---\nname: {name}\n")));
        for base in [".agents", ".claude"] {
            let path = format!("{base}/skills/{name}/SKILL.md");
            assert!(preview.contains(&path));
            let installed = fs::read_to_string(repo.path(&path)).unwrap();
            assert_eq!(installed, managed_skill(&source));
            let command = installed
                .rsplit('`')
                .find(|span| span.starts_with("ael skill show "))
                .unwrap();
            let args = command.split_whitespace().skip(1).collect::<Vec<_>>();
            assert_eq!(run(&args), source);
        }
    }
    let refresh = run(&["skill", "install"]);
    assert!(!refresh.contains("Skipped .claude/skills/"), "{refresh}");
    assert_eq!(refresh.matches("unchanged").count(), 8);
    assert_eq!(
        run(&["skill", "uninstall", "--dry-run"])
            .matches("would remove")
            .count(),
        8
    );
    assert_eq!(run(&["skill", "uninstall"]).matches("removed").count(), 8);
    for base in [".agents", ".claude"] {
        assert!(!repo.path(&format!("{base}/skills")).exists(), "{base}");
    }
    let out = run_ael(repo.root(), &["doc", "skill"]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("ael skill list")
            && err.contains("ael skill show <ael-understand|ael-init|ael-edit|ael-code>"),
        "{err}"
    );
}

#[test]
fn skill_migration_requires_all_safe_replacements() {
    let old = managed_skill("---\nname: ael\n---\nOriginal\n");
    let edited = format!("{old}my edits");
    for conflict in [
        None,
        Some(edited.as_bytes()),
        Some(b"external"),
        Some(&[0xff]),
    ] {
        let repo = TestRepo::non_git();
        repo.write(LEGACY, &old);
        let path = repo.path(".claude/skills/ael-edit/SKILL.md");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, conflict.unwrap_or(old.as_bytes())).unwrap();
        let preview = ael_stdout(repo.root(), &["skill", "install", "--dry-run"]);
        assert_eq!(fs::read_to_string(repo.path(LEGACY)).unwrap(), old);
        let result = ael_stdout(repo.root(), &["skill", "install"]);
        assert!(repo.path(".claude/skills/ael-code/SKILL.md").exists());
        if let Some(bytes) = conflict {
            assert!(result.contains("retained") && preview.contains("retained"));
            assert_eq!(fs::read_to_string(repo.path(LEGACY)).unwrap(), old);
            ael_stdout(repo.root(), &["skill", "uninstall"]);
            assert_eq!(fs::read(path).unwrap(), bytes);
        } else {
            assert!(result.lines().last().unwrap().ends_with(LEGACY));
            assert!(!repo.path(LEGACY).exists());
            assert!(fs::read_to_string(path).unwrap().contains("name: ael-edit"));
        }
    }
}

#[test]
fn skill_commands_preserve_global_legacy_when_home_is_the_project() {
    let repo = TestRepo::non_git();
    let old = managed_skill("legacy");
    repo.write(LEGACY, &old);
    for action in ["install", "uninstall"] {
        let args = ["skill", action];
        success_stdout(
            ael(repo.root())
                .env("HOME", repo.root())
                .args(args)
                .output()
                .unwrap(),
            &args,
        );
        assert_eq!(fs::read_to_string(repo.path(LEGACY)).unwrap(), old);
    }
}

#[test]
fn hooks_ignore_project_and_global_skills() {
    let repo = initialized_doctor_repo();
    let home = TestRepo::non_git();
    let old = managed_skill("legacy");
    home.write(LEGACY, &old);
    let run = |args: &[&str]| {
        success_stdout(
            ael(repo.root())
                .env("HOME", home.root())
                .args(args)
                .output()
                .unwrap(),
            args,
        )
    };
    for action in ["install", "uninstall"] {
        run(&["hook", action, "claude-code", "--global"]);
        run(&["hook", action, "claude-code"]);
        assert!(!repo.path(".claude/skills").exists());
        assert_eq!(fs::read_to_string(home.path(LEGACY)).unwrap(), old);
        let status: Value = serde_json::from_str(&run(&["hook", "status", "--json"])).unwrap();
        assert!(status.get("skill").is_none());
    }
    let report: Value = serde_json::from_str(&run(&["doctor", "--json"])).unwrap();
    let detail = doctor_check(&report, "skill")["detail"].as_str().unwrap();
    assert!(
        detail.contains("global") && detail.contains(LEGACY),
        "{detail}"
    );
    assert_eq!(fs::read_to_string(home.path(LEGACY)).unwrap(), old);
}

#[test]
fn claude_hook_from_second_binary_preserves_foreground_workbench() {
    let mut repo = boundary_repo();
    let daemon = HookDaemon::new(&repo);
    let (mut workbench, addr) =
        spawn_http_server_with(|| daemon.command(), &[std::ffi::OsStr::new("--api-only")]);
    let original = daemon.status(true);
    assert_eq!(original["pid"], workbench.child.id());
    assert_eq!(http_request(&addr, "GET", "/api/workspaces").0, 200);

    let (_binary_dir, binary) = alternate_ael_binary();
    for event in ["session-start", "post-tool-use", "stop"] {
        if event == "post-tool-use" {
            with_forbidden_import(&mut repo);
        }
        let out = daemon.invoke(daemon.command_from(&binary), event);
        assert_boundary_hook_output(event, &out);
        assert_eq!(workbench.child.try_wait().unwrap(), None, "{event}");
        let current = daemon.status(true);
        assert_eq!(current["pid"], original["pid"], "{event}");
        assert_eq!(current["http_url"], original["http_url"], "{event}");
        assert_eq!(http_request(&addr, "GET", "/api/workspaces").0, 200);
    }
}

struct PausedHookDaemon<'a> {
    daemon: &'a HookDaemon,
    pid: rustix::process::Pid,
}

impl Drop for PausedHookDaemon<'_> {
    fn drop(&mut self) {
        use rustix::process::{Signal, kill_process};

        let _ = kill_process(self.pid, Signal::CONT);
        let _ = self.daemon.command().args(["serve", "--stop"]).output();
    }
}

#[test]
fn claude_hook_falls_back_promptly_on_held_startup_lock_and_paused_daemon() {
    use std::os::unix::fs::MetadataExt as _;
    use std::time::{Duration, Instant};

    use rustix::fs::{FlockOperation, flock};
    use rustix::process::{Pid, Signal, kill_process};

    let repo = boundary_repo();
    let assert_prompt_hooks = |daemon: &HookDaemon, scenario| {
        for event in ["session-start", "post-tool-use"] {
            if event == "session-start" {
                repo.write("src/caller/index.ts", "export const caller = true;\n");
            } else {
                repo.write(
                    "src/caller/index.ts",
                    "import { legacy } from '../legacy/index';\nexport const caller = legacy;\n",
                );
            }
            let start = Instant::now();
            let out = daemon.hook(event);
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_secs(4),
                "{scenario}: {event} took {elapsed:?}"
            );
            assert_boundary_hook_output(event, &out);
        }
    };

    let held = HookDaemon::new(&repo);
    let canonical_root = repo.root().canonicalize().unwrap();
    let hash = blake3::hash(canonical_root.as_os_str().as_encoded_bytes());
    let run_dir = held
        .dirs
        .path()
        .join("runtime/ael")
        .join(&hash.to_hex()[..16]);
    fs::create_dir_all(&run_dir).unwrap();
    let lock = fs::File::create(run_dir.join("daemon.lock")).unwrap();
    flock(&lock, FlockOperation::LockExclusive).unwrap();
    assert_prompt_hooks(&held, "held startup lock");
    held.status(false);
    assert!(!run_dir.join("daemon.json").exists());
    drop(lock);

    let daemon = HookDaemon::new(&repo);
    assert_boundary_hook_output("session-start", &daemon.hook("session-start"));
    let info = daemon.status(true);
    let pid = Pid::from_raw(i32::try_from(info["pid"].as_u64().unwrap()).unwrap()).unwrap();
    let lock_path = Path::new(info["socket"].as_str().unwrap()).with_file_name("daemon.lock");
    let lock = fs::File::open(&lock_path).unwrap();
    let paused = PausedHookDaemon {
        daemon: &daemon,
        pid,
    };
    kill_process(pid, Signal::STOP).unwrap();
    assert_prompt_hooks(&daemon, "paused daemon");
    kill_process(pid, Signal::CONT).unwrap();
    assert_eq!(daemon.status(true)["pid"], info["pid"]);
    drop(paused);
    daemon.status(false);
    assert_eq!(
        lock.metadata().unwrap().ino(),
        fs::metadata(lock_path).unwrap().ino()
    );
}

#[test]
fn claude_hook_explicit_non_ael_cwd_does_not_fall_back_to_parent_repo() {
    let repo = boundary_repo();
    let daemon = HookDaemon::new(&repo);
    let outside = tempfile::tempdir().unwrap();
    for event in ["session-start", "post-tool-use", "stop"] {
        let out = daemon.invoke_at(daemon.command(), event, outside.path());
        assert!(out.stdout.is_empty(), "{event}: {out:?}");
        daemon.assert_never_started();
    }
}

#[test]
fn claude_hook_session_start_autostarts_idle_daemon_and_reuses_it() {
    let mut repo = boundary_repo();
    let daemon = HookDaemon::new(&repo);

    let start: Value = serde_json::from_slice(&daemon.hook("session-start").stdout).unwrap();
    let context = &start["hookSpecificOutput"];
    assert_eq!(context["hookEventName"], "SessionStart");
    let hint = context["additionalContext"].as_str().unwrap();
    assert!(
        hint.contains("AEL protects this repository") && !hint.contains("# System map: "),
        "{hint}"
    );
    let status = daemon.status(true);
    let pid = status["pid"].as_u64().unwrap();
    // The auto-started UDS-only server uses the default idle timeout.
    assert!(status["http_url"].is_null(), "{status}");
    let socket = Path::new(status["socket"].as_str().unwrap());
    assert!(
        socket.starts_with(daemon.dirs.path()) && socket.exists(),
        "{status}"
    );

    with_forbidden_import(&mut repo);
    for event in ["post-tool-use", "stop"] {
        let blocked: Value = serde_json::from_slice(&daemon.hook(event).stdout).unwrap();
        assert_eq!(blocked["decision"], "block", "{event}: {blocked}");
        assert!(
            blocked["reason"]
                .as_str()
                .unwrap()
                .contains("arch/forbidden-dep")
        );
        assert_eq!(daemon.status(true)["pid"], pid);
    }

    repo.write("src/caller/index.ts", "export const caller = true;\n");
    let resolved: Value = serde_json::from_slice(&daemon.hook("post-tool-use").stdout).unwrap();
    assert_eq!(
        resolved["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    assert!(
        resolved["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("resolved arch/forbidden-dep")
    );
    assert_eq!(daemon.status(true)["pid"], pid);
    assert!(daemon.hook("stop").stdout.is_empty());
    assert_eq!(daemon.status(true)["pid"], pid);
}

#[test]
fn claude_hook_post_tool_use_autostarts_daemon_when_cold() {
    let mut repo = boundary_repo();
    with_forbidden_import(&mut repo);
    let daemon = HookDaemon::new(&repo);

    let blocked: Value = serde_json::from_slice(&daemon.hook("post-tool-use").stdout).unwrap();
    assert_eq!(blocked["decision"], "block");
    let pid = daemon.status(true)["pid"].as_u64().unwrap();
    let blocked: Value = serde_json::from_slice(&daemon.hook("stop").stdout).unwrap();
    assert_eq!(blocked["decision"], "block");
    assert_eq!(daemon.status(true)["pid"], pid);
}

#[test]
fn claude_hook_no_daemon_and_missing_spec_never_spawn_daemon() {
    let repo = boundary_repo();
    let daemon = HookDaemon::new(&repo);
    let mut empty = TestRepo::new();
    empty.write("README.md", "No AEL here.\n");
    empty.commit("initial commit");
    let missing = HookDaemon::new(&empty);

    for event in ["session-start", "post-tool-use", "stop"] {
        let mut flag = daemon.command();
        flag.arg("--no-daemon");
        daemon.invoke(flag, event);
        daemon.assert_never_started();

        let mut env = daemon.command();
        env.env("AEL_NO_DAEMON", "1");
        daemon.invoke(env, event);
        daemon.assert_never_started();

        let out = missing.hook(event);
        assert!(out.stdout.is_empty(), "{event}: {out:?}");
        missing.assert_never_started();
    }
}

#[rstest::rstest]
#[case::no_corpus("no_corpus", &["session-start"])]
#[case::unborn_head("unborn_head", &["post-tool-use", "stop"])]
#[case::no_base_spec("no_base_spec", &["session-start", "post-tool-use", "stop"])]
fn claude_hook_is_silent_without_committed_spec(#[case] mode: &str, #[case] events: &[&str]) {
    let mut repo = TestRepo::new();
    match mode {
        "no_corpus" => {
            repo.write("README.md", "No AEL here.\n");
            repo.commit("initial commit");
        }
        "unborn_head" => {}
        "no_base_spec" => {
            repo.write("src/lib.rs", "pub fn tick() {}\n")
                .with_kcl_mod("fixture", &[])
                .spec("system.k", PORTABLE_SYSTEM_K);
        }
        _ => unreachable!(),
    }
    let state = tempfile::tempdir().unwrap();
    for event in events {
        let out = claude_hook(&repo, state.path(), event);
        assert!(out.status.success(), "{mode}/{event}: {out:?}");
        assert!(
            out.stdout.is_empty() && out.stderr.is_empty(),
            "{mode}/{event}: {out:?}"
        );
    }
    if mode == "no_base_spec" {
        // Even with an unowned file added, hooks stay silent until `.ael/**/*.k` is committed to base.
        repo.write("loose/new.rs", "pub fn new() {}\n");
        let out = claude_hook(&repo, state.path(), "post-tool-use");
        assert!(out.status.success(), "{out:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    }
}

#[test]
fn claude_hook_enforces_readonly_spec_on_deleted_pin_deleted_k_and_supports_spec_edit_env() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    // Create and commit a pinfile too.
    ael_stdout(repo.root(), &["pin"]);
    repo.commit("commit pin");

    // 1. Deleting `.ael/ael.pins` must report `spec/readonly`.
    fs::remove_file(repo.root().join(".ael/ael.pins")).unwrap();
    let out = claude_hook(&repo, state.path(), "post-tool-use");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("spec/readonly"), "{stdout}");

    // 2. Deleting all `.k` files must still report `spec/readonly` (never "no `.k` files").
    fs::remove_file(repo.root().join(".ael/system.k")).unwrap();
    let out = claude_hook(&repo, state.path(), "post-tool-use");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("spec/readonly"), "{stdout}");
    assert!(!stdout.contains("no `.k` files"), "{stdout}");

    // SessionStart with deleted `.k` files also reports `spec/readonly`.
    let start_out = claude_hook(&repo, state.path(), "session-start");
    assert!(start_out.status.success(), "{start_out:?}");
    let start_stdout = String::from_utf8(start_out.stdout).unwrap();
    support::assert_human_review(&start_stdout);

    // 3. Restoring `.ael/system.k`, editing it, and running with `AEL_ALLOW_SPEC_EDIT=1` accepts the change.
    repo.git(&["checkout", "HEAD", "--", ".ael"]);
    let edited = fs::read_to_string(repo.root().join(".ael/system.k"))
        .unwrap()
        .replace("Independent caller.", "Updated caller description.");
    fs::write(repo.root().join(".ael/system.k"), edited).unwrap();
    let allowed_out = pipe_ael(
        ael(repo.root())
            .env("XDG_STATE_HOME", state.path())
            .env("AEL_ALLOW_SPEC_EDIT", "1")
            .args(["hook", "claude-code", "post-tool-use"]),
        &serde_json::to_vec(&json!({"session_id": "arch-session", "cwd": repo.root()})).unwrap(),
    );
    assert!(allowed_out.status.success(), "{allowed_out:?}");
    let allowed_stdout = String::from_utf8(allowed_out.stdout).unwrap();
    assert!(
        !allowed_stdout.contains("spec/readonly"),
        "AEL_ALLOW_SPEC_EDIT=1 must accept `.ael/` edits: {allowed_stdout}"
    );

    // 4. H1 regression: creating an empty nested `src/b/.ael/` and invoking the hook with
    //    `cwd = src/b` must NOT redirect or silence the root repository's hook!
    fs::create_dir_all(repo.root().join("src/b/.ael")).unwrap();
    let nested_out = pipe_ael(
        ael(repo.root())
            .env("XDG_STATE_HOME", state.path())
            .env_remove("AEL_ALLOW_SPEC_EDIT")
            .args(["hook", "claude-code", "post-tool-use"]),
        &serde_json::to_vec(&json!({
            "session_id": "nested-bypass-test",
            "cwd": repo.root().join("src/b")
        }))
        .unwrap(),
    );
    assert!(nested_out.status.success(), "{nested_out:?}");
    let nested_stdout = String::from_utf8(nested_out.stdout).unwrap();
    assert!(
        nested_stdout.contains("spec/readonly"),
        "empty nested src/b/.ael/ must not silence root hook: {nested_stdout}"
    );

    // 5. Blocker 1 regression: `CLAUDE_PROJECT_DIR` anchors the hook even if `cwd` moves into a
    //    nested `git init` directory inside the worktree.
    let init_status = Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo.root().join("src/b"))
        .status()
        .unwrap();
    assert!(init_status.success());
    let anchored_out = pipe_ael(
        ael(repo.root())
            .env("XDG_STATE_HOME", state.path())
            .env("CLAUDE_PROJECT_DIR", repo.root())
            .env_remove("AEL_ALLOW_SPEC_EDIT")
            .args(["hook", "claude-code", "post-tool-use"]),
        &serde_json::to_vec(&json!({
            "session_id": "nested-git-init-test",
            "cwd": repo.root().join("src/b")
        }))
        .unwrap(),
    );
    assert!(anchored_out.status.success(), "{anchored_out:?}");
    let anchored_stdout = String::from_utf8(anchored_out.stdout).unwrap();
    assert!(
        anchored_stdout.contains("spec/readonly"),
        "CLAUDE_PROJECT_DIR must anchor hook even when cwd enters a nested git init dir: {anchored_stdout}"
    );
}

#[test]
fn claude_hook_enforces_committed_nested_workspace_spec() {
    let mut repo = TestRepo::new();
    let state = tempfile::tempdir().unwrap();
    let sub = repo.root().join("sub");
    fs::create_dir_all(sub.join("src")).unwrap();
    let init = run_ael(&sub, &["init"]);
    assert!(init.status.success(), "{init:?}");
    fs::write(
        sub.join(".ael/system.k"),
        "import ael\nimport ael.impl\nimport ael.ref\nael.Component(\"core\") { title = \"Core\", statement = \"Core.\" }\nimpl.Bind(ref.component(\"core\")) { code = [impl.glob(\"src/**\")] }\n",
    )
    .unwrap();
    fs::write(sub.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    repo.commit("commit nested sub/.ael workspace");

    // Mutate nested sub/.ael/system.k; hook invoked with cwd=sub must block via spec/readonly.
    fs::write(
        sub.join(".ael/system.k"),
        "import ael\nimport ael.impl\nimport ael.ref\nael.Component(\"core\") { title = \"Mutated\", statement = \"Core.\" }\nimpl.Bind(ref.component(\"core\")) { code = [impl.glob(\"src/**\")] }\n",
    )
    .unwrap();
    let out = pipe_ael(
        ael(&sub)
            .env("XDG_STATE_HOME", state.path())
            .env_remove("AEL_ALLOW_SPEC_EDIT")
            .env_remove("CLAUDE_PROJECT_DIR")
            .args(["hook", "claude-code", "post-tool-use"]),
        &serde_json::to_vec(&json!({
            "session_id": "nested-committed-workspace",
            "cwd": &sub
        }))
        .unwrap(),
    );
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("spec/readonly"),
        "committed nested sub/.ael/ must be enforced from sub: {stdout}"
    );
}

#[test]
fn claude_hook_reports_preexisting_spec_errors_that_skip_code_checks() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    repo.spec("broken.k", "broken = (\n");
    repo.commit("pre-existing KCL syntax error");
    with_forbidden_import(&mut repo);

    let out = run_ael(repo.root(), &["check", "--ndjson"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let diagnostics = String::from_utf8(out.stdout).unwrap();
    assert!(diagnostics.contains("spec/schema"), "{diagnostics}");
    assert!(!diagnostics.contains("arch/forbidden-dep"), "{diagnostics}");

    let out = run_ael(repo.root(), &["check", "--incremental", "--json"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["phases"]["code_boundaries"], "blocked");
    assert_eq!(report["diagnostics"], json!([]));
    assert!(report["known"]["errors"].as_u64().unwrap() > 0);
    for event in ["post-tool-use", "post-tool-use", "stop"] {
        let out = ael_with_stdin(
            repo.root(),
            &["hook", "claude-code", event],
            &serde_json::to_vec(&json!({"session_id":"shared-session","cwd":repo.root()})).unwrap(),
            Some(state.path()),
        );
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let response: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(response["decision"], "block");
        assert!(
            response["reason"].as_str().unwrap().contains("blocked"),
            "{response}"
        );
    }
}

#[test]
fn claude_hook_groups_named_and_dynamic_import_repairs() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    repo.spec(
        "allowed.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("allowed") { title = "Fixture", statement = "Permitted services." }
impl.Bind(ref.component("allowed")) { code = [impl.glob("src/allowed/**")] }
"#,
    )
    .write("src/allowed/index.ts", "export const legacy = false;\n")
    .write(
        "src/caller/allowed.ts",
        "import { legacy } from '../allowed/index';\nexport const allowed = legacy;\n",
    );
    repo.commit("add permitted import precedent");
    repo.write(
        "src/caller/index.ts",
        "import { legacy } from '../legacy/index';\nexport const caller = import('../legacy/index');\n",
    );

    let out = claude_hook(&repo, state.path(), "post-tool-use");
    let response: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    assert_eq!(response["decision"], "block");
    let reason = response["reason"].as_str().unwrap();
    assert!(reason.contains("src/caller/index.ts:1:"), "{reason}");
    assert!(reason.contains("src/caller/index.ts:2:"), "{reason}");
    let (fix, escalation) = ael_model::Rule::ArchForbiddenDep.guidance();
    for advice in [fix, escalation, "precedent: src/caller/allowed.ts:1"] {
        assert_eq!(reason.matches(advice).count(), 1, "{reason}");
    }
}

#[test]
fn claude_hook_blocks_added_identical_forbidden_import() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    with_forbidden_import(&mut repo);
    let out = claude_hook(&repo, state.path(), "post-tool-use");
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(response["decision"], "block");

    let source = fs::read_to_string(repo.root().join("src/caller/index.ts")).unwrap();
    let import = source.lines().next().unwrap();
    repo.write("src/caller/index.ts", &format!("\n{source}"));
    let out = claude_hook(&repo, state.path(), "post-tool-use");
    assert!(out.stdout.is_empty(), "{out:?}");

    repo.write("src/caller/index.ts", &format!("{import}\n{source}"));
    let out = claude_hook(&repo, state.path(), "post-tool-use");
    let response: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    assert_eq!(response["decision"], "block");
    assert!(response["reason"].as_str().unwrap().contains("1 new error"));
}

#[test]
fn claude_hook_keeps_shared_session_id_independent_per_worktree() {
    let state = tempfile::tempdir().unwrap();
    let mut first = boundary_repo();
    let mut second = boundary_repo();
    for repo in [&mut first, &mut second] {
        with_forbidden_import(repo);
        let out = claude_hook(repo, state.path(), "post-tool-use");
        let response: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
        assert_eq!(response["decision"], "block");
    }
    let files = fs::read_dir(state.path().join("ael/sessions"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .count();
    assert_eq!(files, 2);
}

#[test]
fn claude_hook_ignores_preexisting_head_errors_on_unrelated_edit() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    with_forbidden_import(&mut repo);
    repo.commit("pre-existing forbidden import");
    repo.write("README.md", "# Unrelated edit\n");

    for event in ["post-tool-use", "stop"] {
        let out = claude_hook(&repo, state.path(), event);
        assert!(out.stdout.is_empty(), "{event}: {out:?}");
    }
}

#[test]
fn claude_code_hook_reports_blocks_resolution_and_stop_loop_guard() {
    let mut repo = boundary_repo();
    let state = tempfile::tempdir().unwrap();
    let invoke = |repo: &TestRepo, event, active| {
        let input = json!({
            "session_id": "cli-hook-test",
            "cwd": repo.root().join("src/caller"),
            "stop_hook_active": active,
        });
        let out = ael_with_stdin(
            state.path(),
            &["hook", "claude-code", event],
            &serde_json::to_vec(&input).unwrap(),
            Some(state.path()),
        );
        assert!(out.status.success(), "{event}: {out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let start = invoke(&repo, "session-start", false);
    assert_eq!(start["hookSpecificOutput"]["hookEventName"], "SessionStart");
    let hint = start["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(
        hint.contains("AEL protects this repository") && !hint.contains("# System map: "),
        "{hint}"
    );

    with_forbidden_import(&mut repo);
    let blocked = invoke(&repo, "post-tool-use", false);
    assert_eq!(blocked["decision"], "block");
    assert!(
        blocked["reason"]
            .as_str()
            .unwrap()
            .contains("arch/forbidden-dep")
    );
    assert_eq!(invoke(&repo, "stop", false)["decision"], "block");
    let guarded = invoke(&repo, "stop", true);
    assert!(guarded["decision"].is_null());
    assert!(
        guarded["systemMessage"]
            .as_str()
            .unwrap()
            .contains("not blocking again")
    );

    repo.write("src/caller/index.ts", "export const caller = true;\n");
    let resolved = invoke(&repo, "post-tool-use", false);
    assert!(
        resolved["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("resolved arch/forbidden-dep")
    );
}

#[test]
fn missing_ael_dir_hint_help_surface_and_quiet_broken_pipe_handling() {
    let empty = TestRepo::new();
    for (args, expected_code) in [
        (&["check"][..], 1),
        (&["map"][..], 2),
        (&["contract", "src/lib.rs"][..], 2),
        (&["inspect", "component.fixture"][..], 2),
        (&["history", "component.fixture"][..], 2),
        (&["diff"][..], 1),
    ] {
        let output = run_ael(empty.root(), args);
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{args:?} should exit {expected_code} without .ael"
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("no `.ael/` here yet"), "{args:?}: {stderr}");
    }

    // Top-level `--help` lists the verbs in order of use, then exit codes and global options.
    let root_help = ael_stdout(empty.root(), &["--help"]);
    let listed: Vec<&str> = root_help
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(
        listed,
        [
            "setup", "skill", "map", "contract", "inspect", "history", "check", "diff", "watch",
            "pin", "scan", "vet", "init", "doc", "dev", "hook", "serve", "features", "doctor",
            "help",
        ],
        "{root_help}"
    );
    assert!(
        root_help.contains("Exit codes:"),
        "missing exit code legend in --help:\n{root_help}"
    );
    let serve_help = ael_stdout(empty.root(), &["serve", "--help"]);
    assert!(
        serve_help.contains("--no-daemon"),
        "`ael serve --help` should show the global `--no-daemon` option:\n{serve_help}"
    );

    let live = portable_repo();
    for args in [
        &["map"][..],
        &["contract", "src/lib.rs"],
        &["inspect", "component.fixture"],
        &["history", "component.fixture"],
        &["check", "--json"],
        &["diff", "--base", "HEAD"],
        &["doc", "authoring"],
        &["skill", "show", "code"],
        &["scan", "--json"],
        &["--help"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = ael(live.root()).args(args).stdout(writer).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    }

    // BrokenPipe must preserve non-zero exit status when `ael check` fails.
    live.write("src/lib.rs", "pub fn broken_rename() {}\n");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let broken_fail = ael(live.root())
        .args(["check", "--json"])
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(
        broken_fail.status.code(),
        Some(1),
        "failing check piped to closed stdout must preserve exit code 1: {broken_fail:?}"
    );
    assert!(broken_fail.stderr.is_empty());

    // Removed/conflicting CLI flags are rejected at parse time (exit code 2).
    for invalid in [
        &["check", "--format", "json"][..],
        &["inspect"],
        &["inspect", "component.fixture", "--kind", "component"],
        &["inspect", "--all", "--kind", "component"],
        &["inspect", "component.fixture", "--commits", "5"],
        &["contract"],
        &["history"],
        &["map", "--unknown-flag"],
    ] {
        let out = run_ael(live.root(), invalid);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{invalid:?} should fail with exit code 2: {out:?}"
        );
    }

    let filtered_map = ael_stdout(live.root(), &["map", "tick"]);
    assert!(
        filtered_map.contains("(filter: tick)") && filtered_map.contains("operation.fixture::tick"),
        "expected filtered map to surface matching operation: {filtered_map}"
    );
}

#[test]
fn inspect_takes_several_ids() {
    let repo = portable_repo();
    let markdown = ael_stdout(
        repo.root(),
        &["inspect", "component.fixture", "operation.fixture::tick"],
    );
    assert!(
        markdown.starts_with("# Context: component.fixture, operation.fixture::tick\n"),
        "{markdown}"
    );
}

#[test]
fn history_renders_each_id_with_one_template() {
    let repo = portable_repo();
    let markdown = ael_stdout(
        repo.root(),
        &["history", "component.fixture", "operation.fixture::tick"],
    );
    assert!(
        markdown.starts_with("# History: `component.fixture`"),
        "{markdown}"
    );
    assert!(
        markdown.contains("\n\n---\n\n# History: `operation.fixture::tick`"),
        "{markdown}"
    );
}

#[test]
fn map_query_filters_entities_and_context_and_preserves_unfiltered_output() {
    let repo = portable_repo();
    repo.spec(
        "context.k",
        r#"import ael

ael.System {
    title = "Portable Service"
    statement = "Handles fixture ticks."
}

ael.Term {
    title = "Tick"
    statement = "A fixture tick operation."
}

ael.Term {
    title = "Other"
    statement = "Unrelated glossary entry."
}
"#,
    );
    let root = repo.root();

    let unfiltered_md = ael_stdout(root, &["map"]);
    assert!(
        unfiltered_md.starts_with("# System map: Portable Service\n\n## Context\n"),
        "{unfiltered_md}"
    );
    assert!(unfiltered_md.contains("### Terms"), "{unfiltered_md}");
    assert!(unfiltered_md.contains("**Tick**"), "{unfiltered_md}");
    assert!(unfiltered_md.contains("**Other**"), "{unfiltered_md}");
    assert!(!unfiltered_md.contains("(filter:"), "{unfiltered_md}");

    let unfiltered_json: Value =
        serde_json::from_str(&ael_stdout(root, &["map", "--json"])).unwrap();
    assert_eq!(unfiltered_json["system"], "Portable Service");
    assert!(unfiltered_json.get("query").is_none(), "{unfiltered_json}");
    assert!(
        unfiltered_json.get("matched_entities").is_none(),
        "{unfiltered_json}"
    );
    assert_eq!(
        unfiltered_json["context"]["terms"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let filtered_md = ael_stdout(root, &["map", "tick"]);
    assert!(
        filtered_md.starts_with("# System map: Portable Service (filter: tick)\n"),
        "{filtered_md}"
    );
    assert!(
        filtered_md.contains("operation.fixture::tick"),
        "{filtered_md}"
    );
    assert!(filtered_md.contains("**Tick**"), "{filtered_md}");
    assert!(!filtered_md.contains("**Other**"), "{filtered_md}");
    assert!(!filtered_md.contains("Requirements:"), "{filtered_md}");
    assert!(
        !filtered_md.contains("## System invariants"),
        "{filtered_md}"
    );

    let filtered_json: Value =
        serde_json::from_str(&ael_stdout(root, &["map", "tick", "--json"])).unwrap();
    assert_eq!(filtered_json["query"], "tick");
    assert_eq!(
        filtered_json["context"]["terms"].as_array().unwrap().len(),
        1
    );
    assert_eq!(filtered_json["context"]["terms"][0]["title"], "Tick");
    let matched = &filtered_json["matched_entities"][0];
    assert_eq!(matched["entity"], "operation.fixture::tick");
    assert_eq!(matched["owner"], "fixture");
    assert!(
        matched["loc"]
            .as_str()
            .is_some_and(|loc| loc.starts_with(".ael/system.k:")),
        "{filtered_json}"
    );

    let no_match = ael_stdout(root, &["map", "nothingmatches"]);
    assert!(
        no_match.contains("No modeled entities matched `nothingmatches`."),
        "{no_match}"
    );
    assert!(!no_match.contains("## Context"), "{no_match}");
}

#[test]
fn map_ends_with_what_an_agent_runs_next() {
    let repo = portable_repo();
    let markdown = ael_stdout(repo.root(), &["map"]);
    assert!(markdown.starts_with("# System map: "), "{markdown}");
    assert!(
        markdown.trim_end().ends_with(
            "Before you edit a file, run `ael contract <file>`. List a kind with `ael inspect --kind <kind>`. Expand an ID with `ael inspect <id>`. Before you finish, run `ael check`."
        ),
        "{markdown}"
    );
}

#[test]
fn removed_inspect_flags_are_usage_errors() {
    let live = portable_repo();
    for removed in [
        &["inspect", "--card"][..],
        &["inspect", "--path", "src/lib.rs"],
        &["inspect", "--path", "src/lib.rs", "--per-path"],
        &["inspect", "--path", "src/lib.rs", "--expand"],
        &["inspect", "--target", "component.fixture"],
        &["inspect", "component.fixture", "--history"],
        &["history", "component.fixture", "--commit-limit", "5"],
    ] {
        let out = run_ael(live.root(), removed);
        assert_eq!(out.status.code(), Some(2), "{removed:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{removed:?}: {out:?}");
    }
}

#[test]
fn scan_cli_flags_smoke_test() {
    let repo = portable_repo();
    let root = repo.root();

    let md = ael_stdout(root, &["scan"]);
    assert!(md.contains("src"), "{md}");
    let syms = ael_stdout(root, &["scan", "--symbols"]);
    assert!(syms.contains("tick"), "{syms}");
    let json_val: Value = serde_json::from_str(&ael_stdout(root, &["scan", "--json"])).unwrap();
    assert!(
        json_val["groups"]["items"]
            .as_array()
            .is_some_and(|g| !g.is_empty()),
        "{json_val}"
    );
    let jsonl = ael_stdout(root, &["scan", "--jsonl"]);
    assert!(jsonl.contains("\"record_type\":\"file\""), "{jsonl}");
    let vet_md = ael_stdout(root, &["vet"]);
    assert!(vet_md.contains("# AEL vet"), "{vet_md}");
    let onboarding = ael_stdout(root, &["doc", "onboarding"]);
    assert!(
        onboarding.contains("# Brownfield onboarding"),
        "{onboarding}"
    );
}

#[test]
fn contract_surfaces_repo_local_extension_fields() {
    let repo = portable_repo();
    repo.spec(
        "ext/worker.k",
        r#"import ael

schema WorkerOp[comp: ael.ComponentRef, slug: str](ael.Operation):
    id = "${comp.id}::${slug}" if (comp and len(slug) > 0) else ""
    executor: str = "io_threads"
    durability_stage: str = "media"
"#,
    )
    .spec(
        "system.k",
        &PORTABLE_SYSTEM_K
            .replace("import ael.ref", "import ael.ref\nimport ext")
            .replace("ael.Operation(", "ext.WorkerOp("),
    );
    let mut args = vec!["contract", "src/lib.rs"];
    let text = ael_stdout(repo.root(), &args);
    assert!(
        text.contains("executor") && text.contains("\"io_threads\""),
        "{text}"
    );
    assert!(
        text.contains("durability_stage") && text.contains("\"media\""),
        "{text}"
    );
    args.push("--json");
    let json: Value = serde_json::from_str(&ael_stdout(repo.root(), &args)).unwrap();
    assert_eq!(
        json["items"][0]["contract"]["operations"]["operation.fixture::tick"]["extra"],
        json!({"durability_stage": "media", "executor": "io_threads"})
    );
}

#[test]
fn scan_anchor_recipes_work_before_and_after_init() {
    let repo = TestRepo::new();
    repo.write("src/main.c", "void tick(void) {}\nvoid tock(void) {}\n")
        .write("src/scenario.tcl", "puts {hello}\n");
    let args = [
        "scan",
        "--anchors",
        "--path",
        "src/main.c",
        "--match",
        "tick",
    ];
    let before = ael_stdout(repo.root(), &args);
    assert!(before.contains("owner: unavailable"), "{before}");
    assert!(
        before.contains(r#"impl.symbol("tick", file="src/main.c")"#),
        "{before}"
    );
    assert!(!before.contains("tock"), "{before}");
    let fallback = ael_stdout(
        repo.root(),
        &["scan", "--anchors", "--path", "src/scenario.tcl"],
    );
    assert!(
        fallback.contains(r#"impl.file("src/scenario.tcl")"#),
        "{fallback}"
    );
    assert!(fallback.contains("non-AST file"), "{fallback}");
    ael_stdout(repo.root(), &["init"]);
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Core", statement = "Main C sources." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
"#,
    );
    let after = ael_stdout(repo.root(), &args);
    assert!(after.contains("owner: component."), "{after}");
    assert!(
        after.contains(r#"impl.symbol("tick", file="src/main.c")"#),
        "{after}"
    );
}

#[test]
fn check_binding_suggestions_are_capped_and_respect_anchor_scope() {
    let repo = portable_repo();
    repo.write(
        "src/lib.rs",
        "pub fn tick_a() {}\npub fn tick_b() {}\npub fn tick_c() {}\n",
    )
    .write(
        "other/verify.rs",
        "pub fn ticks() {}\npub fn verifies() {}\n",
    )
    .write("tests/scenario.tcl", "puts {test}\n")
    .spec(
        "system.k",
        &(PORTABLE_SYSTEM_K
            .replace("impl.symbol(\"tick\",", "impl.symbol(\"ticks\",")
            .replace(
                "statement = \"Portable fixture.\"",
                "statement = \"Portable fixture.\"\n    preserves = [ref.invariant(\"verified\")]",
            )
            + r#"
ael.Component("other") { title = "Fixture", statement = "Other." }
impl.Bind(ref.component("other")) { code = [impl.glob("other/**")] }
ael.Invariant("verified") {
    title = "Fixture", statement = "Verified."
    scope = [ref.component("fixture")]
}
impl.Bind(ref.invariant("verified")) {
    verifiers = [
        impl.symbol("verifys")
        impl.symbol("scenario", file="tests/scenario.tcl")
        impl.file("other/verfy.rs")
    ]
}
"#),
    );
    let output = run_ael(repo.root(), &["check", "--allow-spec-edit", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = json["diagnostics"].as_array().unwrap();
    let broken = diagnostics
        .iter()
        .find(|d| d["rule"] == "bind/broken-anchor")
        .unwrap();
    let broken = broken["message"].as_str().unwrap();
    assert!(
        broken.contains("tick_a") && broken.contains("tick_b"),
        "{broken}"
    );
    assert!(
        !broken.contains("tick_c") && !broken.contains("other/verify.rs"),
        "{broken}"
    );
    assert!(broken.contains("fix: impl.symbol("), "{broken}");
    let missing: Vec<_> = diagnostics
        .iter()
        .filter(|d| d["rule"] == "bind/missing-verifier")
        .map(|d| d["message"].as_str().unwrap())
        .collect();
    assert_eq!(missing.len(), 3, "{missing:?}");
    assert!(
        missing
            .iter()
            .any(|d| d.contains(r#"fix: impl.symbol("verifies"#)),
        "{missing:?}"
    );
    assert!(
        missing
            .iter()
            .any(|d| d.contains(r#"fix: impl.file("tests/scenario.tcl")"#)),
        "{missing:?}"
    );
    assert!(
        missing
            .iter()
            .any(|d| d.contains(r#"fix: impl.file("other/verify.rs")"#)),
        "{missing:?}"
    );
    let text =
        String::from_utf8(run_ael(repo.root(), &["check", "--allow-spec-edit"]).stdout).unwrap();
    assert!(
        text.lines()
            .any(|line| line == r#"    fix: impl.symbol("tick_a")"#),
        "{text}"
    );
}

#[test]
fn check_collapses_umbrella_routes_in_text_only() {
    let repo = boundary_repo();
    repo.write("src/caller/aof.c", "#include \"server.h\"\n")
        .write("src/caller/rdb.c", "#include \"server.h\"\n")
        .write("src/caller/direct.c", "#include \"../legacy/ae.h\"\n")
        .write("src/caller/server.h", "#include \"../legacy/ae.h\"\n")
        .write("src/legacy/ae.h", "void ae(void);\n");
    let output = run_ael(repo.root(), &["check"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("component.caller -> component.legacy (2 files via src/caller/server.h)"),
        "{text}"
    );
    assert!(
        text.contains("witness: src/caller/aof.c -> src/caller/server.h:1 -> src/legacy/ae.h"),
        "{text}"
    );
    assert!(
        text.contains("hint: Narrow the imports or re-exports in `src/caller/server.h`"),
        "{text}"
    );
    assert!(
        text.contains("`src/caller/direct.c` (component.caller) imports"),
        "{text}"
    );
    assert_eq!(
        text.matches("[ERROR] arch/forbidden-dep  src/").count(),
        3,
        "{text}"
    );
    let json: Value =
        serde_json::from_slice(&run_ael(repo.root(), &["check", "--json"]).stdout).unwrap();
    let paths: std::collections::BTreeSet<_> = json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["rule"] == "arch/forbidden-dep")
        .map(|d| d["loc"]["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            "src/caller/aof.c",
            "src/caller/direct.c",
            "src/caller/rdb.c",
            "src/caller/server.h"
        ]
        .into()
    );
    let ndjson = String::from_utf8(run_ael(repo.root(), &["check", "--ndjson"]).stdout).unwrap();
    assert_eq!(
        ndjson
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>(),
        *json["diagnostics"].as_array().unwrap()
    );
    let sarif: Value =
        serde_json::from_slice(&run_ael(repo.root(), &["check", "--sarif"]).stdout).unwrap();
    let sarif_paths: std::collections::BTreeSet<_> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["ruleId"] == "arch/forbidden-dep")
        .map(|finding| {
            finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(sarif_paths, paths);
}

#[test]
fn vet_reports_coverage_without_creating_a_spec() {
    let repo = TestRepo::non_git();
    repo.write("src/lib.rs", "pub fn example() {}");
    let report: Value = serde_json::from_str(&ael_stdout(repo.root(), &["vet", "--json"])).unwrap();
    assert_eq!(report["unowned_files"], 1);
    assert_eq!(report["advisories"], json!([]));
    assert!(!repo.path(".ael").exists());
}

#[test]
fn vet_reports_non_blocking_phase_advisories() {
    let repo = portable_repo();
    let mut spec = PORTABLE_SYSTEM_K.to_owned();
    spec.push_str(r#"
ael.State(ref.component("fixture"), "cold") {
    title = "Fixture", statement = "Cold."
    form = "model"
    phases = ["idle"]
}
ael.State(ref.component("fixture"), "cycle") {
    title = "Fixture", statement = "Cycle."
    form = "model"
    phases = ["idle", "active", "isolated"]
    transitions = [ael.Transition { from = "idle", to = "active", via = [ref.component("fixture").operation("tick")] }]
}
"#);
    repo.spec("system.k", &spec);
    let default = ael_stdout(repo.root(), &["check", "--allow-spec-edit"]);
    assert!(!default.contains("depth/"), "{default}");
    let depth = ael_stdout(repo.root(), &["vet"]);
    let lines: Vec<_> = depth
        .lines()
        .filter(|line| line.contains("depth/"))
        .collect();
    assert_eq!(
        lines,
        [
            "  [advisory] depth/no-transitions: state.fixture::cold declares phases but has no transitions",
            "  [advisory] depth/isolated-phase: state.fixture::cycle phase \"isolated\" has no incoming or outgoing transition",
        ]
    );
    let json: Value = serde_json::from_str(&ael_stdout(repo.root(), &["vet", "--json"])).unwrap();
    assert_eq!(json["advisories"].as_array().unwrap().len(), 2);
}

#[test]
fn vet_flags_catchall_root_component_and_allows_extensible_subsystems() {
    let repo = portable_repo();
    repo.write("src/lib.rs", "pub fn root_helper() {}\n")
        .write("src/core.rs", "pub fn core_run() {}\n")
        .write("src/plugins/mod.rs", "pub fn load_plugins() {}\n")
        .write("src/plugins/auth.rs", "pub fn auth_plugin() {}\n")
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("src_tree") {
    title = "Source Tree"
    statement = "Catch-all directory wrapper for src."
}
impl.Bind(ref.component("src_tree")) {
    code = [impl.glob("src/*")]
}

ael.Component("core") {
    title = "Core"
    parent = ref.component("src_tree")
    statement = "Core subsystem."
}
impl.Bind(ref.component("core")) {
    code = [impl.glob("src/core.rs")]
}

ael.Component("plugins") {
    title = "Plugins"
    statement = "Extensible plugin registry."
}
impl.Bind(ref.component("plugins")) {
    code = [impl.glob("src/plugins/**")]
}

ael.Component("auth_plugin") {
    title = "Auth Plugin"
    parent = ref.component("plugins")
    statement = "Authentication plugin."
}
impl.Bind(ref.component("auth_plugin")) {
    code = [impl.glob("src/plugins/auth.rs")]
}
"#,
        );
    ael_stdout(repo.root(), &["pin"]);

    let depth = ael_stdout(repo.root(), &["vet"]);
    let lines: Vec<_> = depth
        .lines()
        .filter(|line| line.contains("depth/"))
        .collect();
    assert_eq!(
        lines,
        [
            "  [advisory] depth/catchall-component: component.src_tree owns top-level catch-all glob \"src/*\" while other components own narrower paths beneath it; split distinct concerns into separate components instead of wrapping a directory",
        ]
    );
    let json: Value = serde_json::from_str(&ael_stdout(repo.root(), &["vet", "--json"])).unwrap();
    let advisories = json["advisories"].as_array().unwrap();
    assert_eq!(advisories.len(), 1);
    assert_eq!(advisories[0]["kind"], "catchall_component");
    assert_eq!(advisories[0]["entity"]["kind"], "component");
    assert_eq!(advisories[0]["entity"]["id"], "src_tree");
    assert_eq!(advisories[0]["glob"], "src/*");
}

#[test]
fn bind_anchor_purpose_surfaces_in_edit_contract_and_context() {
    let repo = portable_repo();
    repo.write(
        "src/lib.rs",
        "pub fn tick() {}\n// @ael-label tick_guard\npub fn assert_tick() {}\n#[test] fn checks_tick() {}\n",
    )
    .spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("fixture") {
    title = "Fixture"
    statement = "Runs the core tick loop."
}
ael.Invariant("tick_sound") {
    title = "Tick sound"
    category = "safety"
    statement = "Tick guard holds."
    scope = [ref.component("fixture")]
}
ael.Operation(ref.component("fixture"), "tick") {
    title = "Tick"
    statement = "Advances one step."
    preserves = [ref.invariant("tick_sound")]
}
impl.Bind(ref.component("fixture")) {
    code = [impl.glob("src/lib.rs", purpose = "Entrypoint and tick assertions."), impl.symbol("assert_tick", "src/lib.rs", purpose = "Cross-checks tick state in debug builds.")]
}
impl.Bind(ref.component("fixture").operation("tick")) {
    code = [impl.symbol("tick", "src/lib.rs", purpose = "Primary public tick entrypoint.")]
}
impl.Bind(ref.invariant("tick_sound")) {
    verifiers = [impl.symbol("checks_tick", "src/lib.rs", purpose = "Regression test for tick safety.")]
}
"#,
    );

    ael_stdout(repo.root(), &["pin"]);
    ael_stdout(repo.root(), &["check", "--allow-spec-edit", "--strict"]);
    let text = ael_stdout(repo.root(), &["contract", "src/lib.rs"]);
    assert!(
        text.contains("Entrypoint and tick assertions."),
        "missing glob purpose in contract text:\n{text}"
    );
    assert!(
        text.contains("purpose: Cross-checks tick state in debug builds."),
        "missing code anchor purpose in contract text:\n{text}"
    );
    assert!(
        text.contains("Regression test for tick safety."),
        "missing check purpose in contract text:\n{text}"
    );

    let json: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["contract", "src/lib.rs", "--json"],
    ))
    .unwrap();
    let contract = &json["items"][0]["contract"];
    assert_eq!(
        contract["owners"][0]["purpose"],
        "Entrypoint and tick assertions."
    );
    assert_eq!(
        contract["verifiers"][0]["purpose"],
        "Regression test for tick safety."
    );

    let ctx: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["inspect", "component.fixture", "--json"],
    ))
    .unwrap();
    let purposes: Vec<_> = ctx["resolved_anchors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["purpose"].as_str())
        .collect();
    assert!(
        purposes.contains(&"Cross-checks tick state in debug builds."),
        "missing resolved_anchor purpose: {purposes:?}"
    );
}

fn contract_symbol_fixture_repo(name: &str) -> TestRepo {
    let repo = TestRepo::new();
    repo.copy_dir(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/contract_symbol_ownership")
            .join(name),
    );
    repo
}

#[test]
fn contract_surfaces_mixed_file_symbol_ownership_and_omits_it_for_single_owners() {
    let repo = contract_symbol_fixture_repo("mixed_file");

    let json: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["contract", "src/server/middleware.ts", "--json"],
    ))
    .unwrap();
    let contract = &json["items"][0]["contract"];
    let symbol_owners = contract["symbol_owners"].as_array().unwrap();
    assert_eq!(symbol_owners.len(), 2, "{contract}");
    assert_eq!(symbol_owners[0]["symbol"], "verify_jwt");
    assert_eq!(symbol_owners[0]["owners"], json!(["component.auth"]));
    assert_eq!(symbol_owners[0]["purpose"], "Verifies bearer tokens.");
    assert_eq!(symbol_owners[1]["symbol"], "route");
    assert_eq!(symbol_owners[1]["owners"], json!(["component.gateway"]));
    assert!(symbol_owners[1].get("purpose").is_none(), "{contract}");

    let owners = contract["owners"].as_array().unwrap();
    let auth = owners
        .iter()
        .find(|owner| owner["entity"] == "component.auth")
        .unwrap();
    assert_eq!(auth["claim"], "symbol");
    assert_eq!(auth["symbols"], json!(["verify_jwt"]));
    assert_eq!(auth["primary"], true);
    let gateway = owners
        .iter()
        .find(|owner| owner["entity"] == "component.gateway")
        .unwrap();
    assert_eq!(gateway["glob"], "src/server/**");
    assert!(gateway.get("claim").is_none(), "{gateway}");
    assert!(gateway.get("symbols").is_none(), "{gateway}");
    assert_eq!(gateway["primary"], true);

    let forbids = contract["forbids"].as_array().unwrap();
    assert!(forbids.iter().any(|rule| {
        rule["target"] == "component.secret" && rule["declared_by"] == "component.auth"
    }));
    assert!(forbids.iter().any(|rule| {
        rule["target"] == "component.secret" && rule["declared_by"] == "component.gateway"
    }));
    let decisions: Vec<_> = contract["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["entity"].as_str())
        .collect();
    assert!(decisions.contains(&"decision.auth_choice"), "{decisions:?}");
    assert!(
        decisions.contains(&"decision.gateway_choice"),
        "{decisions:?}"
    );

    let text = ael_stdout(repo.root(), &["contract", "src/server/middleware.ts"]);
    assert!(text.contains("**Symbol ownership**"), "{text}");
    assert!(
        text.contains("`verify_jwt` (L1-1) | `component.auth` — Verifies bearer tokens."),
        "{text}"
    );
    assert!(
        text.contains("`route` (L2-2) | `component.gateway`"),
        "{text}"
    );
    assert!(
        text.contains("owner `component.auth` (symbols `verify_jwt`)"),
        "{text}"
    );
    assert!(
        text.contains("owner `component.gateway` (`src/server/**`)"),
        "{text}"
    );
    assert!(text.contains("by component.auth"), "{text}");
    assert!(text.contains("by component.gateway"), "{text}");
    assert!(text.contains("decision.auth_choice"), "{text}");
    assert!(text.contains("decision.gateway_choice"), "{text}");

    let single_json: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["contract", "src/auth/login.ts", "--json"],
    ))
    .unwrap();
    assert!(
        single_json["items"][0]["contract"]
            .get("symbol_owners")
            .is_none(),
        "{single_json}"
    );
    let single_text = ael_stdout(repo.root(), &["contract", "src/auth/login.ts"]);
    assert!(
        !single_text.contains("**Symbol ownership**"),
        "{single_text}"
    );
}

#[test]
fn contract_and_scan_surface_partial_symbols_and_exact_file_owners() {
    let repo = contract_symbol_fixture_repo("partial_symbols");
    let exact_repo = contract_symbol_fixture_repo("exact_file");

    let partial: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["contract", "src/shared.ts", "--json"],
    ))
    .unwrap();
    let contract = &partial["items"][0]["contract"];
    let symbols = contract["symbol_owners"].as_array().unwrap();
    assert_eq!(symbols.len(), 2, "{contract}");
    assert_eq!(symbols[0]["symbol"], "claimed");
    assert_eq!(symbols[0]["owners"], json!(["component.auth"]));
    assert_eq!(symbols[1]["symbol"], "orphan");
    assert_eq!(symbols[1]["owners"], json!([]));
    assert!(contract["notes"].as_array().unwrap().iter().any(|note| {
        note["code"] == "unbound_symbols"
            && note["message"]
                .as_str()
                .is_some_and(|m| m.contains("orphan") && m.contains("bind/unbound-symbol"))
    }));

    let partial_text = ael_stdout(repo.root(), &["contract", "src/shared.ts"]);
    assert!(
        partial_text.contains("**Symbol ownership**"),
        "{partial_text}"
    );
    assert!(
        partial_text.contains("`orphan` (L2-2) | unbound (`bind/unbound-symbol`)"),
        "{partial_text}"
    );
    assert!(
        partial_text.contains("bind/unbound-symbol") && partial_text.contains("`orphan`"),
        "{partial_text}"
    );

    let exact: Value = serde_json::from_str(&ael_stdout(
        exact_repo.root(),
        &["contract", "src/exact.rs", "--json"],
    ))
    .unwrap();
    let exact_contract = &exact["items"][0]["contract"];
    assert!(exact_contract.get("symbol_owners").is_none());
    assert_eq!(exact_contract["owners"][0]["entity"], "component.auth");
    assert_eq!(exact_contract["owners"][0]["claim"], "file");
    assert_eq!(exact_contract["owners"][0]["file"], "src/exact.rs");
    assert_eq!(
        exact_contract["owners"][0]["purpose"],
        "Owned by exact file claim."
    );
    assert!(
        exact_contract["forbids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["target"] == "component.secret")
    );

    let exact_text = ael_stdout(exact_repo.root(), &["contract", "src/exact.rs"]);
    assert!(
        exact_text.contains("owner `component.auth` (file `src/exact.rs`)"),
        "{exact_text}"
    );

    let full: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["contract", "src/full.ts", "--json"],
    ))
    .unwrap();
    let full_contract = &full["items"][0]["contract"];
    assert_eq!(
        full_contract["symbol_owners"][0]["owners"],
        json!(["component.auth"])
    );
    assert!(
        !full_contract["notes"]
            .as_array()
            .is_some_and(|notes| notes.iter().any(|note| note["code"] == "unbound_symbols"))
    );

    let jsonl = ael_stdout(repo.root(), &["scan", "--jsonl"]);
    assert!(
        jsonl.contains(r#"{"record_type":"ownership","file":"src/exact.rs","component":"auth"}"#),
        "{jsonl}"
    );
    assert!(
        jsonl.contains(r#"{"record_type":"ownership","file":"src/shared.ts","component":"auth"}"#),
        "{jsonl}"
    );
    assert!(
        jsonl.contains(r#"{"record_type":"ownership","file":"src/full.ts","component":"auth"}"#),
        "{jsonl}"
    );
    let exact_anchors = ael_stdout(
        repo.root(),
        &["scan", "--anchors", "--path", "src/exact.rs"],
    );
    assert!(
        exact_anchors.contains("owner: component.auth"),
        "{exact_anchors}"
    );
    let partial_anchors = ael_stdout(
        repo.root(),
        &["scan", "--anchors", "--path", "src/shared.ts"],
    );
    assert!(
        partial_anchors.contains("owner: component.auth"),
        "{partial_anchors}"
    );
    assert!(
        partial_anchors.contains("unbound symbols (bind/unbound-symbol): orphan"),
        "{partial_anchors}"
    );
    let full_anchors = ael_stdout(repo.root(), &["scan", "--anchors", "--path", "src/full.ts"]);
    assert!(
        full_anchors.contains("owner: component.auth"),
        "{full_anchors}"
    );
    assert!(!full_anchors.contains("unbound symbols"), "{full_anchors}");
}

#[test]
fn check_spec_change_exit_codes_and_acceptance() {
    let repo = portable_repo();
    let root = repo.root();

    let clean_text = ael_stdout(root, &["check"]);
    assert!(clean_text.starts_with("ael check: "), "{clean_text}");
    let clean_json: Value = serde_json::from_str(&ael_stdout(root, &["check", "--json"])).unwrap();
    assert_eq!(clean_json["status"], "evaluated");
    assert!(clean_json.get("role").is_none(), "{clean_json}");

    // A signature change on a pinned anchored symbol is an error: exit 1 with or without `--strict`.
    repo.write("src/lib.rs", "pub fn tick(_x: i32) {}\n");
    assert_eq!(run_ael(root, &["check"]).status.code(), Some(1));
    assert_eq!(run_ael(root, &["check", "--strict"]).status.code(), Some(1));

    // An uncommitted `.ael/` edit exits 3 without a terminal and requests human review.
    repo.write("src/lib.rs", "pub fn tick() {}\n").spec(
        "extra.k",
        "import ael\nael.Assumption(\"edit\") {\n    title = \"Fixture\", statement = \"s\"\n    if_broken = \"b\"\n}\n",
    );
    let refused = run_ael(root, &["check", "--strict"]);
    assert_eq!(refused.status.code(), Some(3), "{refused:?}");
    assert!(refused.stderr.is_empty(), "{refused:?}");
    support::assert_human_review(&String::from_utf8_lossy(&refused.stdout));
    assert_eq!(
        run_ael(root, &["check", "--base", "HEAD"]).status.code(),
        Some(3)
    );

    let refused_json = run_ael(root, &["check", "--json"]);
    assert_eq!(refused_json.status.code(), Some(3));
    assert!(refused_json.stderr.is_empty(), "{refused_json:?}");
    let refused_json: Value = serde_json::from_slice(&refused_json.stdout).unwrap();
    assert!(
        refused_json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "spec/readonly"),
        "{refused_json}"
    );

    for accept in ["--allow-spec-edit", "-y"] {
        let accepted = run_ael(root, &["check", accept, "--json"]);
        assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
        let accepted: Value = serde_json::from_slice(&accepted.stdout).unwrap();
        assert_eq!(accepted["diagnostics"], json!([]), "{accepted}");
    }

    for removed in [
        &["--role", "coder", "check"][..],
        &["check", "--readonly-spec"],
        &["check", "--require-armed"],
    ] {
        assert_eq!(run_ael(root, removed).status.code(), Some(2), "{removed:?}");
    }

    // `init` and `pin` take no role.
    let pin = run_ael(root, &["pin"]);
    assert_eq!(pin.status.code(), Some(0), "{pin:?}");
    assert!(repo.path(".ael/ael.pins").is_file());
    let fresh = TestRepo::non_git();
    let init = run_ael(fresh.root(), &["init"]);
    assert_eq!(init.status.code(), Some(0), "{init:?}");
    assert!(fresh.path(".ael").is_dir());
}

#[test]
fn check_asks_to_accept_a_spec_change_at_a_terminal() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::io::Read as _;

    let repo = portable_repo();
    repo.spec(
        "extra.k",
        "import ael\nael.Assumption(\"edit\") {\n    title = \"Fixture\", statement = \"s\"\n    if_broken = \"b\"\n}\n",
    );
    let at_terminal = |args: &[&str], answer: &str| {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let terminal = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        let mut master = fs::File::from(master);
        let mut reader = master.try_clone().unwrap();
        // Read while `ael` runs: macOS drops unread output once the terminal closes, while Linux
        // keeps it until read. Either way, reading ends with EIO after the terminal closes.
        let reading = std::thread::spawn(move || {
            let mut shown = Vec::new();
            let _ = reader.read_to_end(&mut shown);
            shown
        });
        master.write_all(answer.as_bytes()).unwrap();
        let out = ael(repo.root())
            .args(args)
            .stdin(terminal.try_clone().unwrap())
            .stderr(terminal)
            .output()
            .unwrap();
        let shown = reading.join().unwrap();
        (out, String::from_utf8_lossy(&shown).into_owned())
    };
    for (answer, code) in [("y\n", 0), ("yes\n", 0), ("n\n", 3), ("\n", 3)] {
        let (out, shown) = at_terminal(&["check"], answer);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{answer:?}: {out:?}\n{shown}"
        );
        assert!(
            shown.contains(".ael/extra.k") && shown.contains("Allow spec edit? [y/N]"),
            "{shown}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.contains("spec/readonly"), code == 3, "{stdout}");
    }
    for machine in ["--json", "--ndjson", "--sarif"] {
        let (out, shown) = at_terminal(&["check", machine], "y\n");
        assert_eq!(out.status.code(), Some(3), "{machine}: {out:?}");
        assert!(!shown.contains("Allow spec edit"), "{machine}: {shown}");
    }
}

#[test]
fn check_base_comes_from_the_flag_or_ael_base() {
    let mut repo = portable_repo();
    repo.spec(
        "system.k",
        &PORTABLE_SYSTEM_K.replace("Portable fixture.", "Updated fixture."),
    );
    repo.commit("update the spec");
    let root = repo.root();
    let with_env = |base: &str| {
        ael(root)
            .env("AEL_BASE", base)
            .args(["check", "--json"])
            .output()
            .unwrap()
    };

    assert_eq!(run_ael(root, &["check"]).status.code(), Some(0));
    assert_eq!(
        run_ael(root, &["check", "--base", "HEAD~1"]).status.code(),
        Some(3)
    );
    assert_eq!(with_env("HEAD~1").status.code(), Some(3));
    assert_eq!(with_env("HEAD").status.code(), Some(0));

    let missing = run_ael(root, &["check", "--base", "no-such-rev"]);
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("no-such-rev"),
        "{missing:?}"
    );
}

#[test]
fn check_without_an_implicit_base_allows_spec_edits() {
    let unborn = TestRepo::new();
    unborn
        .write("src/lib.rs", "pub fn tick() {}\n")
        .with_kcl_mod("portable_fixture", &[])
        .spec("system.k", PORTABLE_SYSTEM_K);
    let plain = run_ael(unborn.root(), &["check"]);
    assert_eq!(plain.status.code(), Some(0), "{plain:?}");
    let explicit = run_ael(unborn.root(), &["check", "--base", "HEAD"]);
    assert_eq!(explicit.status.code(), Some(2), "{explicit:?}");

    let outside_git = TestRepo::non_git();
    outside_git
        .write("src/lib.rs", "pub fn tick() {}\n")
        .with_kcl_mod("portable_fixture", &[])
        .spec("system.k", PORTABLE_SYSTEM_K);
    let plain = run_ael(outside_git.root(), &["check"]);
    assert_eq!(plain.status.code(), Some(0), "{plain:?}");
}

/// A portable repo whose last commit adds `requirement.extra` to `.ael/`.
fn repo_with_a_committed_spec_change() -> TestRepo {
    let mut repo = portable_repo();
    repo.spec(
        "extra.k",
        "import ael\n\nael.Requirement(\"extra\") { title = \"Extra\", statement = \"An extra requirement.\" }\n",
    );
    repo.commit("add a requirement");
    repo
}

fn ael_with_base(root: &Path, base: &str, args: &[&str]) -> Output {
    ael(root).env("AEL_BASE", base).args(args).output().unwrap()
}

#[test]
fn diff_base_comes_from_the_flag_or_ael_base() {
    let repo = repo_with_a_committed_spec_change();
    let root = repo.root();
    let changes = |output: Output| -> Value {
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["changes"].clone()
    };

    let added = json!([{
        "change": "added",
        "key": { "kind": "requirement", "id": "extra" },
        "title": "Extra",
        "headline": "An extra requirement."
    }]);
    assert_eq!(changes(run_ael(root, &["diff", "--json"])), json!([]));
    assert_eq!(
        changes(run_ael(root, &["diff", "--base", "HEAD~1", "--json"])),
        added
    );
    assert_eq!(
        changes(ael_with_base(root, "HEAD~1", &["diff", "--json"])),
        added
    );
    assert_eq!(
        changes(ael_with_base(
            root,
            "HEAD~1",
            &["diff", "--base", "HEAD", "--json"]
        )),
        json!([])
    );
    assert_eq!(
        changes(run_ael(
            root,
            &["diff", "--base", "HEAD~1", "HEAD", "--json"]
        )),
        added
    );

    let two_heads = run_ael(root, &["diff", "HEAD~1", "HEAD"]);
    assert_eq!(two_heads.status.code(), Some(2), "{two_heads:?}");
}

#[test]
fn watch_base_comes_from_the_flag_or_ael_base() {
    let repo = repo_with_a_committed_spec_change();
    let root = repo.root();
    let watch = ["watch", "--ndjson", "--max-events", "1"];
    let first_event = |output: Output| -> Value {
        assert!(output.status.success(), "{output:?}");
        let line = String::from_utf8(output.stdout).unwrap();
        serde_json::from_str(line.lines().next().expect("watch event")).unwrap()
    };
    let readonly = |event: &Value| {
        event["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule"] == "spec/readonly")
    };

    let plain = first_event(run_ael(root, &watch));
    assert_eq!(plain["status"], "clean", "{plain}");
    let flag = first_event(run_ael(root, &[&watch[..], &["--base", "HEAD~1"]].concat()));
    assert_eq!(flag["status"], "blocked", "{flag}");
    assert!(readonly(&flag), "{flag}");
    let env = first_event(ael_with_base(root, "HEAD~1", &watch));
    assert!(readonly(&env), "{env}");
}

#[test]
fn map_inspect_history_and_diff_cli_dispatch() {
    let repo = portable_repo();
    let root = repo.root();

    // Exercise one hermetic real-`git` CLI interop commit so bidirectional gix <-> git CLI state stays covered.
    repo.git(&["commit", "--allow-empty", "-qm", "chore: git cli interop"]);

    // `map`, `inspect` (`--kind`, `--all`, `--snippets`, `--scope`), and `history`
    let map_json: Value = serde_json::from_str(&ael_stdout(root, &["map", "--json"])).unwrap();
    assert_eq!(map_json["components"][0]["id"], "fixture");

    let by_kind: Value = serde_json::from_str(&ael_stdout(
        root,
        &["inspect", "--kind", "component", "--json"],
    ))
    .unwrap();
    assert_eq!(by_kind["view"], "by_kind");

    let all_json: Value =
        serde_json::from_str(&ael_stdout(root, &["inspect", "--all", "--json"])).unwrap();
    assert_eq!(all_json["view"], "query");
    assert_eq!(all_json["matches"].as_array().map(Vec::len), Some(2));

    let ctx_md = ael_stdout(root, &["inspect", "operation.fixture::tick", "--snippets"]);
    assert!(ctx_md.contains("component.fixture"), "{ctx_md}");
    assert!(ctx_md.contains("pub fn tick"), "{ctx_md}");

    let essential: Value = serde_json::from_str(&ael_stdout(
        root,
        &[
            "inspect",
            "operation.fixture::tick",
            "--snippets",
            "--scope",
            "essential",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(essential["scope"], "essential");

    let history_json: Value = serde_json::from_str(&ael_stdout(
        root,
        &["history", "component.fixture", "--commits", "5", "--json"],
    ))
    .unwrap();
    let history_json = &history_json["items"][0]["history"];
    assert_eq!(
        history_json["entity"],
        json!({"kind": "component", "id": "fixture"})
    );
    assert_eq!(history_json["git"]["status"], "history");

    // `diff`: non-breaking addition exits 0 with `**Gate:** PASS`; entity removal exits 1 with `**Gate:** FAIL`.
    repo.spec(
        "extra.k",
        "import ael\nael.Assumption(\"a\") {\n    title = \"Fixture\", statement = \"s\"\n    if_broken = \"b\"\n}\n",
    );
    let pass_diff = run_ael(root, &["diff", "--base", "HEAD", "--fail-on-breaking"]);
    assert!(pass_diff.status.success());
    let pass_md = String::from_utf8_lossy(&pass_diff.stdout);
    assert!(pass_md.contains("**Gate:** PASS"), "{pass_md}");

    repo.remove(".ael/extra.k").spec(
        "system.k",
        "import ael\nimport ael.impl\nimport ael.ref\nael.Component(\"fixture\") { title = \"Fixture\", statement = \"Portable fixture.\" }\nimpl.Bind(ref.component(\"fixture\")) { code = [impl.glob(\"src/**\")] }\n",
    );
    let fail_diff = run_ael(root, &["diff", "--base", "HEAD", "--fail-on-breaking"]);
    assert_eq!(fail_diff.status.code(), Some(1));
    let fail_md = String::from_utf8_lossy(&fail_diff.stdout);
    assert!(fail_md.contains("**Gate:** FAIL"), "{fail_md}");

    // Two-revision diff across the real-`git` commit
    let two_rev: Value = serde_json::from_str(&ael_stdout(
        root,
        &["diff", "--base", "HEAD~1", "HEAD", "--json"],
    ))
    .unwrap();
    assert_eq!(two_rev["base"], "HEAD~1");
    assert_eq!(two_rev["head"]["kind"], "revision");
    assert_eq!(two_rev["head"]["rev"], "HEAD");
    assert_eq!(two_rev["changes"], json!([]));
}

#[test]
fn cli_init_scaffolds_workspace_with_packs_ignores_and_refuses_overwrite() {
    let repo = TestRepo::non_git();
    let root = repo.root();

    assert!(
        run_ael(
            root,
            &[
                "init",
                "--name",
                "demo-app",
                "--pack",
                "security",
                "--ignore",
                "generated/**",
            ],
        )
        .status
        .success()
    );
    assert!(repo.path(".ael/kcl.mod").is_file());
    let manifest = fs::read_to_string(repo.path(".ael/kcl.mod")).unwrap();
    assert!(manifest.contains("name = \"demo_app\""), "{manifest}");
    assert!(manifest.contains("packs = [\"security\"]"), "{manifest}");
    assert!(
        manifest.contains("ignore = [\"generated/**\"]"),
        "{manifest}"
    );

    // Running `ael init` again must fail without overwriting.
    assert!(!run_ael(root, &["init"]).status.success());
}

#[test]
fn init_conflicts_are_usage_errors() {
    let repo = portable_repo();
    let output = run_ael(repo.root(), &["init"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("refusing to overwrite existing"),
        "{stderr}"
    );
}

#[test]
fn readonly_spec_diagnostic_requests_human_review() {
    let repo = portable_repo();
    repo.spec("extra.k", "");
    let output = run_ael(repo.root(), &["check"]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    support::assert_human_review(&stdout);
}

#[test]
fn setup_requires_a_terminal_or_non_interactive() {
    let repo = TestRepo::non_git();
    let out = run_ael(repo.root(), &["setup"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    for alternative in ["ael init", "ael setup --non-interactive"] {
        assert!(error.contains(alternative), "{error}");
    }
    assert!(!repo.path(".ael").exists());
}

fn setup_repo_with_source() -> TestRepo {
    let repo = TestRepo::new();
    repo.write("src/lib.rs", "pub mod api;\npub mod core;\n")
        .write(
            "src/api/mod.rs",
            "use crate::core::tick;\npub fn run() { tick(); }\n",
        )
        .write("src/core/mod.rs", "pub fn tick() {}\n");
    repo
}

#[test]
fn setup_non_interactive_defaults_to_authoring_with_an_agent() {
    let repo = setup_repo_with_source();
    for i in 0..7 {
        repo.write(&format!("extra{i}/mod.rs"), "pub fn prepare() {}\n");
    }
    let output = ael_stdout(repo.root(), &["setup", "--non-interactive"]);
    assert!(output.contains("10 files"), "{output}");
    assert!(output.contains("1 cross-directory import"), "{output}");
    assert!(output.contains("and 5 more directories"), "{output}");
    assert!(output.contains("Use the ael-init skill to"), "{output}");
    assert!(repo.path(".agents/skills/ael-code/SKILL.md").exists());
    for path in [
        ".ael/kcl.mod",
        ".ael/.gitignore",
        ".agents/skills/ael-init/SKILL.md",
    ] {
        assert!(repo.path(path).is_file(), "{path}");
    }
    assert!(!repo.path(".git/hooks/pre-commit").exists());
    assert!(repo.path(".ael/.gen").is_dir());
    for path in [".ael/system.k", ".ael/ael.pins"] {
        assert!(!repo.path(path).exists(), "{path}");
    }
}

#[test]
fn setup_non_interactive_initializes_an_empty_repository_without_a_spec() {
    let repo = TestRepo::new();
    let output = ael_stdout(repo.root(), &["setup", "--non-interactive"]);
    assert!(output.contains("  0 files in 0 directories"), "{output}");
    assert!(output.contains("Use the ael-init skill to"), "{output}");
    assert!(
        output.contains("Use the ael-understand skill to"),
        "{output}"
    );
    assert!(output.contains("Use the ael-code skill to"), "{output}");
    assert!(output.contains("Use the ael-edit skill to"), "{output}");
    assert!(!output.contains("✓ ael-init"), "{output}");
    assert!(repo.path(".ael/kcl.mod").is_file());
    assert!(!repo.path(".ael/system.k").exists());
    assert!(repo.path(".agents/skills/ael-init/SKILL.md").is_file());
    let manifest = fs::read(repo.path(".ael/kcl.mod")).unwrap();
    let rerun = ael_stdout(repo.root(), &["setup", "--non-interactive"]);
    assert!(rerun.contains(".ael/ already present"), "{rerun}");
    assert!(rerun.contains("Use the ael-init skill to"), "{rerun}");
    assert_eq!(fs::read(repo.path(".ael/kcl.mod")).unwrap(), manifest);
}

#[test]
fn setup_preserves_an_edited_universal_skill() {
    let repo = TestRepo::non_git();
    let args = ["setup", "--non-interactive"];
    ael_stdout(repo.root(), &args);
    let path = ".agents/skills/ael-init/SKILL.md";
    repo.write(path, "My edited skill\n");
    let output = run_ael(repo.root(), &args);
    assert!(success_stdout(output, &args).contains("externally managed"));
    assert_eq!(
        fs::read_to_string(repo.path(path)).unwrap(),
        "My edited skill\n"
    );
}

#[test]
fn setup_rejects_integrations_outside_the_repository() {
    use std::os::unix::fs::symlink;

    for path in [".agents", ".claude", ".claude/skills"] {
        let repo = TestRepo::non_git();
        let shared = tempfile::tempdir().unwrap();
        let target = shared.path().to_path_buf();
        let link = repo.path(path);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&target, link).unwrap();
        let out = run_ael(
            repo.root(),
            &["setup", "--non-interactive", "--skills", "all"],
        );
        assert!(!out.status.success(), "{path}: {out:?}");
        assert!(!repo.path(".ael").exists(), "{path}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("outside the repository"),
            "{path}: {out:?}"
        );
        assert_eq!(fs::read_dir(target).unwrap().count(), 0);
        assert!(!repo.path(".agents/skills/ael-init/SKILL.md").exists());
    }
}

#[test]
fn setup_keeps_first_commit_available() {
    let repo = setup_repo_with_source();
    let shown = ael_stdout(repo.root(), &["setup", "--non-interactive"]);
    // Setup installs skills only; hooks are a separate `ael hook install`.
    assert!(!repo.path(".git/hooks/pre-commit").exists());
    assert!(!repo.path(".claude/settings.json").exists());
    assert!(shown.contains("ael hook install git-pre-commit"), "{shown}");
    repo.git(&["add", "."]);
    let out = repo.git_raw(&[
        "-c",
        "user.name=Setup Test",
        "-c",
        "user.email=setup@example.test",
        "commit",
        "-m",
        "initial architecture workspace",
    ]);
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn setup_preserves_configured_agent_integrations() {
    let repo = portable_repo();
    ael_stdout(
        repo.root(),
        &[
            "hook",
            "install",
            "all",
            "--bin",
            ael_bin(),
            "--base",
            "HEAD",
        ],
    );
    let paths = [".claude/settings.json", ".git/hooks/pre-commit"];
    let before = paths.map(|path| fs::read(repo.path(path)).unwrap());
    let shown = ael_stdout(repo.root(), &["setup", "--non-interactive"]);
    for (path, expected) in paths.into_iter().zip(before) {
        assert!(!shown.contains(&format!("ok {path}")), "{shown}");
        assert_eq!(fs::read(repo.path(path)).unwrap(), expected, "{path}");
    }
    assert!(
        shown.contains("ok .claude/skills/ael-init/SKILL.md (created)"),
        "{shown}"
    );
    assert!(
        shown.contains("Claude Code installed, Git pre-commit installed"),
        "{shown}"
    );
    assert!(!shown.contains("Run checks automatically"), "{shown}");
}

#[test]
fn setup_can_initialize_an_empty_ael_directory() {
    let repo = TestRepo::non_git();
    fs::create_dir(repo.path(".ael")).unwrap();
    ael_stdout(
        repo.root(),
        &["setup", "--non-interactive", "--skills", "none"],
    );
    assert!(repo.path(".ael/kcl.mod").is_file());
    assert!(!repo.path(".ael/system.k").exists());
}

#[test]
fn setup_rolls_back_init_writes_in_a_preexisting_directory() {
    let repo = TestRepo::non_git();
    repo.write(".ael/.gen", "existing file\n");
    let args = ["setup", "--non-interactive", "--skills", "none"];
    let out = run_ael(repo.root(), &args);
    assert!(!out.status.success(), "{out:?}");
    assert!(!repo.path(".ael/kcl.mod").exists());
    assert!(!repo.path(".ael/.gitignore").exists());
    assert_eq!(
        fs::read_to_string(repo.path(".ael/.gen")).unwrap(),
        "existing file\n"
    );
    fs::remove_file(repo.path(".ael/.gen")).unwrap();
    ael_stdout(repo.root(), &args);
    assert!(repo.path(".ael/kcl.mod").is_file());
    assert!(repo.path(".ael/.gen").is_dir());
}

#[test]
fn setup_reuses_a_running_http_workbench() {
    let repo = portable_repo();
    let ui = tempfile::tempdir().unwrap();
    fs::write(
        ui.path().join("index.html"),
        "<!doctype html><title>Workbench fixture</title>",
    )
    .unwrap();
    let (mut server, addr) = spawn_http_server(
        repo.root(),
        &[std::ffi::OsStr::new("--ui-dir"), ui.path().as_os_str()],
    );
    let shown = drive_setup_terminal(
        &repo,
        &["--skills", "none"],
        &[("Open in Workbench", "localhost\r")],
        false,
        None,
    );
    assert!(shown.contains("✓ ael-init"), "{shown}");
    assert!(shown.contains("Run ael skill show ael-init."), "{shown}");
    assert!(
        shown.contains(&format!("Workbench is already running at http://{addr}")),
        "{shown}"
    );
    assert!(server.child.try_wait().unwrap().is_none());
    assert_eq!(http_request(&addr, "GET", "/api/w/self/map").0, 200);
}

#[test]
fn setup_distinguishes_an_api_only_server_from_the_workbench() {
    let repo = portable_repo();
    let (mut server, addr) = spawn_http_server(repo.root(), &[std::ffi::OsStr::new("--api-only")]);
    let shown = drive_setup_terminal(
        &repo,
        &["--skills", "none"],
        &[("Open in Workbench", "localhost\r")],
        false,
        None,
    );
    assert!(
        shown.contains("The Workbench page is unavailable"),
        "{shown}"
    );
    assert!(server.child.try_wait().unwrap().is_none());
    assert_eq!(http_raw_request(&addr, "GET", "/").0, 404);
}

#[test]
fn setup_hook_checks_staged_architecture_and_allows_it_to_be_unstaged() {
    let repo = setup_repo_with_source();
    ael_stdout(repo.root(), &["setup", "--non-interactive"]);
    ael_stdout(repo.root(), &["hook", "install", "git-pre-commit"]);
    let spec = r#"import ael
import ael.impl
import ael.ref

ael.Component("app") { title = "App", statement = "Application crate." }
impl.Bind(ref.component("app")) { code = [impl.glob("src/**")] }
"#;
    repo.write(".ael/system.k", spec);
    ael_stdout(repo.root(), &["pin"]);
    let path = std::env::join_paths(
        std::iter::once(Path::new(ael_bin()).parent().unwrap().to_path_buf()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ),
    )
    .unwrap();
    let commit = || {
        Command::new("git")
            .current_dir(repo.root())
            .env("PATH", &path)
            .env("AEL_NO_DAEMON", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("AEL_BASE")
            .args([
                "-c",
                "user.name=Setup Test",
                "-c",
                "user.email=setup@example.test",
                "-c",
                "ael.allowSpecEdit=true",
                "commit",
                "-m",
                "test staged architecture",
            ])
            .output()
            .unwrap()
    };
    repo.write("README.md", "An unrelated file\n")
        .git(&["add", "README.md"]);
    let out = commit();
    assert!(out.status.success(), "{out:?}");

    repo.write(".ael/system.k", &format!("{spec}\nael.Requirement(\"orphan\") {{ title = \"Fixture\", statement = \"No implementation.\" }}\n"))
        .git(&["add", ".ael"]);
    let broken = commit();
    assert!(!broken.status.success(), "{broken:?}");
    assert!(
        String::from_utf8_lossy(&broken.stderr).contains("lint/orphan-requirement"),
        "{broken:?}"
    );

    repo.write(".ael/system.k", spec).git(&["add", ".ael"]);
    let out = commit();
    assert!(out.status.success(), "{out:?}");
    let head = repo.git(&["rev-parse", "HEAD"]).stdout;
    // Staged deletion of `.ael/` must be caught by the pre-commit hook!
    repo.git(&["rm", "-r", ".ael"]);
    let deleted = commit();
    assert!(!deleted.status.success(), "{deleted:?}");
    assert_eq!(repo.git(&["rev-parse", "HEAD"]).stdout, head);
}

#[test]
fn setup_non_interactive_uses_plain_output_through_a_pipe() {
    let repo = setup_repo_with_source();
    let output = ael(repo.root())
        .args(["setup", "--non-interactive", "--skills", "none"])
        .env("TERM", "xterm-256color")
        .env("FORCE_COLOR", "1")
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !stream.windows(2).any(|bytes| bytes == b"\x1b["),
            "{output:?}"
        );
    }
}

#[test]
fn setup_non_interactive_respects_no_color_at_a_terminal() {
    let repo = setup_repo_with_source();
    let shown = setup_at_terminal(
        &repo,
        &["--non-interactive", "--skills", "none"],
        &[],
        false,
    );
    assert!(shown.contains("ok .ael/kcl.mod (created)"), "{shown}");
    assert!(!shown.contains("\x1b["), "{shown:?}");
}

#[test]
fn setup_styles_a_color_terminal() {
    let repo = setup_repo_with_source();
    let shown = setup_at_terminal(&repo, &["--no-serve"], &["\r", "\r"], true);
    assert!(shown.contains("\x1b[32mok"), "{shown:?}");
    assert!(shown.contains("\x1b[7m ael-init \x1b["), "{shown:?}");
    assert!(shown.contains("Scanning repository AST..."), "{shown:?}");
    assert!(
        shown.contains("Agentic Engineering Language (AEL)"),
        "{shown:?}"
    );
}

#[test]
fn setup_cancels_before_writing() {
    for cancel in ["\x03", "\x1b"] {
        let repo = setup_repo_with_source();
        let shown = setup_at_terminal(&repo, &["--no-serve"], &[cancel], false);
        assert!(shown.contains("Setup stopped."), "{shown}");
        for path in [".ael", ".agents", ".claude", ".git/hooks/pre-commit"] {
            assert!(
                !repo.path(path).exists(),
                "setup wrote {path} before cancellation\n{shown}"
            );
        }
    }
}

#[test]
fn setup_previews_integrations_and_declining_apply_writes_nothing() {
    let repo = setup_repo_with_source();
    repo.write("CLAUDE.md", "Project instructions\n");
    let shown = setup_at_terminal(&repo, &["--no-serve"], &["\r", "n\r"], false);
    for expected in [
        "Agentic Engineering Language (AEL)",
        "Intent",
        "Architecture",
        "Behavior",
        "Reasoning",
        "Coding agents write code faster than people can understand it.",
        "What setup will do",
        "Install agent skills for:",
        "Step 2: Planned changes",
        ".agents/skills/ael-init/SKILL.md",
        ".claude/skills/ael-code/SKILL.md",
        "Setup stopped. No files were written.",
    ] {
        assert!(
            shown.contains(expected),
            "missing {expected:?} in:\n{shown}"
        );
    }
    for unexpected in [
        ".claude/settings.json",
        ".git/hooks/pre-commit",
        "SessionStart",
    ] {
        assert!(
            !shown.contains(unexpected),
            "setup offered {unexpected:?}:\n{shown}"
        );
    }
    for path in [".ael", ".agents", ".claude", ".git/hooks/pre-commit"] {
        assert!(
            !repo.path(path).exists(),
            "setup wrote {path} after declining apply\n{shown}"
        );
    }
}

#[test]
fn setup_initializes_and_hands_off_at_a_terminal() {
    let repo = setup_repo_with_source();
    let shown = setup_at_terminal(&repo, &[], &["\r", "\r"], false);
    assert!(shown.contains("X-ray"), "{shown}");
    assert!(shown.contains("Findings"), "{shown}");
    assert!(
        shown.contains("Start your coding agent at the repository root and paste a prompt:"),
        "{shown}"
    );
    assert!(!shown.contains("How should AEL start?"), "{shown}");
    assert!(shown.contains("Use the ael-init skill to"), "{shown}");
    assert!(shown.contains("Use the ael-understand skill to"), "{shown}");
    assert!(shown.contains("Use the ael-code skill to"), "{shown}");
    assert!(shown.contains("Use the ael-edit skill to"), "{shown}");
    assert!(!shown.contains("✓ ael-init"), "{shown}");
    assert!(!shown.contains("Open in Workbench"), "{shown}");
    assert!(repo.path(".ael/kcl.mod").is_file());
    assert!(!repo.path(".ael/system.k").exists());
    assert!(repo.path(".agents/skills/ael-init/SKILL.md").is_file());
    assert!(!repo.path(".claude").exists());

    // Toggling Claude Code on in a fresh repo installs both skill sets and offers its hook.
    let toggled = setup_repo_with_source();
    let shown = setup_at_terminal(&toggled, &["--no-serve"], &["\x1b[B \r", "\r"], false);
    assert!(
        shown.contains("none detected (installed .agents/skills and .claude/skills)"),
        "{shown}"
    );
    assert!(shown.contains("ael hook install claude-code"), "{shown}");
    assert!(toggled.path(".claude/skills/ael-code/SKILL.md").is_file());

    // Machine-level ~/.claude pre-checks Claude Code automatically in a fresh repo.
    let machine_claude = setup_repo_with_source();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".claude")).unwrap();
    let shown = drive_setup_terminal(
        &machine_claude,
        &["--no-serve"],
        &[
            ("Install agent skills for:", "\r"),
            ("Apply these changes?", "\r"),
        ],
        false,
        Some(home.path()),
    );
    assert!(
        shown.contains(".claude/skills/ael-code/SKILL.md")
            && machine_claude
                .path(".claude/skills/ael-code/SKILL.md")
                .is_file(),
        "{shown}"
    );

    // Explicit --skills skips the interactive skill picker.
    let explicit = setup_repo_with_source();
    let shown = drive_setup_terminal(
        &explicit,
        &["--no-serve", "--skills", "auto"],
        &[("Apply these changes?", "\r")],
        false,
        None,
    );
    assert!(!shown.contains("Install agent skills for:"), "{shown}");
    assert!(!explicit.path(".claude").exists());
}

fn setup_at_terminal(repo: &TestRepo, args: &[&str], keys: &[&str], color: bool) -> String {
    let steps: Vec<_> = ["Install agent skills for:", "Apply these changes?"]
        .into_iter()
        .zip(keys.iter().copied())
        .collect();
    drive_setup_terminal(repo, args, &steps, color, None)
}

fn drive_setup_terminal(
    repo: &TestRepo,
    args: &[&str],
    steps: &[(&str, &str)],
    color: bool,
    home: Option<&Path>,
) -> String {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::io::Read as _;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    struct TerminalChild(std::process::Child);
    impl Drop for TerminalChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let isolated = tempfile::tempdir().unwrap();
    let default_home = isolated.path().join("home");
    let home = match home {
        Some(dir) => dir,
        None => {
            fs::create_dir(&default_home).unwrap();
            &default_home
        }
    };
    let bin = isolated.path().join("bin");
    fs::create_dir(&bin).unwrap();
    if let Some(paths) = std::env::var_os("PATH")
        && let Some(git) = std::env::split_paths(&paths)
            .map(|dir| dir.join("git"))
            .find(|path| path.is_file())
    {
        std::os::unix::fs::symlink(git, bin.join("git")).unwrap();
    }

    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    // rustix offers `CLOEXEC` for `openpt` on these systems only; macOS has no such flag.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    let flags = flags | OpenptFlags::CLOEXEC;
    let master = openpt(flags).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let mut command = ael(repo.root());
    command
        .arg("setup")
        .args(args)
        .env("HOME", home)
        .env("PATH", &bin)
        .env("TERM", "xterm-256color")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .stdin(terminal.try_clone().unwrap())
        .stdout(terminal.try_clone().unwrap())
        .stderr(terminal);
    if color {
        command.env_remove("NO_COLOR").env("CLICOLOR", "1");
    } else {
        command.env("NO_COLOR", "1");
    }
    let mut child = TerminalChild(command.spawn().unwrap());
    drop(command);
    let mut master = fs::File::from(master);
    let mut reader = master.try_clone().unwrap();
    let (send, receive) = mpsc::channel();
    let read = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            if send.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut transcript = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    for &(prompt, keys) in steps {
        while !String::from_utf8_lossy(&transcript).contains(prompt) {
            let chunk = receive
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|err| {
                    panic!(
                        "waiting for {prompt}: {err}\n{}",
                        String::from_utf8_lossy(&transcript)
                    )
                });
            transcript.extend(chunk);
        }
        master.write_all(keys.as_bytes()).unwrap();
    }
    loop {
        match receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(chunk) => transcript.extend(chunk),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(err) => panic!(
                "setup did not exit: {err}\n{}",
                String::from_utf8_lossy(&transcript)
            ),
        }
    }
    read.join().unwrap();
    let shown = String::from_utf8(transcript).unwrap();
    assert!(child.0.wait().unwrap().success(), "{shown}");
    shown
}

#[test]
fn cli_init_derives_manifest_name_and_auto_seeds_ignores() {
    let repo = TestRepo::non_git();
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"my-scanned-crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .write("src/lib.rs", "pub fn boot() {}\n")
    .write("fixtures/data.rs", "pub fn data() {}\n")
    .write("scratch/tmp.rs", "pub fn scratch() {}\n");

    let init_out = ael_stdout(repo.root(), &["init", "--ignore", "scratch/**"]);
    assert!(init_out.contains("kcl.mod"), "{init_out}");
    assert!(!repo.path(".ael/system.k").exists());

    let manifest = fs::read_to_string(repo.path(".ael/kcl.mod")).unwrap();
    assert!(
        manifest.contains("name = \"my_scanned_crate\""),
        "{manifest}"
    );
    assert!(manifest.contains("fixtures/**"), "{manifest}");
    assert!(manifest.contains("scratch/**"), "{manifest}");
    assert!(!run_ael(repo.root(), &["init"]).status.success());
}

#[test]
fn refused_pin_exits_1_and_leaves_the_pin_alone() {
    let repo = portable_repo();
    let root = repo.root().to_path_buf();
    let _guard = DaemonStopGuard { root: root.clone() };
    let pin_before = fs::read(repo.path(".ael/ael.pins")).unwrap();
    let assert_refused = |out: Output, why: &str| {
        assert_eq!(out.status.code(), Some(1), "{why}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("refusing to update `.ael/ael.pins`"),
            "{why}: {out:?}"
        );
        assert_eq!(
            fs::read(repo.path(".ael/ael.pins")).unwrap(),
            pin_before,
            "{why}"
        );
    };

    repo.spec("broken.k", "this is not kcl\n");
    assert_refused(run_ael(&root, &["pin"]), "spec does not compile");
    assert_refused(
        run_ael_with_daemon(&root, &["pin"]),
        "spec does not compile, through the daemon",
    );
    fs::remove_file(repo.path(".ael/broken.k")).unwrap();

    repo.write("src/lib.rs", "pub fn tock() {}\n");
    assert_refused(run_ael(&root, &["pin"]), "unresolved anchor");
}

#[test]
fn cli_pin_writes_signatures_not_bodies_and_check_reports_needs_pin() {
    let repo = portable_repo();
    let root = repo.root();

    // Missing pinfile: plain `check` passes with a `pin/needs-update` warning, `--strict` fails.
    // Removing the committed pin is a `.ael/` change, so both checks accept it.
    fs::remove_file(repo.path(".ael/ael.pins")).unwrap();
    assert_eq!(
        run_ael(root, &["check", "--allow-spec-edit"]).status.code(),
        Some(0)
    );
    let missing = run_ael(root, &["check", "--allow-spec-edit", "--strict", "--json"]);
    assert_eq!(missing.status.code(), Some(1));
    let missing: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing["diagnostics"][0]["rule"], "pin/needs-update");
    assert!(!repo.path(".ael/ael.pins").exists());

    // `pin` writes `.ael/ael.pins`; `--check` no longer exists.
    let pin_text = ael_stdout(root, &["pin"]);
    assert!(pin_text.contains(".ael/ael.pins"), "{pin_text}");
    assert!(repo.path(".ael/ael.pins").is_file());
    let pin_json: Value = serde_json::from_str(&ael_stdout(root, &["pin", "--json"])).unwrap();
    assert_eq!(pin_json["path"], ".ael/ael.pins");
    assert_eq!(pin_json["signatures"], 1);
    assert_eq!(run_ael(root, &["pin", "--check"]).status.code(), Some(2));
    assert_eq!(run_ael(root, &["check", "--strict"]).status.code(), Some(0));

    // A body edit changes nothing the pin file records: strict passes and repinning is a no-op.
    let before_bytes = fs::read(repo.path(".ael/ael.pins")).unwrap();
    repo.write("src/lib.rs", "pub fn tick() { let _x = 1; }\n");
    assert_eq!(run_ael(root, &["check", "--strict"]).status.code(), Some(0));
    assert!(ael_stdout(root, &["pin"]).contains("delta:     no changes"));
    assert_eq!(fs::read(repo.path(".ael/ael.pins")).unwrap(), before_bytes);
}

#[test]
fn pin_dry_run_previews_exact_deltas_without_writing_and_matches_uds_daemon() {
    let repo = TestRepo::new();
    let root = repo.root().to_path_buf();
    let _guard = DaemonStopGuard { root: root.clone() };
    ael_stdout(&root, &["init"]);
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .write("src/lib.rs", "pub fn compute(x: i32) -> i32 { x + 1 }\n")
    .write(
        "tests/compute.rs",
        "#[test]\nfn computes_increment() { assert_eq!(demo::compute(1), 2); }\n",
    )
    .spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") {
    title = "Core"
    statement = "Core computation."
}

ael.Operation(ref.component("core"), "compute") {
    title = "Compute"
    statement = "Computes increment."
}

impl.Bind(ref.component("core")) {
    code = [impl.glob("src/**")]
}

impl.Bind(ref.component("core").operation("compute")) {
    code = [impl.symbol("compute", "src/lib.rs")]
    verifiers = [impl.symbol("computes_increment", "tests/compute.rs")]
}
"#,
    );

    // 1. Initial dry-run before `.ael/ael.pins` exists must not create it.
    let dry_text = ael_stdout(&root, &["pin", "--dry-run"]);
    assert!(dry_text.contains("would write .ael/ael.pins"), "{dry_text}");
    assert!(!repo.root().join(".ael/ael.pins").exists());

    // 2. Write initial pins, then change the signature and verify dry-run matches real pin
    //    both locally and over the warm UDS daemon without mutating `.ael/ael.pins`.
    ael_stdout(&root, &["pin"]);
    let before_bytes = fs::read(repo.root().join(".ael/ael.pins")).unwrap();
    repo.write(
        "src/lib.rs",
        "pub fn compute(x: i64, y: i64) -> i64 { x + y }\n",
    );

    let local_preview: Value =
        serde_json::from_str(&ael_stdout(&root, &["pin", "--dry-run", "--json"])).unwrap();
    assert_eq!(
        fs::read(repo.root().join(".ael/ael.pins")).unwrap(),
        before_bytes,
        "local --dry-run must not modify .ael/ael.pins"
    );

    let _warm: Value = serde_json::from_str(&ael_daemon_stdout(&root, &["map", "--json"])).unwrap();
    let daemon_preview: Value =
        serde_json::from_str(&ael_daemon_stdout(&root, &["pin", "--dry-run", "--json"])).unwrap();
    assert_eq!(local_preview, daemon_preview);
    assert_eq!(
        fs::read(repo.root().join(".ael/ael.pins")).unwrap(),
        before_bytes,
        "daemon --dry-run must not modify .ael/ael.pins"
    );

    // Exercise the UDS RPC directly so a broken route cannot silently fall back to local.
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let status: Value =
            serde_json::from_str(&ael_daemon_stdout(&root, &["serve", "--status", "--json"]))
                .unwrap();
        assert_eq!(status["running"], true, "{status}");
        let mut socket = UnixStream::connect(status["socket"].as_str().unwrap()).unwrap();
        let timeout = Some(Duration::from_secs(5));
        socket.set_read_timeout(timeout).unwrap();
        socket.set_write_timeout(timeout).unwrap();
        let body = r#"{"dry_run":true}"#;
        write!(
            socket,
            "POST /_cli/pin HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        let (_, response_body) = response.split_once("\r\n\r\n").expect("HTTP body");
        let uds_preview: Value = serde_json::from_str(response_body).expect("UDS pin JSON");
        assert_eq!(local_preview, uds_preview);
        assert_eq!(
            fs::read(repo.root().join(".ael/ael.pins")).unwrap(),
            before_bytes,
            "direct UDS --dry-run must not modify .ael/ael.pins"
        );
    }

    let actual: Value = serde_json::from_str(&ael_stdout(&root, &["pin", "--json"])).unwrap();
    assert_eq!(local_preview, actual);

    // 3. Preview error wording should say "preview", not "update", on broken specs.
    repo.write("src/lib.rs", "pub fn renamed_away(x: i64) -> i64 { x }\n");
    let err = run_ael(&root, &["pin", "--dry-run"]);
    assert!(!err.status.success());
    let stderr = String::from_utf8_lossy(&err.stderr);
    assert!(
        stderr.contains("refusing to preview `.ael/ael.pins`"),
        "{stderr}"
    );
}

#[test]
fn pin_dry_run_previews_complete_delta_without_truncation() {
    let repo = TestRepo::new();
    let root = repo.root().to_path_buf();
    let _guard = DaemonStopGuard { root: root.clone() };
    let mut src = String::new();
    let mut spec = String::from(
        "import ael\nimport ael.impl\nimport ael.ref\n\nael.Component(\"core\") { title = \"Core\", statement = \"Core.\" }\nimpl.Bind(ref.component(\"core\")) { code = [impl.glob(\"src/**\")] }\n",
    );
    for i in 0..30 {
        src.push_str(&format!("pub fn op_{i}(x: i32) -> i32 {{ x + {i} }}\n"));
        spec.push_str(&format!(
            "ael.Operation(ref.component(\"core\"), \"op_{i}\") {{ title = \"Op {i}\", statement = \"Op {i}.\" }}\nimpl.Bind(ref.component(\"core\").operation(\"op_{i}\")) {{ code = [impl.symbol(\"op_{i}\", \"src/lib.rs\")] }}\n"
        ));
    }
    repo.with_kcl_mod("pin_delta", &[])
        .write(
            "Cargo.toml",
            "[package]\nname = \"pin_delta\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .write("src/lib.rs", &src)
        .spec("system.k", &spec);

    let dry_text = ael_stdout(&root, &["pin", "--dry-run"]);
    assert!(dry_text.contains("would write .ael/ael.pins"), "{dry_text}");
    assert_eq!(
        dry_text
            .lines()
            .filter(|line| line.starts_with("  - "))
            .count(),
        30,
        "{dry_text}"
    );
    assert!(!dry_text.contains("... and"), "{dry_text}");
    assert!(!repo.root().join(".ael/ael.pins").exists());

    let dry_json: Value =
        serde_json::from_str(&ael_stdout(&root, &["pin", "--dry-run", "--json"])).unwrap();
    assert_eq!(dry_json["delta"]["items"].as_array().unwrap().len(), 30);
    assert!(!repo.root().join(".ael/ael.pins").exists());

    let _warm: Value = serde_json::from_str(&ael_daemon_stdout(&root, &["map", "--json"])).unwrap();
    let daemon_json: Value =
        serde_json::from_str(&ael_daemon_stdout(&root, &["pin", "--dry-run", "--json"])).unwrap();
    assert_eq!(dry_json, daemon_json);
    assert!(!repo.root().join(".ael/ael.pins").exists());

    let applied: Value = serde_json::from_str(&ael_stdout(&root, &["pin", "--json"])).unwrap();
    assert_eq!(dry_json, applied);
}

#[test]
fn doctor_fails_without_a_corpus_and_leaves_the_repo_untouched() {
    let repo = TestRepo::new();
    let out = run_doctor(&repo, &["--json"], 1);
    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["ok"], false);
    let corpus = doctor_check(&report, "corpus");
    assert_eq!(corpus["status"], "fail");
    assert_eq!(corpus["fix"], "ael setup");
    assert_eq!(doctor_check(&report, "git")["status"], "warn");
    assert!(!repo.path(".ael").exists());
}

#[test]
fn doctor_verifies_an_initialized_pinned_and_integrated_workspace() {
    let repo = initialized_doctor_repo();
    ael_stdout(repo.root(), &["pin"]);
    ael_stdout(repo.root(), &["hook", "install", "all"]);
    fs::remove_dir_all(repo.path(".ael/.gen")).unwrap();

    let out = run_doctor(&repo, &["--json", "--pretty"], 0);
    assert!(out.starts_with(b"{\n  \"ok\": true,"));
    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["ok"], true);
    for id in [
        "kcl",
        "git",
        "corpus",
        "pin",
        "claude_code",
        "git_pre_commit",
        "daemon",
    ] {
        let check = doctor_check(&report, id);
        assert_eq!(check["status"], "ok", "{check}");
        assert!(check.get("fix").is_none(), "{check}");
    }
    assert_eq!(
        doctor_check(&report, "corpus")["detail"],
        "1 entity compiled"
    );
    assert!(
        doctor_check(&report, "daemon")["detail"]
            .as_str()
            .unwrap()
            .contains("idle/on-demand")
    );
}

#[test]
fn doctor_checks_project_skills_without_hooks() {
    let repo = initialized_doctor_repo();
    ael_stdout(repo.root(), &["skill", "install", "--all"]);
    let check = || {
        let report: Value = serde_json::from_slice(&run_doctor(&repo, &["--json"], 0)).unwrap();
        doctor_check(&report, "skill").clone()
    };
    assert_eq!(check()["status"], "ok");
    repo.write(LEGACY, &managed_skill("legacy"));
    repo.write(".agents/skills/ael-init/SKILL.md", &managed_skill("old"));
    repo.write(".claude/skills/ael-code/SKILL.md", "external");
    fs::remove_file(repo.path(".claude/skills/ael-edit/SKILL.md")).unwrap();
    let health = check();
    assert_eq!(health["status"], "warn");
    for issue in ["legacy", "stale", "externally managed", "missing"] {
        assert!(
            health["detail"].as_str().unwrap().contains(issue),
            "{health}"
        );
    }
}

#[test]
fn doctor_warns_about_uncommitted_spec_changes() {
    let repo = initialized_doctor_repo();
    repo.spec(
        "extra.k",
        "import ael\nael.Component(\"extra\") { title = \"Fixture\", statement = \"Untracked component.\" }\n",
    );
    let report: Value = serde_json::from_slice(&run_doctor(&repo, &["--json"], 0)).unwrap();
    let changes = doctor_check(&report, "spec_changes");
    assert_eq!(changes["status"], "warn");
    assert_eq!(changes["fix"], "ael diff");
}

#[test]
fn doctor_warns_when_installed_hooks_cannot_find_ael() {
    let repo = portable_repo();
    // Only `git` is reachable: AEL embeds KCL, so doctor must not need a `kcl` binary.
    let bin = path_with_only_git();
    let doctor = || {
        let out = ael(repo.root())
            .env("HOME", bin.path())
            .env("PATH", bin.path())
            .arg("doctor")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    for hook in ["claude-code", "git-pre-commit"] {
        ael_stdout(repo.root(), &["hook", "install", hook, "--bin", ael_bin()]);
        let text = doctor();
        assert!(!text.contains("ael is not on PATH"), "{text}");

        ael_stdout(repo.root(), &["hook", "install", hook]);
        let text = doctor();
        assert!(
            text.lines()
                .any(|line| line.starts_with("[WARN]") && line.contains("ael is not on PATH")),
            "{text}"
        );
        ael_stdout(repo.root(), &["hook", "uninstall", hook]);
    }
}

#[test]
fn doctor_reports_broken_kcl_in_the_corpus() {
    let repo = initialized_doctor_repo();
    repo.spec("broken.k", "broken = [\n");

    let out = run_doctor(&repo, &["--json"], 1);
    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["ok"], false);
    let corpus = doctor_check(&report, "corpus");
    assert_eq!(corpus["status"], "fail");
    let detail = corpus["detail"].as_str().unwrap();
    assert!(
        detail.contains("compile") && detail.contains("broken.k"),
        "{detail}"
    );
}

#[test]
fn doctor_reports_a_disabled_daemon_without_failing() {
    let repo = initialized_doctor_repo();

    let out = run_doctor(&repo, &["--no-daemon"], 0);
    let report = String::from_utf8(out).unwrap();
    assert!(
        report.contains("disabled") && report.contains("--no-daemon"),
        "{report}"
    );
    assert!(
        report
            .lines()
            .filter(|line| line.contains("[OK]"))
            .all(|line| !line.contains("Next:"))
    );
}

#[test]
fn doctor_warns_when_the_pin_drifts() {
    let repo = portable_repo();
    ael_stdout(repo.root(), &["pin"]);
    repo.write("src/lib.rs", "pub fn tick(_x: i32) {}\n");

    let out = run_doctor(&repo, &["--json"], 0);
    let report: Value = serde_json::from_slice(&out).unwrap();
    let pin = doctor_check(&report, "pin");
    assert_eq!(pin["status"], "warn");
    assert_eq!(pin["fix"], "ael pin");
}

fn initialized_doctor_repo() -> TestRepo {
    let mut repo = TestRepo::new();
    repo.write("src/lib.rs", "pub fn tick() {}\n");
    ael_stdout(repo.root(), &["init"]);
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Core", statement = "Main crate." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
"#,
    );
    repo.commit("initialize workspace");
    repo
}

fn doctor_check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id}: {report}"))
}

fn run_doctor(repo: &TestRepo, args: &[&str], code: i32) -> Vec<u8> {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn snapshot(dir: &Path, generated: &Path, files: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path == generated {
                continue;
            }
            if entry.file_type().unwrap().is_dir() {
                snapshot(&path, generated, files);
                files.insert(path, None);
            } else {
                files.insert(path.clone(), Some(fs::read(path).unwrap()));
            }
        }
    }

    let isolated = tempfile::tempdir().unwrap();
    let generated = repo.path(".ael/.gen");
    let mut before = BTreeMap::new();
    snapshot(repo.root(), &generated, &mut before);
    let out = Command::new(ael_bin())
        .current_dir(repo.root())
        .env("XDG_RUNTIME_DIR", isolated.path())
        .env("HOME", isolated.path())
        .env("TMPDIR", isolated.path())
        .env("XDG_DATA_HOME", isolated.path())
        .env_remove("KCL_PKG_PATH")
        .env_remove("AEL_BASE")
        // Exercise the default auto-start policy to catch daemon lifecycle regressions.
        .env_remove("AEL_NO_DAEMON")
        .arg("doctor")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut after = BTreeMap::new();
    snapshot(repo.root(), &generated, &mut after);
    assert_eq!(after, before, "doctor changed the workspace");
    let created: Vec<_> = fs::read_dir(isolated.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(
        created.is_empty(),
        "doctor created home or runtime entries: {created:?}"
    );
    out.stdout
}

fn run_ael_with_daemon(root: &Path, args: &[&str]) -> Output {
    ael_daemon(root).args(args).output().expect("spawn ael")
}

fn ael_daemon_stdout(root: &Path, args: &[&str]) -> String {
    success_stdout(run_ael_with_daemon(root, args), args)
}

struct DaemonStopGuard {
    root: std::path::PathBuf,
}

impl Drop for DaemonStopGuard {
    fn drop(&mut self) {
        let _ = ael_daemon(&self.root).args(["serve", "--stop"]).output();
    }
}

#[test]
fn contract_large_repeated_path_batch_matches_local_over_uds() {
    let repo = portable_repo();
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };
    ael_daemon_stdout(root, &["check", "--json"]);

    let args = ["contract", "-", "--stdin-format", "json", "--json"];
    let path = format!("{}src//lib.rs", "./".repeat(500));
    let mut paths = vec![path; 2_200];
    paths.extend(["src/new.rs".into(), "src\\lib.rs".into()]);
    let input = serde_json::to_vec(&paths).unwrap();
    assert!(input.len() > 2 * 1024 * 1024);
    let local = ael_with_stdin(root, &args, br#"["src/lib.rs","src/new.rs"]"#, None);
    assert!(local.status.success(), "{local:?}");
    let daemon = pipe_ael(ael_daemon(root).args(args), &input);
    assert!(daemon.status.success(), "{daemon:?}");
    assert_eq!(daemon.stdout, local.stdout);
}

#[test]
fn uds_accepts_json_bodies_above_the_default_axum_limit() {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let repo = portable_repo();
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };
    ael_daemon_stdout(root, &["check", "--json"]);
    let status: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["serve", "--status", "--json"])).unwrap();
    let mut socket = UnixStream::connect(status["socket"].as_str().unwrap()).unwrap();
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout).unwrap();
    socket.set_write_timeout(timeout).unwrap();

    let body = format!(
        "{{\"paths\":[\"src/lib.rs\"]}}{}",
        " ".repeat(2 * 1024 * 1024)
    );
    write!(
        socket,
        "POST /_cli/contracts HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ).unwrap();
    // A server rejecting the length can reply before the client finishes writing.
    let sent = socket.write_all(body.as_bytes());
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    sent.unwrap();
    assert!(response.contains("\"file\":\"src/lib.rs\""), "{response}");
}

fn http_request(addr: &str, method: &str, path: &str) -> (u16, String, Value) {
    let (status, _head, body) = http_raw_request(addr, method, path);
    let json: Value = serde_json::from_str(&body)
        .unwrap_or_else(|err| panic!("invalid JSON for {method} {path} ({status}): {err}\n{body}"));
    (status, body, json)
}

#[test]
fn per_worktree_daemon_auto_starts_serves_cli_and_stops_cleanly() {
    let repo = portable_repo();
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };

    let check_json: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["check", "--json"])).unwrap();
    assert_eq!(check_json["status"], "evaluated");
    assert!(check_json.get("role").is_none(), "{check_json}");

    let status_out = ael_daemon_stdout(root, &["serve", "--status"]);
    assert!(status_out.contains("ael server running"), "{status_out}");

    let status_json: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["serve", "--status", "--json"])).unwrap();
    assert!(status_json["pid"].as_u64().is_some());
    assert!(
        status_json["binary_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    let socket_path = std::path::PathBuf::from(
        status_json["socket"]
            .as_str()
            .expect("status socket string"),
    );
    assert!(socket_path.exists(), "server socket should exist");
    let runtime_dir = socket_path.parent().expect("socket parent dir");
    let daemon_json_path = runtime_dir.join("daemon.json");
    assert!(
        daemon_json_path.is_file(),
        "daemon.json should live beside socket"
    );
    // `.ael/.gen/` stays strictly compiler-owned (no runtime socket or metadata files).
    assert!(!repo.path(".ael/.gen/ael.sock").exists());
    assert!(!repo.path(".ael/.gen/daemon.json").exists());
    assert!(!repo.path(".ael/.gen/daemon.lock").exists());

    let map_json: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["map", "--json"])).unwrap();
    assert_eq!(map_json["total_entities"], 2);

    let all_json: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["inspect", "--all", "--json"])).unwrap();
    assert_eq!(all_json["view"], "query");
    assert_eq!(all_json["matches"].as_array().map(Vec::len), Some(2));

    let history_json: Value = serde_json::from_str(&ael_daemon_stdout(
        root,
        &["history", "component.fixture", "--json"],
    ))
    .unwrap();
    let history_json = &history_json["items"][0]["history"];
    assert_eq!(history_json["entity"]["kind"], "component");
    assert_eq!(history_json["entity"]["id"], "fixture");

    let context_json: Value = serde_json::from_str(&ael_daemon_stdout(
        root,
        &["inspect", "operation.fixture::tick", "--json"],
    ))
    .unwrap();
    assert!(
        context_json["entities"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "{context_json}"
    );

    let diff_json: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["diff", "--json"])).unwrap();
    assert_eq!(diff_json["base"], "HEAD");
    assert_eq!(diff_json["head"]["kind"], "worktree");

    // Without a pinfile the daemon's accepted strict check fails on `pin/needs-update`;
    // `/_cli/pin` records the new signature, and the strict check passes once accepted.
    fs::remove_file(repo.path(".ael/ael.pins")).unwrap();
    let missing_pin =
        run_ael_with_daemon(root, &["check", "--allow-spec-edit", "--strict", "--json"]);
    assert_eq!(missing_pin.status.code(), Some(1), "{missing_pin:?}");
    let missing_json: Value = serde_json::from_slice(&missing_pin.stdout).unwrap();
    assert_eq!(missing_json["diagnostics"][0]["rule"], "pin/needs-update");

    repo.write("src/lib.rs", "pub fn tick(_x: i32) {}\n");
    let pin_json: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["pin", "--json"])).unwrap();
    assert_eq!(pin_json["path"], ".ael/ael.pins");

    // Daemon `/_cli/check` enforces spec/readonly with exit code 3 until accepted.
    let violation = run_ael_with_daemon(root, &["check", "--strict"]);
    assert_eq!(
        violation.status.code(),
        Some(3),
        "expected daemon check to exit 3 on uncommitted .ael/ael.pins: {violation:?}"
    );
    assert!(
        String::from_utf8_lossy(&violation.stdout).contains("spec/readonly"),
        "{}",
        String::from_utf8_lossy(&violation.stdout)
    );
    let accepted = run_ael_with_daemon(root, &["check", "--strict", "--allow-spec-edit"]);
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");

    let stop_out = ael_daemon_stdout(root, &["serve", "--stop"]);
    assert!(stop_out.contains("Stopped ael server"), "{stop_out}");

    let post_stop_status = run_ael_with_daemon(root, &["serve", "--status"]);
    assert!(!post_stop_status.status.success());
    assert!(!socket_path.exists(), "socket should be cleaned up");
    assert!(
        !daemon_json_path.exists(),
        "daemon.json should be cleaned up"
    );
}

#[test]
fn serve_self_exits_when_worktree_is_deleted() {
    use std::time::{Duration, Instant};

    let repo = portable_repo();
    let root = repo.root().to_path_buf();
    let mut child = Command::new(ael_bin())
        .env_remove("AEL_BASE")
        .arg("--root")
        .arg(&root)
        .args(["serve", "--uds-only"])
        .env_remove("AEL_NO_DAEMON")
        .env("AEL_DAEMON_WATCHDOG_MS", "100")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ael serve --uds-only");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if run_ael_with_daemon(&root, &["serve", "--status"])
            .status
            .success()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for server startup"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Drop the temp repo (deleting the worktree and `.ael/`).
    drop(repo);

    let exit_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().expect("poll server exit") {
            assert!(
                status.success(),
                "server should exit cleanly on deleted worktree: {status}"
            );
            break;
        }
        if Instant::now() >= exit_deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("server failed to self-exit after worktree deletion");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn http_serve_rejects_untrusted_hosts() {
    let repo = portable_repo();
    let (_server, addr) = spawn_http_server(repo.root(), &[]);
    let path = "/api/workspaces";
    for host in [
        "evil.example.com",
        "localhost.evil.example.com",
        "unconfigured.tailnet.ts.net",
        "localhost:invalid",
        "evil.example.com@localhost",
    ] {
        let (status, head, body) = http_raw_request_with_host(&addr, "GET", path, host);
        assert_eq!(status, 403, "{host}: {head}\n{body}");
    }
    for host in [
        "127.0.0.1:5273",
        "localhost:5273",
        "[::1]:5273",
        "LOCALHOST",
    ] {
        let (status, head, body) = http_raw_request_with_host(&addr, "GET", path, host);
        assert_eq!(status, 200, "{host}: {head}\n{body}");
    }
}

#[test]
fn ael_ui_http_api_serves_reports_relativizes_paths_and_enforces_boundaries() {
    use std::fmt::Write as _;

    let mut repo = portable_repo();
    let mut big = String::new();
    for i in 1..=1000 {
        writeln!(big, "// {i}").unwrap();
    }
    repo.write("src/big.rs", &big);
    repo.write("src/lib.rs", "pub fn tick() {}\npub fn tock() {}\n");
    repo.write(".gitignore", "src/escape.txt\n");
    repo.commit("feat: add big file and update lib");

    let outside = tempfile::TempDir::new().unwrap();
    let secret_path = outside.path().join("secret.txt");
    fs::write(&secret_path, "top secret\n").unwrap();
    std::os::unix::fs::symlink(&secret_path, repo.path("src/escape.txt")).unwrap();

    let root = repo.root();
    let (_guard, addr) = spawn_http_server(root, &[std::ffi::OsStr::new("--api-only")]);

    let canonical_root = root.canonicalize().unwrap().to_string_lossy().into_owned();

    let (status, _, body) = http_request(&addr, "GET", "/api/workspaces");
    assert_eq!(status, 200);
    assert_eq!(body["workspaces"], json!(["self"]));

    let (status, raw, body) = http_request(&addr, "GET", "/api/w/self/graph");
    assert_eq!(status, 200);
    assert_eq!(body["view"], "query");
    assert_eq!(body["matches"].as_array().map(Vec::len), Some(2));
    assert!(
        !raw.contains(&canonical_root),
        "graph response leaked canonical root {canonical_root}: {raw}"
    );

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/map");
    assert_eq!(status, 200);
    assert_eq!(body["components"][0]["id"], "fixture");
    assert_eq!(body["total_entities"], 2);

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/check");
    assert_eq!(status, 200);
    assert_eq!(body["status"], "evaluated");

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/history/component.fixture");
    assert_eq!(status, 200);
    assert_eq!(body["entity"]["kind"], "component");
    assert_eq!(body["entity"]["id"], "fixture");

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/history/operation.no_such");
    assert_eq!(status, 404);
    assert_eq!(body["error"]["code"], "entity_not_found");

    let (status, _, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/context/operation.fixture%3A%3Atick?scope=essential",
    );
    assert_eq!(status, 200);
    assert_eq!(body["scope"], "essential");

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/diff?a=HEAD~1&b=HEAD");
    assert_eq!(status, 200);
    assert_eq!(body["base"], "HEAD~1");
    assert_eq!(body["head"]["kind"], "revision");

    let (status, _, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/source?file=src%2Fbig.rs&start=10&end=5000",
    );
    assert_eq!(status, 200);
    assert_eq!(body["start"], 10);
    assert_eq!(body["end"], 409);
    assert_eq!(body["lines"].as_array().map(Vec::len), Some(400));

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/git");
    assert_eq!(status, 200);
    assert_eq!(body["dirty"], false);
    assert!(body["head"].as_str().is_some_and(|s| !s.is_empty()));

    let (status, _, body) = http_request(&addr, "GET", "/api/w/nope/graph");
    assert_eq!(status, 404);
    assert_eq!(body["error"]["code"], "unknown_workspace");

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/history/operation.x%3Brm");
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "bad_request");

    let (status, _, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/context/operation.fixture%3A%3Atick?scope=unknown",
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "bad_request");

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/diff?a=-HEAD");
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "bad_request");

    let (status, raw, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/source?file=src%2Fescape.txt&start=1&end=2",
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "invalid_input");
    assert!(
        !raw.contains("secret"),
        "escape response leaked secret: {raw}"
    );

    let (status, _, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/source?file=.git%2Fconfig&start=1&end=2",
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "invalid_input");

    let (status, _, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/source?file=src%2Fmissing.rs&start=1&end=2",
    );
    assert_eq!(status, 404);
    assert_eq!(body["error"]["code"], "file_not_found");

    let (status, _, body) = http_request(
        &addr,
        "GET",
        "/api/w/self/source?file=src%2Fbig.rs&start=5&end=2",
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "bad_request");

    let (status, _, body) = http_request(&addr, "GET", "/api/w/self/nope");
    assert_eq!(status, 404);
    assert_eq!(body["error"]["code"], "not_found");

    let (status, _, body) = http_request(&addr, "POST", "/api/w/self/graph");
    assert_eq!(status, 405);
    assert_eq!(body["error"]["code"], "method_not_allowed");
}

#[test]
fn serve_static_serves_spa_assets_and_returns_404_for_missing_assets() {
    let repo = portable_repo();
    let root = repo.root();
    let ui_dir = tempfile::TempDir::new().unwrap();
    fs::write(
        ui_dir.path().join("index.html"),
        "<html><body>SPA</body></html>",
    )
    .unwrap();
    fs::create_dir_all(ui_dir.path().join("assets")).unwrap();
    fs::write(ui_dir.path().join("assets/app.js"), "console.log('ael');\n").unwrap();

    let (_guard, addr) = spawn_http_server(
        root,
        &[std::ffi::OsStr::new("--ui-dir"), ui_dir.path().as_os_str()],
    );

    let (status, head, body) = http_raw_request(&addr, "GET", "/w/self");
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"), "{head}");
    assert!(body.contains("SPA"), "{body}");

    // Dotted entity keys in SPA routes must still serve index.html.
    let (status, head, body) = http_raw_request(&addr, "GET", "/w/self/component.engine");
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"), "{head}");
    assert!(body.contains("SPA"), "{body}");

    let (status, head, body) = http_raw_request(&addr, "GET", "/assets/app.js");
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase().contains("application/javascript"),
        "{head}"
    );
    assert!(body.contains("console.log('ael')"), "{body}");

    let (status, _, _) = http_raw_request(&addr, "GET", "/assets/missing.js");
    assert_eq!(status, 404);

    let (status, _, _) = http_raw_request(&addr, "GET", "/favicon.ico");
    assert_eq!(status, 404);
}

#[test]
fn serve_tailscale_rejects_explicit_host_and_uds_only_refuses_duplicate_live_server() {
    let conflict = Command::new(ael_bin())
        .env_remove("AEL_BASE")
        .args(["serve", "--host", "0.0.0.0", "--tailscale"])
        .output()
        .expect("run ael serve --host 0.0.0.0 --tailscale");
    assert!(!conflict.status.success());
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        stderr.contains("--host") && stderr.contains("--tailscale"),
        "expected clap conflict error, got: {stderr}"
    );

    let repo = portable_repo();
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };
    let _ = ael_daemon_stdout(root, &["check", "--json"]);

    let duplicate = Command::new(ael_bin())
        .env_remove("AEL_BASE")
        .arg("--root")
        .arg(root)
        .args(["serve", "--uds-only"])
        .env_remove("AEL_NO_DAEMON")
        .output()
        .expect("run duplicate ael serve --uds-only");
    assert!(!duplicate.status.success());
    let dup_stderr = String::from_utf8_lossy(&duplicate.stderr);
    assert!(
        dup_stderr.contains("already running"),
        "expected duplicate server error, got: {dup_stderr}"
    );
}

#[cfg(unix)]
#[test]
fn runtime_dir_uses_uid_scoped_tmp_fallback_with_0700_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let repo = portable_repo();
    let root = repo.root();
    let tmp_base = tempfile::TempDir::new().unwrap();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };

    let output = ael_daemon(root)
        .env_remove("XDG_RUNTIME_DIR")
        .env("TMPDIR", tmp_base.path())
        .args(["check", "--json"])
        .output()
        .expect("run ael check without XDG_RUNTIME_DIR");
    assert!(
        output.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status_out = ael_daemon(root)
        .env_remove("XDG_RUNTIME_DIR")
        .env("TMPDIR", tmp_base.path())
        .args(["serve", "--status", "--json"])
        .output()
        .expect("run ael serve --status");
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let sock_path = std::path::PathBuf::from(status_json["socket"].as_str().unwrap());
    let worktree_dir = sock_path.parent().unwrap();
    let uid_dir = worktree_dir.parent().unwrap();
    let expected_prefix = format!("ael-{}", rustix::process::getuid().as_raw());
    assert_eq!(
        uid_dir.file_name().and_then(|n| n.to_str()),
        Some(expected_prefix.as_str())
    );
    assert_eq!(
        fs::metadata(uid_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(worktree_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let _ = ael_daemon(root)
        .env_remove("XDG_RUNTIME_DIR")
        .env("TMPDIR", tmp_base.path())
        .args(["serve", "--stop"])
        .output();
}

#[test]
fn daemon_replaces_stale_binary_id_server_and_deduplicates_racing_auto_start() {
    use std::sync::{Arc, Barrier};

    // 1. Four concurrent cold CLI calls behind a barrier converge on one live daemon.
    let repo = portable_repo();
    let root = repo.root().to_path_buf();
    let _guard = DaemonStopGuard { root: root.clone() };

    let barrier = Arc::new(Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let r = root.clone();
            let b = Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                let out = ael_daemon_stdout(&r, &["check", "--json"]);
                let val: Value = serde_json::from_str(&out).unwrap();
                assert_eq!(val["status"], "evaluated");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("racing CLI thread panicked");
    }

    let first_status: Value =
        serde_json::from_str(&ael_daemon_stdout(&root, &["serve", "--status", "--json"])).unwrap();
    let first_pid = first_status["pid"].as_u64().expect("initial daemon pid");
    let (_binary_dir, binary) = alternate_ael_binary();
    let out = Command::new(&binary)
        .current_dir(&root)
        .env_remove("AEL_NO_DAEMON")
        .env_remove("AEL_BASE")
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let after_replace: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(after_replace["status"], "evaluated");

    let second_status: Value =
        serde_json::from_str(&ael_daemon_stdout(&root, &["serve", "--status", "--json"])).unwrap();
    assert_ne!(
        second_status["pid"].as_u64().unwrap(),
        first_pid,
        "stale binary_id server must be replaced with a fresh daemon PID"
    );
    assert!(
        second_status["binary_id"]
            .as_str()
            .unwrap()
            .contains(binary.canonicalize().unwrap().to_str().unwrap())
    );
}

#[test]
fn gate_script_fails_on_pr_errors_and_accepts_pr_spec_changes_with_a_summary() {
    let mut repo = portable_repo();
    let root = repo.root().to_path_buf();

    // Pin baseline and commit as the trusted base.
    assert!(run_ael(&root, &["pin"]).status.success());
    let base_sha = repo.commit("base pinned");

    // 1. A PR that adds an unowned source file fails `scripts/gate.sh --spec-only`.
    repo.write("extra/unowned.rs", "pub fn sneaky() {}\n");
    repo.commit("pr adding an unowned file");

    let gate_script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/gate.sh")
        .canonicalize()
        .expect("locate scripts/gate.sh");
    let summary_file = repo.path("step_summary.md");

    let gate_fail = Command::new("bash")
        .arg(&gate_script)
        .arg("--spec-only")
        .env("AEL_GATE_ROOT", &root)
        .env("AEL_BIN", ael_bin())
        .env("AEL_BASE", &base_sha)
        .env_remove("AEL_DIFF_OUT")
        .env("GITHUB_STEP_SUMMARY", &summary_file)
        .output()
        .expect("run gate.sh --spec-only");
    assert!(
        !gate_fail.status.success(),
        "PR adding an unowned file must fail gate.sh:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&gate_fail.stdout),
        String::from_utf8_lossy(&gate_fail.stderr),
    );

    // 2. Remove the unowned file and reword an entity statement on the PR (review required).
    //    `gate.sh --spec-only` accepts the `.ael/` change against `AEL_BASE` and passes while
    //    writing `$GITHUB_STEP_SUMMARY` and `::warning::`.
    fs::remove_file(repo.path("extra/unowned.rs")).unwrap();
    let monotonic = r#"import ael
import ael.impl
import ael.ref

ael.Component("fixture") {
    title = "Fixture", statement = "Fixture component."
    preserves = [ref.invariant("monotonic")]
}
ael.Operation(ref.component("fixture"), "tick") { title = "Fixture", statement = "Advance clock." }
ael.Invariant("monotonic") {
    category = "safety"
    title = "Fixture", statement = "Clock strictly advances."
    scope = [ref.component("fixture")]
}
impl.Bind(ref.component("fixture")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("fixture").operation("tick")) {
    code = [impl.symbol("tick", file = "src/lib.rs")]
}
impl.Bind(ref.invariant("monotonic")) { verifiers = [impl.file("src/lib.rs")] }
"#;
    repo.spec("system.k", monotonic);
    assert!(run_ael(&root, &["pin"]).status.success());
    let base2 = repo.commit("add invariant");
    repo.spec(
        "system.k",
        &monotonic.replace(
            "Clock strictly advances.",
            "Clock strictly advances on every tick.",
        ),
    );
    repo.commit("reword invariant statement");

    let gate_ok = Command::new("bash")
        .arg(&gate_script)
        .arg("--spec-only")
        .env("AEL_GATE_ROOT", &root)
        .env("AEL_BIN", ael_bin())
        .env("AEL_BASE", &base2)
        .env("AEL_DIFF_OUT", repo.path("review.json"))
        .env("GITHUB_STEP_SUMMARY", &summary_file)
        .output()
        .expect("run gate.sh --spec-only for statement edit");
    let ok_stdout = String::from_utf8_lossy(&gate_ok.stdout);
    assert!(
        gate_ok.status.success(),
        "statement edit should pass gate.sh:\nstdout: {ok_stdout}\nstderr: {}",
        String::from_utf8_lossy(&gate_ok.stderr)
    );
    assert!(
        ok_stdout.contains("::warning::AEL diff requires review"),
        "expected GitHub warning annotation:\n{ok_stdout}"
    );
    let artifact: Value =
        serde_json::from_slice(&fs::read(repo.path("review.json")).unwrap()).unwrap();
    assert_eq!(artifact["status"], "review");
    let body = artifact["body"].as_str().unwrap();
    assert!(body.contains("Clock strictly advances on every tick."));
    assert!(!body.contains("Invariant impact"));
    let summary_text = fs::read_to_string(&summary_file).expect("read GITHUB_STEP_SUMMARY");
    assert!(
        summary_text.contains("Contract text changed — review required"),
        "expected diff summary written to GITHUB_STEP_SUMMARY:\n{summary_text}"
    );
}

#[test]
fn serve_status_json_emits_structured_json_when_stopped_and_running() {
    let repo = portable_repo();
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };

    // 1. Stopped daemon: `--status --json` emits valid JSON with running=false and exits 1.
    let stopped = run_ael_with_daemon(root, &["serve", "--status", "--json"]);
    assert_eq!(
        stopped.status.code(),
        Some(1),
        "stopped serve --status --json must exit 1: {stopped:?}"
    );
    let stopped_json: Value = serde_json::from_slice(&stopped.stdout).unwrap_or_else(|e| {
        panic!(
            "stopped serve --status --json must emit valid JSON: {e}\nstdout: {}",
            String::from_utf8_lossy(&stopped.stdout)
        )
    });
    assert_eq!(stopped_json["running"], false);
    assert!(stopped_json["root"].as_str().is_some());
    assert!(stopped_json["socket"].is_null());
    assert!(stopped_json["pid"].is_null());

    // 2. Start daemon via normal check, then `--status --json` emits running=true and exits 0.
    let _ = ael_daemon_stdout(root, &["check", "--json"]);
    let running = run_ael_with_daemon(root, &["serve", "--status", "--json"]);
    assert_eq!(
        running.status.code(),
        Some(0),
        "running serve --status --json must exit 0: {running:?}"
    );
    let running_json: Value = serde_json::from_slice(&running.stdout).expect("running JSON");
    assert_eq!(running_json["running"], true);
    assert!(running_json["pid"].as_u64().is_some());
    assert!(running_json["socket"].as_str().is_some());
}

#[test]
fn cli_and_daemon_verdict_parity_with_and_without_acceptance() {
    let mut repo = portable_repo();
    let root = repo.root().to_path_buf();
    let _guard = DaemonStopGuard { root: root.clone() };

    // Pin so we can test clean, signature drift, and unauthorized `.ael/` edits.
    assert!(run_ael(&root, &["pin"]).status.success());
    repo.commit("pin");

    let assert_parity = |label: &str, accept: bool, expect_exit: i32| {
        let args: &[&str] = if accept {
            &["check", "--allow-spec-edit", "--strict", "--json"]
        } else {
            &["check", "--strict", "--json"]
        };
        let direct = run_ael(&root, args);
        let daemon = run_ael_with_daemon(&root, args);
        let acceptance = if accept { "accepted" } else { "default" };

        assert_eq!(
            direct.status.code(),
            Some(expect_exit),
            "{label} ({acceptance}) direct exit"
        );
        assert_eq!(
            daemon.status.code(),
            Some(expect_exit),
            "{label} ({acceptance}) daemon exit"
        );

        let direct_json: Value = serde_json::from_slice(&direct.stdout).unwrap();
        let daemon_json: Value = serde_json::from_slice(&daemon.stdout).unwrap();
        for (name, val) in [("direct", &direct_json), ("daemon", &daemon_json)] {
            assert!(val.get("role").is_none(), "{label} {name} role");
            assert_eq!(
                val["status"], direct_json["status"],
                "{label} {name} status mismatch"
            );
            assert_eq!(
                val["diagnostics"].as_array().map(Vec::len),
                direct_json["diagnostics"].as_array().map(Vec::len),
                "{label} {name} diagnostics count mismatch"
            );
        }
    };

    // Scenario A: clean repo passes either way across CLI and daemon.
    assert_parity("clean", true, 0);
    assert_parity("clean", false, 0);

    // Scenario B: a signature edit is `drift/signature-changed` (exit 1) either way.
    repo.write("src/lib.rs", "pub fn tick(_x: i32) {}\n");
    assert_parity("signature-drift", true, 1);
    assert_parity("signature-drift", false, 1);

    // Scenario C: an unaccepted `.ael/` edit exits 3 (`spec/readonly`), while an accepted
    // one still fails with exit 1 on signature drift.
    repo.spec(
        "extra.k",
        "import ael\nael.Assumption(\"tmp\") { title = \"Fixture\", statement = \"Temp.\" if_broken = \"Fix.\" }\n",
    );
    assert_parity("spec-edit", false, 3);
    assert_parity("spec-edit", true, 1);
}

#[test]
fn daemon_and_local_inspect_contract_and_scoped_scan_parity() {
    let mut repo = TestRepo::new();
    let _guard = DaemonStopGuard {
        root: repo.root().to_path_buf(),
    };
    let checks_src: String = (0..12)
        .map(|i| format!("#[test]\nfn chk_{i:02}() {{}}\n"))
        .collect();
    repo.with_kcl_mod("repo", &[])
        .write(
        "src/journal/writer.rs",
        "pub fn append() {}\npub(crate) fn maintenance() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn journal_inline_test() {}\n}\n",
    )
    .write("src/other/mod.rs", "pub fn noop() {}\n")
    .write("tests/suite.rs", &checks_src)
    .spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("journal") { title = "Fixture", statement = "WAL writer." }
impl.Bind(ref.component("journal")) { code = [impl.glob("src/journal/**")] }

ael.Component("other") { title = "Fixture", statement = "Other." }
impl.Bind(ref.component("other")) { code = [impl.glob("src/other/**")] }

ael.Operation(ref.component("journal"), "append") {
    title = "Fixture", statement = "Appends a batch."
    effects = ael.EffectSpec { forbids = ["unsafe"] }
}
impl.Bind(ref.component("journal").operation("append")) {
    code = [impl.symbol("journal::writer::append")]
    verifiers = [impl.symbol("tests::suite::chk_11")]
}

ael.Invariant("wal_durable") {
    category = "safety"
    scope = [ref.component("journal")]
    title = "Fixture", statement = "Durable WAL ordering."
}
impl.Bind(ref.invariant("wal_durable")) {
    verifiers = [
        impl.symbol("tests::suite::chk_00"),
        impl.symbol("tests::suite::chk_01"),
        impl.symbol("tests::suite::chk_02"),
        impl.symbol("tests::suite::chk_03"),
        impl.symbol("tests::suite::chk_04"),
        impl.symbol("tests::suite::chk_05"),
        impl.symbol("tests::suite::chk_06"),
        impl.symbol("tests::suite::chk_07"),
        impl.symbol("tests::suite::chk_08"),
        impl.symbol("tests::suite::chk_09"),
        impl.symbol("tests::suite::chk_10"),
    ]
}

ael.Flow("write_path") {
    mode = "pipeline"
    title = "Fixture", statement = "Main write pipeline."
    steps = [ref.component("journal").operation("append")]
    effects = ael.EffectSpec { forbids = ["io"] }
}
"#,
    );
    repo.commit("init");

    let root = repo.root();
    let inspect_args = ["inspect", "component.journal", "operation.journal::append"];
    let local_inspect_md = ael_stdout(root, &inspect_args);
    let daemon_inspect_md = ael_daemon_stdout(root, &inspect_args);
    // Confirm the daemon actually started and served the request (not a silent local fallback).
    let status: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["serve", "--status", "--json"])).unwrap();
    assert_eq!(status["running"], true, "expected live daemon: {status}");
    assert_eq!(
        daemon_inspect_md, local_inspect_md,
        "daemon and local `inspect` Markdown must match byte-for-byte"
    );
    assert!(
        daemon_inspect_md.contains("`operation.journal::append` forbids effects: [unsafe]"),
        "daemon context must retain operation forbidden effects:\n{daemon_inspect_md}"
    );
    assert!(
        daemon_inspect_md.contains("`flow.write_path` forbids effects: [io]"),
        "daemon context must retain enforced flow forbidden effects:\n{daemon_inspect_md}"
    );
    assert!(
        daemon_inspect_md.contains("chk_11"),
        "daemon context must retain root operation check ahead of cap:\n{daemon_inspect_md}"
    );

    for args in [
        &[
            "inspect",
            "component.journal",
            "operation.journal::append",
            "--json",
        ][..],
        &["map", "--json", "--pretty"],
        &["map", "append", "--json"],
        &["map", "append"],
        &["contract", "src/journal/writer.rs"],
        &["contract", "src/journal/writer.rs", "--json"],
        &["history", "component.journal", "--json"],
    ] {
        assert_eq!(
            ael_daemon_stdout(root, args),
            ael_stdout(root, args),
            "{args:?}"
        );
    }

    let local_scan_md = ael_stdout(
        root,
        &[
            "scan",
            "--symbols",
            "--tests",
            "--path",
            "src/journal",
            "--internal",
        ],
    );
    let daemon_scan_md = ael_daemon_stdout(
        root,
        &[
            "scan",
            "--symbols",
            "--tests",
            "--path",
            "src/journal",
            "--internal",
        ],
    );
    assert_eq!(
        daemon_scan_md, local_scan_md,
        "daemon and local scoped `scan` Markdown must match byte-for-byte"
    );
    assert!(
        daemon_scan_md.contains("journal_inline_test"),
        "daemon scoped scan must retain inline tests with --tests:\n{daemon_scan_md}"
    );
    assert!(
        daemon_scan_md.contains("*(internal)*") && daemon_scan_md.contains("maintenance"),
        "daemon scoped scan must retain --internal symbols:\n{daemon_scan_md}"
    );

    let local_scan_json = ael_stdout(
        root,
        &[
            "scan",
            "--symbols",
            "--path",
            "src/journal",
            "--internal",
            "--json",
        ],
    );
    let daemon_scan_json = ael_daemon_stdout(
        root,
        &[
            "scan",
            "--symbols",
            "--path",
            "src/journal",
            "--internal",
            "--json",
        ],
    );
    assert_eq!(daemon_scan_json, local_scan_json);
}

#[tokio::test]
async fn watch_streams_barrel_violation_and_resolution() {
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    async fn read_event(
        lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    ) -> Value {
        let line = lines.next_line().await.unwrap().expect("watch event");
        serde_json::from_str(&line).unwrap()
    }

    let mut repo = boundary_repo();
    repo.write(
        "src/gateway/index.ts",
        "export { legacy } from '../legacy';\n",
    )
    .spec(
        "gateway.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("gateway") { title = "Fixture", statement = "Legacy gateway." }
impl.Bind(ref.component("gateway")) { code = [impl.glob("src/gateway/**")] }
"#,
    );
    repo.commit("add a barrel owned by the gateway");

    let mut child = tokio::process::Command::new(ael_bin())
        .env_remove("AEL_BASE")
        .env("AEL_NO_DAEMON", "1")
        .arg("--root")
        .arg(repo.root())
        .args([
            "--no-daemon",
            "watch",
            "--ndjson",
            "--interval-ms",
            "50",
            "--max-events",
            "3",
        ])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let replace_caller = |source: &str| {
        let mut edit = tempfile::NamedTempFile::new_in(repo.root().join(".git")).unwrap();
        edit.write_all(source.as_bytes()).unwrap();
        edit.persist(repo.root().join("src/caller/index.ts"))
            .unwrap();
    };

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let initial = read_event(&mut lines).await;
        assert_eq!(initial["event"], "initial");
        assert_eq!(initial["status"], "clean");
        assert_eq!(initial["error_count"], 0);

        replace_caller("import { legacy } from '../gateway';\nexport const caller = legacy;\n");
        let blocked = read_event(&mut lines).await;
        assert_eq!(blocked["event"], "change");
        assert_eq!(blocked["status"], "blocked");
        assert_eq!(blocked["error_count"], 1);
        assert_eq!(blocked["diagnostics"][0]["rule"], "arch/forbidden-dep");
        assert!(
            blocked["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains("re-exported at `src/gateway/index.ts:1`")
        );

        replace_caller("export const caller = true;\n");
        let resolved = read_event(&mut lines).await;
        assert_eq!(resolved["event"], "change");
        assert_eq!(resolved["status"], "clean");
        assert_eq!(resolved["error_count"], 0);
        assert_eq!(resolved["resolved_rules"], json!(["arch/forbidden-dep"]));
        assert!(lines.next_line().await.unwrap().is_none());
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .expect("watch must stream three events and exit");
}

#[test]
fn check_ndjson_emits_only_compact_diagnostic_lines() {
    let repo = portable_repo();
    let args = ["--no-daemon", "check", "--ndjson"];
    assert_eq!(ael_stdout(repo.root(), &args), "");

    repo.write("loose/one.rs", "pub fn one() {}\n")
        .write("loose/two.rs", "pub fn two() {}\n");
    let output = run_ael(repo.root(), &args);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut files = Vec::new();
    for line in stdout.lines() {
        let diagnostic: Value = serde_json::from_str(line).unwrap();
        assert_eq!(diagnostic["rule"], "bind/unbound-file");
        assert!(!line.contains("\": "), "{line}");
        files.push(diagnostic["loc"]["file"].as_str().unwrap().to_owned());
    }
    files.sort();
    assert_eq!(files, ["loose/one.rs", "loose/two.rs"]);
}

#[test]
fn incremental_check_through_the_daemon_passes_with_known_errors() {
    let mut repo = portable_repo();
    repo.write("loose/old.rs", "pub fn old() {}\n");
    repo.commit("pre-existing unowned source");
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };

    let args = ["check", "--incremental"];
    let direct = run_ael(root, &args);
    assert_eq!(direct.status.code(), Some(0), "{direct:?}");
    let printed = String::from_utf8_lossy(&direct.stdout);
    assert!(
        printed.contains("0 new errors (1 pre-existing suppressed)"),
        "{printed}"
    );
    let daemon = run_ael_with_daemon(root, &args);
    assert_eq!(daemon.status.code(), direct.status.code(), "{daemon:?}");
    assert_eq!(daemon.stdout, direct.stdout);
}

#[test]
fn inspect_through_the_daemon_prints_what_the_in_process_run_prints() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[])
        .write("src/engine.rs", "pub fn tick() {}\n")
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("engine") { title = "Fixture", statement = "Core loop engine." }
impl.Bind(ref.component("engine")) { code = [impl.glob("src/engine.rs")] }
ael.Operation(ref.component("engine"), "tick") { title = "Fixture", statement = "One tick." }
impl.Bind(ref.component("engine").operation("tick")) { code = [impl.symbol("engine::tick")] }
ael.Invariant("tick_bounded") {
    category = "safety"
    title = "Fixture", statement = "A tick ends in bounded time."
    scope = [ref.component("engine").operation("tick")]
}
ael.Invariant("engine_single") {
    category = "safety"
    title = "Fixture", statement = "One engine runs per process."
    scope = [ref.component("engine")]
}
ael.Flow("hot_loop") {
    mode = "loop"
    title = "Fixture", statement = "Latency-critical main tick loop."
    steps = [ref.component("engine").operation("tick")]
    effects = ael.EffectSpec { forbids = ["io"] }
}
"#,
        );
    repo.commit("fixture");
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };

    let args = [
        "inspect",
        "component.engine",
        "operation.engine::tick",
        "--scope",
        "essential",
    ];
    let printed = success_stdout(run_ael(root, &args), &args);
    // The enforcing flow is outside essential scope, but its obligations still apply.
    assert!(!printed.contains("### Flows"), "{printed}");
    for expected in [
        "invariant.tick_bounded",
        "invariant.engine_single",
        "`flow.hot_loop` forbids effects: [io]",
    ] {
        assert!(printed.contains(expected), "{printed}");
    }
    assert_eq!(
        success_stdout(run_ael_with_daemon(root, &args), &args),
        printed
    );
}

#[test]
fn check_incremental_filters_output_and_exit_status() {
    let mut repo = portable_repo();
    repo.write("loose/old.rs", "pub fn old() {}\n");
    repo.commit("pre-existing unowned source");

    let baseline_only = run_ael(
        repo.root(),
        &[
            "--no-daemon",
            "check",
            "--incremental",
            "--base",
            "HEAD",
            "--json",
        ],
    );
    assert_eq!(baseline_only.status.code(), Some(0), "{baseline_only:?}");
    let report: Value = serde_json::from_slice(&baseline_only.stdout).unwrap();
    assert_eq!(report["diagnostics"], json!([]));

    repo.write("loose/new.rs", "pub fn new() {}\n");
    let args = ["check", "--incremental", "--base", "HEAD", "--ndjson"];
    let direct = run_ael(repo.root(), &args);
    assert_eq!(direct.status.code(), Some(1), "{direct:?}");
    let report: Value = serde_json::from_slice(&direct.stdout).unwrap();
    assert_eq!(report["loc"]["file"], "loose/new.rs");

    let _guard = DaemonStopGuard {
        root: repo.root().to_path_buf(),
    };
    let daemon = run_ael_with_daemon(repo.root(), &args);
    assert_eq!(daemon.status.code(), direct.status.code(), "{daemon:?}");
    assert_eq!(daemon.stdout, direct.stdout);

    let earlier = run_ael(
        repo.root(),
        &[
            "--no-daemon",
            "check",
            "--incremental",
            "--ndjson",
            "--base",
            "HEAD~1",
        ],
    );
    assert_eq!(earlier.status.code(), Some(1), "{earlier:?}");
    assert_eq!(
        String::from_utf8(earlier.stdout).unwrap().lines().count(),
        2
    );
}

#[test]
fn daemon_preserves_check_verdict_and_lookup_error_code() {
    let mut repo = portable_repo();
    assert!(run_ael(repo.root(), &["pin"]).status.success());
    repo.commit("pin fixture");
    repo.write("src/lib.rs", "pub fn tick(_x: i32) {}\n");
    let root = repo.root();
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };

    let args = ["check", "--strict", "--json"];
    let direct = run_ael(root, &args);
    let daemon = run_ael_with_daemon(root, &args);
    assert_eq!(direct.status.code(), Some(1), "{direct:?}");
    assert_eq!(daemon.status.code(), direct.status.code(), "{daemon:?}");
    assert_eq!(daemon.stdout, direct.stdout);
    let status: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["serve", "--status", "--json"])).unwrap();
    assert_eq!(status["running"], true);

    let args = ["inspect", "component.does_not_exist", "--json"];
    let direct = run_ael(root, &args);
    let daemon = run_ael_with_daemon(root, &args);
    assert_eq!(direct.status.code(), Some(2), "{direct:?}");
    assert_eq!(daemon.status.code(), Some(2), "{daemon:?}");
    assert_eq!(daemon.stderr, direct.stderr);

    let args = ["check", "--base", "missing-ref"];
    let direct = run_ael(root, &args);
    let daemon = run_ael_with_daemon(root, &args);
    assert_eq!(direct.status.code(), Some(2), "{direct:?}");
    assert_eq!(daemon.status.code(), Some(2), "{daemon:?}");
    assert_eq!(daemon.stderr, direct.stderr);
}

#[test]
fn check_internal_error_uses_software_exit_code() {
    let repo = portable_repo();
    let missing = repo.path("missing");
    let output = run_ael(
        repo.root(),
        &["--no-daemon", "--root", missing.to_str().unwrap(), "check"],
    );
    assert_eq!(output.status.code(), Some(70), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("resolving root"));
}

fn path_with_only_git() -> tempfile::TempDir {
    use std::os::unix::fs::symlink;

    let bin = tempfile::tempdir().unwrap();
    let output = Command::new("sh")
        .args(["-c", "command -v \"$1\"", "sh", "git"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let git = String::from_utf8(output.stdout).unwrap();
    symlink(git.trim_end(), bin.path().join("git")).unwrap();
    bin
}

#[test]
fn doctor_reports_embedded_kcl_without_an_external_binary() {
    let repo = initialized_doctor_repo();
    ael_stdout(repo.root(), &["pin"]);
    let bin = path_with_only_git();
    let out = ael(repo.root())
        .env("HOME", bin.path())
        .env("PATH", bin.path())
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let kcl = doctor_check(&report, "kcl");
    assert_eq!(kcl["status"], "ok", "{kcl}");
    assert!(
        kcl["detail"]
            .as_str()
            .unwrap()
            .contains("embedded in ael (no external kcl binary required)"),
        "{kcl}"
    );
}

#[test]
fn hook_install_warns_when_bare_ael_is_not_on_path() {
    let repo = portable_repo();
    let bin = path_with_only_git();
    let install = |args: &[&str]| {
        let out = ael(repo.root())
            .env("HOME", bin.path())
            .env("PATH", bin.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stderr).unwrap()
    };

    for target in ["git-pre-commit", "pi"] {
        let stderr = install(&["hook", "install", target]);
        assert!(
            stderr.contains("warning: AEL hooks invoke `ael` from PATH"),
            "{stderr}"
        );
        assert!(
            stderr.contains("brew install 0xff-ai/tap/ael")
                && stderr.contains("https://ael.sh")
                && stderr.contains("cargo install --path crates/ael-cli"),
            "{stderr}"
        );

        // An explicit `--bin` pins an absolute path, so no PATH warning is warranted.
        let stderr = install(&["hook", "install", target, "--bin", ael_bin()]);
        assert!(!stderr.contains("warning:"), "{stderr}");
    }
}

#[test]
fn serve_refuses_a_named_workspace_without_a_spec_before_listening() {
    let repo = portable_repo();
    let bare = TestRepo::non_git();
    let runtime = TestRepo::non_git();
    let workspace = format!("bare={}", bare.root().display());
    let output = Command::new(ael_bin())
        .current_dir(repo.root())
        .env("XDG_RUNTIME_DIR", runtime.root())
        .args([
            "serve",
            "--api-only",
            "--port",
            "0",
            "--workspace",
            &workspace,
        ])
        .output()
        .expect("spawn ael");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(70), "{stderr}");
    assert!(stderr.contains("workspace `bare`"), "{stderr}");
    assert!(stderr.contains("has no .ael/ directory"), "{stderr}");
    assert!(!stderr.contains("listening"), "{stderr}");

    let output = run_ael(repo.root(), &["serve", "--workspace", "self=."]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn gap_policy_preserves_verifier_protections() {
    let mut repo = portable_repo();
    let spec = PORTABLE_SYSTEM_K.replace(
        "Run fixture tick.\"",
        "Run fixture tick.\"\n    preserves = [ref.invariant(\"safe\")]",
    );
    let base = format!(
        r#"{spec}
ael.Invariant("safe") {{ title = "Safe", statement = "Safe tick.", scope = [ref.component("fixture")] }}
"#
    );
    let gap =
        r#"impl.Bind(ref.invariant("safe")) { gaps = [impl.Gap { reason = "Crash recovery" }] }"#;
    let proof = r#"impl.Bind(ref.invariant("safe")) { verifiers = [impl.file("proof.txt")] }"#;
    repo.write("proof.txt", "ok")
        .spec("system.k", &format!("{base}{proof}\n{gap}"));
    let path = repo.root().to_owned();
    let root = path.as_path();
    ael_stdout(root, &["pin"]);
    assert!(
        !std::fs::read_to_string(repo.path(".ael/ael.pins"))
            .unwrap()
            .contains("Crash recovery")
    );
    repo.commit("partial coverage");
    let reworded = proof.replace(
        "impl.file(\"proof.txt\")",
        "impl.file(\"proof.txt\", purpose = \"Checks tick\")",
    );
    repo.spec("system.k", &format!("{base}{reworded}\n{gap}"));
    ael_stdout(root, &["diff", "--base", "HEAD", "--fail-on-breaking"]);
    repo.spec("system.k", &format!("{base}{proof}\n{gap}"));
    assert!(ael_stdout(root, &["contract", "src/lib.rs"]).contains("Crash recovery"));
    repo.write("proof.txt", "changed")
        .write("src/lib.rs", "pub fn tick() { panic!() }\n");
    let check = |args: &[&str]| String::from_utf8(run_ael(root, args).stdout).unwrap();
    let drift = check(&[
        "check",
        "--base",
        "HEAD",
        "--incremental",
        "--allow-spec-edit",
    ]);
    assert!(drift.contains("drift/verifier-modified"), "{drift}");
    let review = check(&["diff", "--base", "HEAD", "--json"]);
    assert!(review.contains("verify/rerun-required"), "{review}");
    repo.write("proof.txt", "ok")
        .write("src/lib.rs", "pub fn tick() {}\n")
        .spec("system.k", &format!("{base}{proof}"));
    repo.commit("fully verified");
    repo.spec("system.k", &format!("{base}{gap}"));
    assert!(check(&["check", "--allow-spec-edit"]).contains("pin/needs-update"));
    ael_stdout(root, &["pin"]);
    let diff = run_ael(root, &["diff", "--base", "HEAD", "--fail-on-breaking"]);
    assert_eq!(diff.status.code(), Some(1), "{diff:?}");
    assert!(String::from_utf8_lossy(&diff.stdout).contains("impl.verifiers"));
    ael_stdout(root, &["check", "--strict", "--allow-spec-edit"]);
    repo.commit("gap only");
    repo.spec("system.k", &base);
    assert_eq!(run_ael(root, &["check"]).status.code(), Some(3));
    assert!(
        ael_stdout(root, &["diff", "--base", "HEAD", "--fail-on-breaking"]).contains("impl.gaps")
    );
    assert!(
        check(&[
            "check",
            "--incremental",
            "--base",
            "HEAD",
            "--allow-spec-edit"
        ])
        .contains("lint/unverified-invariant")
    );
}

#[test]
fn vet_scopes_claims_before_grouping_and_handles_componentless_entities() {
    let repo = portable_repo();
    let report =
        |args: &[&str]| serde_json::from_str::<Value>(&ael_stdout(repo.root(), args)).unwrap();
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref
ael.Requirement("r") { title = "R", statement = "R." }
impl.Bind(ref.requirement("r")) { gaps = [impl.Gap { reason = " Missing " }] }
impl.Bind(ref.requirement("r")) { gaps = [impl.Gap { reason = "Missing" }] }
ael.Invariant("i") { title = "I", statement = "I.", scope = [ref.requirement("r")] }
"#,
    );
    let draft = report(&["vet", "--json"]);
    assert_eq!(draft["empty_spec"], false);
    assert_eq!(draft["gaps"]["total"], 1);
    assert_eq!(draft["gaps"]["items"][0]["partial"], false);
    assert_eq!(draft["questions"]["total"], 1);
    let shared = r#"
ael.Component("other") { title = "Other", statement = "Other." }
ael.Invariant("a") { title = "A", statement = "A.", scope = [ref.component("fixture")] }
ael.Invariant("b") { title = "B", statement = "B.", scope = [ref.component("other")] }
impl.Bind(ref.invariant("a")) { verifiers = [impl.file("proof.txt"), impl.file("proof.txt", purpose = "A")] }
impl.Bind(ref.invariant("b")) { verifiers = [impl.file("proof.txt", purpose = "B")] }
"#;
    repo.spec("system.k", &format!("{PORTABLE_SYSTEM_K}{shared}"));
    repo.write("proof.txt", "ok");
    let focused = report(&["vet", "--json", "--component", "fixture"]);
    assert_eq!(focused["questions"]["total"], 2);
    assert_eq!(
        focused["evidence"]["items"][0]["claims"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let other = report(&["vet", "--json", "--component", "other"]);
    assert_eq!(other["questions"]["total"], 0);
    assert_eq!(
        other["evidence"]["items"][0]["claims"][0]["purposes"],
        json!(["B"])
    );
}

#[test]
fn vet_distinguishes_state_links_and_flow_conditions_from_decision_refs() {
    let repo = portable_repo();
    let extra = r#"
ael.Component("quiet") { title = "Quiet", statement = "No operations." }
ael.State(ref.component("quiet"), "idle") { title = "Idle", statement = "Idle.", form = "model" }
ael.State(ref.component("fixture"), "free") { title = "Free", statement = "Free.", form = "model" }
ael.State(ref.component("fixture"), "source") { title = "Source", statement = "Source.", form = "model" }
ael.State(ref.component("fixture"), "derived") {
    title = "Derived", statement = "Derived.", form = "model"
    derived_from = ref.component("fixture").state("source")
}
ael.Config(ref.component("fixture"), "active") { title = "A", statement = "A.", set_at = "boot" }
ael.Config(ref.component("fixture"), "unused") { title = "U", statement = "U.", set_at = "boot" }
ael.Flow("run") {
    title = "Run", statement = "Run.", mode = "pipeline"
    steps = [ref.component("fixture").operation("tick")]
    when = [ael.ConfigGate { config = ref.component("fixture").config("active"), any_of = ["yes"] }]
}
ael.Decision("choice") {
    title = "Choice", statement = "Choice.", rationale = "For testing."
    affects = [ref.component("fixture").config("unused")]
}
"#;
    repo.spec("system.k", &format!("{PORTABLE_SYSTEM_K}{extra}"));
    let report: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["vet", "--section", "questions", "--json"],
    ))
    .unwrap();
    let subjects: Vec<_> = report["questions"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| q["entity"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(subjects.len(), 2, "{report}");
    assert!(subjects.contains(&"fixture::free"));
    assert!(subjects.contains(&"fixture::unused"));
}

#[test]
fn contract_keeps_inherited_and_satisfied_gaps_alongside_direct_tests() {
    let repo = portable_repo();
    let spec = PORTABLE_SYSTEM_K.replace(
        "Portable fixture.\"",
        r#"Portable fixture."
    parent = ref.component("parent")
    satisfies = [ref.requirement("durable")]"#,
    );
    let extra = r#"
ael.Component("parent") { title = "Parent", statement = "Parent." }
ael.Requirement("durable") { title = "Durable", statement = "Durable." }
ael.Invariant("safe") { title = "Safe", statement = "Safe.", scope = [ref.component("parent")] }
impl.Bind(ref.invariant("safe")) { gaps = [impl.Gap { reason = "Crash" }] }
impl.Bind(ref.requirement("durable")) { gaps = [impl.Gap { reason = "Recovery" }] }
impl.Bind(ref.component("fixture").operation("tick")) { verifiers = [impl.file("proof.txt")] }
"#;
    repo.write("proof.txt", "ok")
        .spec("system.k", &format!("{spec}{extra}"));
    let contract: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &["contract", "src/lib.rs", "--json"],
    ))
    .unwrap();
    let file = &contract["items"][0]["contract"];
    assert_eq!(file["verifiers"].as_array().unwrap().len(), 1);
    assert_eq!(file["unverified_gaps"].as_array().unwrap().len(), 2);
    let vet: Value = serde_json::from_str(&ael_stdout(
        repo.root(),
        &[
            "vet",
            "--component",
            "fixture",
            "--section",
            "gaps",
            "--limit",
            "1",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(vet["gaps"]["total"], 2);
    assert_eq!(
        vet["gaps"]["next_command"],
        "ael vet --section gaps --offset 1 --limit 1 --component fixture"
    );
}

#[test]
fn legacy_lock_fails_closed_across_check_pin_and_doctor() {
    let mut repo = portable_repo();
    repo.write("tests/proof.rs", "#[test]\nfn ok() { assert_eq!(1, 1); }\n")
        .spec(
            "system.k",
            &format!(
                "{PORTABLE_SYSTEM_K}\nimpl.Bind(ref.component(\"fixture\").operation(\"tick\")) {{ verifiers = [impl.symbol(\"ok\", \"tests/proof.rs\")] }}\n"
            ),
        );
    repo.commit("add verifier");
    ael_stdout(repo.root(), &["pin"]);
    repo.commit("add pins");

    fs::rename(repo.path(".ael/ael.pins"), repo.path(".ael/ael.lock")).unwrap();
    repo.commit("legacy lock");
    repo.write(
        "tests/proof.rs",
        "#[test]\nfn ok() { debug_assert_eq!(1, 1); }\n",
    );

    let legacy_check = run_ael(repo.root(), &["check", "--json"]);
    assert_eq!(legacy_check.status.code(), Some(1), "{legacy_check:?}");
    let legacy_json: Value = serde_json::from_slice(&legacy_check.stdout).unwrap();
    assert_eq!(legacy_json["diagnostics"][0]["rule"], "pin/invalid");
    assert_eq!(
        legacy_json["diagnostics"][0]["loc"]["file"],
        ".ael/ael.lock"
    );
    assert!(
        legacy_json["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains(".ael/ael.lock")
    );
    let legacy_pin = run_ael(repo.root(), &["pin"]);
    assert_eq!(legacy_pin.status.code(), Some(2), "{legacy_pin:?}");
    let legacy_doctor = run_ael(repo.root(), &["doctor"]);
    assert_eq!(legacy_doctor.status.code(), Some(1), "{legacy_doctor:?}");
    assert!(
        String::from_utf8_lossy(&legacy_doctor.stdout)
            .contains("git mv .ael/ael.lock .ael/ael.pins")
    );
}

#[test]
fn removed_v02_flags_emit_migration_hints() {
    let repo = portable_repo();
    for (args, expected) in [
        (&["lock"][..], "ael pin"),
        (&["schema"][..], "ael dev json-schema"),
        (&["reconcile"][..], "ael vet"),
        (&["check", "--only-new"][..], "--incremental"),
        (&["check", "--depth"][..], "ael vet"),
        (
            &["inspect", "component.fixture", "--max-tokens", "100"][..],
            "--full",
        ),
        (&["setup", "--yes"][..], "--non-interactive"),
    ] {
        let out = run_ael(repo.root(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn inspect_renders_gap_and_rejects_unknown_id() {
    let mut gap_repo = portable_repo();
    gap_repo.spec(
        "system.k",
        &format!(
            "{PORTABLE_SYSTEM_K}\nael.Invariant(\"safe\") {{ title = \"Safe\", statement = \"Safe.\", scope = [ref.component(\"fixture\")] }}\nimpl.Bind(ref.invariant(\"safe\")) {{ gaps = [impl.Gap {{ reason = \"Needs fault injection\" }}] }}\n"
        ),
    );
    gap_repo.commit("add gap");
    let inspect_gap = ael_stdout(gap_repo.root(), &["inspect", "invariant.safe"]);
    assert!(
        inspect_gap.contains("Needs fault injection"),
        "{inspect_gap}"
    );
    let inspect_missing = run_ael(gap_repo.root(), &["inspect", "component.nope_xyz"]);
    assert_eq!(inspect_missing.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&inspect_missing.stderr)
            .contains("no entity matched `component.nope_xyz`")
    );
}

#[test]
fn removed_setup_mode_exits_2_without_writing() {
    let mut non_empty = TestRepo::new();
    non_empty.write("src/lib.rs", "pub fn hi() {}\n");
    non_empty.commit("src");
    for mode in [
        &["--mode", "greenfield"][..],
        &["--mode", "agent"][..],
        &["--mode=skip"][..],
    ] {
        let args = [&["setup", "--non-interactive"][..], mode].concat();
        let out = run_ael(non_empty.root(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("hint: `ael setup --mode` was removed"),
            "{stderr}"
        );
        assert!(stderr.contains("ael skill install"), "{stderr}");
        assert!(!non_empty.path(".ael").exists(), "{args:?}");
        assert!(!non_empty.path(".agents").exists(), "{args:?}");
    }
}

#[test]
fn broken_or_non_git_diff_and_skill_uninstall_cleanup() {
    let mut broken = TestRepo::new();
    broken
        .with_kcl_mod("broken", &[])
        .spec("broken.k", "ael.Component(\"x\") { syntax error\n");
    broken.commit("broken");
    let broken_diff = run_ael(broken.root(), &["diff"]);
    assert_eq!(broken_diff.status.code(), Some(1), "{broken_diff:?}");
    let non_git = TestRepo::non_git();
    non_git
        .with_kcl_mod("ng", &[])
        .spec("system.k", PORTABLE_SYSTEM_K);
    let non_git_diff = run_ael(non_git.root(), &["diff"]);
    assert_eq!(non_git_diff.status.code(), Some(2), "{non_git_diff:?}");

    let skill_repo = TestRepo::non_git();
    ael_stdout(skill_repo.root(), &["skill", "install"]);
    assert!(
        skill_repo
            .path(".agents/skills/ael-init/SKILL.md")
            .is_file()
    );
    ael_stdout(skill_repo.root(), &["skill", "uninstall"]);
    assert!(!skill_repo.path(".agents").exists());
}

#[test]
fn features_with_and_without_workspace() {
    let repo = TestRepo::new();
    let root = repo.root();
    let check_catalog = |security: bool| {
        let md = ael_stdout(root, &["features"]);
        assert!(md.contains(&format!(
            "pack:security | pack | stable | false | {security}"
        )));
        let json = ael_stdout(root, &["features", "--json"]);
        let rows: Vec<Value> = serde_json::from_str(&json).unwrap();
        for id in [
            "lang:c",
            "lang:go",
            "lang:python",
            "lang:rust",
            "lang:typescript",
        ] {
            let language = rows.iter().find(|r| r["id"] == id).unwrap();
            assert_eq!(language["default_enabled"], true);
            assert_eq!(language["enabled"], true);
        }
        for id in [
            "lang:java",
            "lang:solidity",
            "lang:csharp",
            "lang:gdscript",
            "lang:luau",
            "lang:cuda",
        ] {
            let language = rows.iter().find(|r| r["id"] == id).unwrap();
            assert_eq!(language["maturity"], "experimental");
            assert_eq!(language["default_enabled"], false);
        }
        assert_eq!(rows.last().unwrap()["id"], "pack:security");
        assert_eq!(rows.last().unwrap()["enabled"], security);
    };
    check_catalog(false);
    repo.with_kcl_mod("demo", &["security"]);
    let manifest = root.join(".ael/kcl.mod");
    let config = std::fs::read_to_string(&manifest).unwrap();
    let set_gates = |gates: &[&str]| {
        std::fs::write(&manifest, format!("{config}experimental = {gates:?}\n")).unwrap()
    };
    set_gates(&["lang:rust"]);
    check_catalog(true);
    repo.write(".ael/main.k", "x = 1\n");
    check_catalog(true);
    for gate in ["lang:unknown", "pack:unknown"] {
        set_gates(&[gate]);
        for command in ["features", "map", "check"] {
            let result = run_ael(root, &[command]);
            assert!(!result.status.success());
            assert!(
                String::from_utf8_lossy(&result.stderr).contains(gate),
                "{result:?}"
            );
        }
    }
}

#[test]
fn features_lang_filter_exposes_structured_capabilities() {
    let repo = TestRepo::non_git();
    let json = ael_stdout(repo.root(), &["features", "--lang", "rust", "--json"]);
    let rows: Vec<Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "lang:rust");
    assert_eq!(
        rows[0]["capabilities"]["import_precision"],
        "symbol_reexport"
    );
    assert_eq!(rows[0]["capabilities"]["reexport_forwarding"], true);
    assert_eq!(rows[0]["capabilities"]["test_entry_detection"], "attribute");
    assert!(
        rows[0]["capabilities"]["known_limits"]
            .as_array()
            .is_some_and(|limits| !limits.is_empty())
    );

    let prefixed = ael_stdout(
        repo.root(),
        &["features", "--lang", "lang:typescript", "--json"],
    );
    let rows: Vec<Value> = serde_json::from_str(&prefixed).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "lang:typescript");

    let md = ael_stdout(repo.root(), &["features", "--lang", "python"]);
    assert!(md.contains("Import precision") && md.contains("Known limits"));
    assert!(md.contains("lang:python") && !md.contains("lang:rust"));

    let unknown = run_ael(repo.root(), &["features", "--lang", "bogus"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("unknown language `bogus`"),
        "{unknown:?}"
    );
}

#[test]
fn fidelity_reports_three_way_parse_recovery_and_warns_only_when_partial() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("web", &[]).write(
        ".ael/kcl.mod",
        "[package]\nname = \"web\"\nversion = \"0.1.0\"\n\n[ael]\nignore = [\"**/*.js\", \"src/gen.ts\"]\n",
    );
    repo.write("package.json", "{\"name\":\"web\"}\n")
        .write("src/gen.ts", "export const g = 1;\n")
        .write(
            "src/app.ts",
            "import './styles.css';\nimport { g } from './gen';\nimport { nope } from './missing';\nexport const v = [g, nope];\n",
        )
        .write(
            "src/recovered.ts",
            "export function kept(): number { return 1; }\nexport function broken( { const x = ; }\n",
        )
        .write_bytes("src/lossy.ts", b"// caf\xe9\nexport const lossy = 1;\n");

    let args = ["scan", "--section", "fidelity", "--json"];
    let report: Value = serde_json::from_str(&ael_stdout(repo.root(), &args)).unwrap();
    assert_eq!(report["fidelity"]["parse_failed_files"], 0);
    assert_eq!(report["fidelity"]["syntax_recovered_files"], 1);
    assert_eq!(report["fidelity"]["lowering_issue_files"], 1);
    assert_eq!(
        report["fidelity"]["import_resolution"]["unresolved_internal"],
        1
    );
    assert_eq!(report["fidelity"]["partial"], true);

    let scan_md = ael_stdout(repo.root(), &["scan"]);
    assert!(scan_md.contains("! Partial index:"), "{scan_md}");
    let fidelity_md = ael_stdout(repo.root(), &["scan", "--section", "fidelity"]);
    assert!(fidelity_md.contains("## Index fidelity"), "{fidelity_md}");
    assert!(
        fidelity_md.contains("### Syntax-recovered files"),
        "{fidelity_md}"
    );

    let clean = TestRepo::non_git();
    clean
        .write("package.json", "{\"name\":\"clean\"}\n")
        .write("src/ok.ts", "export function ok() { return 1; }\n");
    let clean_args = ["scan", "--section", "fidelity", "--json"];
    let clean_report: Value = serde_json::from_str(&ael_stdout(clean.root(), &clean_args)).unwrap();
    assert_eq!(
        clean_report["fidelity"]["partial"], false,
        "{clean_report:#}"
    );
    let clean_md = ael_stdout(clean.root(), &["scan"]);
    assert!(!clean_md.contains("! Partial index:"), "{clean_md}");
}

fn scan_json(root: &Path, args: &[&str]) -> Value {
    serde_json::from_str(&ael_stdout(root, args)).unwrap()
}

fn piped_stdout(root: &Path, args: &[&str], input: &str) -> String {
    let out = ael_with_stdin(root, args, input.as_bytes(), None);
    success_stdout(out, args)
}

fn assert_scan_daemon_parity(root: &Path, args: &[&str]) -> Value {
    let _guard = DaemonStopGuard {
        root: root.to_path_buf(),
    };
    let local = ael_stdout(root, args);
    let daemon = ael_daemon_stdout(root, args);
    let status: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["serve", "--status", "--json"])).unwrap();
    assert_eq!(status["running"], true, "expected live daemon: {status}");
    assert_eq!(daemon, local, "daemon parity mismatch for {args:?}");
    serde_json::from_str(&daemon).unwrap()
}

#[test]
fn scan_refs_follows_rust_reexports_aliases_tests_directions_and_daemon_parity() {
    let repo = rust_package_repo("svc", "2021");
    repo.write(
        "src/config/inner.rs",
        "pub fn reload() -> bool { true }\n#[cfg(test)] mod t { #[test] fn reload_unit() { assert!(super::reload()); } }\n",
    )
    .write("src/config/mod.rs", "mod inner;\npub use inner::reload;\n")
    .write(
        "src/admin.rs",
        "use crate::config::reload as reload_cfg;\npub fn handle() -> bool { reload_cfg() }\n#[cfg(test)] mod t { use crate::config::reload; #[test] fn admin_check() { assert!(reload()); } }\n",
    )
    .write("src/lib.rs", "pub mod config;\npub mod admin;\n")
    .write(
        "tests/it_reload.rs",
        "use svc::config::reload;\n#[test] fn it_works() { assert!(reload()); }\n",
    );

    let report = scan_json(
        repo.root(),
        &[
            "scan",
            "--refs",
            "src/config/inner.rs#reload",
            "--direction",
            "both",
            "--json",
        ],
    );
    assert_eq!(report["target"]["kind"], "symbol");
    assert_eq!(report["target"]["import_precision"], "symbol_reexport");
    let admin = report["incoming_production"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["file"] == "src/admin.rs")
        .expect("admin importer");
    assert_eq!(admin["local_alias"], "reload_cfg");
    assert_eq!(admin["route_kind"], "reexport");
    assert_eq!(admin["first_hop"]["file"], "src/config/mod.rs");
    let tests = report["incoming_tests"]["items"].as_array().unwrap();
    assert!(tests.iter().any(|row| row["file"] == "tests/it_reload.rs"));
    assert!(
        tests
            .iter()
            .any(|row| row["file"] == "src/admin.rs" && row["is_test"] == true)
    );
    assert!(tests.iter().all(|row| row["file"] != "src/config/inner.rs"));
    assert!(report.get("same_file_tests").is_none());

    let out = scan_json(
        repo.root(),
        &[
            "scan",
            "--refs",
            "src/admin.rs#handle",
            "--direction",
            "out",
            "--json",
        ],
    );
    assert!(
        out["outgoing"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["file"] == "src/config/inner.rs" && row["file_scoped"] == true)
    );
    let in_file = scan_json(
        repo.root(),
        &[
            "scan",
            "--refs",
            "src/admin.rs",
            "--direction",
            "in",
            "--json",
        ],
    );
    let both_file = scan_json(
        repo.root(),
        &[
            "scan",
            "--refs",
            "src/admin.rs",
            "--direction",
            "both",
            "--json",
        ],
    );
    assert_eq!(
        both_file["honesty"]["resolution_counts"],
        in_file["honesty"]["resolution_counts"]
    );

    repo.with_kcl_mod("svc", &[]).spec(
        "system.k",
        &ael_testkit::kcl(
            r#"
ael.Component("config") { title = "Config", statement = "Manages config." }
ael.Component("admin") { title = "Admin", statement = "Handles admin.", uses = [ref.component("config")] }
impl.Bind(ref.component("config")) { code = [impl.glob("src/config/**")] }
impl.Bind(ref.component("admin")) { code = [impl.file("src/admin.rs"), impl.file("src/lib.rs")] }
"#,
        ),
    );
    let daemon = assert_scan_daemon_parity(
        repo.root(),
        &["scan", "--refs", "src/config/inner.rs#reload", "--json"],
    );
    assert_eq!(daemon["target"]["owners"], json!(["component.config"]));
}

#[test]
fn scan_refs_handles_ts_barrels_enclosing_types_go_c_cuda_honesty_and_ambiguity() {
    let ts = TestRepo::non_git();
    ts.write("package.json", "{\"name\":\"web\"}\n")
        .write(
            "src/host.ts",
            "export interface Host { id: string }\nexport class Hono { request() {} }\nexport function request() {}\n",
        )
        .write("src/index.ts", "export { type Host } from './host';\n")
        .write(
            "src/consumer.ts",
            "import type { Host } from './index';\nexport type H = Host;\n",
        )
        .write("src/app.ts", "import { Hono } from './host';\nnew Hono().request();\n")
        .write("src/other.ts", "import { request } from './host';\nrequest();\n")
        .write("src/ns.ts", "import * as api from './host';\nnew api.Hono().request();\n")
        .write("src/dup_a.ts", "export function collide() { return 1; }\n")
        .write("src/dup_b.ts", "export function collide() { return 2; }\n");

    let host = scan_json(ts.root(), &["scan", "--refs", "src/host.ts#Host", "--json"]);
    assert!(
        host["incoming_production"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["file"] == "src/consumer.ts" && row["type_only"] == true)
    );

    let method = scan_json(ts.root(), &["scan", "--refs", "Hono::request", "--json"]);
    let incoming = method["incoming_production"]["items"].as_array().unwrap();
    assert!(
        incoming
            .iter()
            .any(|row| row["file"] == "src/app.ts" && row["precision"] == "enclosing_type")
    );
    assert!(
        incoming
            .iter()
            .any(|row| row["file"] == "src/ns.ts" && row["precision"] == "file_fallback")
    );
    assert!(
        method["file_leads"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["file"] == "src/other.ts")
    );

    let amb = run_ael(ts.root(), &["scan", "--refs", "collide"]);
    assert_eq!(amb.status.code(), Some(2));
    let err = String::from_utf8_lossy(&amb.stderr);
    assert!(
        err.contains("src/dup_a.ts#collide") && err.contains("src/dup_b.ts#collide"),
        "{err}"
    );
    assert_eq!(
        run_ael(ts.root(), &["scan", "--refs", "missing"])
            .status
            .code(),
        Some(2)
    );

    let go = TestRepo::non_git();
    go.write("go.mod", "module example.com/app\n\ngo 1.22\n")
        .write(
            "pkg/store/client.go",
            "package store\ntype Client struct{}\nfunc (c Client) Get() int { return 1 }\n",
        )
        .write(
            "pkg/app/app.go",
            "package app\nimport \"example.com/app/store\"\nfunc Use() int { return store.Get() }\n",
        );
    let go_rep = scan_json(
        go.root(),
        &[
            "scan",
            "--refs",
            "pkg/store/client.go#Client::Get",
            "--json",
        ],
    );
    assert_eq!(go_rep["incoming_production"]["total"], 0);
    assert!(
        go_rep["honesty"]["known_limits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limit| limit.as_str().unwrap().contains("same-package"))
    );

    let c = TestRepo::non_git();
    c.write("src/leaf.h", "int leaf_fn(void);\n")
        .write("src/mid.h", "#include \"leaf.h\"\n")
        .write(
            "src/main.c",
            "#include \"mid.h\"\nint main(void) { return leaf_fn(); }\n",
        );
    let direct = scan_json(c.root(), &["scan", "--refs", "src/mid.h", "--json"]);
    assert_eq!(
        direct["incoming_production"]["items"][0]["precision"],
        "direct_include"
    );
    let transitive = scan_json(c.root(), &["scan", "--refs", "src/leaf.h", "--json"]);
    assert_eq!(
        transitive["incoming_production"]["items"][0]["precision"],
        "transitive_include"
    );

    let cuda = TestRepo::non_git();
    cuda.with_kcl_mod("gpu", &[]);
    let manifest = std::fs::read_to_string(cuda.path(".ael/kcl.mod")).unwrap();
    cuda.spec(
        "kcl.mod",
        &format!("{manifest}\n[ael]\nexperimental = [\"lang:cuda\"]\n"),
    );
    cuda.write("kernels/vec.cu", "__global__ void add_vec() {}\n");
    let cuda_rep = scan_json(
        cuda.root(),
        &["scan", "--refs", "kernels/vec.cu#add_vec", "--json"],
    );
    assert_eq!(cuda_rep["honesty"]["unsupported_language"], true);
}

#[test]
fn scan_anchors_rank_public_callables_first_and_keep_exact_lookups_scoped() {
    let ts = TestRepo::non_git();
    ts.write("package.json", "{ \"name\": \"order\" }\n");
    let mut src = String::from("export class Client {\n");
    for i in 1..=25 {
        src.push_str(&format!("  private field_{i:02}: number = {i};\n"));
    }
    src.push_str(
        "  public request(): number { return 1; }\n  public fetch(): number { return 2; }\n}\n",
    );
    ts.write("src/client.ts", &src);

    let report = scan_json(
        ts.root(),
        &["scan", "--anchors", "--path", "src/client.ts", "--json"],
    );
    let names: Vec<&str> = report["declarations"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert!(
        names[..2].contains(&"request") && names[..2].contains(&"fetch"),
        "{report:#}"
    );

    let repo = rust_package_repo("rank", "2021");
    repo.write(
        "src/lib.rs",
        "pub fn recall() {}\npub struct Client;\nimpl Client { pub fn call(&self) {} }\npub fn call() {}\npub(crate) fn hidden() {}\nfn private() {}\npub fn add_routes() {}\n",
    )
    .write("src/other.rs", "pub fn add_route() {}\n")
    .write("src/jobs.ts", "export class Job { start() {} }\n")
    .write("jobs/store.go", "package storage\nfunc Open() {}\n");

    let browse = scan_json(
        repo.root(),
        &["scan", "--anchors", "--match", "call", "--json"],
    );
    let rows = browse["declarations"]["items"].as_array().unwrap();
    assert_eq!(rows[0]["qualified"], "call");
    assert_eq!(rows[1]["qualified"], "Client::call");
    assert_eq!(rows[2]["qualified"], "recall");

    let hidden = scan_json(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--path",
            "src/lib.rs",
            "--match",
            "hidden",
            "--json",
        ],
    );
    assert_eq!(hidden["declarations"]["total"], 0);
    assert_eq!(hidden["hidden_internal_declarations"], 1);
    let md = ael_stdout(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--path",
            "src/lib.rs",
            "--match",
            "hidden",
        ],
    );
    assert!(
        md.contains("1 internal declaration hidden; pass `--internal`"),
        "{md}"
    );

    for (name, visibility) in [("hidden", "internal"), ("private", "private")] {
        let exact = scan_json(
            repo.root(),
            &["scan", "--anchors", "--exact", name, "--json"],
        );
        assert_eq!(exact["declarations"]["total"], 1);
        assert_eq!(exact["declarations"]["items"][0]["visibility"], visibility);
    }
    for (alias, qualified) in [("Job.start", "Job::start"), ("storage::Open", "Open")] {
        let exact = scan_json(
            repo.root(),
            &["scan", "--anchors", "--exact", alias, "--json"],
        );
        assert_eq!(exact["declarations"]["items"][0]["qualified"], qualified);
    }

    let miss = scan_json(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--path",
            "src/lib.rs",
            "--exact",
            "add_route",
            "--json",
        ],
    );
    assert_eq!(miss["declarations"]["total"], 0);
    assert!(miss.get("recovery").is_none());
    let batch = scan_json(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--target",
            "src/lib.rs#add_route",
            "--target",
            "add_route",
            "--json",
        ],
    );
    let targets = &batch["targets"];
    assert_eq!(targets[0]["status"], "not_found");
    assert!(targets[0].get("recovery").is_none());
    assert_eq!(targets[1]["declarations"][0]["file"], "src/other.rs");
}

#[test]
fn scan_anchors_batch_targets_stdin_private_names_and_compact_output() {
    let repo = rust_package_repo("batch", "2021");
    repo.write(
        "src/lib.rs",
        "pub mod alt;\npub(crate) fn hidden() {}\npub fn run() {}\npub fn connect() {}\n#[cfg(test)] mod t { #[test] fn inline_ok() { super::run(); } }\n",
    )
    .write(
        "src/alt.rs",
        "pub fn run() {}\npub struct Job;\nimpl Job { pub fn start(&self) {} }\n",
    )
    .write("src/hono.ts", "export class Hono { #dispatch() {} }\n")
    .write("notes.txt", "doc\n");
    let mut tests = String::from("use batch::connect;\n");
    for i in 0..8 {
        tests.push_str(&format!("#[test] fn outcome_{i}() {{ connect(); }}\n"));
    }
    repo.write("tests/check.rs", &tests);

    let args = [
        "scan",
        "--anchors",
        "--json",
        "--target",
        "src/lib.rs#hidden",
        "--target",
        "run",
    ];
    let stdin = "\n Job::start \nsrc/alt.rs#hidden\n../bad.rs#run\nnotes.txt\nsrc/lib.rs#inline_ok\nmissing\n";
    let no_stdin: Value = serde_json::from_str(&piped_stdout(repo.root(), &args, stdin)).unwrap();
    assert_eq!(no_stdin["targets"].as_array().unwrap().len(), 2);

    let batch: Value = serde_json::from_str(&piped_stdout(
        repo.root(),
        &[&args[..], &["--stdin"]].concat(),
        stdin,
    ))
    .unwrap();
    let targets = batch["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 8);
    assert_eq!(targets[0]["status"], "resolved");
    assert_eq!(targets[0]["declarations"][0]["visibility"], "internal");
    assert_eq!(targets[1]["status"], "ambiguous");
    assert_eq!(targets[2]["status"], "resolved");
    assert_eq!(targets[3]["status"], "not_found");
    assert_eq!(targets[4]["status"], "invalid_target");
    assert_eq!(targets[5]["file_recipe"], "impl.file(\"notes.txt\")");
    assert_eq!(
        targets[6]["declarations"][0]["recipe"],
        "impl.symbol(\"inline_ok\")"
    );
    assert_eq!(targets[7]["status"], "not_found");

    let priv_batch = scan_json(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--target",
            "#dispatch",
            "--target",
            "src/hono.ts#Hono::#dispatch",
            "--target",
            "Hono.#dispatch",
            "--json",
        ],
    );
    for row in priv_batch["targets"].as_array().unwrap() {
        assert_eq!(row["status"], "resolved", "{row}");
        assert_eq!(row["declarations"][0]["qualified"], "Hono::#dispatch");
    }

    repo.with_kcl_mod("batch", &[]).spec(
        "system.k",
        &ael_testkit::kcl(
            r#"
ael.Component("core") { title = "Core", statement = "Core." }
ael.Operation(ref.component("core"), "connect") { title = "Connect", statement = "Connect." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("connect")) { code = [impl.symbol("connect")] }
"#,
        ),
    );
    let batch = assert_scan_daemon_parity(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--json",
            "--target",
            "src/lib.rs#connect",
        ],
    );
    assert_eq!(batch["total"], 1);
    assert_eq!(
        batch["targets"][0]["declarations"][0]["bound_by"][0]["entity"]["id"],
        "core::connect"
    );
    let recipes = piped_stdout(
        repo.root(),
        &[
            "scan",
            "--anchors",
            "--compact",
            "--target",
            "src/lib.rs#connect",
            "--target",
            "tests/check.rs#outcome_7",
        ],
        "",
    );
    let bindings: Vec<_> = recipes
        .lines()
        .filter(|line| line.starts_with("impl."))
        .collect();
    assert_eq!(
        bindings,
        [r#"impl.symbol("connect")"#, r#"impl.symbol("outcome_7")"#]
    );
    let compact = piped_stdout(
        repo.root(),
        &["scan", "--anchors", "--path", "src/lib.rs", "--compact"],
        "",
    );
    assert!(compact.lines().any(|line| line.starts_with("impl.symbol(")));
    let conflict = run_ael(repo.root(), &["scan", "--anchors", "--compact", "--json"]);
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn scan_files_section_shortcuts_and_complete_results() {
    let mut repo = rust_package_repo("app", "2021");
    repo.write("src/lib.rs", "pub mod core;\npub mod api;\n")
        .write(
            "src/core/mod.rs",
            "pub fn work() -> i32 { 7 }\n#[test] fn t_work() {}\n",
        )
        .write(
            "src/api/mod.rs",
            "use crate::core::work;\npub fn serve() -> i32 { work() }\n",
        )
        .write("src/skip.rs", "pub fn skip() {}\n")
        .with_kcl_mod("app", &[])
        .spec(
            "system.k",
            &ael_testkit::kcl(
                r#"
ael.Component("core") { title = "Core", statement = "Core." }
ael.Component("api") { title = "API", statement = "API.", uses = [ref.component("core")] }
impl.Bind(ref.component("core")) { code = [impl.glob("src/core/**"), impl.file("src/lib.rs")] }
impl.Bind(ref.component("api")) { code = [impl.glob("src/api/**")] }
"#,
            ),
        );
    let manifest = std::fs::read_to_string(repo.path(".ael/kcl.mod")).unwrap();
    repo.spec(
        "kcl.mod",
        &format!("{manifest}\n[ael]\nignore = [\"src/skip.rs\"]\n"),
    );
    repo.commit("init");

    let files = scan_json(repo.root(), &["scan", "--section", "files", "--json"]);
    assert_eq!(files["files"]["total"], 3);
    let items = files["files"]["items"].as_array().unwrap();
    assert!(items.iter().all(|row| row["file"] != "src/skip.rs"));
    assert!(items.iter().any(|row| {
        row["file"] == "src/core/mod.rs"
            && row["role"] == "production"
            && row["components"]
                .as_array()
                .is_some_and(|owners| owners.contains(&json!("core")))
    }));

    for section in ["symbols", "tests"] {
        let short = scan_json(repo.root(), &["scan", &format!("--{section}"), "--json"]);
        let explicit = scan_json(repo.root(), &["scan", "--section", section, "--json"]);
        assert_eq!(short, explicit, "{section}");
        assert_eq!(short["git"]["commits_scanned"], 0, "{section}");
    }

    let daemon = assert_scan_daemon_parity(repo.root(), &["scan", "--section", "files", "--json"]);
    assert_eq!(daemon["files"]["total"], 3);

    let non_git = TestRepo::non_git();
    non_git.write("src/base.ts", "export function shared() {}\n");
    for i in 0..24 {
        non_git.write(
            &format!("src/client{i}.ts"),
            &format!(
                "import {{ shared }} from './base';\nexport function client{i}() {{ shared(); }}\n"
            ),
        );
    }
    for (flags, key, count) in [
        (vec!["--section", "files"], "files", 25),
        (vec!["--symbols"], "symbols", 25),
        (vec!["--anchors", "--path", "src"], "declarations", 25),
        (
            vec!["--refs", "src/base.ts#shared"],
            "incoming_production",
            24,
        ),
    ] {
        let mut args = vec!["scan"];
        args.extend(flags);
        args.push("--json");
        let report = scan_json(non_git.root(), &args);
        assert_eq!(
            report[key]["items"].as_array().unwrap().len(),
            count,
            "{key}"
        );
    }
    for removed in [
        vec!["scan", "--limit", "1"],
        vec!["scan", "--section", "files", "--offset", "1"],
    ] {
        assert_eq!(
            run_ael(non_git.root(), &removed).status.code(),
            Some(2),
            "{removed:?}"
        );
    }
}

fn contract_symbol_repo() -> TestRepo {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("contract_symbols", &[])
        .write(
            "src/lib.rs",
            "pin_project! {\n    pub struct Pin {}\n}\npub fn alpha() {}\npub fn beta() {}\n#[test] fn check_both() {}\n",
        )
        .write(
            "tests/whole.rs",
            "#[test] fn whole_case() { assert_eq!(1, 1); }\n",
        )
        .write(
            "tests/pinned.rs",
            "#[test] fn pinned_case() { assert_eq!(1, 1); }\n",
        )
        .write(
            "tests/unpinned.rs",
            "#[test] fn unpinned_case() { assert_eq!(1, 1); }\n",
        )
        .spec(
            "system.k",
            &ael_testkit::kcl(
                r#"
ael.Component("core") { title = "Core", statement = "Runs core work." }
ael.Requirement("valid") { title = "Valid", statement = "Inputs stay valid." }
ael.Invariant("safe") { title = "Safe", statement = "State stays safe.", scope = [ref.component("core")] }
ael.Decision("guard") { title = "Guard", statement = "Guard every entry.", rationale = "Safety.", affects = [ref.component("core")] }
ael.Decision("validate") { title = "Validate", statement = "Validate on entry.", rationale = "Safety.", affects = [ref.requirement("valid")] }
ael.Operation(ref.component("core"), "alpha") {
    title = "Alpha"
    statement = "First operation."
    satisfies = [ref.requirement("valid")]
    preserves = [ref.invariant("safe")]
}
ael.Operation(ref.component("core"), "beta") {
    title = "Beta"
    statement = "Second operation."
    satisfies = [ref.requirement("valid")]
    preserves = [ref.invariant("safe")]
}
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.requirement("valid")) {
    verifiers = [impl.symbol("check_both", file = "src/lib.rs")]
    gaps = [impl.Gap { reason = "Empty inputs are untested." }]
}
impl.Bind(ref.component("core").operation("alpha")) { code = [impl.symbol("alpha", file = "src/lib.rs")] }
impl.Bind(ref.component("core").operation("beta")) { code = [impl.symbol("beta", file = "src/lib.rs")] }
ael.Invariant("whole") { title = "Whole", statement = "Whole file is checked.", scope = [ref.component("core")] }
ael.Invariant("pinned") { title = "Pinned", statement = "Pinned symbol is checked.", scope = [ref.component("core")] }
impl.Bind(ref.invariant("whole")) { verifiers = [impl.file("tests/whole.rs")] }
impl.Bind(ref.invariant("pinned")) { verifiers = [impl.symbol("pinned_case", file = "tests/pinned.rs")] }
"#,
            ),
        );
    repo
}

#[test]
fn contract_targets_symbols_and_falls_back_for_unindexed_macro_symbols() {
    let repo = contract_symbol_repo();
    let root = repo.root();

    let batch: Value = serde_json::from_str(&ael_stdout(
        root,
        &["contract", "--json", "src/lib.rs#alpha", "--symbol", "beta"],
    ))
    .unwrap();
    let items = batch["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{batch}");
    for (item, (name, statement)) in items
        .iter()
        .zip([("alpha", "First operation."), ("beta", "Second operation.")])
    {
        let contract = &item["contract"];
        assert_eq!(
            contract["canonical"],
            format!("src/lib.rs#crate::{name}"),
            "{contract}"
        );
        assert_eq!(
            contract["target_symbol"]["symbol"],
            format!("crate::{name}"),
            "{contract}"
        );
        assert_eq!(
            contract["target_symbol"]["file"], "src/lib.rs",
            "{contract}"
        );
        assert_eq!(contract["operations"].as_object().unwrap().len(), 1);
        assert!(
            contract["operations"]
                .as_object()
                .unwrap()
                .contains_key(&format!("operation.core::{name}"))
        );
        assert_eq_statement(
            &contract["operations"][format!("operation.core::{name}")]["statement"],
            statement,
        );
        assert_eq!(contract["requirements"][0]["entity"], "requirement.valid");
        assert_eq!(contract["verifiers"][0]["target"], "src/lib.rs#check_both");
        assert_eq!(
            contract["unverified_gaps"][0]["reason"],
            "Empty inputs are untested."
        );
    }

    let fallback = ael_stdout(root, &["contract", "src/lib.rs#pin_project!"]);
    assert!(
        fallback.starts_with(
            "# Edit contract: src/lib.rs\n\n> Symbol `pin_project!` not indexed in `src/lib.rs` (may be macro-generated or private); showing file contract.\n"
        ),
        "{fallback}"
    );
    assert!(!fallback.contains("## Target symbol"), "{fallback}");

    for args in [
        vec!["contract", "src/lib.rs#MacroGenerated"],
        vec!["contract", "--symbol", "MacroGenerated"],
        vec!["contract", "src/missing.rs#MacroGenerated"],
    ] {
        let out = run_ael(root, &args);
        let expected = if args.contains(&"src/lib.rs#MacroGenerated") {
            0
        } else {
            2
        };
        assert_eq!(out.status.code(), Some(expected), "{args:?} {out:?}");
    }
    let missing = run_ael(root, &["contract", "--symbol", "MacroGenerated"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("no symbol matches `MacroGenerated`"),
        "{missing:?}"
    );
}

fn assert_eq_statement(actual: &Value, expected: &str) {
    assert_eq!(actual.as_str(), Some(expected), "{actual}");
}

#[test]
fn test_contracts_lead_with_protection_banner_and_drop_sibling_test_dump() {
    let repo = contract_symbol_repo();
    let root = repo.root();

    let whole = ael_stdout(root, &["contract", "tests/whole.rs"]);
    assert!(
        whole.contains(
            "> Test file protection: whole-file verifier (protected by 1 claim: invariant.whole) — do not edit; add new tests in a separate file."
        ),
        "{whole}"
    );
    let pinned = ael_stdout(root, &["contract", "tests/pinned.rs"]);
    assert!(
        pinned.contains(
            "> Test file protection: symbol-pinned only (safe to append new tests; keep pinned symbols intact: pinned_case)."
        ),
        "{pinned}"
    );
    let unpinned = ael_stdout(root, &["contract", "tests/unpinned.rs"]);
    assert!(
        unpinned.contains("> Test file protection: unpinned (safe to edit or append tests)."),
        "{unpinned}"
    );
    for text in [&whole, &pinned, &unpinned] {
        assert!(!text.contains("co-located, not bound:"), "{text}");
        let banner = text.find("> Test file protection:").unwrap();
        let header = text.find("# Edit contract:").unwrap();
        assert!(
            banner > header && banner < text.find("## This file").unwrap(),
            "{text}"
        );
    }
    let production = ael_stdout(root, &["contract", "src/lib.rs"]);
    assert!(
        production.contains(
            "> Test file protection: symbol-pinned only (safe to append new tests; keep pinned symbols intact: check_both)."
        ),
        "{production}"
    );

    let full = ael_stdout(root, &["contract", "--full", "tests/whole.rs"]);
    assert!(full.contains("co-located, not bound:"), "{full}");
}

#[test]
fn batched_contracts_share_governing_evidence_and_compact_defaults() {
    let repo = contract_symbol_repo();
    let root = repo.root();
    let args = ["contract", "src/lib.rs#alpha", "src/lib.rs#beta"];
    let text = ael_stdout(root, &args);
    for fact in [
        "Inputs stay valid.",
        "State stays safe.",
        "Guard every entry.",
        "Empty inputs are untested.",
    ] {
        assert_eq!(text.matches(fact).count(), 1, "{text}");
    }
    assert_eq!(text.matches("check_both").count(), 3, "{text}");
    assert!(
        text.find("Inputs stay valid.").unwrap() < text.find("# Edit contract").unwrap(),
        "{text}"
    );
    assert!(
        text.contains("ael inspect --full ")
            && text.contains("operation.core::alpha operation.core::beta"),
        "{text}"
    );
    let full = ael_stdout(
        root,
        &["contract", "--full", "src/lib.rs#alpha", "src/lib.rs#beta"],
    );
    let rule = full
        .lines()
        .find(|line| line.contains("Inputs stay valid."))
        .unwrap();
    assert!(
        rule.contains("operation.core::alpha") && rule.contains("operation.core::beta"),
        "{rule}"
    );
    assert_eq!(full.matches("Inputs stay valid.").count(), 1);

    let single = ael_stdout(root, &["contract", "src/lib.rs#alpha"]);
    assert!(single.contains("Inputs stay valid.") && !single.contains("Second operation."));
}

#[test]
fn inspect_resolves_file_symbol_targets_and_promotes_shared_claims() {
    let repo = contract_symbol_repo();
    let root = repo.root();

    let symbol = ael_stdout(root, &["inspect", "src/lib.rs#alpha"]);
    assert!(
        symbol.contains("First operation.") && symbol.contains("operation.core::alpha"),
        "{symbol}"
    );
    let symbol_full = ael_stdout(root, &["inspect", "--full", "src/lib.rs#alpha"]);
    assert!(symbol_full.contains("Inputs stay valid."), "{symbol_full}");
    let bare = ael_stdout(root, &["inspect", "beta"]);
    assert!(
        bare.contains("Second operation.") && bare.contains("operation.core::beta"),
        "{bare}"
    );

    for mode in [vec![], vec!["--full"]] {
        let args = [
            vec!["inspect", "operation.core::alpha", "operation.core::beta"],
            mode.clone(),
        ]
        .concat();
        let text = ael_stdout(root, &args);
        for fact in ["Inputs stay valid.", "State stays safe."] {
            assert_eq!(text.matches(fact).count(), 1, "{text}");
            assert!(
                text.find(fact).unwrap() < text.find("First operation.").unwrap(),
                "{text}"
            );
        }
        assert!(text.contains("Invariant `invariant.safe`"), "{text}");
        assert_eq!(
            text.contains("Inspect shared claims with"),
            !mode.contains(&"--full"),
            "{text}"
        );
    }
}

#[test]
fn contract_and_inspect_symbol_targets_match_over_the_uds_daemon() {
    let repo = contract_symbol_repo();
    let root = repo.root();
    let contract_args = ["contract", "--json", "src/lib.rs#alpha", "--symbol", "beta"];
    let local_contract = ael_stdout(root, &contract_args);
    let daemon_contract = ael_daemon_stdout(root, &contract_args);
    assert_eq!(daemon_contract, local_contract);
    let status: Value =
        serde_json::from_str(&ael_daemon_stdout(root, &["serve", "--status", "--json"])).unwrap();
    assert_eq!(status["running"], true, "expected live daemon: {status}");

    let inspect_args = ["inspect", "src/lib.rs#alpha"];
    assert_eq!(
        ael_daemon_stdout(root, &inspect_args),
        ael_stdout(root, &inspect_args)
    );
    let _ = ael_daemon(root).args(["serve", "--stop"]).output();
}

fn diff_impact_json(root: &Path, args: &[&str]) -> Value {
    serde_json::from_str(&ael_stdout(root, args)).expect("valid diff --impact JSON")
}

fn diff_impact(root: &Path) -> Value {
    diff_impact_json(root, &["diff", "--impact", "--json"])
}

fn diff_impact_spec_state(root: &Path) -> String {
    diff_impact(root)["honesty"]["spec_state"]["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn diff_impact_touched_ids(report: &Value) -> Vec<String> {
    report["changed_obligations"]["touched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["entity"]["id"].as_str().unwrap().to_owned())
        .collect()
}

fn diff_impact_markdown(root: &Path) -> String {
    ael_stdout(root, &["diff", "--impact"])
}

fn diff_impact_symbol_row<'a>(report: &'a Value, suffix: &str) -> &'a Value {
    report["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["symbol"].as_str().unwrap().ends_with(suffix))
        .unwrap_or_else(|| panic!("missing symbol `{suffix}` in {report:#}"))
}

fn diff_impact_governed_repo() -> TestRepo {
    let mut repo = rust_package_repo("governed", "2021");
    repo.write(
        "src/lib.rs",
        "pub mod consumer;\npub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n#[cfg(test)] mod t { #[test] fn check_both() { assert_eq!(super::alpha(), 1); } }\n",
    )
    .write(
        "src/consumer.rs",
        "use crate::alpha;\npub fn use_alpha() -> i32 { alpha() }\n",
    )
    .with_kcl_mod("governed", &[])
    .spec(
        "system.k",
        &ael_testkit::kcl(
            r#"
ael.Component("core") { title = "Core", statement = "Core." }
ael.Requirement("valid") { title = "Valid", statement = "Inputs stay valid." }
ael.Invariant("safe") { title = "Safe", statement = "State stays safe.", scope = [ref.component("core")] }
ael.Decision("guard") { title = "Guard", statement = "Guard every entry.", rationale = "Safety.", affects = [ref.component("core")] }
ael.Operation(ref.component("core"), "alpha") {
    title = "Alpha", statement = "First operation."
    satisfies = [ref.requirement("valid")]
    preserves = [ref.invariant("safe")]
}
ael.Operation(ref.component("core"), "beta") {
    title = "Beta", statement = "Second operation."
    satisfies = [ref.requirement("valid")]
    preserves = [ref.invariant("safe")]
}
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.requirement("valid")) {
    verifiers = [impl.symbol("check_both", purpose = "Checks valid input.")]
    gaps = [impl.Gap { reason = "Empty inputs untested." }]
}
impl.Bind(ref.component("core").operation("alpha")) {
    code = [impl.symbol("alpha", file = "src/lib.rs")]
    verifiers = [impl.symbol("check_both", purpose = "Exercises alpha.")]
}
impl.Bind(ref.component("core").operation("beta")) {
    code = [impl.symbol("beta", file = "src/lib.rs")]
}
"#,
        ),
    );
    repo.commit("baseline");
    repo
}

fn diff_impact_repo() -> TestRepo {
    let mut repo = rust_package_repo("impact_demo", "2021");
    repo.write(
        "src/lib.rs",
        "pub mod app;\npub mod other;\npub mod storage;\npub mod util;\n",
    )
    .write("src/storage.rs", "pub fn read_secret() -> i32 { 1 }\n")
    .write("src/util.rs", "pub fn helper() -> i32 { 7 }\n")
    .write("src/app.rs", "pub fn handle() -> i32 { 2 }\n")
    .write("src/app/extra.rs", "pub fn extra() -> i32 { 5 }\n")
    .write("src/other.rs", "pub fn work() -> i32 { 9 }\n")
    .write(
        "tests/handle.rs",
        "use impact_demo::app::handle;\n#[test] fn test_handle() { assert_eq!(handle(), 2); }\n",
    )
    .with_kcl_mod("impact_demo", &[])
    .spec(
        "system.k",
        &ael_testkit::kcl(
            r#"
ael.Component("app") { title = "App", statement = "App.", uses = [ref.component("util")], forbids = [ref.component("storage")] }
ael.Component("storage") { title = "Storage", statement = "Storage." }
ael.Component("util") { title = "Util", statement = "Util." }
ael.Component("other") { title = "Other", statement = "Other." }
ael.Requirement("req_handle") { title = "Handle", statement = "Handles requests." }
ael.Requirement("req_other") { title = "Other", statement = "Other work." }
ael.Invariant("inv_app") { title = "App inv", statement = "Isolated.", scope = [ref.component("app")] }
ael.Operation(ref.component("app"), "handle") {
    title = "Handle", statement = "Handles one request."
    satisfies = [ref.requirement("req_handle")]
    preserves = [ref.invariant("inv_app")]
}
ael.Operation(ref.component("other"), "work") {
    title = "Work", statement = "Other work."
    satisfies = [ref.requirement("req_other")]
}
impl.Bind(ref.component("app")) { code = [impl.file("src/app.rs"), impl.glob("src/app/**")] }
impl.Bind(ref.component("storage")) { code = [impl.file("src/storage.rs")] }
impl.Bind(ref.component("util")) { code = [impl.file("src/util.rs")] }
impl.Bind(ref.component("other")) { code = [impl.file("src/other.rs")] }
impl.Bind(ref.requirement("req_handle")) { verifiers = [impl.symbol("test_handle")] }
impl.Bind(ref.component("app").operation("handle")) {
    code = [impl.symbol("handle", file = "src/app.rs")]
    verifiers = [impl.symbol("test_handle")]
}
impl.Bind(ref.component("other").operation("work")) { code = [impl.symbol("work", file = "src/other.rs")] }
"#,
        ),
    );
    repo.commit("baseline");
    repo
}

#[test]
fn diff_impact_distinguishes_annotations_from_function_bodies() {
    let mut repo = TestRepo::new();
    repo.write(
        "price.py",
        "def price(x: int,   count: int) -> int:\n    return count\n",
    );
    repo.commit("baseline");
    for (body, changed) in [("count", false), ("count + 1", true)] {
        repo.write(
            "price.py",
            &format!("def price(x: str,   count: int) -> int:\n    return {body}\n"),
        );
        let report = diff_impact(repo.root());
        let price = diff_impact_symbol_row(&report, "::price");
        assert_eq!(price["signature_changed"], true);
        assert_eq!(price["body_changed"], changed);
    }
}

#[test]
fn diff_impact_detects_changes_to_the_setter_of_a_merged_property() {
    let mut repo = TestRepo::new();
    let source = r#"class Foo:
    @property
    def val(self):
        return self._v

    @val.setter
    def val(self, v):
        self._v = v
"#;
    repo.write("foo.py", source);
    repo.commit("baseline");
    repo.write("foo.py", &source.replace(" = v", " = v + 1"));
    let report = diff_impact(repo.root());
    assert_eq!(
        diff_impact_symbol_row(&report, "::Foo::val")["body_changed"],
        true
    );
}

#[test]
fn diff_impact_pairs_exact_moves_but_not_shared_boilerplate() {
    let mut repo = rust_package_repo("moves", "2021");
    let source =
        "// Copyright Sample\n// SPDX-License-Identifier: MIT\n\npub fn charge_card() {}\n";
    repo.write("src/billing.rs", source)
        .write("src/stable.rs", "pub fn stable() {}\n");
    let base = repo.commit("baseline");
    repo.remove("src/billing.rs");
    repo.write("src/chart.rs", &source.replace("charge_card", "draw_chart"));
    fs::rename(
        repo.root().join("src/stable.rs"),
        repo.root().join("src/moved.rs"),
    )
    .unwrap();

    let worktree = diff_impact(repo.root());
    let head = repo.commit("move stable and replace billing with chart");
    let committed = diff_impact_json(
        repo.root(),
        &["diff", "--impact", "--base", &base, &head, "--json"],
    );
    for report in [worktree, committed] {
        let files = report["files"].as_array().unwrap();
        let file = |path: &str| files.iter().find(|f| f["path"] == path).unwrap();
        assert_eq!(file("src/moved.rs")["status"], "renamed");
        assert_eq!(file("src/moved.rs")["old_path"], "src/stable.rs");
        assert_eq!(file("src/chart.rs")["status"], "added");
        assert_eq!(file("src/billing.rs")["status"], "deleted");
    }
}

#[test]
fn diff_impact_classifies_edits_edges_renames_and_daemon_parity() {
    let repo = diff_impact_repo();

    // Body-only vs signature-only vs deleted vs verifier-only edits.
    repo.write("src/app.rs", "pub fn handle() -> i32 { 22 }\n");
    let body = assert_scan_daemon_parity(repo.root(), &["diff", "--impact", "--json"]);
    assert_eq!(
        diff_impact_symbol_row(&body, "::handle")["change"],
        "body_changed"
    );

    let ids = diff_impact_touched_ids(&body);
    assert!(
        ids.iter().any(|id| id == "req_handle")
            && ids.iter().any(|id| id == "app::handle")
            && !ids.iter().any(|id| id == "req_other")
    );

    repo.write("src/app.rs", "pub fn handle(_x: i32) -> i32 { 2 }\n");
    let sig = diff_impact(repo.root());
    assert_eq!(
        diff_impact_symbol_row(&sig, "::handle")["change"],
        "signature_changed"
    );
    assert_eq!(
        diff_impact_symbol_row(&sig, "::handle")["body_changed"],
        false
    );

    repo.write("src/app.rs", "");
    let deleted = diff_impact(repo.root());
    assert_eq!(
        diff_impact_symbol_row(&deleted, "::handle")["change"],
        "deleted"
    );
    assert_eq!(deleted["has_broken_anchors"], true);

    repo.git(&["checkout", "--", "src/app.rs"]);
    repo.write(
        "tests/handle.rs",
        "use impact_demo::app::handle;\n#[test] fn test_handle() { assert_eq!(handle(), 2); assert!(true); }\n",
    );
    let verifier = diff_impact(repo.root());
    assert!(
        diff_impact_symbol_row(&verifier, "::test_handle")["direct_obligations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["target"] == "requirement.req_handle")
    );

    // Added forbidden vs allowed import edges, `--fail-on-breaking`, and `--path` filter.
    repo.git(&["checkout", "--", "tests/handle.rs"]);
    repo.write(
        "src/app.rs",
        "use crate::storage::read_secret;\nuse crate::util::helper;\npub fn handle() -> i32 { read_secret() + helper() }\n",
    );
    repo.write("src/other.rs", "pub fn work() -> i32 { 99 }\n");
    let edges = diff_impact(repo.root());
    assert_eq!(edges["has_forbidden_edge_additions"], true);
    assert_eq!(edges["has_breaking_changes"], true);
    assert_eq!(
        run_ael(repo.root(), &["diff", "--impact", "--fail-on-breaking"])
            .status
            .code(),
        Some(1)
    );
    let scoped = diff_impact_json(
        repo.root(),
        &["diff", "--impact", "--path", "src/app.rs", "--json"],
    );
    assert_eq!(scoped["files"].as_array().unwrap().len(), 1);

    // Git rename detection & unmodeled changes remain advisory under `--fail-on-breaking`.
    repo.git(&["reset", "--hard", "HEAD"]);
    repo.git(&["mv", "src/app/extra.rs", "src/app/renamed.rs"]);
    repo.write("src/unowned.rs", "pub fn loose() -> i32 { 1 }\n");
    let renamed = diff_impact(repo.root());
    assert!(
        renamed["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["status"] == "renamed")
    );
    assert_eq!(
        run_ael(repo.root(), &["diff", "--impact", "--fail-on-breaking"])
            .status
            .code(),
        Some(0)
    );

    // Markdown deduplicates component-scope obligations across multiple changed symbols.
    let md_repo = diff_impact_governed_repo();
    md_repo.write(
        "src/lib.rs",
        "pub mod consumer;\npub fn alpha() -> i32 { 10 }\npub fn beta() -> i32 { 20 }\n#[cfg(test)] mod t { #[test] fn check_both() { assert_eq!(super::alpha(), 10); } }\n",
    );
    let md = diff_impact_markdown(md_repo.root());
    assert!(md.contains("## Component scope obligations ("), "{md}");
    assert_eq!(md.matches("- `invariant.safe`:").count(), 1, "{md}");
}

#[test]
fn diff_impact_handles_all_four_spec_states_and_waived_barrel_edges() {
    // 1. Cold start (none) -> 2. Added -> 3. Removed.
    let mut cold = rust_package_repo("states", "2021");
    cold.write("src/lib.rs", "pub fn alpha() -> i32 { 1 }\n");
    cold.commit("base");
    cold.write("src/lib.rs", "pub fn alpha() -> i32 { 2 }\n");
    assert_eq!(diff_impact_spec_state(cold.root()), "none");
    cold.with_kcl_mod("states", &[]).spec(
        "system.k",
        &ael_testkit::kcl(
            "ael.Component(\"core\") { title = \"Core\", statement = \"Core.\" }\nimpl.Bind(ref.component(\"core\")) { code = [impl.glob(\"src/**\")] }\n",
        ),
    );
    assert_eq!(diff_impact_spec_state(cold.root()), "added");
    cold.commit("with spec");
    fs::remove_dir_all(cold.root().join(".ael")).unwrap();
    assert_eq!(diff_impact_spec_state(cold.root()), "removed");

    // 4. Partial compile error degrades gracefully.
    let partial = diff_impact_repo();
    partial
        .write("src/app.rs", "pub fn handle() -> i32 { 22 }\n")
        .spec(
            "bad.k",
            "import ael\nael.Component(\"x\") { bad_field = true }\n",
        );
    let p = diff_impact(partial.root());
    assert_eq!(p["honesty"]["spec_state"]["state"], "partial_compile");
    assert!(
        !p["honesty"]["spec_state"]["head_errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Waived forbidden edge via TS barrel redirection stays non-breaking.
    let mut ts = TestRepo::new();
    ts.with_kcl_mod("barrel", &[])
        .write(
            "src/helper.ts",
            "export function value(): number { return 1; }\n",
        )
        .write(
            "src/storage/one.ts",
            "export function value(): number { return 2; }\n",
        )
        .write(
            "src/barrel.ts",
            "export { value } from './helper';\n",
        )
        .write(
            "src/app.ts",
            "import { value } from './barrel';\nexport const v = value();\n",
        )
        .spec(
            "system.k",
            &ael_testkit::kcl(
                r#"
ael.Component("app") { title = "App", statement = "App.", uses = [ref.component("util")], forbids = [ref.component("storage")] }
ael.Component("util") { title = "Util", statement = "Util." }
ael.Component("storage") { title = "Storage", statement = "Storage." }
impl.Bind(ref.component("app")) { code = [impl.file("src/app.ts")] }
impl.Bind(ref.component("util")) { code = [impl.file("src/barrel.ts"), impl.file("src/helper.ts")] }
impl.Bind(ref.component("storage")) { code = [impl.file("src/storage/one.ts")] }
"#,
            ),
        );
    ts.commit("base");
    ts.write("src/barrel.ts", "export { value } from './storage/one';\n")
        .spec(
            "changes/waive.k",
            "import ael.change\nimport ael.ref\nchange.Change(\"waive\") { title = \"Waive\", statement = \"Temp.\", rationale = \"Test.\", base = \"HEAD\", waivers = [change.Waiver { rule = \"arch/forbidden-dep\", scope = [ref.component(\"app\")], reason = \"Test\" }] }\n",
        );
    let waived = diff_impact(ts.root());
    assert!(
        waived["added_import_edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["from"] == "component.app"
                && e["to"] == "component.storage"
                && e["declared_status"] == "waived")
    );
    assert_eq!(waived["has_breaking_changes"], false);
}

#[test]
fn diff_impact_keeps_obligations_and_uncovered_paths_advisory() {
    let mut repo = diff_impact_governed_repo();
    repo.write(
        "src/lib.rs",
        "pub mod consumer;\npub fn alpha() -> i32 { 9 }\npub fn beta() -> i32 { 2 }\n#[cfg(test)] mod t { #[test] fn check_both() { assert_eq!(super::alpha(), 1); } }\n",
    )
    .write("loose.rs", "pub fn loose() {}");
    let report = diff_impact(repo.root());
    let summary = &report["changed_obligations"];
    let rows = summary["touched"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["entity"]["id"] == "core::alpha"));
    assert!(!rows.iter().any(|r| r["entity"]["id"] == "core::beta"));
    for count in ["status_counts", "precision_counts"] {
        assert_eq!(
            summary[count]
                .as_object()
                .unwrap()
                .values()
                .map(|n| n.as_u64().unwrap())
                .sum::<u64>(),
            rows.len() as u64
        );
    }
    assert_eq!(summary["uncovered_paths"], serde_json::json!(["loose.rs"]));
    let scoped = diff_impact_json(
        repo.root(),
        &["diff", "--impact", "--path", "src/lib.rs", "--json"],
    );
    assert_eq!(
        scoped["changed_obligations"]["uncovered_paths"],
        serde_json::json!([])
    );
    let rev = repo.commit("body and loose file");
    repo.write("src/lib.rs", "pub fn unrelated() {}");
    let committed = diff_impact_json(
        repo.root(),
        &["diff", "--impact", "--base", "HEAD~1", &rev, "--json"],
    );
    assert_eq!(committed["changed_obligations"], *summary);
}

#[test]
fn diff_impact_pairs_renamed_paths_before_intersecting_symbol_lines() {
    let repo = diff_impact_governed_repo();
    repo.git(&["mv", "src/lib.rs", "src/moved.rs"]);
    let report = diff_impact(repo.root());
    assert_eq!(report["files"][0]["status"], "renamed");
    assert!(
        report["changed_obligations"]["touched"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{report:#}"
    );
}

#[test]
fn diff_impact_seeds_only_the_edited_label_body_in_a_shared_file() {
    let mut repo = diff_impact_governed_repo();
    let spec = std::fs::read_to_string(repo.root().join(".ael/system.k")).unwrap();
    repo.spec(
        "system.k",
        &spec
            .replace(
                "impl.symbol(\"alpha\", file = \"src/lib.rs\")",
                "impl.label(\"alpha\")",
            )
            .replace(
                "impl.symbol(\"beta\", file = \"src/lib.rs\")",
                "impl.label(\"beta\")",
            ),
    );
    let source = "pub fn first() -> i32 {\n    // @ael-label alpha\n    1\n}\npub fn second() -> i32 {\n    // @ael-label beta\n    2\n}\n#[test] fn check_both() {}\n";
    repo.write("src/lib.rs", source);
    repo.commit("two labeled bodies");
    repo.write("src/lib.rs", &source.replace("    1", "    3"));
    let ids = diff_impact_touched_ids(&diff_impact(repo.root()));
    assert!(ids.iter().any(|id| id == "core::alpha"), "{ids:?}");
    assert!(!ids.iter().any(|id| id == "core::beta"), "{ids:?}");
}

#[test]
fn diff_impact_ignores_spec_line_shifts_but_keeps_statement_edits() {
    let repo = diff_impact_governed_repo();
    let spec = std::fs::read_to_string(repo.root().join(".ael/system.k")).unwrap();
    repo.spec("system.k", &format!("# Shift source lines\n{spec}"));
    let report = diff_impact(repo.root());
    assert!(
        report["changed_obligations"]["touched"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    repo.spec(
        "system.k",
        &format!(
            "# Shift source lines\n{}",
            spec.replace("First operation.", "First updated.")
        ),
    );
    let ids = diff_impact_touched_ids(&diff_impact(repo.root()));
    assert!(ids.iter().any(|id| id == "core::alpha"), "{ids:?}");
    assert!(!ids.iter().any(|id| id == "core::beta"), "{ids:?}");
}

#[test]
fn diff_impact_markdown_deduplicates_component_obligations_and_importers_note() {
    let mut repo = rust_package_repo("compact_impact", "2024");
    repo.with_kcl_mod("compact_impact", &[])
        .write(
            "src/lib.rs",
            "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\npub fn gamma() -> i32 { 3 }\n",
        )
        .spec(
            "system.k",
            &ael_testkit::kcl(
                r#"
ael.Component("core") { title = "Core", statement = "Core component." }
ael.Invariant("positive") { title = "Positive", statement = "Always positive.", scope = [ref.component("core")] }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.invariant("positive")) {
    gaps = [impl.Gap { reason = "Multi-sentence gap detail omitted from compact chains." }]
}
"#,
            ),
        );
    assert!(run_ael(repo.root(), &["pin"]).status.success());
    repo.commit("initial");
    repo.write(
        "src/lib.rs",
        "pub fn alpha() -> i32 { 10 }\npub fn beta() -> i32 { 20 }\npub fn gamma() -> i32 { 30 }\n",
    );

    let md = diff_impact_markdown(repo.root());
    assert!(
        md.contains("## Component scope obligations (2 unique)"),
        "{md}"
    );
    assert_eq!(md.matches("- `invariant.positive`:").count(), 1, "{md}");
    assert!(!md.contains("Multi-sentence gap detail omitted"), "{md}");
    assert_eq!(
        md.to_ascii_lowercase().matches("import-level only").count(),
        1,
        "{md}"
    );
    assert_eq!(md.matches("[unanchoredsymbol]").count(), 1, "{md}");
    assert!(md.contains("(3 symbols:"), "{md}");
}

#[test]
fn diff_impact_markdown_deduplicates_direct_obligations_for_shared_operation() {
    let mut repo = rust_package_repo("shared_operation", "2024");
    repo.with_kcl_mod("shared_operation", &[])
        .write(
            "src/lib.rs",
            "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\npub fn gamma() -> i32 { 3 }\n",
        )
        .write(
            "tests/search.rs",
            "#[test]\nfn check_search() { assert_eq!(1, 1); }\n",
        )
        .spec(
            "system.k",
            &ael_testkit::kcl(
                r#"
ael.Component("core") { title = "Core", statement = "Core component." }
ael.Operation(ref.component("core"), "execute_search") {
    title = "Execute search"
    statement = "Runs a search."
    preserves = [ref.invariant("bounded")]
}
ael.Invariant("bounded") {
    title = "Bounded"
    statement = "Search stays bounded."
    scope = [ref.component("core")]
}
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("execute_search")) {
    code = [
        impl.symbol("alpha", file = "src/lib.rs"),
        impl.symbol("beta", file = "src/lib.rs"),
        impl.symbol("gamma", file = "src/lib.rs"),
    ]
    verifiers = [impl.symbol("check_search", file = "tests/search.rs", purpose = "Verifies search behavior.")]
    gaps = [impl.Gap { reason = "First sentence of gap essay. Second sentence adds detail." }]
}
"#,
            ),
        );
    assert!(run_ael(repo.root(), &["pin"]).status.success());
    repo.commit("initial");
    repo.write(
        "src/lib.rs",
        "pub fn alpha() -> i32 { 10 }\npub fn beta() -> i32 { 20 }\npub fn gamma() -> i32 { 30 }\n",
    );

    let md = diff_impact_markdown(repo.root());
    assert!(
        md.contains("## Direct obligations (1 unique)"),
        "expected one deduplicated direct obligation: {md}"
    );
    assert_eq!(
        md.matches("- `operation.core::execute_search`:").count(),
        1,
        "{md}"
    );
    assert_eq!(
        md.matches("- Direct obligations: `operation.core::execute_search`")
            .count(),
        3,
        "{md}"
    );
    assert_eq!(md.matches("Verifies search behavior.").count(), 1, "{md}");
    assert!(!md.contains("First sentence of gap essay."), "{md}");
    assert!(!md.contains("Second sentence adds detail."), "{md}");
}

fn review_kcl(body: &str) -> String {
    format!("import ael\nimport ael.impl\nimport ael.ref\n\n{body}")
}

const REVIEW_ALPHA_SOURCE: &str = "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_alpha() { assert_eq!(super::alpha(), 1); }\n}\n";

fn review_repo(spec: &str, files: &[(&str, &str)], with_cargo: bool) -> TestRepo {
    let mut repo = TestRepo::new();
    if with_cargo {
        repo.write(
            "Cargo.toml",
            "[package]\nname = \"review_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
    }
    for (path, content) in files {
        repo.write(path, content);
    }
    repo.with_kcl_mod("review_demo", &[]).spec("system.k", spec);
    let pin = run_ael(repo.root(), &["pin"]);
    assert!(
        pin.status.success(),
        "ael pin failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pin.stdout),
        String::from_utf8_lossy(&pin.stderr)
    );
    repo.commit("baseline");
    repo
}

fn review_alpha_repo(with_gap: bool) -> TestRepo {
    let gap_line = if with_gap {
        "    gaps = [impl.Gap { reason = \"Timeout path untested.\" }]\n"
    } else {
        ""
    };
    let spec = review_kcl(&format!(
        r#"
ael.Component("core") {{
    title = "Core"
    statement = "Core module."
}}

ael.Requirement("req_alpha") {{
    title = "Alpha works"
    statement = "Alpha returns one."
}}

ael.Invariant("inv_core") {{
    title = "Core invariant"
    statement = "Core stays safe."
    scope = [ref.component("core")]
}}

ael.Operation(ref.component("core"), "alpha") {{
    title = "Alpha"
    statement = "Returns one."
    satisfies = [ref.requirement("req_alpha")]
    preserves = [ref.invariant("inv_core")]
}}

impl.Bind(ref.component("core")) {{ code = [impl.glob("src/**")] }}
impl.Bind(ref.requirement("req_alpha")) {{
    verifiers = [impl.symbol("test_alpha")]
}}
impl.Bind(ref.invariant("inv_core")) {{
    verifiers = [impl.symbol("test_alpha")]
}}
impl.Bind(ref.component("core").operation("alpha")) {{
    code = [impl.symbol("alpha", file = "src/lib.rs")]
    verifiers = [impl.symbol("test_alpha")]
{gap_line}}}
"#
    ));
    review_repo(&spec, &[("src/lib.rs", REVIEW_ALPHA_SOURCE)], true)
}

fn review_replace(repo: &TestRepo, path: &str, from: &str, to: &str) {
    let path = repo.path(path);
    let source = fs::read_to_string(&path).unwrap();
    let updated = source.replace(from, to);
    assert_ne!(updated, source, "{path:?} did not contain {from:?}");
    fs::write(path, updated).unwrap();
}

fn review_edit_alpha_body(repo: &TestRepo) {
    review_replace(
        repo,
        "src/lib.rs",
        "pub fn alpha() -> i32 { 1 }",
        "pub fn alpha() -> i32 { 2 }",
    );
}

fn review_shared_verifier_repo() -> TestRepo {
    let spec = review_kcl(
        r#"
ael.Component("core") {
    title = "Core"
    statement = "Core module."
}

ael.Requirement("r1") {
    title = "R1"
    statement = "Requirement one."
}
ael.Requirement("r2") {
    title = "R2"
    statement = "Requirement two."
}
ael.Requirement("r3") {
    title = "R3"
    statement = "Requirement three."
}

ael.Operation(ref.component("core"), "alpha") {
    title = "Alpha"
    statement = "Returns one."
}

impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.requirement("r1")) { verifiers = [impl.file("tests/suite.rs")] }
impl.Bind(ref.requirement("r2")) { verifiers = [impl.file("tests/suite.rs")] }
impl.Bind(ref.requirement("r3")) { verifiers = [impl.file("tests/suite.rs")] }
impl.Bind(ref.component("core").operation("alpha")) {
    code = [impl.symbol("alpha", file = "src/lib.rs")]
}
"#,
    );
    review_repo(
        &spec,
        &[
            ("src/lib.rs", "pub fn alpha() -> i32 { 1 }\n"),
            ("tests/suite.rs", "// shared suite\n"),
        ],
        false,
    )
}

fn review_output(repo: &TestRepo, args: &[&str], code: i32) -> Output {
    let out = run_ael(repo.root(), args);
    assert_eq!(
        out.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn review_text(repo: &TestRepo, args: &[&str], code: i32) -> String {
    String::from_utf8_lossy(&review_output(repo, args, code).stdout).into_owned()
}

#[test]
fn clean_zero_diff_worktree_reports_compact_review() {
    let repo = review_alpha_repo(false);
    let text = review_text(&repo, &["check", "--review"], 0);
    assert!(text.len() <= 400, "review exceeded 400 bytes: {text:?}");
    assert!(text.starts_with("AEL clean · 0 changed files"), "{text}");
    assert!(
        text.contains("No new findings or protected changes."),
        "{text}"
    );
    assert!(text.contains("tests were not executed by AEL"), "{text}");
}

#[test]
fn clean_localized_edit_names_the_affected_operation() {
    let repo = review_alpha_repo(false);
    review_edit_alpha_body(&repo);
    let text = review_text(&repo, &["check", "--review"], 0);
    assert!(text.len() <= 400, "review exceeded 400 bytes: {text:?}");
    assert!(text.starts_with("AEL clean · 1 changed file"), "{text}");
    assert!(text.contains("operation.core::alpha"), "{text}");
    assert!(text.contains("tests were not executed by AEL"), "{text}");
}

#[test]
fn clean_edit_surfaces_declared_gap_without_failing() {
    let repo = review_alpha_repo(true);
    review_edit_alpha_body(&repo);
    let text = review_text(&repo, &["check", "--review"], 0);
    assert!(text.len() <= 600, "gap review exceeded 600 bytes: {text:?}");
    assert!(text.starts_with("AEL clean · 1 changed file"), "{text}");
    assert!(
        text.contains("Gap: `operation.core::alpha` — Timeout path untested."),
        "{text}"
    );
    assert!(text.contains("tests were not executed by AEL"), "{text}");
}

#[test]
fn shared_whole_file_verifier_drift_reports_fanout() {
    let repo = review_shared_verifier_repo();
    repo.write("tests/suite.rs", "// changed suite\n");
    let text = review_text(&repo, &["check", "--review"], 1);
    assert!(text.contains("AEL check failed · 3 errors"), "{text}");
    assert!(text.contains("drift/verifier-modified"), "{text}");
    assert!(text.contains("Protected verifier fan-out:"), "{text}");
    assert!(
        text.contains("whole-file verifier shared by 3 claims"),
        "{text}"
    );
    for claim in ["requirement.r1", "requirement.r2", "requirement.r3"] {
        assert!(text.contains(claim), "missing {claim}: {text}");
    }
    assert!(text.contains("separate test file"), "{text}");
    assert!(text.contains("ael-edit"), "{text}");

    let json_out = review_output(&repo, &["check", "--review", "--json"], 1);
    let report: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let fanout = report["review"]["verifier_fanout"].as_array().unwrap();
    assert_eq!(fanout.len(), 1, "{report:#}");
    assert_eq!(fanout[0]["file"], "tests/suite.rs");
    assert_eq!(fanout[0]["whole_file"], true);
    assert_eq!(fanout[0]["claim_count"], 3);
    assert_eq!(
        fanout[0]["claims"],
        json!(["requirement.r1", "requirement.r2", "requirement.r3"])
    );
}

#[test]
fn protected_spec_edit_exits_3_non_interactively() {
    let repo = review_alpha_repo(false);
    review_replace(
        &repo,
        ".ael/system.k",
        "title = \"Core\"",
        "title = \"Core edited\"",
    );
    let text = review_text(&repo, &["check", "--review"], 3);
    assert!(
        text.starts_with("Review required · protected .ael/ specification changed (exit 3)"),
        "{text}"
    );
    assert!(text.contains("spec/readonly"), "{text}");
    assert!(text.contains(".ael/system.k:"), "{text}");
    assert!(text.contains("Ask the user to review"), "{text}");
    assert!(!text.contains("--allow-spec-edit"), "{text}");
}

#[test]
fn review_json_matches_schema_and_plain_json_omits_review() {
    let repo = review_alpha_repo(false);
    review_edit_alpha_body(&repo);

    let reviewed = review_output(&repo, &["check", "--review", "--json"], 0);
    let report: Value = serde_json::from_slice(&reviewed.stdout).unwrap();
    assert_eq!(report["review"]["changed_files"], 1, "{report:#}");
    assert_eq!(
        report["review"]["changed_paths"],
        json!(["src/lib.rs"]),
        "{report:#}"
    );
    assert_eq!(
        report["review"]["affected_operations"][0]["entity"], "operation.core::alpha",
        "{report:#}"
    );
    let schema = ael_engine::schema::schema_by_name("CheckReport").expect("CheckReport schema");
    assert!(
        ael_testkit::matches_schema(&schema, &schema, &report),
        "CheckReport JSON does not match schema:\n{report:#}"
    );

    let plain = review_output(&repo, &["check", "--json"], 0);
    let plain_report: Value = serde_json::from_slice(&plain.stdout).unwrap();
    assert!(
        plain_report.get("review").is_none(),
        "plain JSON unexpectedly contains review: {plain_report:#}"
    );
    assert!(
        ael_testkit::matches_schema(&schema, &schema, &plain_report),
        "plain CheckReport JSON does not match schema:\n{plain_report:#}"
    );
}

#[test]
fn readonly_review_surfaces_additional_pin_needs_update_diagnostics() {
    let repo = review_alpha_repo(false);
    // Add an already-existing symbol `beta` to `.ael/system.k` without updating `.ael/ael.pins`.
    review_replace(
        &repo,
        ".ael/system.k",
        r#"code = [impl.symbol("alpha", file = "src/lib.rs")]"#,
        r#"code = [impl.symbol("alpha", file = "src/lib.rs"), impl.symbol("beta", file = "src/lib.rs")]"#,
    );
    let text = review_text(&repo, &["check", "--strict", "--review"], 3);
    assert!(text.contains("spec/readonly"), "{text}");
    assert!(
        text.contains("pin/needs-update"),
        "exit-3 review must not hide pin/needs-update: {text}"
    );
    assert!(text.contains("Additional diagnostics"), "{text}");
}
