//! `ael hook pi`, the agent hook entry point the AEL pi extension (`npm/pi-ael/ael.ts`) runs.

use std::process::{Command, Output};

use ael_testkit::TestRepo;
use serde::Deserialize;
use tempfile::TempDir;

const AEL: &str = env!("CARGO_BIN_EXE_ael");
const SESSION: &str = "pi-session";
const CALLER: &str = "src/caller/index.ts";
const CLEAN: &str = "export const caller = true;\n";
const FORBIDDEN: &str =
    "import { legacy } from '../legacy/index';\nexport const caller = legacy;\n";

/// One line of `ael hook pi` output.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    decision: Decision,
    message: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Block,
    Context,
    Notice,
}

fn boundary_repo() -> TestRepo {
    let repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[])
        .write(CALLER, CLEAN)
        .write("src/legacy/index.ts", "export const legacy = true;\n")
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Independent caller."
    forbids = [ael.Forbid(ref.component("legacy")) {
        per = [ref.constraint("standalone")]
        reason = "Keep the caller independent."
    }]
}
ael.Component("legacy") { title = "Fixture", statement = "Legacy services." }
ael.Constraint("standalone") {
    category = "platform"
    title = "Fixture", statement = "Use standalone services."
    scope = [ref.component("caller")]
}
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller/**")] }
impl.Bind(ref.component("legacy")) { code = [impl.glob("src/legacy/**")] }
"#,
        );
    repo
}

/// A repository, and a private HOME and session state folder outside it.
struct Hook {
    repo: TestRepo,
    home: TempDir,
}

impl Hook {
    fn new(repo: TestRepo) -> Self {
        Self {
            repo,
            home: TempDir::new().unwrap(),
        }
    }

    /// A committed fixture repository with one forbidden import to catch.
    fn fixture() -> Self {
        let mut repo = boundary_repo();
        repo.commit("fixture");
        Self::new(repo)
    }

    fn output(&self, session: &str, event: &str, flags: &[&str]) -> Output {
        Command::new(AEL)
            .current_dir(self.repo.root())
            .env("AEL_NO_DAEMON", "1")
            .env("HOME", self.home.path())
            .env("XDG_STATE_HOME", self.home.path().join("state"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("AEL_BASE")
            .env_remove("AEL_ALLOW_SPEC_EDIT")
            .args(["hook", "pi", event, "--session-id", session])
            .args(flags)
            .output()
            .expect("spawn ael")
    }

    /// Run one hook event: its response, or `None` when it printed nothing.
    fn hook(&self, event: &str, flags: &[&str]) -> Option<Response> {
        self.session_hook(SESSION, event, flags)
    }

    fn session_hook(&self, session: &str, event: &str, flags: &[&str]) -> Option<Response> {
        let output = self.output(session, event, flags);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{event} failed: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        match stdout.trim() {
            "" => None,
            line => Some(serde_json::from_str(line).expect("one JSON hook response")),
        }
    }

    fn write(&self, file: &str, contents: &str) {
        self.repo.write(file, contents);
    }
}

#[test]
fn clean_session_start_prints_nothing() {
    let hook = Hook::fixture();
    assert!(hook.hook("session-start", &[]).is_none());
}

#[test]
fn session_start_include_map_offers_the_system_map_as_context() {
    let hook = Hook::fixture();
    let response = hook
        .hook("session-start", &["--include-map"])
        .expect("a map context");
    assert_eq!(response.decision, Decision::Context);
    // The map lists the components the fixture spec declares.
    assert!(
        response.message.contains("# System map:"),
        "{}",
        response.message
    );
    assert!(response.message.contains("caller"), "{}", response.message);
}

#[test]
fn session_start_seeds_pre_existing_errors() {
    let hook = Hook::fixture();
    hook.write(CALLER, FORBIDDEN);
    let response = hook.hook("session-start", &[]).expect("a baseline notice");
    assert_eq!(response.decision, Decision::Context);
    assert!(
        response.message.contains("1 pre-existing error"),
        "{}",
        response.message
    );
    assert!(
        hook.hook("post-tool-use", &[]).is_none(),
        "the seeded error is not blamed on the first edit"
    );
    hook.write(CALLER, CLEAN);
    let resolved = hook.hook("post-tool-use", &[]).expect("resolution notice");
    assert_eq!(resolved.decision, Decision::Context);
    assert!(
        resolved.message.contains("resolved arch/forbidden-dep"),
        "{}",
        resolved.message
    );
}

#[test]
fn post_tool_use_blocks_a_new_error_until_the_edit_is_reverted() {
    let hook = Hook::fixture();
    assert!(hook.hook("post-tool-use", &[]).is_none(), "a clean tree");

    hook.write(CALLER, FORBIDDEN);
    let blocked = hook.hook("post-tool-use", &[]).expect("a new error");
    assert_eq!(blocked.decision, Decision::Block);
    assert!(
        blocked.message.contains("arch/forbidden-dep"),
        "{}",
        blocked.message
    );
    assert!(
        hook.hook("post-tool-use", &[]).is_none(),
        "an unchanged tree reports nothing"
    );

    hook.write(CALLER, CLEAN);
    let resolved = hook.hook("post-tool-use", &[]).expect("an update");
    assert_eq!(resolved.decision, Decision::Context);
    assert!(
        resolved.message.contains("resolved"),
        "{}",
        resolved.message
    );
}

#[test]
fn stop_blocks_once_and_then_only_notifies() {
    let hook = Hook::fixture();
    hook.write(CALLER, FORBIDDEN);
    assert_eq!(
        hook.hook("stop", &[]).map(|response| response.decision),
        Some(Decision::Block)
    );
    let notice = hook
        .hook("stop", &["--stop-hook-active"])
        .expect("a notice");
    assert_eq!(notice.decision, Decision::Notice);
    assert!(
        notice.message.contains("not blocking again"),
        "{}",
        notice.message
    );

    hook.write(CALLER, CLEAN);
    assert!(hook.hook("stop", &[]).is_none(), "a clean stop passes");
}

#[test]
fn each_session_tracks_its_own_open_errors() {
    let hook = Hook::fixture();
    hook.write(CALLER, FORBIDDEN);
    assert!(
        hook.session_hook("first", "post-tool-use", &[]).is_some(),
        "the first session reports the new error"
    );
    assert!(
        hook.session_hook("second", "post-tool-use", &[]).is_some(),
        "a session that saw nothing yet reports it too"
    );
    assert!(
        hook.session_hook("first", "post-tool-use", &[]).is_none(),
        "the first session reported that error already"
    );
    assert!(
        hook.session_hook("second", "post-tool-use", &[]).is_none(),
        "the second session reported it too"
    );
    let states = std::fs::read_dir(hook.home.path().join("state/ael/sessions"))
        .expect("session state folder")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .count();
    assert_eq!(states, 2, "one state file per session");
}

#[test]
fn a_repository_without_a_committed_spec_gets_no_response() {
    let mut repo = TestRepo::new();
    repo.write(CALLER, FORBIDDEN);
    repo.commit("fixture");
    let hook = Hook::new(repo);
    for event in ["session-start", "post-tool-use", "stop"] {
        assert!(hook.hook(event, &[]).is_none(), "{event}");
    }
}
