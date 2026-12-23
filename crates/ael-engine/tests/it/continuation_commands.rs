//! `ael vet` prints a continuation command (`next_command`) the reader is expected to copy
//! into a shell. Every argument in it has to survive that copy: a component name with a space
//! stays one argument, and an ordinary one is printed unchanged.

use std::process::Command;

use ael_engine::{Engine, EngineConfig, VetOptions};

/// The arguments a POSIX shell would pass for `command`, without running the program.
fn shell_words(command: &str) -> Vec<String> {
    let script = format!("set -- {command}; printf '%s\\n' \"$@\"");
    let out = Command::new("sh")
        .args(["-c", &script])
        .output()
        .expect("run sh");
    assert!(
        out.status.success(),
        "sh rejected `{command}`: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("sh stdout is UTF-8")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A repository whose source tree has a directory with a space in its name.
fn repo_with_spaced_dir() -> ael_testkit::TestRepo {
    let repo = ael_testkit::TestRepo::non_git();
    for (rel, body) in [
        ("src/spec dir/a.ts", "export const a = 1;\n"),
        ("src/spec dir/b.ts", "export const b = 2;\n"),
        ("src/spec dir/c.ts", "export const c = 3;\n"),
        ("src/plain/d.ts", "export const d = 4;\n"),
        ("src/plain/e.ts", "export const e = 5;\n"),
    ] {
        repo.write(rel, body);
    }
    repo
}

#[test]
fn vet_continuation_command_round_trips_through_a_shell() {
    let repo = repo_with_spaced_dir();
    repo.with_kcl_mod("paging", &[])
        .spec(
            "system.k",
            "ael.Component(\"plain\") {\n    title = \"Plain\"\n    statement = \"Plain sources.\"\n}\n",
        );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).expect("engine");
    let report = engine
        .vet(&VetOptions {
            components: vec!["plain".to_owned()],
            section: Some("coverage".to_owned()),
            limit: 1,
            ..Default::default()
        })
        .expect("vet");
    let command = report
        .unowned_prefixes
        .next_command
        .expect("two unowned prefixes and limit 1 continue");

    assert_eq!(
        shell_words(&command),
        [
            "ael",
            "vet",
            "--section",
            "coverage",
            "--offset",
            "1",
            "--limit",
            "1",
            "--component",
            "plain",
        ]
    );
}

#[test]
fn vet_suppresses_sole_file_evidence_only_for_purposed_non_ast_verifiers() {
    use ael_engine::Question;

    let repo = ael_testkit::TestRepo::non_git();
    repo.write("src/server.c", "void serve(void) {}\n")
        .write("tests/unit/expire.tcl", "test {active expiry} {}\n")
        .write("tests/unit/raw.tcl", "test {unexplained} {}\n")
        .write(
            "tests/unit/ast_suite.c",
            "void test_ast_suite(void) {}\n",
        )
        .with_kcl_mod("redis_like", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("server") {
    title = "Server"
    statement = "Serves commands."
}

ael.Invariant("purposed_tcl") {
    title = "Purposed Tcl"
    statement = "Expired keys disappear before reads."
    scope = [ref.component("server")]
}

ael.Invariant("unpurposed_tcl") {
    title = "Unpurposed Tcl"
    statement = "Replica DEL propagates on expiry."
    scope = [ref.component("server")]
}

ael.Invariant("purposed_c") {
    title = "Purposed C"
    statement = "C unit suite checks timer wheel bounds."
    scope = [ref.component("server")]
}

impl.Bind(ref.component("server")) {
    code = [impl.glob("src/**")]
}

impl.Bind(ref.invariant("purposed_tcl")) {
    verifiers = [impl.file("tests/unit/expire.tcl", purpose = "Asserts GET returns nil after PEXPIRE elapses.")]
}

impl.Bind(ref.invariant("unpurposed_tcl")) {
    verifiers = [impl.file("tests/unit/raw.tcl")]
}

impl.Bind(ref.invariant("purposed_c")) {
    verifiers = [impl.file("tests/unit/ast_suite.c", purpose = "Runs all timer wheel assertions.")]
}
"#,
        );

    let mut engine = Engine::new(EngineConfig::new(repo.root())).expect("engine");
    let report = engine
        .vet(&VetOptions {
            limit: 20,
            ..Default::default()
        })
        .expect("vet");

    let sole_files: Vec<&str> = report
        .questions
        .items
        .iter()
        .filter_map(|q| match q {
            Question::SoleFileEvidence { file, .. } => Some(file.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        sole_files,
        ["tests/unit/ast_suite.c", "tests/unit/raw.tcl"],
        "purposed non-AST .tcl verifier should not trigger vet/sole-file-evidence, while AST files and unpurposed files still do: {:?}",
        report.questions.items
    );

    let evidence_files: Vec<&str> = report
        .evidence
        .items
        .iter()
        .map(|row| row.file.as_str())
        .collect();
    assert_eq!(
        evidence_files,
        [
            "tests/unit/ast_suite.c",
            "tests/unit/expire.tcl",
            "tests/unit/raw.tcl",
        ],
        "`ael vet --section evidence` retains all whole-file evidence claims for review"
    );
}

#[test]
fn ignored_test_imports_use_the_loaded_snapshot() {
    use ael_testkit::middleware::{AUTH, AUTH_TEST, middleware_repo};

    let repo = middleware_repo();
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    engine.edit_contracts(&[AUTH.into()]).unwrap();
    let index = engine.cached_index().unwrap();
    assert!(!index.contains_file(AUTH_TEST));
    let bound = ael_engine::BoundWorkspace::new(
        repo.root(),
        &engine.cached_workspace().unwrap().graph,
        index,
    );
    repo.write(AUTH_TEST, "export {};\n");

    let contract = ael_engine::EditContract::for_path(&bound, None, AUTH_TEST).unwrap();
    assert_eq!(contract.under_test, [AUTH]);
}
