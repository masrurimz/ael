use std::fs;

use ael_ast::SymbolKind;
use ael_engine::{
    AnchorResolution, CheckOptions, CheckReport, ContextOptions, DEFAULT_HISTORY_COMMIT_LIMIT,
    DiffTarget, Engine, EngineConfig, EngineError, GitRepo, GitRev, KnownFindings, ShowQuery,
    SpecDir, SpecPath,
};
use ael_model::{AgentDiagnostic, EntityKind, Rule, Severity, SymbolRef};
use ael_testkit::TestRepo;
use rstest::rstest;

use crate::{
    accepted_opts, assert_diag, assert_no_rule, frozen_head_opts, strict_opts,
    write_minimal_workspace,
};

const KCL_IMPORTS: &str = "import ael\nimport ael.impl\nimport ael.ref";

/// Prefix a spec body with the `ael`, `ael.impl`, and `ael.ref` imports every fixture needs.
fn kcl(body: &str) -> String {
    format!("{KCL_IMPORTS}\n\n{body}")
}

/// Prefix a `change.Change` body with the `ael.change` and `ael.ref` imports.
fn kcl_change(body: &str) -> String {
    format!("import ael.change\nimport ael.ref\n\n{body}")
}

/// A Git repo with an `.ael/kcl.mod` package `package`, `system.k` set to `body` verbatim, and
/// `files` written on top of it.
fn spec_repo(package: &str, body: &str, files: &[(&str, &str)]) -> TestRepo {
    let repo = TestRepo::new();
    repo.with_kcl_mod(package, &[]).spec("system.k", body);
    for (path, contents) in files {
        repo.write(path, contents);
    }
    repo
}

/// A Git repo whose `system.k` is `body` verbatim (no import prefix) in the `repo` package.
fn model_repo(body: &str) -> TestRepo {
    spec_repo("repo", body, &[])
}

/// A Git repo with an `.ael/kcl.mod` package and the standard `system.k` spec.
fn kcl_repo(body: &str) -> TestRepo {
    spec_repo("repo", &kcl(body), &[])
}

/// A Git repo with `.ael/kcl.mod`, `system.k`, `files`, an initial commit, and a ready `Engine`.
fn committed_kcl_engine(spec_body: &str, files: &[(&str, &str)]) -> (TestRepo, Engine) {
    let mut repo = kcl_repo(spec_body);
    for (path, contents) in files {
        repo.write(path, contents);
    }
    repo.commit("baseline");
    let engine = engine(&repo);
    (repo, engine)
}

fn engine(repo: &TestRepo) -> Engine {
    Engine::new(EngineConfig::new(repo.root())).unwrap()
}

/// Check `repo` with a fresh engine, as a cold CLI run would.
fn check(repo: &TestRepo, opts: &CheckOptions) -> CheckReport {
    engine(repo).check(opts).unwrap()
}

/// `ael show --all` on `engine`.
fn show_all(engine: &mut Engine) -> ael_engine::ShowReport {
    engine.show(&ShowQuery::All).unwrap()
}

/// `ael context <id>` on `engine`.
fn context_of(engine: &mut Engine, id: &str) -> ael_engine::ContextEnvelope {
    engine
        .context(&[id.to_owned()], &ContextOptions::default())
        .unwrap()
}

/// `ael history <id>` on `engine`.
fn history_of(engine: &mut Engine, id: &str) -> ael_engine::HistoryReport {
    engine.history(id, DEFAULT_HISTORY_COMMIT_LIMIT).unwrap()
}

fn incremental() -> CheckOptions {
    CheckOptions {
        incremental: true,
        ..CheckOptions::default()
    }
}

fn assert_passed(report: &CheckReport) {
    assert!(report.passed(), "{report:?}");
}

/// The ids of the decisions that govern `diag`.
fn decision_ids(diag: &AgentDiagnostic) -> Vec<&str> {
    diag.governing_decisions
        .iter()
        .map(|d| d.key.id.as_str())
        .collect()
}

fn has_rule(report: &CheckReport, rule: Rule) -> bool {
    report.diagnostics().iter().any(|d| d.rule == rule)
}

/// The first `rule` finding located in a file whose path ends with `path`.
fn diag_in<'a>(report: &'a CheckReport, rule: Rule, path: &str) -> Option<&'a AgentDiagnostic> {
    report
        .diagnostics()
        .iter()
        .find(|d| d.rule == rule && d.loc.as_ref().is_some_and(|loc| loc.file.ends_with(path)))
}

fn has_rule_in(report: &CheckReport, rule: Rule, path: &str) -> bool {
    diag_in(report, rule, path).is_some()
}

/// Number of `rule` errors in `report`, ignoring warnings.
fn error_count_of(report: &CheckReport, rule: Rule) -> usize {
    report
        .diagnostics()
        .iter()
        .filter(|d| d.rule == rule && d.severity == Severity::Error)
        .count()
}

/// Compare a warm `check` against a cold one and return the warm report.
fn assert_warm_cold_parity(
    repo: &TestRepo,
    engine: &mut Engine,
    opts: &CheckOptions,
) -> CheckReport {
    let warm = engine.check(opts).unwrap();
    let cold = check(repo, opts);
    assert_eq!(
        serde_json::to_value(&warm).unwrap(),
        serde_json::to_value(&cold).unwrap()
    );
    warm
}

/// Whether a default warm check reports `rule`, asserting that warm and cold reports agree.
fn warm_has(repo: &TestRepo, engine: &mut Engine, rule: Rule) -> bool {
    has_rule(
        &assert_warm_cold_parity(repo, engine, &CheckOptions::default()),
        rule,
    )
}

/// Whether a `--base HEAD` warm check reports `rule`, asserting warm and cold agree.
fn warm_has_frozen(repo: &TestRepo, engine: &mut Engine, rule: Rule) -> bool {
    has_rule(
        &assert_warm_cold_parity(repo, engine, &frozen_head_opts()),
        rule,
    )
}

/// Assert that `rule` fired as an error, mentioning `needle`.
fn assert_error(report: &CheckReport, rule: Rule, needle: &str) {
    assert_diag(
        report.diagnostics(),
        rule,
        Some(Severity::Error),
        needle,
        "check",
    );
}

/// Assert that `rule` fired as a warning, mentioning `needle`.
fn assert_warn(report: &CheckReport, rule: Rule, needle: &str) {
    assert_diag(
        report.diagnostics(),
        rule,
        Some(Severity::Warning),
        needle,
        "check",
    );
}

#[test]
fn split_invalidation_reloads_only_stale_layers() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("initial commit");

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    // 1. Cold load refreshes spec and source; immediate repeat is a full cache hit.
    let s1 = engine.refresh_if_stale().unwrap();
    assert!(s1.spec_reloaded && s1.source_reloaded);
    assert!(!engine.refresh_if_stale().unwrap().any_reloaded());

    // 2. Editing source file rebuilds SymbolIndex ONLY (no KCL recompile).
    repo.write(
        "src/lib.rs",
        "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
    );
    let s3 = engine.refresh_if_stale().unwrap();
    assert!(!s3.spec_reloaded && s3.source_reloaded);
    assert_eq!(engine.cached_index().unwrap().resolve("beta").count(), 1);

    // 3. Editing `.ael/system.k` without changing `policy.ignore` recompiles KCL ONLY.
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Fixture", statement = "Core service updated." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run primary logic." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("run")) {
    code = [
        impl.symbol("alpha", file = "src/lib.rs")
        impl.symbol("beta", file = "src/lib.rs")
    ]
}
"#,
    );
    let s4 = engine.refresh_if_stale().unwrap();
    assert!(s4.spec_reloaded && !s4.source_reloaded);

    // 4. Editing `.ael/kcl.mod` to change `[ael] ignore` reloads BOTH spec and source.
    repo.spec(
        "kcl.mod",
        "[package]\nname = \"repo\"\nedition = \"v0.13.3\"\nversion = \"0.1.0\"\n\n[dependencies]\nael = { path = \".gen/ael\" }\npacks = { path = \".gen/packs\" }\n\n[ael]\nignore = [\"generated/**\"]\n",
    );
    let s5 = engine.refresh_if_stale().unwrap();
    assert!(s5.spec_reloaded && s5.source_reloaded);

    // 5. OID-keyed Git revision cache sees new HEAD commit immediately while keeping prior OIDs.
    let diff_before = engine.diff(&GitRev::head(), &DiffTarget::Worktree).unwrap();
    assert!(!diff_before.diff.changes.is_empty());
    let entries_before = engine.cached_git_entries();
    assert!(entries_before > 0);

    repo.commit("second commit");
    let diff_after = engine.diff(&GitRev::head(), &DiffTarget::Worktree).unwrap();
    assert!(diff_after.diff.changes.is_empty());
    assert!(engine.cached_git_entries() > entries_before);
}

#[test]
fn spec_changes_against_a_base_with_ael_need_acceptance() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("spec baseline");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert!(engine.check(&CheckOptions::default()).unwrap().passed());

    // Edited, untracked, and deleted `.ael/` files each fail with an error.
    let system = fs::read_to_string(repo.path(".ael/system.k")).unwrap();
    repo.spec(
        "system.k",
        &system.replace("Core service.", "Core service, edited."),
    );
    repo.spec("extra.k", "# untracked spec file\n");
    let report = engine.check(&CheckOptions::default()).unwrap();
    assert!(report.is_readonly_spec_violation());
    assert!(!report.passed());
    for file in [".ael/system.k", ".ael/extra.k"] {
        assert_diag(
            report.diagnostics(),
            Rule::SpecReadonly,
            Some(Severity::Error),
            file,
            file,
        );
    }

    // Accepting the change clears `spec/readonly` and the check passes.
    let accepted = engine.check(&accepted_opts()).unwrap();
    assert!(accepted.passed(), "{accepted:?}");
    assert_no_rule(
        accepted.diagnostics(),
        Rule::SpecReadonly,
        "accepted change",
    );

    // Committing the change makes it the base.
    repo.commit("accept spec change");
    assert!(engine.check(&CheckOptions::default()).unwrap().passed());
    repo.remove(".ael/extra.k");
    assert_diag(
        engine
            .check(&CheckOptions::default())
            .unwrap()
            .diagnostics(),
        Rule::SpecReadonly,
        Some(Severity::Error),
        ".ael/extra.k",
        "deleted spec file",
    );
}

#[test]
fn accepting_a_spec_change_downgrades_nothing_else() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("spec baseline");
    repo.spec("extra.k", "# untracked spec file\n");
    repo.write("src/lib.rs", "pub fn renamed() -> i32 { 1 }\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    let plain = engine.check(&CheckOptions::default()).unwrap();
    let accepted = engine.check(&accepted_opts()).unwrap();
    assert_diag(
        accepted.diagnostics(),
        Rule::BindBrokenAnchor,
        Some(Severity::Error),
        "alpha",
        "broken anchor with --allow-spec-edit",
    );
    assert!(!accepted.passed());
    assert!(!accepted.is_readonly_spec_violation());
    let without_spec_rule = |report: &ael_engine::CheckReport| {
        report
            .diagnostics()
            .iter()
            .filter(|d| d.rule != Rule::SpecReadonly)
            .map(|d| (d.rule, d.severity, d.message.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(without_spec_rule(&plain), without_spec_rule(&accepted));
}

#[test]
fn accepting_a_spec_that_fails_to_compile_shows_its_errors() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("spec baseline");
    repo.spec("broken.k", "broken = (\n");
    let mut engine = engine(&repo);

    let plain = engine.check(&CheckOptions::default()).unwrap();
    assert!(plain.is_readonly_spec_violation());
    let schema_errors = error_count_of(&plain, Rule::SpecSchema);
    assert!(schema_errors > 0, "{plain:?}");

    // `--allow-spec-edit` accepts the `.ael/` change but neither hides nor adds schema errors.
    let accepted = engine.check(&accepted_opts()).unwrap();
    assert!(!accepted.passed() && !accepted.is_readonly_spec_violation());
    assert_eq!(error_count_of(&accepted, Rule::SpecSchema), schema_errors);
}

#[test]
fn a_spec_change_that_cannot_load_blocks_the_check_until_accepted() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("spec baseline");
    repo.spec("kcl.mod", "[package\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    let blocked = engine.check(&CheckOptions::default()).unwrap();
    let ael_engine::CheckOutcome::ReadonlySpecBlocked { diagnostics } = &blocked.outcome else {
        panic!("{blocked:?}");
    };
    assert!(
        diagnostics
            .iter()
            .any(|d| d.rule == Rule::SpecReadonly && d.message.contains(".ael/kcl.mod")),
        "{blocked:?}"
    );

    let err = engine.check(&accepted_opts()).unwrap_err();
    assert!(
        matches!(err, ael_engine::EngineError::Compile(_)),
        "{err:#}"
    );
}

#[test]
fn spec_is_writable_when_the_base_has_no_ael() {
    let mut repo = TestRepo::new();
    repo.write("README.md", "Before AEL.\n");
    repo.commit("code without a spec");
    write_minimal_workspace(&repo);

    let report = check(&repo, &frozen_head_opts());
    assert!(report.passed(), "{report:?}");
    assert_no_rule(report.diagnostics(), Rule::SpecReadonly, "no base spec");
}

#[test]
fn an_implicit_base_is_absent_before_the_first_commit_or_outside_git() {
    for repo in [TestRepo::new(), TestRepo::non_git()] {
        write_minimal_workspace(&repo);
        let report = check(&repo, &CheckOptions::default());
        assert!(report.passed(), "{report:?}");
        let report = check(&repo, &incremental());
        assert!(report.passed() && report.known == Some(KnownFindings::default()));

        // An explicit base must resolve, whether given per check or configured on the engine.
        assert!(engine(&repo).check(&frozen_head_opts()).is_err());
        let mut configured =
            Engine::new(EngineConfig::new(repo.root()).with_base(Some(GitRev::head()))).unwrap();
        assert!(configured.check(&CheckOptions::default()).is_err());
    }
}

#[test]
fn spec_fs_containment_and_spec_mutations() {
    // 1. Path validation table.
    for invalid in [
        "",
        "/etc/passwd.k",
        "../escape.k",
        "sub/../../escape.k",
        ".gen/refs.k",
        ".git/config.k",
        "notes.txt",
        ".notes",
        "dir/",
    ] {
        assert!(
            SpecPath::parse(invalid).is_err(),
            "expected err for {invalid:?}"
        );
    }
    assert_eq!(
        SpecPath::parse("./system/core.k").unwrap().segments(),
        &["system", "core.k"]
    );

    // 2. Structured EngineError variants & codes (`MissingSpec` on empty dir).
    let empty = TestRepo::non_git();
    let mut empty_engine = Engine::new(EngineConfig::new(empty.root())).unwrap();
    let missing_err = empty_engine.map().unwrap_err();
    assert!(matches!(missing_err, EngineError::MissingSpec));
    assert_eq!(missing_err.code(), "missing_spec");

    let repo = TestRepo::non_git();
    write_minimal_workspace(&repo);

    // 5. Symlink escape containment on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = TestRepo::non_git();
        outside.write("victim.k", "secret");
        symlink(outside.path("victim.k"), repo.path(".ael/escape.k")).unwrap();
        symlink(outside.root(), repo.path(".ael/escape_dir")).unwrap();

        let spec_dir = SpecDir::new(repo.root());
        for rel in ["escape.k", "escape_dir/victim.k"] {
            let p = SpecPath::parse(rel).unwrap();
            assert!(spec_dir.write_k(&p, "pwned").is_err(), "{rel}");
            assert!(spec_dir.delete_k(&p).is_err(), "{rel}");
            assert_eq!(
                fs::read_to_string(outside.path("victim.k")).unwrap(),
                "secret"
            );
        }
    }
}

#[test]
fn engine_check_evaluates_active_change_freeze_and_waivers_end_to_end() {
    const LEGACY: &str = r#"
ael.Component("legacy") { title = "Fixture", statement = "Legacy subsystem." }
impl.Bind(ref.component("legacy")) { code = [impl.glob("src/legacy.rs")] }
"#;
    const CALLER: &str = r#"
ael.Component("caller") { title = "Fixture", statement = "Caller subsystem." }
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller.rs")] }
"#;
    // Only the caller grows the `forbids` edge, so the frozen legacy component fires on it.
    const FROZEN_CALLER: &str = r#"
ael.Component("caller") {
    title = "Fixture", statement = "Caller subsystem."
    uses = [ref.component("legacy")]
    forbids = [ref.component("legacy")]
}
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller.rs")] }
"#;
    const FREEZE: &str = r#"
change.Change("freeze_legacy") {
    title = "Fixture", statement = "Freeze legacy callers.", rationale = "Retire legacy first."
    base = "HEAD"
    deprecates = [ref.component("legacy")]
    waivers = [change.Waiver { rule = "arch/forbidden-dep", scope = [ref.component("caller")], reason = "Temporary migration waiver." }]
}
"#;

    let mut repo = spec_repo(
        "repo",
        &kcl(&format!("{LEGACY}{CALLER}")),
        &[
            ("src/legacy.rs", "pub fn legacy_fn() {}\n"),
            ("src/caller.rs", "pub fn call_fn() {}\n"),
        ],
    );
    repo.commit("baseline");
    repo.spec("system.k", &kcl(&format!("{LEGACY}{FROZEN_CALLER}")))
        .spec("changes/freeze_legacy.k", &kcl_change(FREEZE));

    let report = check(&repo, &CheckOptions::default());
    let frozen = has_rule(&report, Rule::ArchDeprecatedCaller);
    assert!(frozen, "{report:?}");
    assert_no_rule(report.diagnostics(), Rule::ArchForbiddenDep, "waived rule");
    let eval = report.evaluated().unwrap();
    assert_eq!(eval.change_report.waived.len(), 1);
    let waived = &eval.change_report.waived[0].diagnostic;
    assert_eq!(waived.rule, Rule::ArchForbiddenDep);
}

#[test]
fn readonly_spec_base_catches_committed_signature_drift_as_error() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("v1");
    // Commit a signature mutation so `git status` is clean and only the base can reveal it.
    repo.write("src/lib.rs", "pub fn alpha(extra: i32) -> i32 { extra }\n");
    repo.commit("mutate signature");
    let base = GitRev::parse("HEAD~1").unwrap();

    // The default check compares against `HEAD`, so it sees no drift.
    let report = check(&repo, &CheckOptions::default());
    assert_passed(&report);
    assert_no_rule(report.diagnostics(), Rule::DriftSignatureChanged, "vs HEAD");

    // `--base HEAD~1` and an engine configured with that base both fail with an error.
    let flag = CheckOptions {
        base: Some(base.clone()),
        ..CheckOptions::default()
    };
    let mut configured = Engine::new(EngineConfig::new(repo.root()).with_base(Some(base))).unwrap();
    for (label, report) in [
        ("base flag", check(&repo, &flag)),
        (
            "configured base",
            configured.check(&CheckOptions::default()).unwrap(),
        ),
    ] {
        assert!(!report.passed(), "{label}");
        assert_error(&report, Rule::DriftSignatureChanged, "HEAD~1");
    }
}

#[test]
fn guard_critical_section_drift_blocks_bypass_and_ignores_unrelated_edits() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("wal") { title = "Fixture", statement = "Write-ahead log." }
ael.Invariant("wal_durability") {
    category = "safety"
    title = "Fixture", statement = "Committed batches must write and sync the WAL before returning."
    scope = [ref.component("wal")]
}
ael.Operation(ref.component("wal"), "commit") {
    preserves = [ref.invariant("wal_durability")]
    title = "Fixture", statement = "Commit a write batch."
}
impl.Bind(ref.component("wal")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("wal").operation("commit")) {
    code = [impl.symbol("commit", file = "src/batch.rs")]
}
impl.Bind(ref.invariant("wal_durability")) {
    verifiers = [impl.label("wal_fsync_barrier")]
}
"#,
        )
        .write(
            "src/batch.rs",
            r#"pub fn commit(skip_wal: bool) -> i32 {
    let _ = skip_wal;
    // @ael-label wal_fsync_barrier
    write_wal();
    fsync_wal();
    1
}

pub fn helper() -> i32 { 10 }
fn write_wal() {}
fn fsync_wal() {}
"#,
        );
    repo.commit("v1");

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    // 1. Unrelated helper edit + comment inside labeled section must NOT fire.
    repo.write(
        "src/batch.rs",
        r#"pub fn commit(skip_wal: bool) -> i32 {
    let _ = skip_wal;
    // @ael-label wal_fsync_barrier
    // extra comment
    write_wal();
    fsync_wal();
    1
}

pub fn helper() -> i32 { 42 }
fn write_wal() {}
fn fsync_wal() {}
"#,
    );
    let clean = engine.check(&CheckOptions::default()).unwrap();
    assert!(clean.passed(), "{:?}", clean.diagnostics());

    // 2. Wrapping the labeled section in `if !skip_wal` fires an error.
    repo.write(
        "src/batch.rs",
        r#"pub fn commit(skip_wal: bool) -> i32 {
    if !skip_wal {
        // @ael-label wal_fsync_barrier
        write_wal();
        fsync_wal();
    }
    1
}

pub fn helper() -> i32 { 42 }
fn write_wal() {}
fn fsync_wal() {}
"#,
    );
    let report = engine.check(&CheckOptions::default()).unwrap();
    assert!(!report.passed());
    assert_diag(
        report.diagnostics(),
        Rule::DriftLabelModified,
        Some(Severity::Error),
        "wal_fsync_barrier",
        "critical section wrap",
    );
}

#[test]
fn git_rev_cache_retargets_moved_non_head_branch_and_tags() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("v1");

    // Point a non-HEAD branch, lightweight tag, and annotated tag at v1.
    repo.branch("release")
        .annotated_tag("v-ann", "v1 annotated");
    repo.git(&["tag", "v-light"]);

    // Advance `main` (`HEAD`) to v2.
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Fixture", statement = "Core service v2." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run primary logic." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("run")) {
    code = [impl.symbol("alpha", file = "src/lib.rs")]
}
"#,
    );
    repo.commit("v2");

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    for rev_name in ["release", "v-light", "v-ann"] {
        let rev = GitRev::parse(rev_name).unwrap();
        assert!(
            !engine
                .diff(&rev, &DiffTarget::Worktree)
                .unwrap()
                .diff
                .changes
                .is_empty(),
            "expected diff vs `{rev_name}` at v1 to report changes"
        );
    }

    // Retarget branch and both tags to HEAD (v2) without moving HEAD itself.
    repo.branch("release")
        .annotated_tag("v-ann", "v2 annotated");
    repo.git(&["tag", "-f", "v-light", "HEAD"]);

    for rev_name in ["release", "v-light", "v-ann"] {
        let rev = GitRev::parse(rev_name).unwrap();
        let report = engine.diff(&rev, &DiffTarget::Worktree).unwrap();
        assert!(
            report.diff.changes.is_empty(),
            "moved `{rev_name}` must immediately resolve to v2, got: {:?}",
            report.diff.changes
        );
    }
}

#[test]
fn first_query_honors_ignore_and_graph_only_queries_skip_the_index() {
    const IGNORE_GENERATED: &str = "[package]\nname = \"repo\"\nedition = \"v0.13.3\"\nversion = \"0.1.0\"\n\n[dependencies]\nael = { path = \".gen/ael\" }\npacks = { path = \".gen/packs\" }\n\n[ael]\nignore = [\"generated/**\"]\n";

    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.spec("kcl.mod", IGNORE_GENERATED)
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("core") { title = "Fixture", statement = "Core service." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run primary logic." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**"), impl.glob("generated/**")] }
impl.Bind(ref.component("core").operation("run")) { code = [impl.symbol("alpha", file = "src/lib.rs")] }
"#),
        )
        .write("generated/gen.rs", "pub fn generated_fn() -> i32 { 9 }\n");
    repo.commit("workspace with ignore");

    // Graph-only queries must not build the symbol index eagerly.
    let mut graph = engine(&repo);
    graph.map().unwrap();
    graph
        .show(&ShowQuery::ByKind(EntityKind::Component))
        .unwrap();
    graph.show(&ShowQuery::All).unwrap();
    history_of(&mut graph, "component.core");
    assert!(graph.cached_workspace().is_some() && graph.cached_index().is_none());

    // The first edit contract honors `[ael] ignore`, so the file has no boundaries or anchors.
    let mut contracting = engine(&repo);
    let batch = contracting
        .edit_contracts(&["generated/gen.rs".to_string()])
        .unwrap();
    assert!(
        !contracting
            .cached_index()
            .unwrap()
            .contains_file("generated/gen.rs")
    );
    let [ael_engine::EditContractItem::Ok { contract, .. }] = batch.items.as_slice() else {
        panic!("expected one contract: {batch:?}");
    };
    assert!(
        !contract.boundaries_enforced && contract.anchors.is_empty(),
        "{contract:?}"
    );
}

#[test]
fn working_tree_dirty_lines_reports_modified_and_ignores_untracked_and_deleted() {
    let mut repo = TestRepo::new();
    repo.write(
        "src/tracked.rs",
        "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\npub fn three() -> i32 { 3 }\n",
    )
    .write("src/deleted.rs", "pub fn gone() {}\n");
    repo.commit("initial");
    repo.write(
        "src/tracked.rs",
        "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 22 }\npub fn three() -> i32 { 3 }\n",
    )
    .write("src/untracked.rs", "pub fn fresh() {}\n")
    .remove("src/deleted.rs");

    let dirty = GitRepo::new(repo.root()).working_tree_dirty_lines(&[
        "src/tracked.rs",
        "src/untracked.rs",
        "src/deleted.rs",
    ]);
    let tracked = dirty
        .get("src/tracked.rs")
        .map(|lines| lines.iter().copied().collect::<Vec<_>>());
    assert_eq!(tracked, Some(vec![2]), "{dirty:?}");
    // Untracked and deleted files have no committed lines to call dirty.
    assert!(!dirty.contains_key("src/untracked.rs") && !dirty.contains_key("src/deleted.rs"));
}

#[test]
fn verification_symbol_ref_resolves_callable_methods() {
    let mut index = ael_langs::builtins().new_index();
    index.insert_test(
        "tests/test_core.py",
        "\nimport unittest\n\nclass CoreTestCase(unittest.TestCase):\n    def test_alpha(self):\n        pass\n",
    );
    index.insert_test("tests/consts.rs", "pub const THRESHOLD: usize = 42;\n");

    let method = SymbolRef::in_file("CoreTestCase::test_alpha", "tests/test_core.py");
    let (res, matches) = AnchorResolution::resolve_verification(&index, &method);
    assert_eq!(matches.len(), 1);
    assert!(
        matches!(res, AnchorResolution::Unique(span) if span.kind() == SymbolKind::Method && span.kind().is_callable()),
        "expected Unique callable Method, got {res:?}"
    );

    // A class and a const are not callable, so neither can verify an invariant.
    for (name, file) in [
        ("CoreTestCase", "tests/test_core.py"),
        ("THRESHOLD", "tests/consts.rs"),
    ] {
        let symbol = SymbolRef::in_file(name, file);
        let (res, matches) = AnchorResolution::resolve_verification(&index, &symbol);
        assert!(
            matches!(res, AnchorResolution::Missing) && matches.is_empty(),
            "{name}: {res:?}"
        );
    }
}

#[test]
fn readonly_spec_cannot_be_bypassed_by_git_index_flags_or_untracked_config() {
    struct BypassCase {
        name: &'static str,
        mutate: fn(&TestRepo),
        needle: &'static str,
    }

    let cases = [
        BypassCase {
            name: "assume_unchanged_edit",
            mutate: |r| {
                r.git(&["update-index", "--assume-unchanged", ".ael/system.k"]);
                let orig = fs::read_to_string(r.path(".ael/system.k")).unwrap();
                r.spec(
                    "system.k",
                    &orig.replace("Core service.", "Tampered service."),
                );
            },
            needle: "",
        },
        BypassCase {
            name: "skip_worktree_edit",
            mutate: |r| {
                r.git(&["update-index", "--skip-worktree", ".ael/system.k"]);
                let orig = fs::read_to_string(r.path(".ael/system.k")).unwrap();
                r.spec(
                    "system.k",
                    &orig.replace("Core service.", "Skip-worktree tampered."),
                );
            },
            needle: "",
        },
        BypassCase {
            name: "show_untracked_no_extra_spec",
            mutate: |r| {
                r.git(&["config", "status.showUntrackedFiles", "no"]);
                r.spec("extra.k", "# unauthorized file\n");
            },
            needle: ".ael/extra.k",
        },
        BypassCase {
            name: "show_untracked_no_hidden_file",
            mutate: |r| {
                r.git(&["config", "status.showUntrackedFiles", "no"]);
                r.spec(".hidden", "");
            },
            needle: ".ael/.hidden",
        },
    ];

    for case in cases {
        let mut repo = TestRepo::new();
        write_minimal_workspace(&repo);
        repo.spec(
            "sub/nested.k",
            "import ael\nael.Requirement(\"nested_req\") { title = \"Fixture\", statement = \"Nested spec.\" }\n",
        );
        repo.commit("baseline");

        // Clean baseline with nested `.ael/sub/` directories must pass readonly-spec cleanly.
        let mut clean_engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
        let clean_report = clean_engine.check(&CheckOptions::default()).unwrap();
        assert!(
            clean_report
                .diagnostics()
                .iter()
                .all(|d| d.rule != Rule::SpecReadonly),
            "{}: clean nested .ael/sub/ must not trigger spec/readonly: {:?}",
            case.name,
            clean_report.diagnostics()
        );

        (case.mutate)(&repo);

        let mut fresh = Engine::new(EngineConfig::new(repo.root())).unwrap();
        let report = fresh.check(&CheckOptions::default()).unwrap();
        assert!(!report.passed(), "{}: must fail", case.name);
        assert_diag(
            report.diagnostics(),
            Rule::SpecReadonly,
            Some(Severity::Error),
            case.needle,
            case.name,
        );
    }
}

/// A sibling directory whose two `Tradeoff` sides point at the same item.
const DUPLICATE_TRADEOFF_SIDES: &str = r#"
ael.Component("broken") { title = "Fixture", statement = "Broken dir." }
ael.Requirement("r1") { title = "Fixture", statement = "R1." }
ael.Tradeoff("bad_trd") {
    title = "Fixture", statement = "Dup.", rationale = "Why."
    sides = [
        ael.TradeoffSide { item = ref.requirement("r1"), direction = "improves", explanation = "up" }
        ael.TradeoffSide { item = ref.requirement("r1"), direction = "degrades", explanation = "down" }
    ]
}
"#;

/// Deprecates `healthy` while the base's sibling directory fails to compile.
const DEPRECATE_HEALTHY_CHANGE: &str = r#"
change.Change("dep") {
    title = "Fixture", statement = "Deprecate healthy."
    rationale = "Test base schema guard."
    base = "HEAD"
    deprecates = [ref.component("healthy")]
}
"#;

#[test]
fn model_schema_keeps_healthy_directories_queryable_and_guards_deprecated_base() {
    let mut repo = kcl_repo(
        r#"
ael.Component("healthy") { title = "Fixture", statement = "Healthy component." }
impl.Bind(ref.component("healthy")) { code = [impl.glob("src/healthy.rs")] }
"#,
    );
    repo.write("src/healthy.rs", "pub fn ok() {}\n");
    repo.commit("clean baseline");

    // Pin the clean graph so a later partial graph cannot silently overwrite `.ael/ael.pins`.
    let mut engine = engine(&repo);
    engine.pin().expect("pin must succeed on clean workspace");
    let pin = fs::read_to_string(repo.path(".ael/ael.pins")).unwrap();
    repo.commit("commit clean pinfile");

    // A healthy workspace reports no compile errors and no `compile_errors` wire field.
    let healthy = "component.healthy";
    let show = show_all(&mut engine);
    assert!(show.compile_errors().is_empty());
    assert!(context_of(&mut engine, healthy).compile_errors.is_empty());
    assert!(history_of(&mut engine, healthy).compile_errors.is_empty());
    let wire = serde_json::to_value(&show).unwrap();
    assert!(wire.get("compile_errors").is_none());

    // A sibling directory with a `spec/schema` error leaves the healthy directories queryable.
    repo.spec("broken/bad.k", &kcl(DUPLICATE_TRADEOFF_SIDES));

    // 1. `pin` refuses to overwrite `.ael/ael.pins` from a partial graph.
    let pin_err = engine.pin().expect_err("pin must refuse incomplete");
    assert!(matches!(pin_err, EngineError::Compile(_)), "{pin_err:?}");
    let pin_now = fs::read_to_string(repo.path(".ael/ael.pins")).unwrap();
    assert_eq!(pin_now, pin);

    // 2. `diff` refuses a worktree with `spec/schema` errors and names it.
    let refuse = |engine: &mut Engine| engine.diff(&GitRev::head(), &DiffTarget::Worktree);
    let wt_err = refuse(&mut engine).expect_err("broken worktree");
    assert!(matches!(wt_err, EngineError::Compile(_)), "{wt_err:?}");
    assert!(wt_err.to_string().contains("WORKTREE"), "{wt_err}");

    // 3. `show`, `context`, and `history` warn once and keep the healthy directory.
    let (show, ctx, history) = (
        show_all(&mut engine),
        context_of(&mut engine, healthy),
        history_of(&mut engine, healthy),
    );
    for errors in [
        show.compile_errors(),
        &ctx.compile_errors,
        &history.compile_errors,
    ] {
        assert_eq!(errors.len(), 1, "{errors:?}");
    }

    // 4. `check` locates the `spec/schema` error.
    let report = engine.check(&CheckOptions::default()).expect("SpecSchema");
    assert!(!report.passed());
    assert_error(&report, Rule::SpecSchema, "distinct items");

    // 5. A committed broken base makes `diff` refuse and `arch/deprecated-caller` report it.
    repo.commit("base with broken dir");
    repo.remove(".ael/broken/bad.k");
    let base_err = refuse(&mut engine).expect_err("broken base");
    assert!(matches!(base_err, EngineError::Compile(_)), "{base_err:?}");
    assert!(base_err.to_string().contains("HEAD"), "{base_err}");

    repo.spec("changes/dep.k", &kcl_change(DEPRECATE_HEALTHY_CHANGE));
    let report = engine.check(&CheckOptions::default()).expect("broken base");
    assert!(!report.passed());
    assert_error(&report, Rule::ArchDeprecatedCaller, "spec/schema");
}

#[cfg(unix)]
#[test]
fn warm_engine_spec_cache_invalidates_when_symlink_planted_in_ael() {
    use std::os::unix::fs::symlink;

    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("baseline");

    let outside = TestRepo::non_git();
    outside.write("evil.k", "# outside\n");

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let s1 = engine.refresh_if_stale().unwrap();
    assert!(s1.spec_reloaded);
    assert!(!engine.refresh_if_stale().unwrap().any_reloaded());

    // Planting a symlink under `.ael/` must invalidate the warm spec cache and fail compilation.
    symlink(outside.path("evil.k"), repo.path(".ael/link.k")).unwrap();
    let err = engine
        .refresh_if_stale()
        .expect_err("symlink planted in `.ael/` must invalidate cache and fail compile");
    assert!(
        matches!(err, EngineError::Compile(_)),
        "expected EngineError::Compile, got {err:?}"
    );

    // Removing the symlink restores a clean reload.
    fs::remove_file(repo.path(".ael/link.k")).unwrap();
    assert!(engine.refresh_if_stale().is_ok());
}

#[test]
fn planted_gen_file_under_readonly_spec_is_pruned_and_does_not_clear_unowned_file() {
    let mut repo = kcl_repo(
        r#"
ael.Component("core") { title = "Fixture", statement = "Core service." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/owned.rs")] }
"#,
    );
    repo.write("src/owned.rs", "pub fn owned() -> i32 { 1 }\n");
    repo.commit("baseline");

    // Smuggle an `impl.Bind` into the generated tree so it would own every source file.
    repo.write("src/unowned.rs", "pub fn rogue() -> i32 { 2 }\n");
    let evil = repo.path(".ael/.gen/ael/impl/evil.k");
    fs::create_dir_all(evil.parent().unwrap()).unwrap();
    let binding = r#"import ael.ref
_evil = Bind(ref.component("core")) { code = [glob("src/**")] }
"#;
    fs::write(&evil, binding).unwrap();

    let report = check(&repo, &CheckOptions::default());
    assert_error(&report, Rule::BindUnboundFile, "src/unowned.rs");
    assert!(
        !evil.exists(),
        "compiler must prune `.ael/.gen/ael/impl/evil.k`"
    );
}

#[test]
fn cross_crate_rust_workspace_imports_trigger_arch_forbidden_dep_with_forbid_detail() {
    let mut repo = kcl_repo(
        r#"
ael.Constraint("crate_isolation") {
    category = "security", title = "Fixture", scope = [ref.component("caller_crate")]
    statement = "caller_crate must never depend on forbidden_crate."
}
ael.Component("forbidden_crate") { title = "Fixture", statement = "Restricted internal crate." }
ael.Component("caller_crate") {
    title = "Fixture", statement = "Caller crate."
    forbids = [ael.Forbid(ref.component("forbidden_crate")) { per = [ref.constraint("crate_isolation")], reason = "Enforce strict workspace crate boundary." }]
}
impl.Bind(ref.component("forbidden_crate")) { code = [impl.glob("crates/forbidden-crate/**")] }
impl.Bind(ref.component("caller_crate")) { code = [impl.glob("crates/caller-crate/**")] }
"#,
    );
    repo.write(
        "crates/forbidden-crate/src/lib.rs",
        "pub mod secret;\npub struct TopLevel;\n",
    )
    .write("crates/forbidden-crate/src/secret.rs", "pub fn leak() {}\n")
    .write(
        "crates/caller-crate/src/lib.rs",
        r#"use forbidden_crate::secret::leak;
use forbidden_crate::TopLevel;

pub fn entry() {
    let _ = TopLevel;
    leak();
}
"#,
    );
    repo.commit("rust workspace forbidden dep");

    let report = check(&repo, &CheckOptions::default());
    assert_no_rule(report.diagnostics(), Rule::SpecSchema, "clean schema");
    assert_eq!(
        error_count_of(&report, Rule::ArchForbiddenDep),
        2,
        "both imports"
    );
    for needle in ["forbidden_crate::secret::leak", "forbidden_crate::TopLevel"] {
        let diag = report
            .diagnostics()
            .iter()
            .find(|d| d.message.contains(needle));
        let diag = diag.unwrap_or_else(|| panic!("no arch/forbidden-dep for `{needle}`"));
        // The Forbid `per` constraint and its `reason` both explain the boundary.
        for detail in [
            "constraint.crate_isolation",
            "Enforce strict workspace crate boundary.",
        ] {
            assert!(
                diag.message.contains(detail),
                "{detail:?}: {}",
                diag.message
            );
        }
    }
}

#[test]
fn pins_are_current_tracks_missing_current_and_stale_pinfile_without_writing() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.commit("baseline");

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    // 1. A missing pinfile is not current, and asking does not create one.
    assert!(!engine.pins_are_current().unwrap());
    assert!(!repo.path(".ael/ael.pins").exists());

    // 2. After `engine.pin()` the pinfile is current.
    engine.pin().unwrap();
    let pin_bytes_before = fs::read(repo.path(".ael/ael.pins")).unwrap();
    assert!(engine.pins_are_current().unwrap());

    // 3. A body-only edit keeps it current: the pin file holds no code bodies.
    repo.write("src/lib.rs", "pub fn alpha() -> i32 { 99 }\n");
    assert!(engine.pins_are_current().unwrap());

    // 4. A signature edit makes it stale without mutating `.ael/ael.pins`.
    repo.write("src/lib.rs", "pub fn alpha() -> i64 { 99 }\n");
    assert!(!engine.pins_are_current().unwrap());
    assert_eq!(
        fs::read(repo.path(".ael/ael.pins")).unwrap(),
        pin_bytes_before,
        "pins_are_current must never write to `.ael/ael.pins`"
    );
}

#[test]
fn spec_dir_rejects_symlinked_ael_dir_and_fifo_target() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    // 1. Symlinked `.ael/` directory must be refused by write_k and delete_k.
    let linked = TestRepo::non_git();
    let outside = TestRepo::non_git();
    outside.write("system.k", "import ael\n");
    symlink(outside.root(), linked.path(".ael")).unwrap();
    let p = SpecPath::parse("system.k").unwrap();
    let sd = SpecDir::new(linked.root());
    assert!(sd.write_k(&p, "# pwned\n").is_err());
    assert!(sd.delete_k(&p).is_err());
    assert_eq!(
        fs::read_to_string(outside.path("system.k")).unwrap(),
        "import ael\n"
    );

    // 2. Non-regular FIFO target inside real `.ael/` must be refused without hanging.
    let repo = TestRepo::non_git();
    write_minimal_workspace(&repo);
    let fifo = repo.path(".ael/pipe.k");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let pipe_path = SpecPath::parse("pipe.k").unwrap();
    let real_sd = SpecDir::new(repo.root());
    assert!(real_sd.write_k(&pipe_path, "# nope\n").is_err());
    assert!(real_sd.delete_k(&pipe_path).is_err());
    assert!(fifo.symlink_metadata().is_ok());
}

#[test]
fn greenfield_spec_first_check_validates_pure_model_without_source_files() {
    const MODEL: &str = r#"import ael
import ael.ref

ael.Component("core") {
    title = "Core", statement = "Computes values independently of the API."
    forbids = [ael.Forbid(ref.component("api")) { reason = "The core can run without the API." }]
    preserves = [ref.invariant("pure_core")]
}
ael.Component("api") {
    title = "API", statement = "Exposes core computations to clients."
    uses = [ael.Use(ref.component("core")) { purpose = "Delegates computations to the core." }]
}
ael.Invariant("pure_core") {
    category = "safety", title = "Pure core"
    statement = "The core computes results without calling the API."
    scope = [ref.component("core")]
}
"#;
    const BINDINGS: &str = r#"import ael.impl
import ael.ref

impl.Bind(ref.component("core")) { code = [impl.glob("src/core.rs"), impl.symbol("double", file = "src/core.rs")] }
impl.Bind(ref.invariant("pure_core")) { verifiers = [impl.symbol("computes_without_api", file = "src/core.rs")] }
"#;
    const CORE_RS: &str = r#"pub fn double(value: u8) -> u16 {
    u16::from(value) * 2
}

#[test]
fn computes_without_api() {
    assert_eq!(double(200), 400);
}
"#;

    let repo = TestRepo::non_git();
    repo.with_kcl_mod("greenfield", &[]).spec("system.k", MODEL);
    let mut engine = engine(&repo);

    // A pure model passes before any source file exists; only its verification is missing.
    let options = CheckOptions::default();
    let report = engine.check(&options).unwrap();
    assert_passed(&report);
    assert_warn(&report, Rule::LintUnverifiedInvariant, "pure_core");

    // The same spec contradicts itself once `core` also uses the API that it forbids.
    let contradictory = MODEL.replace(
        "    preserves =",
        "    uses = [ael.Use(ref.component(\"api\")) { purpose = \"Calls the API.\" }]\n    preserves =",
    );
    repo.spec("system.k", &contradictory);
    let report = engine.check(&options).unwrap();
    assert!(!report.passed(), "{report:?}");
    assert_error(&report, Rule::ArchForbiddenDep, "component.api");

    repo.spec("system.k", MODEL)
        .write("src/core.rs", CORE_RS)
        .spec("bindings.k", BINDINGS);
    engine.pin().unwrap();
    let report = engine.check(&strict_opts()).unwrap();
    assert!(
        report.passed() && report.diagnostics().is_empty(),
        "{report:?}"
    );
}

fn extract_fenced_kcl_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut in_kcl = false;
    let mut current = String::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !in_kcl && trimmed == "```kcl" {
            in_kcl = true;
            current.clear();
        } else if in_kcl && trimmed == "```" {
            blocks.push(std::mem::take(&mut current));
            in_kcl = false;
        } else if in_kcl {
            current.push_str(line);
            current.push('\n');
        }
    }
    blocks
}

const AUTHORING: &str = include_str!("../../../../handbook/authoring.md");
const WORKFLOW: &str = include_str!("../../../../handbook/workflow.md");

/// Host entities that the `authoring.md` vertical-slice blocks name.
const ACCOUNTS_SPEC: &str = r#"
ael.Component("accounts") { title = "Fixture", statement = "Maintains cached account balances derived from committed ledger postings." }
ael.Component("api") { title = "Fixture", statement = "Receives external client posting requests." }
impl.Bind(ref.component("accounts")) { code = [impl.glob("src/accounts/**")] }
impl.Bind(ref.component("api")) { code = [impl.glob("src/api/**")] }
"#;

/// A single API component for the negative extension check.
const API_SPEC: &str = r#"
ael.Component("api") { title = "Fixture", statement = "Receives external client write requests." }
impl.Bind(ref.component("api")) { code = [impl.glob("src/api/**")] }
"#;

/// Host entities that the `workflow.md` migration block names, including its `main` base.
const WORKFLOW_HOSTS_SPEC: &str = r#"
ael.Component("legacy_signer") { title = "Fixture", statement = "Legacy static signing key component." }
ael.State(ref.component("legacy_signer"), "signing_key") {
    title = "Fixture", statement = "Legacy static signing key material."
    form = "store", persistence = "memory", access = "shared_read"
}
ael.Component("gateway") {
    title = "Fixture", statement = "Payment gateway handling refunds."
    forbids = [ael.Forbid(ref.component("legacy_signer")) { reason = "Static signing keys are being retired." }]
}
ael.Operation(ref.component("gateway"), "refund") {
    title = "Fixture", statement = "Processes a refund request."
    reads = [ref.component("legacy_signer").state("signing_key")]
}
impl.Bind(ref.component("legacy_signer")) { code = [impl.glob("src/legacy_signer.rs")] }
impl.Bind(ref.component("gateway")) { code = [impl.glob("src/gateway.rs")] }
"#;

#[test]
fn guide_kcl_blocks_compile_and_pass_strict_check_with_negative_extension_check() {
    let blocks = extract_fenced_kcl_blocks(AUTHORING);
    assert_eq!(blocks.len(), 4);
    let settlement = "#[test]\nfn rejects_unbalanced_entry() {}\n";

    // 1. All four authoring.md blocks in one hermetic workspace with the files they name.
    let mut repo = spec_repo(
        "guide_authoring",
        &kcl(ACCOUNTS_SPEC),
        &[
            ("src/ledger/posting.rs", "pub struct Ledger;\n"),
            ("src/accounts/balance.rs", "pub fn read_balance() {}\n"),
            ("src/api/http.rs", "pub fn put_entry() {}\n"),
            ("tests/settlement.rs", settlement),
        ],
    );
    repo.spec("context.k", &blocks[0])
        .spec("ledger/ledger.k", &blocks[1])
        .spec("ext/endpoint.k", &blocks[2])
        .spec("api/endpoints.k", &blocks[3]);
    repo.commit("init authoring guide workspace");
    let mut pinned = engine(&repo);
    pinned.pin().expect("authoring guide blocks");
    repo.commit("pin authoring guide workspace");
    let report = pinned.check(&strict_opts()).expect("authoring blocks");
    assert_passed(&report);

    // 2. The Endpoint `check:` rejects `idempotent = True` without `idempotency_header`.
    let negative = spec_repo(
        "guide_neg",
        &kcl(API_SPEC),
        &[("src/api/http.rs", "pub fn put_entry() {}\n")],
    );
    negative.spec("ext/endpoint.k", &blocks[2]).spec(
        "api/bad_endpoint.k",
        r#"import ael.ref
import ext

ext.Endpoint(ref.component("api"), "bad_put") {
    title = "Fixture", statement = "Missing idempotency header.", idempotent = True
}
"#,
    );
    let report = check(&negative, &CheckOptions::default());
    assert!(!report.passed());
    assert_error(&report, Rule::SpecSchema, "idempotency_header");

    // 3. The workflow.md migration block compiles against its host entities and passes `--strict --allow-spec-edit`.
    let workflow = extract_fenced_kcl_blocks(WORKFLOW);
    assert_eq!(workflow.len(), 1);
    let mut repo = spec_repo(
        "guide_workflow",
        &kcl(WORKFLOW_HOSTS_SPEC),
        &[
            ("src/legacy_signer.rs", "pub fn sign() {}\n"),
            ("src/gateway.rs", "pub fn refund() {}\n"),
        ],
    );
    repo.commit("init workflow base");
    // The block names `main` as its base, so the branch must exist.
    repo.git(&["branch", "-M", "main"]);
    repo.spec("changes/retire_legacy_signer.k", &workflow[0]);
    let report = engine(&repo)
        .check(&CheckOptions {
            strict: true,
            allow_spec_edit: true,
            ..Default::default()
        })
        .expect("workflow guide Change block");
    assert_passed(&report);
}

/// Four calls to the crate root's `TxDb::open` in one function body.
const INLINE_CALLS: &str = "pub fn b() {\n    crate::tx::TxDb::open();\n    crate::tx::TxDb::open();\n    crate::tx::TxDb::open();\n    crate::tx::TxDb::open();\n}\n";
const LIB_RS: &str = "pub mod journal;\npub mod tx;\npub use tx::TxDb;\n";
const TX_MOD_RS: &str = "pub struct TxDb;\nimpl TxDb { pub fn open() {} }\n";
const CORE_X_LIB_RS: &str = "pub mod internal;\npub use internal::Thing;\n";

#[test]
fn rust_reexport_and_inline_forbidden_dep_explain_hop_and_collapse_inline_volume() {
    let repo = kcl_repo(
        r#"
ael.Component("root") {
    title = "Fixture", statement = "Crate root."
    uses = [ref.component("journal"), ref.component("tx")]
}
ael.Component("tx") { title = "Fixture", statement = "Transaction engine." }
ael.Component("journal") { title = "Fixture", statement = "WAL journal.", forbids = [ref.component("tx")] }
impl.Bind(ref.component("root")) { code = [impl.glob("src/lib.rs")] }
impl.Bind(ref.component("tx")) { code = [impl.glob("src/tx/**")] }
impl.Bind(ref.component("journal")) { code = [impl.glob("src/journal/**")] }
"#,
    );
    repo.write("src/lib.rs", LIB_RS)
        .write("src/tx/mod.rs", TX_MOD_RS)
        .write("src/journal/reexp.rs", "use crate::TxDb;\npub fn a() {}\n")
        .write("src/journal/inline.rs", INLINE_CALLS);

    let report = check(&repo, &CheckOptions::default());
    let errors = error_count_of(&report, Rule::ArchForbiddenDep);
    assert_eq!(errors, 2, "{report:?}");
    let reexport = diag_in(&report, Rule::ArchForbiddenDep, "reexp.rs").expect("reexp.rs");
    let hop = "re-exported at `src/lib.rs:3` from `src/tx/mod.rs`";
    assert!(reexport.message.contains(hop), "{}", reexport.message);
    let inline = diag_in(&report, Rule::ArchForbiddenDep, "inline.rs").expect("inline.rs");
    let collapsed = inline.message.contains("(+3 more in file)");
    assert!(collapsed, "{}", inline.message);

    // Cross-crate disjoint ownership: importing `core_x::Thing` (re-exported from a file owned by
    // `core_internal`) must still trigger `app forbids core`, which owns the crate root.
    let workspace = kcl_repo(
        r#"
ael.Component("core") { title = "Fixture", statement = "Core facade root.", uses = [ref.component("core_internal")] }
ael.Component("core_internal") { title = "Fixture", statement = "Core internals." }
ael.Component("app") { title = "Fixture", statement = "App surface.", forbids = [ref.component("core")] }
impl.Bind(ref.component("core")) { code = [impl.glob("crates/core-x/src/lib.rs")] }
impl.Bind(ref.component("core_internal")) { code = [impl.glob("crates/core-x/src/internal.rs")] }
impl.Bind(ref.component("app")) { code = [impl.glob("crates/app/src/**")] }
"#,
    );
    workspace
        .write("crates/core-x/src/lib.rs", CORE_X_LIB_RS)
        .write("crates/core-x/src/internal.rs", "pub struct Thing;\n")
        .write(
            "crates/app/src/lib.rs",
            "use core_x::Thing;\npub fn run() {}\n",
        );

    let report = check(&workspace, &CheckOptions::default());
    let forbidden = diag_in(&report, Rule::ArchForbiddenDep, "crates/app/src/lib.rs");
    let forbidden = forbidden.unwrap_or_else(|| panic!("{report:?}"));
    assert!(
        forbidden.message.contains("component.core"),
        "{forbidden:?}"
    );
}

#[test]
fn extensible_parent_catchall_and_child_wildcard_globs_own_new_sibling_dirs() {
    let mut repo = kcl_repo(
        r#"
ael.Component("adapter") { title = "Fixture", statement = "Runtime-specific adapter bindings." }
impl.Bind(ref.component("adapter")) { code = [impl.glob("src/adapter/**")] }
ael.Component("plugins") {
    title = "Fixture", statement = "Runtime-portable plugin tree."
    forbids = [ael.Forbid(ref.component("adapter")) { reason = "Keep plugins portable." }]
}
impl.Bind(ref.component("plugins")) { code = [impl.glob("src/plugins/**")] }
ael.Component("auth_plugins") {
    parent = ref.component("plugins")
    title = "Fixture", statement = "Authentication plugins matching the *-auth convention."
}
impl.Bind(ref.component("auth_plugins")) { code = [impl.glob("src/plugins/*-auth/**")] }
"#,
    );
    let plugin = "export const on = () => true;\n";
    repo.write("src/adapter/bun.ts", "export const bunOnly = () => 1;\n")
        .write("src/plugins/basic-auth/index.ts", plugin)
        .write("src/plugins/cache/index.ts", plugin);
    repo.commit("base");
    assert!(
        check(&repo, &CheckOptions::default())
            .diagnostics()
            .is_empty()
    );

    // A brand-new auth plugin and an unrelated sibling plugin are both owned by the globs.
    repo.write("src/plugins/hmac-auth/index.ts", plugin)
        .write("src/plugins/custom/index.ts", plugin);
    let owned = check(&repo, &CheckOptions::default());
    assert_no_rule(
        owned.diagnostics(),
        Rule::BindUnboundFile,
        "new siblings stay owned",
    );

    // Importing the forbidden `adapter` from either new sibling is blocked by inherited `forbids`.
    let uses_adapter = "import { bunOnly } from '../../adapter/bun'\nexport const on = () => 1;\n";
    repo.write("src/plugins/hmac-auth/index.ts", uses_adapter)
        .write("src/plugins/custom/index.ts", uses_adapter);
    let report = check(&repo, &CheckOptions::default());
    for dir in ["hmac-auth", "custom"] {
        let path = format!("src/plugins/{dir}/index.ts");
        let found = has_rule_in(&report, Rule::ArchForbiddenDep, &path);
        assert!(found, "{dir}: {report:?}");
    }
}

/// `core` owns `src/**` and forbids the external `gix` and normalized `kcl-lang` components.
const CORE_FORBIDS_EXTERNALS_SPEC: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("core") {
    title = "Fixture", statement = "Core."
    forbids = [ref.component("gix"), ref.component("runtime")]
}
ael.Component("gix") { title = "Fixture", statement = "Git library.", external = True }
ael.Component("runtime") { title = "Fixture", statement = "External runtime.", external = True }
impl.Bind(ref.component("runtime")) { code = [impl.package("kcl-lang")] }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
"#;

#[rstest]
#[case::component_id("use gix::ObjectId;\npub fn local() {}\n", "component.gix")]
#[case::normalized_package("use ::kcl_lang::run;\npub fn local() {}\n", "component.runtime")]
fn rust_external_forbids_match_component_ids_and_normalized_packages(
    #[case] source: &str,
    #[case] target: &str,
) {
    let repo = model_repo(CORE_FORBIDS_EXTERNALS_SPEC);
    repo.write("src/lib.rs", source);
    let report = check(&repo, &CheckOptions::default());
    assert_error(&report, Rule::ArchForbiddenDep, target);
}

#[test]
fn check_reports_one_pin_finding_per_shared_symbol_with_operation_decisions() {
    let repo = kcl_repo(
        r#"
ael.Component("core") { title = "Fixture", statement = "Core." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run." }
ael.Decision("component_storage") {
    title = "Fixture", statement = "Choose storage.", rationale = "Keep it simple."
    affects = [ref.component("core")]
}
ael.Decision("operation_contract") {
    title = "Fixture", statement = "Return the count.", rationale = "Callers need the count."
    affects = [ref.component("core").operation("run")]
}
impl.Bind(ref.component("core")) { code = [impl.glob("src/**"), impl.symbol("run")] }
impl.Bind(ref.component("core").operation("run")) { code = [impl.symbol("run")] }
"#,
    );
    repo.write("src/lib.rs", "pub fn run() -> u32 { 1 }\n");
    let mut engine = engine(&repo);

    // Without a pinfile the shared anchor is one finding, not one per binding.
    let unpinned = engine.check(&CheckOptions::default()).unwrap();
    let [missing] = unpinned.diagnostics() else {
        panic!("{unpinned:?}");
    };
    assert_eq!(missing.rule, Rule::PinNeedsUpdate);
    let needs_pin = missing.message.contains("`.ael/ael.pins` is missing");
    assert!(needs_pin, "{}", missing.message);

    engine.pin().unwrap();
    repo.write("src/lib.rs", "pub fn run() -> u64 { 2 }\n");
    let report = engine.check(&CheckOptions::default()).unwrap();
    let [drift] = report.diagnostics() else {
        panic!("{report:?}");
    };
    assert_eq!(drift.rule, Rule::DriftSignatureChanged);
    assert_eq!(drift.severity, Severity::Error);
    assert_eq!(drift.entity.as_ref().unwrap().kind, EntityKind::Operation);
    assert_eq!(decision_ids(drift), ["operation_contract"]);
}

#[test]
fn incremental_check_includes_gitignored_tracked_source_in_the_baseline() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.write("unowned.ts", "export function unowned() {}\n");
    repo.commit("track unowned source");
    repo.write(".gitignore", "unowned.ts\n");
    repo.commit("ignore tracked source");

    let mut engine = engine(&repo);
    let report = engine.check(&CheckOptions::default()).unwrap();
    assert!(has_rule(&report, Rule::BindUnboundFile), "{report:?}");

    // `.gitignore` does not remove a tracked file from the base, so incremental shows nothing new.
    let report = engine.check(&incremental()).unwrap();
    assert!(report.diagnostics().is_empty(), "{report:?}");
    assert!(report.passed());
}

#[test]
fn incremental_check_counts_known_findings_without_failing() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.write("unowned.ts", "export function unowned() {}\n");
    repo.commit("base with an unowned file");

    let report = check(
        &repo,
        &CheckOptions {
            strict: true,
            ..incremental()
        },
    );
    assert!(report.diagnostics().is_empty(), "{report:?}");
    assert_eq!(
        report.known,
        Some(KnownFindings {
            errors: 1,
            warnings: 1,
            spec_errors: 0,
        })
    );
    assert!(report.passed());
}

#[test]
fn incremental_check_ignores_reexport_line_shifts() {
    let (repo, mut engine) = committed_kcl_engine(
        r#"
ael.Component("root") { title = "Fixture", statement = "Crate root." }
ael.Component("private") { title = "Fixture", statement = "Private API." }
ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("private")] }
impl.Bind(ref.component("root")) { code = [impl.glob("src/lib.rs")] }
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller.rs")] }
impl.Bind(ref.component("private")) { code = [impl.glob("src/private.rs")] }
"#,
        &[
            (
                "src/lib.rs",
                "mod private;\nmod caller;\npub use private::Secret;\n",
            ),
            ("src/private.rs", "pub struct Secret;\n"),
            ("src/caller.rs", "use crate::Secret;\npub fn call() {}\n"),
        ],
    );

    // A new leading line shifts the re-export, which incremental must not report as a new finding.
    repo.write(
        "src/lib.rs",
        "// Barrel.\nmod private;\nmod caller;\npub use private::Secret;\n",
    );
    let report = engine.check(&CheckOptions::default()).unwrap();
    assert!(has_rule(&report, Rule::ArchForbiddenDep), "{report:?}");
    let report = engine.check(&incremental()).unwrap();
    assert!(report.diagnostics().is_empty(), "{report:?}");
}

#[test]
fn warm_baseline_check_reuses_diagnostics_without_reading_exported_blobs() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    repo.write("unowned.ts", "export function unowned() {}\n")
        .write(
            "baseline-only.txt",
            "blob needed only for snapshot export\n",
        );
    repo.commit("base");

    let opts = incremental();
    let mut engine = engine(&repo);
    let first = engine.check(&opts).unwrap();
    assert!(
        first
            .known
            .is_some_and(|known| known != KnownFindings::default())
    );

    // The exported blob is not needed to answer the warm check again.
    let output = repo.git(&["rev-parse", "HEAD:baseline-only.txt"]);
    let oid = std::str::from_utf8(&output.stdout).unwrap().trim();
    repo.remove(&format!(".git/objects/{}/{}", &oid[..2], &oid[2..]));
    let second = engine.check(&opts).unwrap();
    assert_eq!(first.known, second.known);
    assert_eq!(first.diagnostics(), second.diagnostics());
}

#[test]
fn warm_baseline_check_invalidates_when_a_change_base_ref_moves() {
    const LEGACY: &str = r#"
ael.Component("legacy") { title = "Fixture", statement = "Legacy API.", external = True }
"#;
    const CALLER: &str = r#"
ael.Component("caller") {
    title = "Fixture", statement = "Existing caller."
    uses = [ref.component("legacy")]
}
impl.Bind(ref.component("caller")) { code = [impl.glob("src/**")] }
"#;
    const MIGRATION: &str = r#"
change.Change("migration") {
    title = "Fixture", statement = "Migrate legacy callers.", rationale = "Freeze the callers."
    base = "migration-base"
    deprecates = [ref.component("legacy")]
}
"#;

    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec("legacy.k", &kcl(LEGACY));
    let older = repo.commit("before the caller");
    repo.spec("caller.k", &kcl(CALLER))
        .write("src/lib.rs", "pub fn call() {}\n")
        .write("unowned.ts", "export function unowned() {}\n");
    repo.commit("with the caller");
    repo.branch("migration-base");
    repo.spec("changes/migration.k", &kcl_change(MIGRATION));

    let pinned = GitRev::parse(repo.commit("trusted base with active migration")).unwrap();
    let opts = CheckOptions {
        base: Some(pinned),
        ..incremental()
    };
    let full = CheckOptions {
        incremental: false,
        ..opts.clone()
    };
    let mut engine = engine(&repo);
    assert!(has_rule(
        &engine.check(&full).unwrap(),
        Rule::BindUnboundFile
    ));

    // The pinned base already has the unowned file, so incremental hides it.
    let report = engine.check(&opts).unwrap();
    assert!(!has_rule(&report, Rule::BindUnboundFile));
    assert!(!has_rule(&report, Rule::ArchDeprecatedCaller));

    // Moving the ref the active change names must invalidate the cached baseline.
    repo.git(&["branch", "-f", "migration-base", &older]);
    assert!(has_rule(
        &engine.check(&full).unwrap(),
        Rule::ArchDeprecatedCaller
    ));
    // A stale cached base would not know the deprecated caller, so incremental would show it.
    assert!(!has_rule(
        &engine.check(&opts).unwrap(),
        Rule::ArchDeprecatedCaller
    ));
}

#[test]
fn bare_forbidden_import_reports_the_target_boundary_decision() {
    // Keep the repository (and its temporary directory) alive while the engine reads it.
    let (_repo, mut engine) = committed_kcl_engine(
        r#"
ael.Constraint("portable_core") {
    category = "platform", title = "Fixture", statement = "The core uses only portable types."
    scope = [ref.component("middleware")]
}
ael.Requirement("cheap_storage") { title = "Fixture", statement = "Adapters store records cheaply." }
ael.Component("middleware") {
    title = "Fixture", statement = "Portable middleware.", forbids = [ref.component("adapter")]
}
ael.Component("adapter") { title = "Fixture", statement = "Platform adapter." }
ael.Decision("adapter_boundary") {
    title = "Fixture", statement = "Host types stay in adapters.", rationale = "Runs on every host."
    motivated_by = [ref.constraint("portable_core")], affects = [ref.component("adapter")]
}
ael.Decision("adapter_storage") {
    title = "Fixture", statement = "Use an in-memory map.", rationale = "Keep writes cheap."
    motivated_by = [ref.requirement("cheap_storage")], affects = [ref.component("adapter")]
}
impl.Bind(ref.component("middleware")) { code = [impl.glob("src/middleware.ts")] }
impl.Bind(ref.component("adapter")) { code = [impl.glob("src/adapter.ts")] }
"#,
        &[
            (
                "src/middleware.ts",
                "import './adapter';\nexport function auth() {}\n",
            ),
            ("src/adapter.ts", "export function adapt() {}\n"),
        ],
    );

    let report = engine.check(&CheckOptions::default()).unwrap();
    let diag = diag_in(&report, Rule::ArchForbiddenDep, "src/middleware.ts");
    let diag = diag.unwrap_or_else(|| panic!("{report:?}"));
    // Only the decision motivated by the violated constraint explains the boundary.
    assert_eq!(decision_ids(diag), ["adapter_boundary"]);
}

/// `core` owns `src/**` and forbids the external `gix` component.
const CORE_FORBIDS_GIX_SPEC: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("core") {
    title = "Fixture", statement = "Core."
    forbids = [ref.component("gix")]
}
ael.Component("gix") { title = "Fixture", statement = "Git library.", external = True }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
"#;

/// A change that waives one live rule and one rule that does not fire.
const WAIVED_MIGRATION_CHANGE: &str = r#"
change.Change("migration") {
    title = "Fixture", statement = "Temporarily use the Git library."
    rationale = "Migration in progress."
    base = "HEAD"
    waivers = [
        change.Waiver { rule = "arch/forbidden-dep", scope = [ref.component("core")], reason = "Temporary." }
        change.Waiver { rule = "drift/signature-changed", scope = [ref.component("core")], reason = "Unused." }
    ]
}
"#;

/// The inline `oneOf` branch of `schema` that declares `status`.
fn outcome_branch<'a>(schema: &'a serde_json::Value, status: &str) -> &'a serde_json::Value {
    let branch = schema["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|branch| branch["properties"]["status"]["const"] == status)
        .expect("one inline branch per outcome");
    assert!(branch.get("$ref").is_none(), "{branch}");
    branch
}

/// Assert that `schema` declares every field `wire` carries.
fn assert_declares(schema: &serde_json::Value, wire: &serde_json::Value) {
    for field in schema["required"].as_array().into_iter().flatten() {
        let name = field.as_str().unwrap();
        assert!(wire.get(name).is_some(), "{name}: {wire}");
    }
}

/// The wire keys that neither `schema` nor its outcome `branch` declares.
fn unevaluated(
    schema: &serde_json::Value,
    branch: &serde_json::Value,
    wire: &serde_json::Value,
) -> Vec<String> {
    let common = schema["properties"].as_object().unwrap();
    let specific = branch["properties"].as_object().unwrap();
    let object = wire.as_object().unwrap();
    object
        .keys()
        .filter(|key| !common.contains_key(*key) && !specific.contains_key(*key))
        .cloned()
        .collect()
}

#[test]
fn check_report_schema_covers_serialized_outcomes_and_closes_the_root() {
    let mut repo = model_repo(CORE_FORBIDS_GIX_SPEC);
    repo.write("src/lib.rs", "pub fn entry() {}\n");
    repo.commit("clean workspace");

    let mut engine = engine(&repo);
    let options = CheckOptions::default();
    let clean = engine.check(&options).unwrap();
    repo.write("src/lib.rs", "use gix::ObjectId;\npub fn entry() {}\n");
    let dirty = engine.check(&options).unwrap();
    repo.spec("changes/migration.k", &kcl_change(WAIVED_MIGRATION_CHANGE));
    let waived = engine.check(&accepted_opts()).unwrap();
    repo.spec("kcl.mod", "[package\n");
    let blocked = engine.check(&options).unwrap();

    // One wire shape per outcome, each closed by its own branch and by the root schema.
    let schema = ael_engine::schema::schema_by_name("CheckReport").unwrap();
    for (report, status, findings, waivers) in [
        (clean, "evaluated", false, false),
        (dirty, "evaluated", true, false),
        (waived, "evaluated", false, true),
        (blocked, "readonly_spec_blocked", true, false),
    ] {
        let wire = serde_json::to_value(report).unwrap();
        assert_eq!(wire["status"], status);
        let reported = wire["diagnostics"]
            .as_array()
            .is_some_and(|d| !d.is_empty());
        assert_eq!(reported, findings, "{wire}");
        for field in ["waived", "unused_waivers"] {
            assert_eq!(wire.get(field).is_some(), waivers, "{wire}");
        }
        if waivers {
            // A change in a report names its waiver target but not its `description`.
            let change = &wire["active_changes"][0];
            assert!(change.get("description").is_none(), "{change}");
            assert_declares(&schema["$defs"]["Change"], change);
        }
        let branch = outcome_branch(&schema, status);
        assert_declares(&schema, &wire);
        assert_declares(branch, &wire);
        assert!(unevaluated(&schema, branch, &wire).is_empty(), "{wire}");
        let mut extra = wire.as_object().unwrap().clone();
        extra.insert("extra".to_owned(), 1.into());
        assert_eq!(unevaluated(&schema, branch, &extra.into()), ["extra"]);
    }
}

#[test]
fn same_file_inline_rust_module_shadows_external_component() {
    let repo = model_repo(CORE_FORBIDS_GIX_SPEC);
    repo.write(
        "src/local.rs",
        "mod gix { pub struct ObjectId; }\nuse gix::ObjectId;\n",
    )
    .write("src/external.rs", "use gix::ObjectId;\n");

    let report = check(&repo, &CheckOptions::default());
    let forbidden: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|diag| diag.rule == Rule::ArchForbiddenDep)
        .collect();
    // Only the file without a local `gix` module reaches the external component.
    assert_eq!(forbidden.len(), 1, "{forbidden:#?}");
    assert!(forbidden[0].message.contains("component.gix"));
    assert!(
        forbidden[0]
            .loc
            .as_ref()
            .unwrap()
            .file
            .ends_with("src/external.rs")
    );
}

#[test]
fn prospective_gitignored_source_matches_created_source_boundaries() {
    let mut repo = model_repo(CORE_FORBIDS_GIX_SPEC);
    repo.write(".gitignore", "/src/local/\n")
        .write("src/lib.rs", "pub fn entry() {}\n");
    repo.commit("track the ignore rule");

    let mut engine = engine(&repo);
    let paths = ["src/local/extra.rs".to_owned(), "src/future.rs".to_owned()];
    for exists in [false, true] {
        if exists {
            repo.write("src/local/extra.rs", "pub fn extra() {}\n");
        }
        let batch = engine.edit_contracts(&paths).unwrap();
        for (index, item) in batch.items.iter().enumerate() {
            let ael_engine::EditContractItem::Ok { contract, .. } = item else {
                panic!("{item:?}");
            };
            // The ignored path stays unowned and unenforced, whether or not it exists yet.
            let ignored = index == 0;
            assert_eq!(contract.exists, ignored && exists, "{item:?}");
            assert_eq!(contract.boundaries_enforced, !ignored, "{item:?}");
            assert_eq!(contract.forbids.is_empty(), ignored, "{item:?}");
        }
    }
}

#[test]
fn warm_check_matches_cold_across_barrel_manifest_and_worktree_changes() {
    const SPEC: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("private")] }
ael.Component("permitted") { title = "Fixture", statement = "Permitted." }
ael.Component("private") { title = "Fixture", statement = "Private." }
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller/**")] }
impl.Bind(ref.component("permitted")) { code = [impl.glob("src/permitted/**")] }
impl.Bind(ref.component("private")) { code = [impl.glob("src/private/**")] }
"#;
    const CALLER: &str = "src/caller/index.mjs";
    const BARREL: &str = "src/permitted/gateway.mjs";
    const CLEAN_CALLER: &str = "export const value = 0;\n";
    const IMPORT: &str =
        "import { hidden } from '../permitted/gateway.mjs';\nexport const value = hidden;\n";
    const EMPTY_BARREL: &str = "export const hidden = 0;\n";
    const PRIVATE_BARREL: &str =
        "export * from '../private/origin.mjs';\nexport * from './empty.js';\n";
    let forbidden = Rule::ArchForbiddenDep;
    let rename = SPEC.replace("src/caller/**", "src/renamed.mjs");

    let mut repo = spec_repo(
        "repo",
        SPEC,
        &[
            ("package.json", r#"{"type":"commonjs"}"#),
            ("src/private/origin.mjs", "export const hidden = 17;\n"),
            ("src/permitted/empty.js", "void 0;\n"),
            (BARREL, EMPTY_BARREL),
            (CALLER, CLEAN_CALLER),
        ],
    );
    repo.commit("initial corpus");
    let opts = frozen_head_opts();
    let mut engine = engine(&repo);
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());

    // The re-export chain only binds once the manifest switches to ESM.
    repo.write(CALLER, IMPORT).write(BARREL, PRIVATE_BARREL);
    assert!(!warm_has_frozen(&repo, &mut engine, forbidden));
    repo.write("package.json", r#"{"type":"module"}"#);
    assert!(warm_has_frozen(&repo, &mut engine, forbidden));
    repo.write(BARREL, EMPTY_BARREL);
    assert!(!warm_has_frozen(&repo, &mut engine, forbidden));
    repo.write(BARREL, PRIVATE_BARREL);
    assert!(warm_has_frozen(&repo, &mut engine, forbidden));
    repo.write(CALLER, CLEAN_CALLER);
    assert!(!warm_has_frozen(&repo, &mut engine, forbidden));
    repo.write(CALLER, IMPORT);
    assert!(warm_has_frozen(&repo, &mut engine, forbidden));
    repo.write("src/stray.ts", "export const unowned = true;\n");
    assert!(warm_has(&repo, &mut engine, Rule::BindUnboundFile));
    repo.remove("src/stray.ts");
    assert!(!warm_has(&repo, &mut engine, Rule::BindUnboundFile));

    // Renaming the caller off its glob makes it unowned until the spec change is accepted.
    let renamed = repo.root().join("src/renamed.mjs");
    fs::rename(repo.root().join(CALLER), renamed).unwrap();
    assert!(warm_has(&repo, &mut engine, Rule::BindUnboundFile));
    repo.spec("system.k", &rename);
    assert!(warm_has(&repo, &mut engine, Rule::SpecReadonly));
    let accepted = CheckOptions {
        allow_spec_edit: true,
        ..frozen_head_opts()
    };
    let report = assert_warm_cold_parity(&repo, &mut engine, &accepted);
    assert_no_rule(report.diagnostics(), Rule::BindUnboundFile, "accepted");
    repo.spec("system.k", SPEC)
        .remove("src/renamed.mjs")
        .write(CALLER, CLEAN_CALLER)
        .write(BARREL, EMPTY_BARREL);
    let readonly = warm_has(&repo, &mut engine, Rule::SpecReadonly);
    assert!(!readonly);

    // Committing the updated spec makes it the base, and reverting it is a spec change again.
    let updated = SPEC.replace("Caller.", "Updated caller.");
    repo.spec("system.k", &updated);
    assert!(warm_has(&repo, &mut engine, Rule::SpecReadonly));
    repo.commit("update trusted corpus");
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
    repo.spec("system.k", SPEC);
    assert!(warm_has(&repo, &mut engine, Rule::SpecReadonly));
    repo.spec("system.k", &updated);
    assert!(!warm_has(&repo, &mut engine, Rule::SpecReadonly));
}

#[test]
fn warm_check_detects_same_size_large_source_edit_with_restored_mtime() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    let rel = "src/lib.rs";
    let padding = format!("// {}\n", "x".repeat(128 * 1024));
    let original = format!("pub fn alpha() -> i32 {{ 1 }}\n{padding}");
    let manifest = |edition: &str| {
        format!("[package]\nname = \"repo\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n")
    };
    repo.write(rel, &original)
        .write("Cargo.toml", &manifest("2021"));
    repo.commit("initial corpus");

    let opts = CheckOptions::default();
    let mut engine = engine(&repo);
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
    repo.write("Cargo.toml", &manifest("2024"));
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());

    // Same size and a restored mtime: only a content hash reveals the renamed anchor.
    let path = repo.root().join(rel);
    let mtime = fs::metadata(&path).unwrap().modified().unwrap();
    repo.write(rel, &original.replace("alpha", "other"));
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    assert!(warm_has(&repo, &mut engine, Rule::BindBrokenAnchor));
}

#[test]
fn warm_check_revalidates_file_anchors_outside_the_source_index() {
    let mut repo = TestRepo::new();
    write_minimal_workspace(&repo);
    let system = fs::read_to_string(repo.path(".ael/system.k")).unwrap();
    repo.spec(
        "system.k",
        &system.replace(
            r#"impl.symbol("alpha", file = "src/lib.rs")"#,
            r#"impl.symbol("alpha", file = "src/lib.rs"), impl.file("README.md")"#,
        ),
    )
    .write("README.md", "Run instructions.\n");
    repo.commit("initial corpus");

    // A file anchor that no language index covers still has to be revalidated.
    let opts = CheckOptions::default();
    let mut engine = engine(&repo);
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
    repo.remove("README.md");
    assert!(warm_has(&repo, &mut engine, Rule::BindBrokenAnchor));
    repo.write("README.md", "Run instructions.\n");
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
}

#[test]
fn warm_check_matches_cold_after_go_module_changes() {
    let (repo, _) = committed_kcl_engine(
        r#"
ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("private")] }
ael.Component("private") { title = "Fixture", statement = "Private." }
impl.Bind(ref.component("caller")) { code = [impl.glob("cmd/**")] }
impl.Bind(ref.component("private")) { code = [impl.glob("internal/**")] }
"#,
        &[
            ("go.mod", "module example.com/other\n"),
            (
                "cmd/main.go",
                "package main\nimport _ \"example.com/repo/internal/private\"\n",
            ),
            ("internal/private/private.go", "package private\n"),
        ],
    );

    let opts = CheckOptions::default();
    let mut engine = engine(&repo);
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
    // Only the declared module path makes the import a workspace-internal boundary crossing.
    repo.write("go.mod", "module example.com/repo\n");
    assert!(warm_has(&repo, &mut engine, Rule::ArchForbiddenDep));
    repo.remove("go.mod");
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
}

#[test]
fn warm_check_revalidates_unindexed_import_targets() {
    let (repo, _) = committed_kcl_engine(
        r#"
ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("private")] }
ael.Component("private") { title = "Fixture", statement = "Private." }
impl.Bind(ref.component("caller")) { code = [impl.glob("caller/**")] }
impl.Bind(ref.component("private")) { code = [impl.glob("private/**")] }
"#,
        &[
            (".gitignore", "/private/extra.ts\n"),
            ("caller/main.ts", "import '../private/extra';\n"),
            ("private/known.ts", "export const known = true;\n"),
        ],
    );

    // A gitignored target never enters the index, so the check must revalidate it directly.
    let target = "private/extra.ts";
    let opts = CheckOptions::default();
    let mut engine = engine(&repo);
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
    repo.write(target, "export const extra = true;\n");
    assert!(warm_has(&repo, &mut engine, Rule::ArchForbiddenDep));
    assert!(!engine.cached_index().unwrap().contains_file(target));
    repo.remove(target);
    assert!(assert_warm_cold_parity(&repo, &mut engine, &opts).passed());
}

#[test]
fn warm_incremental_check_fast_path_memoizes_and_invalidates_immediately() {
    use std::time::{Duration, Instant};

    const SPEC: &str = r#"
ael.Component("core") { title = "Fixture", statement = "Core." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("run")) {
    code = [impl.symbol("f_00", file = "src/file_00.rs")]
}
"#;
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[]).spec("system.k", &kcl(SPEC));
    let files: Vec<_> = (0..40)
        .map(|i| {
            (
                format!("src/file_{i:02}.rs"),
                format!("pub fn f_{i:02}() -> i32 {{ {i} }}\n"),
            )
        })
        .collect();
    for (path, contents) in &files {
        repo.write(path, contents);
    }
    repo.commit("baseline");
    let mut setup = engine(&repo);
    setup.pin().unwrap();
    repo.commit("pins");

    let opts = incremental();
    let mut engine = engine(&repo);
    let first = engine.check(&opts).unwrap();
    assert!(first.passed(), "{:?}", first.diagnostics());

    let _warm = engine.check(&opts).unwrap();
    let mut fastest = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let report = engine.check(&opts).unwrap();
        let elapsed = start.elapsed();
        assert!(report.passed(), "{:?}", report.diagnostics());
        fastest = fastest.min(elapsed);
    }
    assert!(
        fastest < Duration::from_millis(25),
        "warm incremental check took {fastest:?}"
    );

    // A source edit invalidates immediately.
    repo.write("src/file_00.rs", "pub fn f_00() -> i64 { 0 }\n");
    let edited = engine.check(&opts).unwrap();
    assert!(
        has_rule(&edited, Rule::DriftSignatureChanged),
        "{:?}",
        edited.diagnostics()
    );

    repo.write("src/file_00.rs", &files[0].1);
    let restored = engine.check(&opts).unwrap();
    assert!(restored.passed(), "{:?}", restored.diagnostics());
    let _ = engine.check(&opts).unwrap();

    // A pinfile edit invalidates immediately and cannot be masked by the memoized report.
    let pins_path = repo.path(".ael/ael.pins");
    let original_pins = fs::read_to_string(&pins_path).unwrap();
    fs::write(&pins_path, format!("{original_pins}\n")).unwrap();
    let pins_changed = engine.check(&opts).unwrap();
    assert!(
        has_rule(&pins_changed, Rule::SpecReadonly),
        "{:?}",
        pins_changed.diagnostics()
    );
    fs::write(&pins_path, &original_pins).unwrap();
    let _ = engine.check(&opts).unwrap();

    // A staged `.ael/` mutation invalidates immediately.
    let spec_path = repo.path(".ael/system.k");
    let original_spec = fs::read_to_string(&spec_path).unwrap();
    fs::write(&spec_path, original_spec.replace("Core.", "Staged tamper.")).unwrap();
    repo.git(&["add", ".ael/system.k"]);
    let staged = engine.check(&opts).unwrap();
    assert!(
        has_rule(&staged, Rule::SpecReadonly),
        "{:?}",
        staged.diagnostics()
    );
}

#[test]
fn rust_cfg_test_and_src_tests_dev_dependency_imports_are_not_production_edges() {
    let repo = kcl_repo(
        r#"
ael.Component("app") {
    title = "Fixture", statement = "Application."
    forbids = [ael.Forbid(ref.component("test_support")) { reason = "Production must not depend on test support." }]
}
ael.Component("test_support") { title = "Fixture", statement = "Dev-only test support crate." }
impl.Bind(ref.component("app")) { code = [impl.glob("crates/app/**")] }
impl.Bind(ref.component("test_support")) { code = [impl.glob("crates/test-support/**")] }
"#,
    );
    repo.write("Cargo.toml", "[workspace]\nmembers=['crates/*']\n")
        .write(
            "crates/app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dev-dependencies]\ntest-support={path='../test-support'}\n",
        )
        .write(
            "crates/test-support/Cargo.toml",
            "[package]\nname='test-support'\nversion='0.1.0'\n",
        )
        .write("crates/test-support/src/lib.rs", "pub fn fixture() {}\n")
        .write(
            "crates/app/src/lib.rs",
            "pub fn prod() {}\n#[cfg(test)]\nmod tests {\n    use test_support::fixture;\n    #[test]\n    fn smoke() { fixture(); }\n}\n",
        )
        .write(
            "crates/app/src/inner.rs",
            "#![cfg(test)]\nuse test_support::fixture;\n",
        )
        .write(
            "crates/app/src/tests/helper.rs",
            "use test_support::fixture;\n",
        );

    let report = check(&repo, &CheckOptions::default());
    assert_no_rule(report.diagnostics(), Rule::SpecSchema, "clean schema");
    assert_eq!(
        error_count_of(&report, Rule::ArchForbiddenDep),
        0,
        "{report:?}"
    );
}
