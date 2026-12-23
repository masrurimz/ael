use super::index_config::{boundary, commit, configure, operation};
use crate::{accepted_opts, assert_diag, assert_no_rule, open_engine, snapshot_diffs};
use DiffTarget::{Revision, Worktree};
use ael_engine::*;
use ael_model::{AgentDiagnostic, Diagnostic, EntityKey, EntityKind, Rule::*, Severity::Error};
use ael_testkit::{TestRepo, kcl};
use itertools::Itertools;
use rstest::rstest;
use std::{fs, path::Path};

const TS: &str = "caller/main.ts";
const RS: &str = "crates/caller/src/lib.rs";
const LIB: &str = "crates/secret/src/lib.rs";
const MANIFEST: &str = "crates/secret/Cargo.toml";
const CARGO: &str = "crates/caller/Cargo.toml";
const API: &str = "export const run = 1;";
const ALLOWED: &str = r#"ael.Component("allowed") {title="Allowed",statement="Public API."}
impl.Bind(ref.component("allowed")) {code = [impl.glob("**/allowed/**")]}"#;
type Files<'a> = &'a [(&'a str, &'a str)];
type Routes<'a> = &'a [(usize, &'a str)];
type Edges = Vec<(String, usize, EntityKey)>;
#[derive(Debug, PartialEq)]
struct Evidence {
    check: Vec<AgentDiagnostic>,
    vet: Vec<(String, String, usize)>,
    drift: Vec<Diagnostic>,
    edges: Edges,
    pins: Option<Vec<u8>>,
}

fn evidence(e: &mut Engine, b: &GitRev) -> Evidence {
    let opts = CheckOptions {
        base: Some(b.clone()),
        ..Default::default()
    };
    let report = e.check(&opts).unwrap();
    let check = report.evaluated().unwrap().diagnostics.clone();
    let opts = VetOptions {
        limit: 0,
        git_window: 0,
        ..Default::default()
    };
    let rows = e.vet(&opts).unwrap().failing_forbids.items;
    let vet = rows
        .into_iter()
        .map(|r| (r.from, r.to, r.violation_count))
        .collect();
    let drift = e.diff(b, &Worktree).unwrap().drift_findings;
    let path = e.repo_root().join(PINS_REL_PATH);
    let pins = path.try_exists().unwrap().then(|| fs::read(path).unwrap());
    let graph = &e.cached_workspace().unwrap().graph;
    let bound = BoundWorkspace::new(e.repo_root(), graph, e.cached_index().unwrap());
    let mut edges = vec![];
    for s in bound
        .index()
        .spans()
        .iter()
        .filter(|s| s.is_import() && s.is_production())
    {
        for k in bound.import_components(s).into_keys() {
            edges.push((s.file.to_string(), s.start_line(), k.clone()));
        }
    }
    edges.sort();
    Evidence {
        check,
        vet,
        drift,
        edges,
        pins,
    }
}
fn targets(edges: &Edges, file: &str, want: Routes) {
    let hits = edges.iter().filter(|x| x.0 == file);
    let got = hits.map(|x| (x.1, x.2.id.as_str()));
    assert_eq!(got.collect_vec(), want);
}
const TASK: &str = "crates/caller/src/api.rs";
const OTHER: &str = "unowned/main.ts";
const SECRET: Routes = &[(1, "secret")];
const PUBLIC: Routes = &[(1, "allowed")];
const EXTRA: &str = "secret/extra.ts";
const IMPORT: &str = "import '../secret/extra';";
const PUBLIC_API: &str = "import '../allowed/api';";
const GATE: &str = "gateway.ts";
const HIDDEN: &str = "use real_lib::secret;";
const PROVIDER: &str = "[package]\nname='secret'\nversion='0.1.0'\n";
const CUSTOM: &str = "[package]\nname='secret'\n[lib]\nname='secret_lib'\n";
const DEP: &str =
    "[package]\nname='caller'\n[dependencies]\nsneaky={package='real-secret',path='../allowed'}";

fn parity(r: &TestRepo, e: &mut Engine, b: &GitRev) -> Evidence {
    let warm = evidence(e, b);
    assert_eq!(warm, evidence(&mut open_engine(r), b));
    warm
}
fn pin(r: &TestRepo, n: usize) {
    assert_eq!(open_engine(r).pin().unwrap().signatures, n);
    let p = SpecDir::new(r.root()).read_pins().unwrap().unwrap();
    assert_eq!(p.total_signatures(), n);
    assert_eq!(p.scheme, 2);
    let mut sigs = p.entities.values().flat_map(|x| x.signatures.values());
    assert!(sigs.all(|s| s.signature_hash.is_some()));
}
#[derive(Clone, Copy)]
enum FileEdit<'a> {
    Write(&'a str, &'a str),
    Remove(&'a str),
}

impl FileEdit<'_> {
    fn apply(self, repo: &TestRepo) {
        match self {
            Self::Write(path, body) => {
                repo.write(path, body);
            }
            Self::Remove(path) => {
                repo.remove(path);
            }
        }
    }
}

fn assert_edit_parity(
    r: &mut TestRepo,
    file: &str,
    edit: FileEdit<'_>,
    from: Routes,
    to: Routes,
    test: Option<(&str, &str)>,
) -> (Engine, GitRev) {
    let b = commit(r);
    let mut e = open_engine(r);

    let caller = EntityKey::new(EntityKind::Component, "caller");
    let violation = |d: &Diagnostic| {
        assert_eq!((d.rule, d.severity), (ArchForbiddenDep, Error));
        assert_eq!(d.entity.as_ref(), Some(&caller));
        assert_eq!(d.loc.as_ref().unwrap().file, Path::new(file));
    };
    let routes = |ev: &Evidence, want: Routes| {
        targets(&ev.edges, file, want);
        let count = want.iter().filter(|x| x.1 == "secret").count();
        let errors = ev.check.iter().filter(|d| d.severity == Error);
        assert_eq!(errors.inspect(|d| violation(d)).count(), count);
        let row = ("caller".to_owned(), "secret".to_owned(), count);
        assert_eq!(ev.vet, vec![row; usize::from(count > 0)]);
    };
    let before = parity(r, &mut e, &b);
    routes(&before, from);
    edit.apply(r);
    let after = parity(r, &mut e, &b);
    routes(&after, to);
    let new = to.iter().filter(|x| x.1 == "secret" && from != to);
    let lines = new.map(|x| x.0 as u64);
    let hits = after.drift.iter().inspect(|d| violation(d));
    assert!(hits.map(|d| d.loc.as_ref().unwrap().line).eq(lines));
    if let Some((test, body)) = test {
        for present in [true, false, true] {
            if present {
                r.write(test, body);
            } else {
                r.remove(test);
            }
            assert_eq!(parity(r, &mut e, &b), after);
            let idx = e.cached_index().unwrap();
            assert!(!idx.contains_file(test));
            assert_eq!(!idx.file_verification_spans(test).is_empty(), present);
        }
    }
    let head = Revision(commit(r));
    for session in [&mut e, &mut open_engine(r)] {
        assert_eq!(session.diff(&b, &head).unwrap().drift_findings, after.drift);
        if let Some(bytes) = &before.pins {
            session.pin().unwrap();
            assert_eq!(fs::read(r.path(PINS_REL_PATH)).unwrap(), *bytes);
        }
    }
    (e, b)
}
fn setup(glob: &str, extra: &str, files: Files) -> TestRepo {
    let binding = format!("code = [impl.glob('{glob}')]");
    let r = boundary("**/caller/**", &binding, extra);
    for &(path, data) in files {
        r.write(path, data);
    }
    r
}
const WORKSPACE: (&str, &str) = ("Cargo.toml", "[workspace]\nmembers=['crates/*']");
const CALLER: (&str, &str) = (
    CARGO,
    "[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nsecret={path='../secret'}",
);
#[rstest]
#[case::rust_workspace(RS,"pub mod api;\n","pub mod api;\nuse crate::api::run;\nuse secret::hidden;\n#[cfg(test)]\nmod tests { use secret::hidden; #[test] fn smoke() { hidden(); } }",
    &[(2,"caller"),(3,"secret")],"crates/caller/tests/check.rs","use secret::hidden;\n#[test] fn works() { hidden(); }",
    &[WORKSPACE,CALLER,(MANIFEST,PROVIDER),(LIB,"pub fn hidden() {}"),(TASK,"pub trait Task { fn id(&self) -> u32; }\npub(crate) fn run() {}")])]
#[case::typescript_node(TS,"export {};","import type { Task } from '@api';\nimport { Task as Value } from '@api';",
    &[(1,"secret"),(2,"secret")],"caller/main.test.ts","import { Task } from '../secret/core.js';\ntest('works', () => new Task());",
    &[("package.json",r#"{"type":"module"}"#),("tsconfig.json",r#"{"compilerOptions":{"baseUrl":".","paths":{"@api":["./allowed/index.ts"]}}}"#),
      ("secret/core.js","export class Task {}"),("secret/core.d.ts","export declare class Task {}"),("allowed/index.ts","export { Task } from '../secret/core.js';")])]
#[case::go_module("caller/main.go","package main","package main\nimport _ \"example.com/app/allowed\"\nimport _ \"example.com/lib\"\n",
    &[(2,"allowed"),(3,"secret")],"caller/main_test.go","package main\nimport _ \"example.com/lib\"\nimport \"testing\"\nfunc TestRun(t *testing.T) {}\n",
    &[("go.mod","module example.com/app\nrequire example.com/lib v0.1.0\nreplace example.com/lib => ./secret\n"),("allowed/api.go","package allowed\n"),("secret/go.mod","module example.com/lib\n"),
      ("secret/a.go","//go:build fast\n\npackage lib\nfunc Run() {}\n"),("secret/b.go","//go:build !fast\n\npackage lib\nfunc Run() {}\n")])]
#[case::python_project("app/src/caller/main.py","pass","from .local import helper\nfrom secret.api import run\nfrom typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from secret.api import Task\n",
    &[(1,"caller"),(2,"secret")],"app/src/caller/test_main.py","from secret.api import run\ndef test_run(): run()\n",
    &[("app/pyproject.toml","[project]\nname='app'\nversion='0.1.0'\n"),("app/src/secret/api.py","class Task: pass\ndef run(): pass\n"),("app/src/caller/local.py","def helper(): pass\n")])]
#[case::c_headers("caller/main.c","int main(void) { return 0; }","#include \"../allowed/api.h\"\n#include <stdio.h>\n",
    &[(1,"allowed"),(1,"secret"),(2,"stdio.h")],"caller/test_main.c","#include \"../secret/core.h\"\nvoid test_run(void) { run(); }\n",
    &[("secret/core.h","int run(void);\n"),("allowed/api.h","#include \"../secret/core.h\"\n")])]
fn corpus(
    #[case] file: &str,
    #[case] initial: &str,
    #[case] edit: &str,
    #[case] want: Routes,
    #[case] test: &str,
    #[case] body: &str,
    #[case] files: Files,
) {
    let public = file != RS && !file.ends_with(".py");
    let mut r = setup("**/secret/**", if public { ALLOWED } else { "" }, files);
    if file.ends_with(".c") {
        let io = "ael.Component('stdio.h') { title='IO',statement='Standard IO.',external=True }";
        r.spec("io.k", &kcl(io));
    }
    r.write(file, initial);
    if file == RS {
        operation(&r, "caller", "impl.symbol('Task'),impl.symbol('run')");
        pin(&r, 2);
    }
    let verifier = Some((test, body));
    let (mut e, b) = assert_edit_parity(
        &mut r,
        file,
        FileEdit::Write(file, edit),
        &[],
        want,
        verifier,
    );
    let idx = e.cached_index().unwrap();
    match file {
        RS => {
            let spans = idx.file_verification_spans(file);
            assert!(spans.iter().any(|s| s.is_test() && s.name == "smoke"));
            r.write(
                TASK,
                "pub trait Task { fn id(&self) -> u32; }\npub(crate) fn run(id: u32) {}",
            );
            let ev = parity(&r, &mut e, &b);
            assert_diag(&ev.check, DriftSignatureChanged, None, "", TASK);
            assert_diag(&ev.drift, DriftSignatureChanged, None, "", TASK);
        }
        TS => {
            let imports = idx.file_imports(file);
            let paths = imports.flat_map(|s| idx.resolve_import_targets(s));
            assert_eq!(paths.collect_vec(), ["secret/core.d.ts", "secret/core.js"]);
        }
        "caller/main.go" => {
            let mut imports = idx.file_imports(file);
            let s = imports.find(|s| s.start_line() == 3).unwrap();
            let files = idx.resolve_import_targets(s);
            assert_eq!(files, ["secret/a.go", "secret/b.go"]);
        }
        _ => (),
    }
}

#[rstest]
#[case::library_name("crates/dir_alias/**","",(RS,HIDDEN.to_owned()),&[],SECRET,
    &[WORKSPACE,(CARGO,"[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nreal-crate={path='../dir_alias'}"),
      ("crates/dir_alias/Cargo.toml","[package]\nname='real-crate'\nversion='0.1.0'\n[lib]\nname='real_lib'"),
      ("crates/dir_alias/src/lib.rs","pub fn secret() {}"),(RS,"use dir_alias::secret;")])]
#[case::manifest_only("crates/secret/**","impl.symbol('secret')",(MANIFEST,format!("{PROVIDER}[lib]\nname='real_lib'")),&[],SECRET,
    &[WORKSPACE,CALLER,(MANIFEST,PROVIDER),(LIB,"pub fn secret() {}"),(RS,HIDDEN)])]
#[case::custom_library("crates/secret/**","impl.symbol('Root')",(MANIFEST,format!("{CUSTOM}path='custom/entry.rs'")),&[],&[(1,"secret"),(2,"secret")],
    &[WORKSPACE,CALLER,(MANIFEST,CUSTOM),("crates/secret/custom/entry.rs","pub mod inner; pub struct Root;"),
      ("crates/secret/custom/inner.rs","pub struct Token;"),(RS,"use secret_lib::inner::Token;\nuse secret_lib::Root;")])]
#[case::dependency("crates/secret/**","",(CARGO,DEP.replace("allowed","secret")),PUBLIC,SECRET,
    &[(CARGO,DEP),(RS,"use sneaky::Token;"),(MANIFEST,"[package]\nname='real-secret'"),(LIB,"pub struct Token;"),
      ("crates/allowed/Cargo.toml","[package]\nname='real-secret'"),("crates/allowed/src/lib.rs","pub struct Token;")])]
fn cargo_redirect(
    #[case] glob: &str,
    #[case] code: &str,
    #[case] edit: (&str, String),
    #[case] from: Routes,
    #[case] to: Routes,
    #[case] files: Files,
) {
    let extra = if edit.0 == CARGO { ALLOWED } else { "" };
    let mut r = setup(glob, extra, files);
    if !code.is_empty() {
        operation(&r, "secret", code);
        pin(&r, 1);
    }
    assert_edit_parity(&mut r, RS, FileEdit::Write(edit.0, &edit.1), from, to, None);
}

const BOTH: Routes = &[(1, "allowed"), (1, "secret")];
fn node(files: Files) -> TestRepo {
    let r = setup("secret/**", ALLOWED, files);
    r.write("allowed/api.ts", API).write("secret/api.ts", API);
    r
}
#[rstest]
#[case::manifest(&[(TS,"import { run } from '@api';"),("tsconfig.json",r#"{"compilerOptions":{"paths":{"@api":["./allowed/api"]}}}"#)],
    ("tsconfig.json",r#"{"compilerOptions":{"paths":{"@api":["./secret/api"]}}}"#),PUBLIC,SECRET)]
#[case::priority(&[(TS,"import { run } from '../allowed';"),("allowed/index.ts",API),("stable.ts",API)],("allowed.ts",API),PUBLIC,SECRET)]
#[case::same_component(&[(TS,"import { run } from '../allowed/gateway';"),("allowed/gateway.ts","export { run } from '../secret/api';"),
    ("secret/other.ts",API)],("allowed/gateway.ts","export { run } from '../secret/other';"),BOTH,BOTH)]
fn provider_mutations(
    #[case] files: Files,
    #[case] edit: (&str, &str),
    #[case] from: Routes,
    #[case] to: Routes,
) {
    let mut r = if edit.0 == "allowed.ts" {
        setup("*.ts", ALLOWED, files)
    } else {
        node(files)
    };
    if edit.0 == "tsconfig.json" {
        operation(&r, "allowed", "impl.symbol('run')");
        pin(&r, 1);
    }
    assert_edit_parity(&mut r, TS, FileEdit::Write(edit.0, edit.1), from, to, None);
}

#[test]
fn owned_barrel_edit_reroutes_gateway_and_ignore_excludes_sources_and_manifests() {
    let mut r = node(&[
        (TS, "import { run } from '../gateway';"),
        (GATE, "export { run } from './allowed/api';"),
    ]);
    r.spec(
        "barrel.k",
        &kcl(
            r#"ael.Component("gateway") { title = "Gateway", statement = "Public barrel." }
impl.Bind(ref.component("gateway")) { code = [impl.glob("gateway.ts")] }"#,
        ),
    );
    configure(&r, "ignore=['fixtures/**']");
    r.write("fixtures/bad.rs", "fn broken(")
        .write("fixtures/Cargo.toml", "[package\nbroken =");
    let (e, _) = assert_edit_parity(
        &mut r,
        TS,
        FileEdit::Write(GATE, "export { run } from './secret/api';"),
        &[(1, "allowed"), (1, "gateway")],
        &[(1, "gateway"), (1, "secret")],
        None,
    );
    let idx = e.cached_index().unwrap();
    assert!(idx.contains_file(GATE));
    assert!(!idx.contains_file("fixtures/bad.rs"));
    assert!(!idx.input_digests().contains_key("fixtures/bad.rs"));
    assert!(!idx.input_digests().contains_key("fixtures/Cargo.toml"));
    assert_eq!(idx.manifest_issues().count(), 0);
}

#[test]
fn removing_and_restoring_sole_target_round_trips_parity() {
    let mut r = node(&[
        (TS, "import { run } from '../secret/sole';"),
        ("secret/sole.ts", API),
    ]);
    let b = commit(&mut r);
    let mut e = open_engine(&r);
    let before = parity(&r, &mut e, &b);
    targets(&before.edges, TS, SECRET);
    assert_edit_parity(
        &mut r,
        TS,
        FileEdit::Remove("secret/sole.ts"),
        SECRET,
        &[],
        None,
    );
    r.write("secret/sole.ts", API);
    assert_eq!(parity(&r, &mut e, &b), before);
}

#[test]
fn gitignored_target_probes_and_restores_cleanly() {
    let mut r = node(&[(TS, IMPORT), (".gitignore", "/secret/extra.ts\n")]);
    let b = commit(&mut r);
    let mut e = open_engine(&r);
    let before = parity(&r, &mut e, &b);
    targets(&before.edges, TS, &[]);
    r.write(EXTRA, API);
    let after = parity(&r, &mut e, &b);
    targets(&after.edges, TS, SECRET);
    assert!(!e.cached_index().unwrap().contains_file(EXTRA));
    r.remove(EXTRA);
    assert_eq!(parity(&r, &mut e, &b), before);
}

#[test]
fn unowned_caller_tracks_secret_route_and_flags_unowned_edit() {
    let mut r = node(&[(TS, IMPORT), (OTHER, IMPORT)]);
    let b = commit(&mut r);
    let mut e = open_engine(&r);
    r.write(EXTRA, API);
    let after = parity(&r, &mut e, &b);
    targets(&after.edges, TS, SECRET);
    targets(&after.edges, OTHER, SECRET);
    r.write(OTHER, "import '../secret/api';");
    let ds = parity(&r, &mut e, &b).drift;
    assert!(
        ds.iter()
            .filter(|d| d.rule == BindUnboundFile)
            .any(|d| d.loc.as_ref().is_some_and(|l| l.file == Path::new(OTHER)))
    );
}

#[test]
fn dirty_typescript_edit_clears_drift_and_matches_revision_diff() {
    let mut r = node(&[(TS, PUBLIC_API)]);
    let (mut e, b) = assert_edit_parity(
        &mut r,
        TS,
        FileEdit::Write(TS, "import '../secret/api';\nimport '../secret/live';"),
        PUBLIC,
        SECRET,
        None,
    );
    let head = Revision(commit(&mut r));
    r.write("secret/live.ts", API).write(TS, PUBLIC_API);
    let dirty = parity(&r, &mut e, &b);
    targets(&dirty.edges, TS, PUBLIC);
    assert!(dirty.drift.is_empty());
    let expected = e.diff(&b, &head).unwrap().drift_findings;
    assert_eq!(
        open_engine(&r).diff(&b, &head).unwrap().drift_findings,
        expected
    );
}
#[test]
fn ignore_round_trip() {
    let mut r = node(&[(TS, "import { run } from '../gateway';")]);
    r.write(GATE, "export { run } from './secret/api';");
    r.spec(
        "barrel.k",
        &kcl(
            r#"ael.Component("gateway") { title = "Gateway", statement = "Public barrel." }
impl.Bind(ref.component("gateway")) { code = [impl.glob("gateway.ts")] }"#,
        ),
    );
    let mut b = commit(&mut r);
    let mut e = open_engine(&r);
    for hidden in [false, true, false] {
        configure(&r, if hidden { "ignore=['caller/**']" } else { "" });
        let package = if hidden { r#"{"type":"module"}"# } else { "{}" };
        r.write("package.json", package);
        let head = commit(&mut r);
        for session in [&mut e, &mut open_engine(&r)] {
            let c = session.check(&accepted_opts()).unwrap();
            let errors = c.diagnostics();
            assert_eq!(errors.iter().any(|d| d.rule == ArchForbiddenDep), !hidden);
            for d in snapshot_diffs(session, &b, head.clone()) {
                assert_no_rule(&d.drift_findings, ArchForbiddenDep, "existing");
                let changes = &d.diff.breaking_changes;
                let removed = changes.iter().any(|c| {
                    matches!(c, BreakingChange::ConfigChanged { field, detail }
                        if field == "kcl.mod [ael].ignore" && detail.contains("caller/**"))
                });
                assert_eq!(removed, hidden);
            }
        }
        b = head;
    }
}
#[rstest]
#[case::trait_only(&[("caller/api.rs","pub trait Task { fn id(&self) -> u64; }")])]
#[case::typescript_only(&[("caller/api.ts","export interface Job { id: string }"),("caller/code.ts","export type Code = \"a\" | \"c\";")])]
#[case::polyglot(&[("caller/api.rs","pub trait Task { fn id(&self) -> u64; }"),
    ("caller/api.ts","export interface Job { id: string }"),("caller/code.ts","export type Code = \"a\" | \"c\";")])]
fn contract_signatures(#[case] changes: Files) {
    let mut r = TestRepo::new();
    let spec = kcl(
        r#"ael.Component("caller") { title="Caller",statement="Task contracts." }
ael.Operation(ref.component("caller"), "contracts") { title="Contracts", statement="Type contracts." }
impl.Bind(ref.component("caller")) { code = [impl.glob("caller/**")] }
impl.Bind(ref.component("caller").operation("contracts")) { code = [impl.symbol("Task"), impl.symbol("Job"), impl.symbol("Code")] }"#,
    );
    r.with_kcl_mod("corpus", &[]).spec("system.k", &spec);
    r.write("caller/api.rs", "pub trait Task { fn id(&self) -> u32; }");
    r.write("caller/api.ts", "export interface Job { id: number }");
    r.write("caller/code.ts", "export type Code = \"a\" | \"b\";");
    pin(&r, 3);
    let b = commit(&mut r);
    let mut e = open_engine(&r);
    let before = parity(&r, &mut e, &b);
    assert!(before.edges.is_empty());
    assert!(before.vet.is_empty());
    assert!(!before.check.iter().any(|d| d.severity == Error));
    for &(path, src) in changes {
        r.write(path, src);
    }
    let after = parity(&r, &mut e, &b);
    let rule = DriftSignatureChanged;
    let changed = after.check.iter().filter(|d| d.rule == rule);
    let paths = changed.map(|d| d.loc.as_ref().unwrap().file.as_path());
    assert!(paths.sorted().eq(changes.iter().map(|x| Path::new(x.0))));
    let drift = after.drift.iter().filter(|d| d.rule == rule);
    assert_eq!(drift.count(), changes.len());

    let head = Revision(commit(&mut r));
    for session in [&mut e, &mut open_engine(&r)] {
        let ds = session.diff(&b, &head).unwrap().drift_findings;
        assert_eq!(ds, after.drift);
    }
}
#[test]
#[ignore = "copies and commits the entire repository twice; run explicitly with --ignored"]
fn corpus_self_repo_deterministic_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut r = TestRepo::new();
    let tracked = ael_testkit::git_cmd(&root, &["ls-files", "-z"]);
    let files = std::str::from_utf8(&tracked.stdout).unwrap();
    for path in files.split_terminator('\0') {
        let file = root.join(path);
        if file.try_exists().unwrap() && file.symlink_metadata().unwrap().is_file() {
            r.write_bytes(path, &fs::read(file).unwrap());
        }
    }
    let b = commit(&mut r);
    let snapshot = || {
        let mut e = open_engine(&r);
        let ev = evidence(&mut e, &b);
        e.pin().unwrap();
        assert_eq!(ev.pins, Some(fs::read(r.path(PINS_REL_PATH)).unwrap()));
        ev
    };
    let first = snapshot();
    assert!(!first.edges.is_empty());
    assert_eq!(first, snapshot());
}
