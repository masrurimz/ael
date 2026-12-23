use ael_engine::{
    AnchorScanOptions, Engine, EngineConfig, RefsDirection, RefsScanOptions, ScanOptions,
};
use ael_testkit::TestRepo;

fn rust_repo(name: &str) -> TestRepo {
    let repo = TestRepo::new();
    repo.write(
        "Cargo.toml",
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    );
    repo
}

#[test]
fn scan_files_section_and_planning_skip_git_when_not_needed() {
    let repo = rust_repo("planner");
    repo.write("src/lib.rs", "pub mod core;\npub fn entry() {}\n")
        .write("src/core.rs", "pub fn work() {}\n")
        .write("tests/check.rs", "#[test]\nfn works() {}\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    let files = engine
        .scan_report(&ScanOptions {
            section: Some("files".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(!files.uses_history());
    assert_eq!(files.git.commits_scanned, 0);
    let rows = files.files.as_ref().expect("files section");
    assert_eq!(rows.total, 2);
    let paths: Vec<_> = rows.items.iter().map(|row| row.file.as_str()).collect();
    assert_eq_paths(&paths, &["src/core.rs", "src/lib.rs"]);
    assert!(
        rows.items
            .iter()
            .any(|row| row.file == "src/lib.rs" && row.role == "production")
    );

    for section in ["symbols", "tests", "fidelity", "units"] {
        let report = engine
            .scan_report(&ScanOptions {
                section: Some(section.into()),
                ..Default::default()
            })
            .unwrap();
        assert!(!report.uses_history(), "{section}");
        assert_eq!(report.git.commits_scanned, 0, "{section}");
    }
}

fn assert_eq_paths(actual: &[&str], expected: &[&str]) {
    let mut actual = actual.to_vec();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[test]
fn scan_returns_complete_results_without_pagination() {
    let repo = TestRepo::non_git();
    repo.write("src/base.ts", "export function shared() {}\n");
    for i in 0..24 {
        repo.write(
            &format!("src/client{i}.ts"),
            &format!(
                "import {{ shared }} from './base';\nexport function client{i}() {{ shared(); }}\n"
            ),
        );
    }
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let files = engine
        .scan_report(&ScanOptions {
            section: Some("files".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(files.files.unwrap().items.len(), 25);
    let symbols = engine
        .scan_report(&ScanOptions {
            symbols: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(symbols.symbols.unwrap().items.len(), 25);
    let anchors = engine
        .scan_anchors_report(&AnchorScanOptions {
            path: Some("src".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(anchors.declarations.items.len(), 25);
    let refs = engine
        .scan_refs_report(&RefsScanOptions {
            target: "src/base.ts#shared".into(),
            direction: RefsDirection::In,
        })
        .unwrap();
    assert_eq!(refs.incoming_production.items.len(), 24);
}

#[test]
fn anchors_report_scopes_to_requested_declarations_only() {
    let repo = rust_repo("anchors");
    repo.write(
        "src/lib.rs",
        "pub fn run() {}\npub(crate) fn hidden() {}\nfn private() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn inline_ok() { super::run(); }\n}\n",
    )
    .write("src/alt.rs", "pub fn run() {}\n")
    .write("tests/suite.rs", "use anchors::run;\n#[test]\nfn external() { run(); }\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine
        .scan_anchors_report(&AnchorScanOptions {
            path: Some("src/lib.rs".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        report
            .declarations
            .items
            .iter()
            .all(|row| row.file == "src/lib.rs"),
        "{report:?}"
    );
    assert!(report.non_ast_recipes.is_empty());
    assert!(
        report
            .declarations
            .items
            .iter()
            .all(|row| !row.file.contains("tests/suite.rs")),
        "no sibling test suggestions"
    );
    let exact = engine
        .scan_anchors_report(&AnchorScanOptions {
            match_name: Some("hidden".into()),
            exact: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(exact.declarations.total, 1);
    assert_eq!(exact.declarations.items[0].visibility, "internal");

    let batch = engine
        .scan_anchors_report(&AnchorScanOptions {
            targets: vec!["src/lib.rs#hidden".into(), "run".into(), "missing".into()],
            ..Default::default()
        })
        .unwrap();
    let statuses: Vec<_> = batch.targets.iter().map(|row| row.status).collect();
    assert_eq!(
        statuses,
        [
            ael_engine::AnchorTargetStatus::Resolved,
            ael_engine::AnchorTargetStatus::Ambiguous,
            ael_engine::AnchorTargetStatus::NotFound,
        ]
    );
}

#[test]
fn refs_report_splits_production_and_test_importers() {
    let repo = rust_repo("svc");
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
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine
        .scan_refs_report(&RefsScanOptions {
            target: "src/config/inner.rs#reload".into(),
            direction: RefsDirection::Both,
        })
        .unwrap();
    assert_eq!(report.target.kind, ael_engine::RefTargetKind::Symbol);
    assert_eq!(
        report.target.import_precision,
        Some(ael_model::ImportPrecisionKind::SymbolReexport)
    );
    let admin = report
        .incoming_production
        .items
        .iter()
        .find(|row| row.file == "src/admin.rs")
        .expect("admin importer");
    assert_eq!(admin.local_alias.as_deref(), Some("reload_cfg"));
    assert_eq!(admin.route_kind, ael_engine::RefRouteKind::Reexport);
    assert_eq!(
        admin.first_hop.as_ref().map(|hop| hop.file.as_str()),
        Some("src/config/mod.rs")
    );
    assert!(
        report
            .incoming_tests
            .items
            .iter()
            .any(|row| row.file == "tests/it_reload.rs")
    );
    assert!(
        report
            .incoming_tests
            .items
            .iter()
            .all(|row| row.file != "src/config/inner.rs")
    );
}
