use crate::render;
use ael_engine::{
    EditContract, EditContractItem, Engine, EngineConfig, HistoryBatch, HistoryBatchItem,
};
use ael_model::views::{FileKind, ItemError, ItemErrorCode};
use ael_testkit::{
    TestRepo,
    contract::protection_repo,
    kcl,
    middleware::{AUTH, HMAC, middleware_repo, scope_repo},
};

fn engine(repo: &TestRepo) -> Engine {
    Engine::new(EngineConfig::new(repo.root())).unwrap()
}

fn scope_contract(engine: &mut Engine, path: &str) -> (EditContract, String) {
    let batch = engine.edit_contracts(&[path.to_owned()]).unwrap();
    let markdown = render::contract(&batch, false);
    let [EditContractItem::Ok { contract, .. }] =
        <[EditContractItem; 1]>::try_from(batch.items).expect("one contract item")
    else {
        panic!("expected a successful contract");
    };
    (*contract, markdown)
}

#[test]
fn contract_verify_section_and_also_in_scope_cover_file_component_and_unowned_scopes() {
    let repo = scope_repo();
    let mut eng = engine(&repo);

    let (contract, md) = scope_contract(&mut eng, "src/lib.rs");
    assert!(!contract.verifiers.is_empty() && contract.component_verifiers.len() == 1);
    let (local, component) = md.split_once("## Its component").unwrap();
    assert!(
        local.contains("## This file")
            && local.contains("tests/run.rs")
            && local.contains("[no bound verifier]")
            && component.contains("tests/core_rule.rs")
    );

    let (contract, md) = scope_contract(&mut eng, "src/helper.rs");
    assert!(contract.verifiers.is_empty());
    let targets: Vec<_> = contract
        .component_verifiers
        .iter()
        .map(|v| (v.entity.as_str(), v.target.as_str()))
        .collect();
    assert_eq!(targets, [("invariant.core_rule", "tests/core_rule.rs")]);
    assert!(md.contains("`tests/core_rule.rs`"));
    let scope = &contract.also_in_scope;
    assert_eq!(
        (
            &scope.operations[..],
            &scope.invariants[..],
            &scope.constraints[..],
            &scope.decisions[..],
        ),
        (
            &["operation.core::run".to_owned()][..],
            &["invariant.run_rule".to_owned()][..],
            &["constraint.run_limit".to_owned()][..],
            &["decision.run_design".to_owned()][..],
        )
    );
    for id in [
        "`operation.core::run`",
        "`invariant.run_rule`",
        "`constraint.run_limit`",
        "`decision.run_design`",
    ] {
        assert!(md.contains(id), "missing {id}");
    }

    let (contract, md) = scope_contract(&mut eng, "loose/free.rs");
    assert!(contract.owners.is_empty());
    assert!(md.contains("bind/unbound-file") && !md.contains("## Also in scope"));
}

#[test]
fn contract_of_a_non_code_check_file_lists_its_own_check() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("other_fixture", &[])
        .write("src/lib.rs", "pub fn serve() {}\n")
        .write("proofs/api.tla", "---- MODULE api ----\n====\n")
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("api") { title = "Fixture", statement = "API." }
impl.Bind(ref.component("api")) { code = [impl.glob("src/**")] }
ael.Operation(ref.component("api"), "serve") { title = "Fixture", statement = "Serve." }
impl.Bind(ref.component("api").operation("serve")) {
    code = [impl.symbol("serve")]
    verifiers = [impl.file("proofs/api.tla")]
}
"#),
        );
    let (proof, md) = scope_contract(&mut engine(&repo), "proofs/api.tla");
    assert_eq!(proof.kind, FileKind::Other);
    assert_eq!(
        proof
            .verifiers
            .iter()
            .map(|c| (c.entity.as_str(), c.target.as_str()))
            .collect::<Vec<_>>(),
        [("operation.api::serve", "proofs/api.tla")]
    );
    assert!(md.contains("`proofs/api.tla` — operation.api::serve"));
}

#[test]
fn middleware_contract_batches_history_prospective_files_and_partial_warnings() {
    let repo = middleware_repo();
    let mut eng = engine(&repo);

    let batch = eng
        .edit_contracts(&[AUTH.to_owned(), "../outside".to_owned()])
        .unwrap();
    let batch_md = render::contract(&batch, false);
    assert!(
        batch_md.contains("\n\n---\n\n# Edit contract: ../outside\n") && batch_md.ends_with('\n')
    );

    let report = eng.history("invariant.valid_token", 0).unwrap();
    let hist = HistoryBatch {
        items: vec![
            HistoryBatchItem::Ok {
                target: "invariant.valid_token".into(),
                history: Box::new(report.clone()),
            },
            HistoryBatchItem::Error {
                target: "nope".into(),
                error: ItemError::new(ItemErrorCode::UnknownTarget, "No entity matches."),
            },
        ],
    };
    let hist_md = render::history(&hist, false);
    assert!(
        hist_md.starts_with(render::history::item(&report, false).trim_end())
            && hist_md.contains("decision.auth_tokens")
            && hist_md.ends_with("\n\n---\n\n# History: `nope`\n\n> No entity matches.\n")
    );
    let wire = serde_json::to_value(&hist).unwrap();
    assert_eq!(
        (
            &wire["items"][0]["history"]["entity"]["id"],
            &wire["items"][1]["error"]["code"]
        ),
        (&"valid_token".into(), &"unknown_target".into())
    );

    let (_, md) = scope_contract(&mut eng, AUTH);
    let (local, component) = md.split_once("## Its component").unwrap();
    assert!(
        ["compress", "csrf", "cache"]
            .iter()
            .all(|s| !local.contains(s))
    );
    assert!(
        component.contains("src/middleware/compress/index.test.ts")
            && component.contains("src/middleware/jwt/jwt.test.ts")
            && md.contains("child of `component.middleware`")
            && md.contains("Reject invalid tokens.")
            && md.contains("Middleware honors ordering.")
            && md.matches("`component.adapter`").count() == 1
    );
    assert!(
        scope_contract(&mut eng, HMAC)
            .1
            .contains("(does not exist yet)")
    );

    repo.spec(
        "broken/bad.k",
        "import ael\nael.Component(\"broken\") { unknown_field = true }\n",
    );
    let (_, partial) = scope_contract(&mut engine(&repo), AUTH);
    assert!(
        partial.starts_with(
            "> Warning: partial spec compilation; rules from unhealthy directories may be missing."
        ) && partial.contains("component.auth_middleware")
    );
}

fn contract_markdown(engine: &mut Engine, target: &str) -> String {
    let batch = engine.edit_contracts(&[target.to_owned()]).unwrap();
    render::contract(&batch, false)
}

#[test]
fn contract_markdown_renders_all_test_protection_banners() {
    let repo = protection_repo();
    let mut eng = engine(&repo);

    let whole = contract_markdown(&mut eng, "tests/whole.rs");
    assert!(
        whole.contains(
            "> Test file protection: whole-file verifier (protected by 4 claims: invariant.whole_a, invariant.whole_b, invariant.whole_c, +1 more) — do not edit; add new tests in a separate file."
        ),
        "{whole}"
    );

    let pinned = contract_markdown(&mut eng, "tests/pinned.rs");
    assert!(
        pinned.contains(
            "> Test file protection: symbol-pinned only (safe to append new tests; keep pinned symbols intact: pinned_one, pinned_two)."
        ),
        "{pinned}"
    );

    let unpinned = contract_markdown(&mut eng, "tests/unpinned.rs");
    assert!(
        unpinned.contains("> Test file protection: unpinned (safe to edit or append tests)."),
        "{unpinned}"
    );

    let production = contract_markdown(&mut eng, "src/lib.rs");
    assert!(!production.contains("Test file protection"), "{production}");
}

#[test]
fn contract_markdown_renders_file_fallback_note_under_header() {
    let repo = protection_repo();
    let mut eng = engine(&repo);
    let batch = eng
        .edit_contracts_with_symbols(&["src/lib.rs#MacroGenerated".to_owned()], &[])
        .unwrap();
    let [EditContractItem::Ok { contract, .. }] = batch.items.as_slice() else {
        panic!("expected file-level fallback, got {:?}", batch.items);
    };
    assert!(contract.target_symbol.is_none());
    let markdown = render::contract(&batch, false);
    assert!(
        markdown.starts_with(
            "# Edit contract: src/lib.rs\n\n> Symbol `MacroGenerated` not indexed in `src/lib.rs` (may be macro-generated or private); showing file contract.\n"
        ),
        "{markdown}"
    );
}
