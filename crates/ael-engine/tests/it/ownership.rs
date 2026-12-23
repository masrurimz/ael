//! Symbol-first component ownership precedence, hierarchical unclaimed-code diagnostics, and
//! component-level `impl.file` / `impl.symbol` validation.

use std::collections::BTreeSet;

use ael_ast::SymbolSpan;
use ael_engine::*;
use ael_model::{
    CodeRef, ContractNoteCode, Entity, FileRef, GlobRef, ImplBinding, OwnerClaim, OwnershipOutcome,
    Rule, SymbolRef,
};
use serde_json::json;

use crate::index_config::contracts;
use crate::{
    accepted_opts, empty_bind, entity, fixture_non_git_repo, fixture_path, fixture_repo, graph,
    open_engine,
};

fn component(id: &str) -> Entity {
    entity(json!({
        "kind": "component",
        "id": id,
        "statement": "Fixture component."
    }))
}

fn child_component(id: &str, parent: &str) -> Entity {
    entity(json!({
        "kind": "component",
        "id": id,
        "statement": "Fixture child component.",
        "parent": {"kind": "component", "id": parent}
    }))
}

fn comp_bind(id: &str, code: Vec<CodeRef>) -> ImplBinding {
    ImplBinding {
        code,
        ..empty_bind(ael_model::EntityKind::Component, id)
    }
}

fn glob(pattern: &str) -> CodeRef {
    CodeRef::Glob(GlobRef::new(pattern))
}

fn file(path: &str) -> CodeRef {
    CodeRef::File(FileRef::new(path))
}

fn symbol(name: &str, path: &str) -> CodeRef {
    CodeRef::Symbol(SymbolRef::in_file(name, path))
}

fn unscoped_symbol(name: &str) -> CodeRef {
    CodeRef::Symbol(SymbolRef::new(name))
}

fn ids<'a>(owners: impl IntoIterator<Item = &'a ael_model::EntityKey>) -> Vec<String> {
    owners.into_iter().map(ToString::to_string).collect()
}

fn span_named<'a>(index: &'a ael_ast::SymbolIndex, file: &str, name: &str) -> &'a SymbolSpan {
    index
        .file(file)
        .iter()
        .find(|span| span.name == name && span.is_production() && span.as_decl().is_some())
        .unwrap_or_else(|| {
            panic!(
                "missing declaration `{name}` in `{file}`: {:?}",
                index.file(file)
            )
        })
}

#[test]
fn ownership_precedence_ties_and_file_queries() {
    let repo = fixture_non_git_repo("ownership/precedence");
    let path = "src/sub/a.rs";
    let index = ael_langs::builtins().build_index(repo.root(), &[]);
    let span = span_named(&index, path, "target").clone();

    // Stage 1: narrowest glob wins; all glob claims remain visible through `file_components`.
    let mut components = vec![component("broad"), component("narrow")];
    let mut binds = vec![
        comp_bind("broad", vec![glob("src/**")]),
        comp_bind("narrow", vec![glob("src/sub/**")]),
    ];
    let g = graph(components.clone(), binds.clone());
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert_eq!(ids(bound.symbol_owners(&span)), ["component.narrow"]);
    assert_eq!(ids(bound.file_default_owners(path)), ["component.narrow"]);
    assert_eq!(
        ids(bound.file_components(path)),
        ["component.broad", "component.narrow"]
    );
    assert_eq!(
        ids(bound.primary_file_components(path)),
        ["component.narrow"]
    );

    // Stage 2: explicit component `impl.file` outranks every glob.
    components.push(component("exact_file"));
    binds.push(comp_bind("exact_file", vec![file(path)]));
    let g = graph(components.clone(), binds.clone());
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert_eq!(ids(bound.symbol_owners(&span)), ["component.exact_file"]);
    assert_eq!(
        ids(bound.file_default_owners(path)),
        ["component.exact_file"]
    );
    assert_eq!(
        ids(bound.file_components(path)),
        [
            "component.broad",
            "component.exact_file",
            "component.narrow"
        ]
    );

    // Stage 3: explicit component `impl.symbol` outranks `impl.file` and globs.
    components.push(component("exact_symbol"));
    binds.push(comp_bind("exact_symbol", vec![symbol("target", path)]));
    let g = graph(components.clone(), binds.clone());
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert_eq!(ids(bound.symbol_owners(&span)), ["component.exact_symbol"]);
    assert_eq!(
        ids(bound.file_default_owners(path)),
        ["component.exact_file"]
    );
    assert_eq!(
        ids(bound.file_all_symbol_owners(path)),
        ["component.exact_symbol"]
    );
    assert_eq!(
        ids(bound.primary_file_components(path)),
        ["component.exact_file", "component.exact_symbol"]
    );
    assert_eq!(
        ids(bound.file_components(path)),
        [
            "component.broad",
            "component.exact_file",
            "component.exact_symbol",
            "component.narrow"
        ]
    );

    // Equal-precedence ties return every tied owner.
    components.push(component("file_tie"));
    components.push(component("symbol_tie"));
    binds.push(comp_bind("file_tie", vec![file(path)]));
    binds.push(comp_bind("symbol_tie", vec![symbol("target", path)]));
    let g = graph(components, binds);
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert_eq!(
        ids(bound.file_default_owners(path)),
        ["component.exact_file", "component.file_tie"]
    );
    assert_eq!(
        ids(bound.symbol_owners(&span)),
        ["component.exact_symbol", "component.symbol_tie"]
    );
    assert_eq!(
        ids(bound.file_all_symbol_owners(path)),
        ["component.exact_symbol", "component.symbol_tie"]
    );
}

#[test]
fn component_inheritance_checks_file_and_symbol_code_entries() {
    let repo = fixture_non_git_repo("ownership/inheritance");
    let path = "src/lib.rs";
    let index = ael_langs::builtins().build_index(repo.root(), &[]);

    let components = vec![
        component("parent_file"),
        child_component("child_file", "parent_file"),
        component("parent_symbol"),
        child_component("child_symbol", "parent_symbol"),
    ];
    let binds = vec![
        comp_bind("parent_file", vec![file(path)]),
        comp_bind("parent_symbol", vec![symbol("alpha", path)]),
    ];
    let g = graph(components, binds);
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert!(
        bound
            .owned_files_for_component(&ael_model::EntityKey::new(
                ael_model::EntityKind::Component,
                "child_file"
            ))
            .contains(path)
    );
    assert!(
        bound
            .owned_files_for_component(&ael_model::EntityKey::new(
                ael_model::EntityKind::Component,
                "child_symbol"
            ))
            .contains(path)
    );
}

#[test]
fn claimed_class_symbol_owns_nested_members_until_overridden() {
    let repo = fixture_non_git_repo("ownership/nested_members");
    let path = "src/auth.ts";
    let index = ael_langs::builtins().build_index(repo.root(), &[]);
    let class_span = span_named(&index, path, "AuthMiddleware").clone();
    let method_span = index
        .file(path)
        .iter()
        .find(|span| span.name == "verify" && span.is_production() && span.as_decl().is_some())
        .expect("method span")
        .clone();

    let g = graph(
        vec![component("auth"), component("override_member")],
        vec![
            comp_bind("auth", vec![symbol("AuthMiddleware", path)]),
            comp_bind(
                "override_member",
                vec![symbol("AuthMiddleware.verify", path)],
            ),
        ],
    );
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert_eq!(ids(bound.symbol_owners(&class_span)), ["component.auth"]);
    assert_eq!(
        ids(bound.symbol_owners(&method_span)),
        ["component.override_member"]
    );

    let g = graph(
        vec![component("auth")],
        vec![comp_bind("auth", vec![symbol("AuthMiddleware", path)])],
    );
    let bound = BoundWorkspace::in_memory(&g, &index);
    assert_eq!(ids(bound.symbol_owners(&method_span)), ["component.auth"]);
}

#[test]
fn hierarchical_unbound_file_vs_symbol_diagnostics() {
    let r = fixture_repo("ownership/unbound_diagnostics");
    let mut e = open_engine(&r);
    let report = e.check(&accepted_opts()).unwrap();

    let shared_unbound_symbols: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|d| d.rule == Rule::BindUnboundSymbol)
        .collect();
    assert_eq!(shared_unbound_symbols.len(), 1, "{report:?}");
    let diag = shared_unbound_symbols[0];
    assert_eq!(
        diag.loc.as_ref().unwrap().file.to_string_lossy(),
        "src/shared.rs"
    );
    assert_eq!(diag.loc.as_ref().unwrap().line, 2);
    assert!(diag.message.contains("orphan"), "{}", diag.message);

    let rogue_files: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|d| d.rule == Rule::BindUnboundFile)
        .filter(|d| {
            d.loc
                .as_ref()
                .is_some_and(|loc| loc.file.to_string_lossy() == "src/rogue.rs")
        })
        .collect();
    assert_eq!(rogue_files.len(), 1, "{report:?}");
    assert!(
        report.diagnostics().iter().all(|d| {
            !(d.rule == Rule::BindUnboundSymbol
                && d.loc
                    .as_ref()
                    .is_some_and(|loc| loc.file.to_string_lossy() == "src/rogue.rs"))
        }),
        "{report:?}"
    );
}

#[test]
fn component_file_and_symbol_anchor_errors_and_no_signature_pins() {
    let repo = fixture_non_git_repo("ownership/component_anchors/anchors");
    let index = ael_langs::builtins().build_index(repo.root(), &[]);
    let g = graph(
        vec![component("c")],
        vec![comp_bind(
            "c",
            vec![
                file("src/missing.txt"),
                symbol("missing_fn", "src/lib.rs"),
                unscoped_symbol("dup"),
            ],
        )],
    );
    let bound = BoundWorkspace::in_memory(&g, &index);
    let diagnostics = bound.verify_anchors();
    let broken: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.rule == Rule::BindBrokenAnchor)
        .collect();
    assert_eq!(broken.len(), 3, "{diagnostics:?}");
    assert!(broken.iter().any(|d| d.message.contains("src/missing.txt")));
    assert!(broken.iter().any(|d| d.message.contains("missing_fn")));
    assert!(broken.iter().any(|d| d.message.contains("dup")));

    // A component's symbol claim establishes ownership but never creates a pinned signature.
    let r = fixture_repo("ownership/component_anchors/pin");
    let mut e = open_engine(&r);
    e.pin().unwrap();
    let pins = std::fs::read_to_string(r.path(".ael/ael.pins")).unwrap();
    assert!(!pins.contains("component.c"), "{pins}");
    r.copy_dir(fixture_path("ownership/component_anchors/after"));
    let report = e.check(&accepted_opts()).unwrap();
    assert!(
        report
            .diagnostics()
            .iter()
            .all(|d| d.rule != Rule::DriftSignatureChanged && d.rule != Rule::PinNeedsUpdate),
        "{report:?}"
    );
}

#[test]
fn operation_on_auth_resolves_symbol_owned_in_gateway_default_file() {
    let r = fixture_repo("ownership/operation_in_default_file");
    let mut e = open_engine(&r);
    let report = e.check(&accepted_opts()).unwrap();
    assert!(
        report.diagnostics().iter().all(|d| !matches!(
            d.rule,
            Rule::BindBrokenAnchor | Rule::BindUnboundFile | Rule::BindUnboundSymbol
        )),
        "{report:?}"
    );

    // Verify the ownership queries directly on the same workspace shape.
    let index = ael_langs::builtins().build_index(r.root(), &[]);
    let entities = vec![component("gateway"), component("auth"), {
        entity(json!({
            "kind": "operation",
            "id": "auth::verify_jwt",
            "component": {"kind": "component", "id": "auth"},
            "statement": "Verify a bearer token."
        }))
    }];
    let binds = vec![
        comp_bind("gateway", vec![glob("src/server/**")]),
        comp_bind(
            "auth",
            vec![
                glob("src/auth/**"),
                symbol("verify_jwt", "src/server/middleware.ts"),
            ],
        ),
        ImplBinding {
            code: vec![unscoped_symbol("verify_jwt")],
            ..empty_bind(ael_model::EntityKind::Operation, "auth::verify_jwt")
        },
    ];
    let graph = graph(entities, binds);
    let bound = BoundWorkspace::in_memory(&graph, &index);
    let jwt_span = span_named(&index, "src/server/middleware.ts", "verify_jwt").clone();
    assert_eq!(ids(bound.symbol_owners(&jwt_span)), ["component.auth"]);
    assert_eq!(
        ids(bound.file_default_owners("src/server/middleware.ts")),
        ["component.gateway"]
    );
    assert_eq!(
        ids(bound.file_all_symbol_owners("src/server/middleware.ts")),
        ["component.auth"]
    );
    assert_eq!(
        ids(bound.primary_file_components("src/server/middleware.ts")),
        ["component.auth", "component.gateway"]
    );
    let auth_files = bound.owned_files_for_component(&ael_model::EntityKey::new(
        ael_model::EntityKind::Component,
        "auth",
    ));
    assert!(auth_files.contains("src/auth/login.ts"));
    assert!(auth_files.contains("src/server/middleware.ts"));
    let op_key = ael_model::EntityKey::new(ael_model::EntityKind::Operation, "auth::verify_jwt");
    let (resolution, _) = bound.resolve_symbol_for(&op_key, &SymbolRef::new("verify_jwt"));
    assert!(matches!(resolution, AnchorResolution::Unique(_)));
    let diagnostics = bound.verify_anchors();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
fn contract_projects_mixed_file_symbol_owners_purposes_and_component_rules() {
    let r = fixture_repo("ownership/contract_mixed_file");
    let mut e = open_engine(&r);
    let [mixed, single] = contracts(&mut e, ["src/server/middleware.ts", "src/auth/login.ts"]);

    assert!(single.symbol_owners.is_empty());
    assert!(single.owners.iter().all(|o| o.claim == OwnerClaim::Glob));
    assert!(
        serde_json::to_value(&*single)
            .unwrap()
            .get("symbol_owners")
            .is_none()
    );

    assert_eq!(mixed.symbol_owners.len(), 2);
    let verify = &mixed.symbol_owners[0];
    assert_eq!(verify.symbol, "verify_jwt");
    assert_eq!(verify.lines, [1, 1]);
    assert_eq!(verify.owners, ["component.auth"]);
    assert_eq!(verify.purpose.as_deref(), Some("Verifies bearer tokens."));
    let route = &mixed.symbol_owners[1];
    assert_eq!(route.symbol, "route");
    assert_eq!(route.owners, ["component.gateway"]);
    assert!(route.purpose.is_none());

    let auth = mixed
        .owners
        .iter()
        .find(|o| o.entity == "component.auth")
        .unwrap();
    assert_eq!(auth.claim, OwnerClaim::Symbol);
    assert_eq!(auth.symbols, ["verify_jwt"]);
    assert!(auth.primary);
    let gateway = mixed
        .owners
        .iter()
        .find(|o| o.entity == "component.gateway")
        .unwrap();
    assert_eq!(gateway.claim, OwnerClaim::Glob);
    assert_eq!(gateway.glob, "src/server/**");
    assert!(gateway.primary);

    for declared_by in ["component.auth", "component.gateway"] {
        assert!(
            mixed
                .forbids
                .iter()
                .any(|rule| rule.target == "component.secret" && rule.declared_by == declared_by),
            "missing forbid declared by {declared_by}: {:?}",
            mixed.forbids
        );
    }
    let decisions: BTreeSet<_> = mixed.decisions.iter().map(|d| d.entity.as_str()).collect();
    assert_eq!(
        decisions,
        BTreeSet::from(["decision.auth_choice", "decision.gateway_choice"])
    );
    assert!(mixed.notes.is_empty());
}

#[test]
fn contract_marks_orphan_symbols_in_partially_bound_files() {
    let r = fixture_repo("ownership/contract_partial_symbols");
    let mut e = open_engine(&r);
    let [contract] = contracts(&mut e, ["src/shared.ts"]);

    assert_eq!(contract.ownership, OwnershipOutcome::Owned);
    assert_eq!(contract.symbol_owners.len(), 2);
    assert_eq!(contract.symbol_owners[0].symbol, "claimed");
    assert_eq!(contract.symbol_owners[0].owners, ["component.auth"]);
    assert_eq!(contract.symbol_owners[1].symbol, "orphan");
    assert!(contract.symbol_owners[1].owners.is_empty());
    let owner = contract
        .owners
        .iter()
        .find(|o| o.entity == "component.auth")
        .unwrap();
    assert_eq!(owner.claim, OwnerClaim::Symbol);
    assert_eq!(owner.symbols, ["claimed"]);
    let note = contract
        .notes
        .iter()
        .find(|note| note.code == ContractNoteCode::UnboundSymbols)
        .expect("unbound symbols note");
    assert!(note.message.contains("orphan"), "{}", note.message);
    assert!(
        note.message.contains("bind/unbound-symbol"),
        "{}",
        note.message
    );
}

#[test]
fn contract_and_scan_recognize_exact_file_ownership() {
    let r = fixture_repo("ownership/contract_exact_file");
    let mut e = open_engine(&r);
    let [contract] = contracts(&mut e, ["src/exact.rs"]);

    assert_eq!(contract.ownership, OwnershipOutcome::Owned);
    assert!(contract.symbol_owners.is_empty());
    let owner = &contract.owners[0];
    assert_eq!(owner.entity, "component.exact");
    assert_eq!(owner.claim, OwnerClaim::File);
    assert_eq!(owner.file.as_deref(), Some("src/exact.rs"));
    assert_eq!(owner.glob, "");
    assert_eq!(owner.purpose.as_deref(), Some("Owned by exact file claim."));

    let jsonl = e.scan_jsonl(&ScanOptions::default()).unwrap();
    assert!(
        jsonl.contains(r#"{"record_type":"ownership","file":"src/exact.rs","component":"exact"}"#),
        "{jsonl}"
    );
    let anchors = e
        .scan_anchors_report(&ael_engine::AnchorScanOptions {
            path: Some("src/exact.rs".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(anchors.owners, ["component.exact"]);
}
