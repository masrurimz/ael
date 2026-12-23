use std::collections::BTreeSet;

use ael_engine::{
    AnchorPinKind, BoundWorkspace, ContextEnvelope, ContextOptions, ContextScope,
    DEFAULT_HISTORY_COMMIT_LIMIT, Engine, EngineConfig, HistoryGitProvenance, HistoryReport,
    ProvenanceEvent, RepoScan, ScanOptions, ShowEntityDetail, ShowReport, SnippetOptions,
};
use ael_model::{
    Confidentiality, DataIntegrity, EntityKey, EntityKind, Graph, InvariantRef, Privilege,
    Workspace,
};
use ael_testkit::{KCL_IMPORTS, TestRepo, kcl};
use rstest::rstest;

use crate::render;

/// Shorthand [`EntityKey`] construction inside assertions.
fn key(kind: EntityKind, id: &str) -> EntityKey {
    EntityKey::new(kind, id)
}

/// Entity keys present in a built envelope, for set-membership assertions.
fn present(env: &ContextEnvelope) -> BTreeSet<EntityKey> {
    env.entities.iter().map(|e| e.key.clone()).collect()
}

/// Build a context envelope from a live [`Engine`], as `ael inspect` does.
fn inspect(engine: &mut Engine, queries: &[&str], options: ContextOptions) -> ContextEnvelope {
    let queries: Vec<String> = queries.iter().map(|q| (*q).to_owned()).collect();
    engine.context(&queries, &options).expect("context")
}

/// Repo with `.ael/kcl.mod` enabling `packs`, the `system.k` body, files, and a ready [`Engine`].
fn engine_with_packs(
    spec_body: &str,
    files: &[(&str, &str)],
    packs: &[&str],
) -> (TestRepo, Engine) {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", packs).spec("system.k", spec_body);
    for (path, body) in files {
        repo.write(path, body);
    }
    let engine = Engine::new(EngineConfig::new(repo.root())).expect("engine");
    (repo, engine)
}

/// [`engine_with_packs`] with no optional ontology packs enabled.
fn engine_with(spec_body: &str, files: &[(&str, &str)]) -> (TestRepo, Engine) {
    engine_with_packs(spec_body, files, &[])
}

/// Parsed rows from `ael scan --jsonl`.
fn jsonl_rows(jsonl: &str) -> Vec<serde_json::Value> {
    jsonl
        .lines()
        .map(|line| serde_json::from_str(line).expect("jsonl row"))
        .collect()
}

/// Assert a Markdown rendering contract: `present` phrases appear, `absent` phrases do not.
fn assert_md(md: &str, present: &[&str], absent: &[&str]) {
    for needle in present {
        assert!(md.contains(needle), "missing {needle:?} in:\n{md}");
    }
    for needle in absent {
        assert!(!md.contains(needle), "unexpected {needle:?} in:\n{md}");
    }
}

/// Render `ShowReport::Query` for one component, as `ael show` does.
fn render_show_query(graph: &Graph, id: &str) -> String {
    let entity = graph.entities[&key(EntityKind::Component, id)].clone();
    render::show(&ShowReport::Query {
        query: id.to_owned(),
        matches: vec![ShowEntityDetail::from_graph(graph, &entity)],
        compile_errors: Vec::new(),
    })
}

/// Prefix a spec body with the `ael` and `ael.ref` imports.
fn kcl_arch(body: &str) -> String {
    format!("import ael\nimport ael.ref\n\n{body}")
}

/// Prefix a spec body with only the `ael` import.
fn kcl_core(body: &str) -> String {
    format!("import ael\n\n{body}")
}

/// One `ael.Component` declaration with the fixture title, for specs that only vary a statement.
fn component_spec(id: &str, statement: &str) -> String {
    kcl_core(&format!(
        "ael.Component(\"{id}\") {{\n    title = \"Fixture\", statement = \"{statement}\"\n}}\n"
    ))
}

#[test]
fn context_scopes_uses_forbids_and_flow_steps_to_the_first_hop() {
    let (_repo, mut engine) = engine_with(
        &kcl(r#"
ael.Interface("rdb_format") { mechanism = "format", title = "Fixture", statement = "Snapshot format." }

ael.Component("keyspace") { title = "Fixture", statement = "Keyspace." }

ael.Component("rdb") {
    title = "Fixture", statement = "Snapshot writer."
    implements = [ref.interface("rdb_format")]
    uses = [ael.Use(ref.component("keyspace")) {
        purpose = "Peer-only purpose should stay compact when rdb is not root."
    }]
}

ael.Operation(ref.component("rdb"), "bgsave") {
    title = "Fixture", statement = "Dump RDB snapshot."
    calls = [ref.component("rdb").operation("internal_flush")]
    preserves = [ref.invariant("rdb_internal_inv")]
}

ael.Operation(ref.component("rdb"), "internal_flush") {
    title = "Fixture", statement = "Internal flush helper."
}

ael.Invariant("rdb_internal_inv") {
    category = "safety"
    title = "Fixture", statement = "Internal RDB invariant."
    scope = [ref.component("rdb")]
}

ael.Component("replication") {
    title = "Fixture", statement = "Primary-to-replica streaming."
    uses = [
        ref.component("keyspace"),
        ael.Use(ref.component("rdb")) {
            purpose = "Streams full RDB snapshots on PSYNC2 fallback."
            via = [ref.interface("rdb_format")]
            parts = [ref.component("rdb").operation("bgsave")]
        }
    ]
}

ael.Constraint("pci_isolation") {
    category = "security"
    title = "Fixture", statement = "Only card_vault touches raw PANs."
    scope = [ref.component("card_vault")]
}

ael.Component("card_vault") {
    title = "Fixture", statement = "PCI enclave detokenizing card numbers."
    preserves = [ref.invariant("card_vault_inv")]
}

ael.Invariant("card_vault_inv") {
    category = "security"
    title = "Fixture", statement = "PANs never leave the PCI enclave."
    scope = [ref.component("card_vault")]
}

ael.Component("billing") {
    title = "Fixture", statement = "Invoice calculation subsystem."
    forbids = [ael.Forbid(ref.component("card_vault")) {
        per = [ref.constraint("pci_isolation")]
        reason = "Billing works on opaque tokens only."
    }]
}

ael.Flow("charge_flow") {
    mode = "pipeline"
    title = "Fixture", statement = "Authorize payment."
    steps = [
        ael.Step(ref.component("card_vault")) { action = "Detokenizes PAN inside PCI enclave." },
        "Persists audit record."
    ]
}
"#),
        &[("src/api.rs", "pub fn handle() -> usize { 1 }\n")],
    );

    // `Use.via`/`Use.parts` pull the referenced part and interface, never their own hops.
    let env = inspect(
        &mut engine,
        &["component.replication"],
        ContextOptions::default(),
    );
    let pulled = present(&env);
    assert!(pulled.contains(&key(EntityKind::Operation, "rdb::bgsave")));
    assert!(pulled.contains(&key(EntityKind::Interface, "rdb_format")));
    assert!(!pulled.contains(&key(EntityKind::Operation, "rdb::internal_flush")));
    assert!(!pulled.contains(&key(EntityKind::Invariant, "rdb_internal_inv")));
    let rdb_use = env.component_deps[&key(EntityKind::Component, "replication")]
        .uses
        .iter()
        .find(|u| u.target.key() == key(EntityKind::Component, "rdb"))
        .expect("declared use edge");
    assert_eq!((rdb_use.via.len(), rdb_use.parts.len()), (1, 1));
    assert_eq!(
        rdb_use.via[0].key(),
        key(EntityKind::Interface, "rdb_format")
    );
    assert_eq!(
        rdb_use.parts[0].key(),
        key(EntityKind::Operation, "rdb::bgsave")
    );
    let md = render::context(&env);
    assert_md(&md, &["via: `interface.rdb_format`"], &[]);
    assert_md(&md, &["parts: `operation.rdb::bgsave`"], &[]);
    assert_md(&md, &[], &["Peer-only purpose"]);
    let graph = engine.cached_workspace().expect("workspace").graph.clone();
    let show = render_show_query(&graph, "replication");
    assert_md(&show, &["parts: operation.rdb::bgsave]"], &[]);

    // `Forbid.per` never widens the first hop, and both `context` and `show` annotate it.
    let billing = inspect(
        &mut engine,
        &["component.billing"],
        ContextOptions::default(),
    );
    let billing_keys = present(&billing);
    assert!(!billing_keys.contains(&key(EntityKind::Component, "card_vault")));
    assert!(!billing_keys.contains(&key(EntityKind::Constraint, "pci_isolation")));
    assert!(!billing_keys.contains(&key(EntityKind::Invariant, "card_vault_inv")));
    let forbid = billing.component_deps[&key(EntityKind::Component, "billing")]
        .forbids
        .first()
        .expect("declared forbid edge");
    assert_eq!(forbid.key(), key(EntityKind::Component, "card_vault"));
    assert_eq!(forbid.per.len(), 1);
    assert_eq!(
        forbid.per[0].key(),
        key(EntityKind::Constraint, "pci_isolation")
    );
    assert_eq!(
        forbid.reason.as_deref(),
        Some("Billing works on opaque tokens only.")
    );
    let billing_md = render::context(&billing);
    assert_md(&billing_md, &["[per: `constraint.pci_isolation`]"], &[]);
    let show = render_show_query(&graph, "billing");
    assert_md(&show, &["[per: constraint.pci_isolation]"], &[]);

    // A `Flow` step renders its action next to the typed target.
    let flow = inspect(
        &mut engine,
        &["flow.charge_flow"],
        ContextOptions::default(),
    );
    let flow_md = render::context(&flow);
    assert_md(&flow_md, &["— Detokenizes PAN inside PCI enclave."], &[]);
}

#[test]
fn context_renders_security_bindings_and_state_phases() {
    let (_repo, mut engine) = engine_with_packs(
        &kcl(r#"import packs.security as security

ael.Component("vault") {
    title = "Fixture", statement = "Secret storage boundary."
    implements = [ref.interface("vault_api")]
}

ael.Interface("vault_api") {
    mechanism = "wire"
    title = "Fixture", statement = "Authenticated RPC endpoint."
}

ael.State(ref.component("vault"), "keys") {
    form = "store"
    phases = ["active", "rotating", "revoked"]
    title = "Fixture", statement = "Keyring records."
}

ael.Invariant("no_raw_key_leak") {
    category = "security"
    title = "Fixture", statement = "Raw key bytes must never cross unencrypted boundaries."
    scope = [ref.component("vault")]
}

ael.Operation(ref.component("vault"), "unseal") {
    title = "Fixture", statement = "Validate caller token and unseal key."
}

security.Label(ref.component("vault")) { privilege = "privileged" }
security.Label(ref.interface("vault_api")) { integrity = "untrusted", confidentiality = "internal" }
security.Label(ref.component("vault").state("keys")) { integrity = "trusted", confidentiality = "secret" }
security.Label(ref.component("vault").operation("unseal")) { sanitizes = [ref.invariant("no_raw_key_leak")] }
"#),
        &[],
        &["security"],
    );
    let opts = ContextOptions {
        snippets: None,
        scope: ContextScope::Full,
    };
    let env = inspect(&mut engine, &["component.vault"], opts);
    let binding = |kind, id| &env.security_bindings[&key(kind, id)];
    assert_eq!(
        binding(EntityKind::Component, "vault").privilege,
        Some(Privilege::Privileged)
    );
    let api = binding(EntityKind::Interface, "vault_api");
    assert_eq!(
        (api.integrity, api.confidentiality),
        (
            Some(DataIntegrity::Untrusted),
            Some(Confidentiality::Internal)
        )
    );
    let keys = binding(EntityKind::State, "vault::keys");
    assert_eq!(
        (keys.integrity, keys.confidentiality),
        (Some(DataIntegrity::Trusted), Some(Confidentiality::Secret))
    );
    assert_eq!(
        binding(EntityKind::Operation, "vault::unseal").sanitizes,
        [InvariantRef::new("no_raw_key_leak").unwrap()]
    );
    let state = env
        .entities
        .iter()
        .find(|e| e.key == key(EntityKind::State, "vault::keys"))
        .and_then(ael_model::Entity::as_state)
        .expect("state entity");
    assert_eq!(state.phases, ["active", "rotating", "revoked"]);
    let md = render::context(&env);
    assert_md(
        &md,
        &[
            "form: store | persistence: memory | access: owner_only",
            "phases: [active, rotating, revoked]",
        ],
        &[],
    );
}

#[test]
fn context_test_file_checks_reverse_lookup_pinned_badges_and_config_description() {
    let (mut repo, mut engine) = engine_with(
        &kcl(r#"
ael.Component("ledger") {
    title = "Fixture", statement = "Double-entry ledger."
}

ael.Invariant("wal_before_balance") {
    category  = "safety"
    title = "Fixture", statement = "WAL record must flush before balance update."
    scope     = [ref.component("ledger")]
}

ael.Operation(ref.component("ledger"), "transfer") {
    title = "Fixture", statement = "Transfer funds between accounts."
    preserves = [ref.invariant("wal_before_balance")]
}

ael.Config(ref.component("ledger"), "fsync_mode") {
    title = "Fixture", statement = "Controls WAL durability fsync behavior."
    description = "Sync every commit to durable disk.\nSecond line omitted from 1-line summary."
}

impl.Bind(ref.component("ledger").operation("transfer")) {
    code = [impl.symbol("Ledger::transfer")]
}

impl.Bind(ref.invariant("wal_before_balance")) {
    verifiers = [
        impl.symbol("test_wal_before_balance"),
        impl.label("wal_barrier"),
        impl.file("proofs/wal.tla"),
    ]
}
"#),
        &[
            (
                "src/ledger/mod.rs",
                concat!(
                    "pub struct Ledger;\n\nimpl Ledger {\n",
                    "    pub fn transfer(&self, amount: u64) -> u64 {\n",
                    "        // @ael-label wal_barrier\n",
                    "        if amount == 0 {\n            return 0;\n        }\n        amount\n",
                    "    }\n}\n",
                ),
            ),
            (
                "tests/ledger_tests.rs",
                "#[test]\nfn test_wal_before_balance() {\n    assert_eq!(1, 1);\n}\n",
            ),
            ("proofs/wal.tla", "---- MODULE wal ----\n====\n"),
        ],
    );
    repo.commit("baseline");
    engine.pin().expect("pinfile generation");

    // The invariant's context marks the pinned check, label and code anchors.
    let inv_key = key(EntityKind::Invariant, "wal_before_balance");
    let test_env = engine
        .context(&[inv_key.to_string()], &ContextOptions::default())
        .unwrap();
    for (kind, file) in [
        (AnchorPinKind::Verifier, "tests/ledger_tests.rs"),
        (AnchorPinKind::Label, "src/ledger/mod.rs"),
    ] {
        assert!(
            test_env
                .resolved_anchors
                .iter()
                .any(|a| a.entity == inv_key && a.pinned == Some(kind) && a.file == file),
            "missing {kind:?} anchor at {file}: {:?}",
            test_env.resolved_anchors
        );
    }
    assert_md(
        &render::context(&test_env),
        &[
            "[PINNED: verifier]",
            "[PINNED: label]",
            "[PINNED: signature]",
        ],
        &[],
    );

    // The verifier reverse lookup on the test file also surfaces the invariant.
    let index = engine.cached_index().unwrap();
    let graph = &engine.cached_workspace().unwrap().graph;
    assert!(
        BoundWorkspace::try_new(repo.root(), graph, index)
            .unwrap()
            .entities_for_verifier_path("tests/ledger_tests.rs", index)
            .iter()
            .any(|e| e.key == inv_key)
    );

    // Component context truncates a multi-line Config `description` to one line.
    let cmp_env = engine
        .context(&["component.ledger".to_owned()], &ContextOptions::default())
        .unwrap();
    assert_md(
        &render::context(&cmp_env),
        &["description: Sync every commit to durable disk."],
        &["Second line omitted from 1-line summary."],
    );
}

#[test]
fn inspect_scopes_snippets_includes_related_anchors_and_enforced_effects() {
    let (_repo, mut engine) = engine_with(
        &kcl(r#"import ext.ops

ael.Component("core") {
    title = "Fixture", statement = "Core engine."
    preserves = [ref.invariant("no_blocking")]
}
ops.GuardedOp(ref.component("core"), "hot_path") {
    title = "Fixture", statement = "Hot request path."
    sla_tier = "tier0"
    effects = { forbids = ["blocking"] }
}
ael.Invariant("no_blocking") {
    category = "safety"
    title = "Fixture", statement = "Hot path must never block."
    scope = [ref.component("core")]
}
impl.Bind(ref.component("core")) {
    code = [impl.glob("src/**")] + [impl.symbol("h${i}", file = "src/other.rs") for i in range(1, 8)]
}
impl.Bind(ref.component("core").operation("hot_path")) {
    code = [impl.symbol("hot_fn", file = "src/hot.rs")]
}
impl.Bind(ref.invariant("no_blocking")) {
    verifiers = [impl.symbol("test_no_blocking")]
}

ael.Flow("hot_loop") {
    mode = "loop"
    title = "Fixture", statement = "Latency-critical loop."
    steps = [ref.component("core").operation("hot_path")]
    effects = ael.EffectSpec { forbids = ["io"] }
}
"#),
        &[
            (
                ".ael/ext/ops.k",
                &kcl_core(
                    "schema GuardedOp[_owner: ael.ComponentRef, _id: str](ael.Operation):\n    id = \"${_owner.id}::${_id}\"\n    component = _owner\n    sla_tier: str\n",
                ),
            ),
            ("src/hot.rs", "pub fn hot_fn() -> u32 { 7 }\n"),
            ("src/plain.rs", "pub fn plain_helper() -> u32 { 1 }\n"),
            (
                "src/other.rs",
                "pub fn h1() {}\npub fn h2() {}\npub fn h3() {}\npub fn h4() {}\npub fn h5() {}\npub fn h6() {}\npub fn h7() {}\n",
            ),
            ("tests/hot_test.rs", "#[test]\nfn test_no_blocking() {}\n"),
        ],
    );
    engine.pin().unwrap();

    let opts = ContextOptions {
        snippets: Some(SnippetOptions::default()),
        scope: ContextScope::Full,
    };
    let env = inspect(&mut engine, &["operation.core::hot_path"], opts);
    assert_eq!(env.snippets.len(), 1);
    assert_eq!(env.snippets[0].file, "src/hot.rs");
    assert!(env.snippets[0].body.contains("pub fn hot_fn"));
    assert!(render::context(&env).contains("h7"));
    assert_md(
        &render::context(&env),
        &[
            "## Must not violate",
            "## Anchors & behavior",
            "forbids effects: [blocking]",
            "sla_tier: tier0",
        ],
        &[],
    );

    let opts = ContextOptions {
        snippets: None,
        scope: ContextScope::Essential,
    };
    let tight = inspect(&mut engine, &["flow.hot_loop"], opts);
    assert!(present(&tight).contains(&key(EntityKind::Flow, "hot_loop")));
    let md = render::context(&tight);
    assert_md(&md, &["`flow.hot_loop` forbids effects: [io]"], &[]);
}

#[test]
fn inspect_renders_inherited_forbids_and_ranks_root_checks_first() {
    let peers: Vec<String> = (0..12).map(|i| format!("aaa_peer_test_{i:02}")).collect();
    let extra_tests: String = peers
        .iter()
        .map(|p| format!("#[test]\nfn {p}() {{}}\n"))
        .collect();
    let extra_verifiers: String = peers
        .iter()
        .map(|p| format!("impl.symbol(\"tests::peer_tests::{p}\"), "))
        .collect();
    let (_repo, mut engine) = engine_with(
        &format!(
            r#"{KCL_IMPORTS}

ael.Component("net") {{ title = "Fixture", statement = "Network transport." }}
impl.Bind(ref.component("net")) {{ code = [impl.glob("src/net/**")] }}

ael.Component("storage") {{
    title = "Fixture", statement = "Durable storage parent."
    forbids = [ael.Forbid(ref.component("net")) {{ reason = "Storage must stay offline." }}]
}}

ael.Component("writer") {{
    parent = ref.component("storage")
    title = "Fixture", statement = "WAL writer child component."
    preserves = [ref.invariant("wal_order")]
}}
ael.Operation(ref.component("writer"), "append") {{
    title = "Fixture", statement = "Appends WAL entries."
    preserves = [ref.invariant("wal_order")]
}}
impl.Bind(ref.component("writer").operation("append")) {{
    code = [impl.symbol("writer::append")]
    verifiers = [impl.symbol("tests::writer_tests::zzz_writer_append_durable")]
}}

ael.Invariant("wal_order") {{
    category = "safety"
    title = "Fixture", statement = "WAL appends precede visibility."
    scope = [ref.component("writer"), ref.component("net")]
}}
impl.Bind(ref.invariant("wal_order")) {{
    verifiers = [{extra_verifiers}]
}}
"#
        ),
        &[
            ("src/net/http.rs", "pub fn send() {}\n"),
            ("tests/peer_tests.rs", &extra_tests),
            (
                "tests/writer_tests.rs",
                "#[test]\nfn zzz_writer_append_durable() {}\n",
            ),
        ],
    );
    let env = inspect(
        &mut engine,
        &["component.writer", "operation.writer::append"],
        ContextOptions::default(),
    );

    // An ancestor-declared forbid is effective on the child.
    let inherited = &env.effective_forbids[&key(EntityKind::Component, "writer")];
    assert!(
        inherited.iter().any(|rule| {
            rule.target == key(EntityKind::Component, "net")
                && rule.declared_by.as_ref() == Some(&key(EntityKind::Component, "storage"))
                && rule.reason.as_deref() == Some("Storage must stay offline.")
        }),
        "{inherited:?}"
    );

    // The root operation's verifier outranks 12 alphabetically earlier peer verifiers.
    assert!(
        env.resolved_anchors
            .iter()
            .any(|anchor| anchor.file == "tests/writer_tests.rs"),
        "{:?}",
        env.resolved_anchors
    );
    assert!(render::context(&env).contains("aaa_peer_test_11"));
}

/// `ael history` follows renames through Git, surfaces governing decisions and
/// assumptions, and reads provenance from both ASCII and non-ASCII `.ael/` spec filenames.
#[rstest]
#[case::ascii_spec_file("system.k")]
#[case::utf8_spec_file("café.k")]
fn history_walks_renames_decisions_assumptions_and_spec_filenames(#[case] spec_file: &str) {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[]).spec(
        spec_file,
        &component_spec("old_store", "Keep durable records on disk across crashes."),
    );
    repo.commit("introduce old_store");
    repo.spec(
        spec_file,
        &kcl_arch(
            r#"
ael.Component("storage") {
    title = "Fixture", statement = "Keep durable records on disk across restarts."
    rationale = "Clarity across subsystems."
}

ael.Assumption("disk_sync") {
    title = "Fixture", statement = "fsync is durable."
    if_broken = "Committed writes could vanish."
}

ael.Decision("use_wal") {
    title = "Fixture", statement = "Append-only WAL."
    rationale = "Crash recovery in O(log)."
    rejected_alternatives = {"in_place": "Torn writes on crash."}
    affects = [ref.component("storage")]
    assumes = [ref.assumption("disk_sync")]
}
"#,
        ),
    );
    repo.commit("rename old_store to storage");

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine
        .history("storage", DEFAULT_HISTORY_COMMIT_LIMIT)
        .unwrap();
    assert_eq!(report.entity, key(EntityKind::Component, "storage"));
    assert_eq!(
        report.headline.as_deref(),
        Some("Keep durable records on disk across restarts.")
    );
    assert_eq!(
        report.rationale.as_deref(),
        Some("Clarity across subsystems.")
    );
    assert_eq!(report.governing_decisions.len(), 1);
    assert_eq!(report.governing_decisions[0].statement, "Append-only WAL.");
    assert_eq!(report.assumptions.len(), 1);
    assert_eq!(report.assumptions[0].statement, "fsync is durable.");
    let events: BTreeSet<ProvenanceEvent> = report.git.commits().iter().map(|c| c.event).collect();
    assert_eq!(
        events,
        BTreeSet::from([ProvenanceEvent::Introduced, ProvenanceEvent::Renamed]),
        "both the rename and the introduction must be traced: {:?}",
        report.git
    );
    assert_md(
        &render::history::item(&report, false),
        &["fsync is durable."],
        &[],
    );

    // A Decision's own history surfaces its rejected alternatives.
    let decision = engine
        .history("decision.use_wal", DEFAULT_HISTORY_COMMIT_LIMIT)
        .unwrap();
    assert_eq!(
        decision
            .rejected_alternatives
            .get("in_place")
            .map(String::as_str),
        Some("Torn writes on crash.")
    );
    let decision_md = render::history::item(&decision, false);
    assert_md(
        &decision_md,
        &["Rejected alternatives", "in_place"],
        &["## Governing decisions", "\n\n\n"],
    );

    // A non-Git directory degrades to `HistoryGitProvenance::Unavailable`.
    let non_git = TestRepo::non_git();
    let ng_report = HistoryReport::build(
        non_git.root(),
        &Workspace {
            graph: engine.cached_workspace().unwrap().graph.clone(),
            ..Workspace::default()
        },
        "component.storage",
        5,
    )
    .unwrap();
    assert!(matches!(
        ng_report.git,
        HistoryGitProvenance::Unavailable(_)
    ));
}

#[test]
fn history_follows_verifier_bindings_through_multiple_renames() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[]);
    for (name, statement) in [
        ("first", "Initial store."),
        ("middle", "Persist records."),
        ("last", "Keep data on disk."),
    ] {
        repo.spec("system.k", &component_spec(name, statement));
        repo.spec(
            "bindings.k",
            &format!(
                r#"import ael.impl
import ael.ref

impl.Bind(ref.component("{name}")) {{
    verifiers = [impl.file("tests/store.rs")]
}}
"#
            ),
        );
        repo.commit(name);
    }
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine
        .history("component.last", DEFAULT_HISTORY_COMMIT_LIMIT)
        .unwrap();
    let events: Vec<_> = report
        .git
        .commits()
        .iter()
        .map(|c| (c.subject.as_str(), c.event))
        .collect();
    assert_eq!(
        events,
        [
            ("last", ProvenanceEvent::Renamed),
            ("middle", ProvenanceEvent::Renamed),
            ("first", ProvenanceEvent::Introduced)
        ]
    );
}

#[test]
fn history_leaves_ambiguous_replacements_unmatched() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[]).spec(
        "system.k",
        &kcl_core(
            r#"
ael.Component("one") { title = "One", statement = "Persist records." }
ael.Component("two") { title = "Two", statement = "Persist records." }
"#,
        ),
    );
    repo.commit("two stores");
    repo.spec("system.k", &component_spec("store", "Persist records."));
    repo.commit("consolidate");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine
        .history("component.store", DEFAULT_HISTORY_COMMIT_LIMIT)
        .unwrap();
    let [commit] = report.git.commits() else {
        panic!("{:?}", report.git)
    };
    assert_eq!(commit.event, ProvenanceEvent::Introduced);
}

#[test]
fn history_orders_commits_by_utc_time_and_skips_per_file_treesame_merges() {
    // 1. A `+02:00` commit whose local wall clock sorts later still precedes the newer `+00:00`
    //    commit, an unchanged-declaration commit is dropped, and display timezones are preserved.
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec("a_svc.k", &component_spec("svc", "Initial service."))
        .spec(
            "z_obsolete.k",
            &component_spec("obsolete", "Temporary component."),
        );
    // 2026-01-01T12:00:00+02:00 = 10:00 UTC, lexicographically greater than "11:00:00+00:00".
    repo.commit_at("introduce svc", 1_767_261_600, 7_200);
    repo.spec("a_svc.k", &component_spec("svc", "Updated service."));
    repo.commit_at(
        "amend svc\n\nDetailed multi-line commit body for history test.",
        1_767_265_200,
        0,
    );
    repo.spec(
        "a_svc.k",
        &kcl_core(
            "ael.Component(\"svc\") {\n    title = \"Fixture\", statement = \"Updated service.\"\n}\n\nael.Component(\"neighbor\") {\n    title = \"Fixture\", statement = \"Unrelated sibling.\"\n}\n",
        ),
    )
    .remove(".ael/z_obsolete.k");
    repo.commit_at("add neighbor and delete obsolete", 1_767_267_000, 0);

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine
        .history("component.svc", DEFAULT_HISTORY_COMMIT_LIMIT)
        .unwrap();
    let commits = report.git.commits();
    let subjects: Vec<&str> = commits.iter().map(|c| c.subject.as_str()).collect();
    assert_eq!(
        subjects,
        ["amend svc", "introduce svc"],
        "the newer UTC commit (+00:00) must sort before the older one (+02:00): {subjects:?}"
    );
    assert!(
        commits[1].date.ends_with("+02:00"),
        "ISO display timezone must be preserved: {}",
        commits[1].date
    );
    // History prints the subject only by default and the body under `full`.
    let md = render::history::item(&report, false);
    assert_md(&md, &[], &["Detailed multi-line commit body"]);
    let full = render::history::item(&report, true);
    assert_md(&full, &["Detailed multi-line commit body"], &[]);

    // 2. A clean merge whose `.ael/b.k` matches the feature parent is per-file TREESAME.
    let mut merged = TestRepo::new();
    merged
        .with_kcl_mod("repo", &[])
        .spec("a.k", &component_spec("alpha", "Alpha v1."))
        .spec("b.k", &component_spec("beta", "Beta v1."));
    merged.commit("base commit");
    merged.git(&["checkout", "-b", "feature"]);
    merged.spec("b.k", &component_spec("beta", "Beta v2 on feature."));
    merged.commit("update beta on feature");
    merged.git(&["checkout", "main"]);
    merged.spec("a.k", &component_spec("alpha", "Alpha v2 on main."));
    merged.commit("update alpha on main");
    merged.git(&["merge", "--no-ff", "feature", "-m", "merge feature"]);

    let mut engine = Engine::new(EngineConfig::new(merged.root())).unwrap();
    let report = engine
        .history("component.beta", DEFAULT_HISTORY_COMMIT_LIMIT)
        .unwrap();
    let subjects: Vec<&str> = report
        .git
        .commits()
        .iter()
        .map(|c| c.subject.as_str())
        .collect();
    assert!(
        !subjects.contains(&"merge feature"),
        "a clean merge where .ael/b.k matches parent 2 is TREESAME: {subjects:?}"
    );
    assert!(subjects.contains(&"update beta on feature"), "{subjects:?}");
    assert!(subjects.contains(&"base commit"), "{subjects:?}");
    let base = report
        .git
        .commits()
        .iter()
        .find(|c| c.subject == "base commit")
        .expect("base commit");
    assert_eq!(base.files, [".ael/b.k"]);
}

#[test]
fn scan_report_scopes_sections_and_renders_anchor_recipes() {
    let repo = TestRepo::new();
    repo.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n")
        .write("crates/journal/Cargo.toml", "[package]\nname = \"journal\"\n")
        .write(
            "crates/journal/src/manager.rs",
            "pub struct Manager;\nimpl Manager { pub(crate) fn maintenance(&mut self) {} }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn journal_inline_test() {}\n}\n",
        )
        .write("crates/billing/Cargo.toml", "[package]\nname = \"billing\"\n")
        .write("crates/billing/src/invoice.rs", "pub fn create_invoice() {}\n")
        // Import graph: `src/base` <-> `src/core` is a cycle; the rest are neutral one-way edges.
        .write("src/api/main.ts", "import { base } from '../base/main';\n")
        .write(
            "src/base/main.ts",
            "import { core } from '../core/main';\nexport const base = 1;\n",
        )
        .write(
            "src/core/main.ts",
            "import { base } from '../base/main';\nexport const core = 1;\n",
        )
        .write("src/ui/main.ts", "import { core } from '../core/main';\n")
        // Rust files exposing the `--anchors` recipe surface.
        .write("src/rust.rs", "pub mod core;\n")
        .write(
            "src/rust/core.rs",
            "pub fn compute() -> i32 { 42 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn inline_test() { assert_eq!(super::compute(), 42); }\n}\n",
        )
        .write(
            "tests/integration.rs",
            "use crate::rust::core::compute;\n#[test]\nfn external_test() { assert_eq!(compute(), 42); }\n",
        );

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    // A bare scan stays compact: no raw test dump and no reversed "candidate forbids" table.
    let bare = engine.scan().unwrap();
    assert!(bare.tests.is_none(), "default scan must omit test dump");
    assert_md(&render::scan(&bare), &[], &["Candidate forbids"]);
    assert_eq!(bare.cycles.len(), 1);
    assert_eq!(bare.cycles[0].groups, ["src/base", "src/core"]);
    for (from, to) in [("src/api", "src/base"), ("src/ui", "src/core")] {
        assert!(
            bare.one_way_edges
                .items
                .iter()
                .any(|e| e.from == from && e.to == to),
            "missing neutral edge {from} -> {to}: {:?}",
            bare.one_way_edges.items
        );
    }

    // `--path` scopes every section, `--symbols --internal --tests` widen the inventory.
    let scoped = engine
        .scan_report(&ScanOptions {
            path: Some("crates/journal".to_owned()),
            symbols: true,
            internal: true,
            tests: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(scoped.group_by, "unit");
    let groups: Vec<&str> = scoped
        .groups
        .items
        .iter()
        .map(|g| g.group.as_str())
        .collect();
    assert_eq!(groups, ["crates/journal"]);
    assert_eq!(scoped.build_units.total, 1);
    assert_eq!(scoped.build_units.items[0].name, "journal");
    assert_md(
        &render::scan(&scoped),
        &["2 units omitted"],
        &["crates/billing"],
    );
    let file_scan = engine
        .scan_jsonl(&ScanOptions {
            path: Some("crates/journal/src/manager.rs".into()),
            ..Default::default()
        })
        .unwrap();
    let units: Vec<_> = jsonl_rows(&file_scan)
        .into_iter()
        .filter(|row| row["record_type"] == "unit")
        .map(|row| row["name"].clone())
        .collect();
    assert_eq!(units, ["journal"]);
    let symbols = &scoped.symbols.as_ref().unwrap().items;
    assert!(
        symbols
            .iter()
            .any(|s| s.symbol.contains("Manager::maintenance") && s.internal),
        "{symbols:?}"
    );
    assert!(
        !symbols.iter().any(|s| s.file.starts_with("crates/billing")),
        "path filter must exclude crates/billing: {symbols:?}"
    );
    let tests = scoped.tests.as_ref().unwrap();
    assert!(
        tests.items.iter().any(|t| t
            .sample_symbols
            .iter()
            .any(|s| s.contains("journal_inline_test"))),
        "{:?}",
        tests.items
    );

    // Serde round-trip produces identical Markdown.
    let roundtripped: RepoScan =
        serde_json::from_str(&serde_json::to_string(&scoped).unwrap()).unwrap();
    assert_eq!(render::scan(&roundtripped), render::scan(&scoped));

    // `--jsonl` streams normalized relational rows.
    let jsonl = engine
        .scan_jsonl(&ScanOptions {
            internal: true,
            ..Default::default()
        })
        .unwrap();
    let rows = jsonl_rows(&jsonl);
    for record_type in ["unit", "file", "symbol"] {
        assert!(
            rows.iter().any(|row| row["record_type"] == record_type),
            "missing {record_type} row: {jsonl}"
        );
    }

    // A grouped `use` on one line emits exactly one deduplicated import row, and `--git-window 0`
    // says Git history is disabled.
    repo.write("src/caller.rs", "use crate::util::{alpha, beta};\n")
        .write("src/util.rs", "pub fn alpha() {}\npub fn beta() {}\n");
    let jsonl = engine
        .scan_jsonl(&ScanOptions {
            git_window: 0,
            ..Default::default()
        })
        .unwrap();
    let imports = jsonl_rows(&jsonl)
        .iter()
        .filter(|row| {
            row["record_type"] == "import"
                && row["from"] == "src/caller.rs"
                && row["to"] == "src/util.rs"
        })
        .count();
    assert_eq!(imports, 1, "{jsonl}");
    let disabled = engine
        .scan_report(&ScanOptions {
            git_window: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(disabled.git.disabled, "git window 0 must disable Git");
    assert_md(&render::scan(&disabled), &["**Git:** disabled"], &[]);

    // A broken `.ael/` must NOT fail `scan` — owners fall back cleanly to empty.
    repo.spec("system.k", "not valid kcl {{{");
    let broken = engine
        .scan()
        .expect("scan must succeed even with broken .ael/");
    assert!(broken.groups.items.iter().all(|g| g.owners.is_empty()));
}

#[test]
fn scan_shows_declarations_only_with_symbols() {
    let anchor_repo = TestRepo::non_git();
    for rel in [
        "src/store/index.ts",
        "src/store/read.ts",
        "src/store/write.ts",
        "src/store/nested/read.ts",
    ] {
        anchor_repo.write(rel, "export function run() {}\n");
    }
    let mut engine =
        ael_engine::Engine::new(ael_engine::EngineConfig::new(anchor_repo.root())).unwrap();
    let default_scan = engine.scan().unwrap();
    assert!(default_scan.symbols.is_none());
    assert!(!render::scan(&default_scan).contains("## Public declarations"));

    let sym_scan = engine
        .scan_report(&ael_engine::ScanOptions {
            symbols: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sym_scan.symbols.as_ref().unwrap().total, 4);
    assert!(render::scan(&sym_scan).contains("## Public declarations"));
}

#[test]
fn transitive_footprints_show_effects_and_config_once() {
    let (_repo, mut engine) = engine_with(
        &kcl(r#"
ael.Component("core") { title = "Core", statement = "Core component." }
ael.Config(ref.component("core"), "sync_mode") {
    title = "Sync", statement = "Synchronization mode."
    values = ["strict", "relaxed"]
    default = "strict"
    set_at = "boot"
}
ael.Operation(ref.component("core"), "leaf") {
    title = "Leaf", statement = "Leaf operation."
    effects = ["blocking"]
    when = [ael.ConfigGate { config = ref.component("core").config("sync_mode"), any_of = ["strict"] }]
}
ael.Operation(ref.component("core"), "entry") {
    title = "Entry", statement = "Entry operation."
    calls = [ref.component("core").operation("leaf")]
    effects = ["allocates"]
}
ael.Invariant("durability") {
    title = "Durability", statement = "Ledger writes must flush before ack."
    category = "safety"
    scope = [ref.component("core").operation("leaf")]
}
"#),
        &[("src/api.rs", "pub fn handle() -> usize { 1 }\n")],
    );
    let env = inspect(
        &mut engine,
        &["operation.core::entry"],
        ContextOptions::default(),
    );
    assert_md(
        &render::context(&env),
        &[
            "blocking (transitive)",
            "`config.core::sync_mode` in [strict]",
            "invariant.durability",
        ],
        &[
            "- `operation.core::entry` when:",
            "- `operation.core::leaf` when:",
        ],
    );
}

#[test]
fn inspect_renders_explicit_kinds_plain_labels_flow_steps_and_hoists_tradeoffs() {
    let (_repo, mut engine) = engine_with(
        &kcl(r#"
ael.Component("api") {
    title = "API\nGateway"
    statement = "Handles incoming requests."
    uses = [ref.component("store")]
}
ael.Component("store") {
    title = "Storage engine."
    statement = "Storage engine."
}
ael.Interface("wire") {
    title = "Wire protocol"
    statement = "Binary request framing."
    mechanism = "wire"
    description = "Length-prefixed frames."
}
ael.State(ref.component("store"), "cache") {
    title = "Entry cache"
    statement = "Caches hot records in memory."
    form = "cache"
    invalidation = "Evicts entries on write."
}
ael.Operation(ref.component("api"), "fetch") {
    title = "Fetch record"
    statement = "Reads a record through the cache."
    interface = ref.interface("wire")
    reads = [ref.component("store").state("cache")]
    description = "Falls back to disk on a miss."
}
ael.Flow("serve_request") {
    title = "Serve request"
    statement = "Routes a request through cache lookup."
    mode = "pipeline"
    trigger = "Client connects."
    steps = [
        "Decode request frame."
        ael.Step(ref.component("api").operation("fetch")) { action = "Resolve record." }
    ]
}
ael.Requirement("fast_reads") {
    title = "Fast reads"
    statement = "Reads finish quickly."
}
ael.Requirement("fresh_reads") {
    title = "Fresh reads"
    statement = "Reads reflect committed writes."
}
ael.Measure("read_latency") {
    title = "Read latency"
    statement = "Time spent serving a read."
    scope = [ref.component("api")]
    unit = "ms"
}
ael.Invariant("bounded_reads") {
    title = "Bounded reads"
    statement = "Reads stay within budget."
    category = "budget"
    scope = [ref.component("api")]
    bounds = [ael.Bound { measure = ref.measure("read_latency"), op = "<=", limit = 50, workload = "cold_start" }]
}
ael.Tradeoff("cache_vs_freshness") {
    title = "Cache versus freshness"
    statement = "Cache records in memory at the cost of explicit invalidation."
    rationale = "Hot keys dominate traffic."
    via = [ref.component("store").state("cache")]
    sides = [
        ael.TradeoffSide {
            item = ref.requirement("fast_reads")
            direction = "improves"
            explanation = "Avoids disk reads."
            measures = [ref.measure("read_latency")]
        }
        ael.TradeoffSide {
            item = ref.requirement("fresh_reads")
            direction = "degrades"
            explanation = "Requires invalidation on write."
        }
    ]
}
"#),
        &[("src/api.rs", "pub fn handle() -> usize { 1 }\n")],
    );

    // Single-root State: heading carries kind + title, statement is standalone prose, State fields labeled.
    let state_env = inspect(
        &mut engine,
        &["state.store::cache"],
        ContextOptions::default(),
    );
    let state_compact = render::compact_context(&state_env);
    assert!(
        state_compact.starts_with(
            "# State `state.store::cache` — Entry cache\n\nCaches hot records in memory.\n\n- form: cache | persistence: memory | access: owner_only\n- invalidation: Evicts entries on write.\n"
        ),
        "{state_compact}"
    );
    assert_md(
        &state_compact,
        &[],
        &["`title`:", "`invalidation`:", "\n\n\n"],
    );

    // Full view promotes entity sections to `##` and backticks unannotated `uses:`.
    let state_full = render::context(&state_env);
    assert_md(
        &state_full,
        &[
            "## Components",
            "## Operations",
            "## Flows",
            "## Measures",
            "[mode: pipeline]",
            "[unit: ms]",
            "description: Falls back to disk on a miss.",
            "  - steps:\n    1. Decode request frame.\n    2. `operation.api::fetch` — Resolve record.",
            "## Rationale\n- `tradeoff.cache_vs_freshness`",
            "    - measures: `measure.read_latency`",
        ],
        &["### Components", "### Operations", "### Flows", "\n\n\n"],
    );

    // Single-root Flow: qualified mode tag and top-level numbered steps.
    let flow_env = inspect(
        &mut engine,
        &["flow.serve_request"],
        ContextOptions::default(),
    );
    let flow_compact = render::compact_context(&flow_env);
    assert_md(
        &flow_compact,
        &[
            "# Flow `flow.serve_request` [mode: pipeline] — Serve request\n\nRoutes a request through cache lookup.\n\n- trigger: Client connects.\n- steps:\n  1. Decode request frame.\n  2. `operation.api::fetch` — Resolve record.",
        ],
        &[],
    );

    // Single-root Interface & Invariant: qualified mechanism/category tags, labeled description and workload.
    let iface_env = inspect(&mut engine, &["interface.wire"], ContextOptions::default());
    assert_md(
        &render::compact_context(&iface_env),
        &[
            "# Interface `interface.wire` [mechanism: wire] — Wire protocol",
            "- description: Length-prefixed frames.",
        ],
        &[],
    );
    let inv_env = inspect(
        &mut engine,
        &["invariant.bounded_reads"],
        ContextOptions::default(),
    );
    assert_md(
        &render::compact_context(&inv_env),
        &[
            "# Invariant `invariant.bounded_reads` [category: budget] — Bounded reads",
            "- bounds: `measure.read_latency` <= 50 ms (workload: cold_start)",
        ],
        &[],
    );

    // Single-root Component with newline in title normalizes heading and backticks `uses:`.
    let api_env = inspect(&mut engine, &["component.api"], ContextOptions::default());
    let api_compact = render::compact_context(&api_env);
    assert!(
        api_compact.starts_with(
            "# Component `component.api` — API Gateway\n\nHandles incoming requests.\n"
        ),
        "{api_compact}"
    );
    assert_md(&api_compact, &["- uses: `component.store`"], &[]);
    let store_env = inspect(&mut engine, &["component.store"], ContextOptions::default());
    let store_compact = render::compact_context(&store_env);
    assert!(
        store_compact.starts_with(
            "# Component `component.store` — Storage engine.\n\n- visibility: public\n"
        ),
        "{store_compact}"
    );
    assert_eq!(
        store_compact.matches("Storage engine.").count(),
        1,
        "{store_compact}"
    );

    // Single-root Tradeoff is hoisted to top rather than left under `## Rationale`.
    let trd_env = inspect(
        &mut engine,
        &["tradeoff.cache_vs_freshness"],
        ContextOptions::default(),
    );
    let trd_compact = render::compact_context(&trd_env);
    assert_md(
        &trd_compact,
        &[
            "# Tradeoff `tradeoff.cache_vs_freshness` — Cache versus freshness\n\nCache records in memory at the cost of explicit invalidation.\n\n- rationale: Hot keys dominate traffic.\n- via: `state.store::cache`\n- side `requirement.fast_reads` [improves]: Avoids disk reads.\n  - measures: `measure.read_latency`",
        ],
        &["## Rationale", "`rationale`:", "`via`:", "`side`"],
    );

    // Multi-root inspect keeps `# Context: ...` heading and prefixes each root with its kind and `title:`.
    let multi_env = inspect(
        &mut engine,
        &["component.api", "state.store::cache"],
        ContextOptions::default(),
    );
    let multi_md = render::compact_context(&multi_env);
    assert_md(
        &multi_md,
        &[
            "# Context: component.api, state.store::cache\n- Component `component.api` — Handles incoming requests.\n  - title: API Gateway",
            "- State `state.store::cache` — Caches hot records in memory.\n  - title: Entry cache\n  - form: cache | persistence: memory | access: owner_only",
        ],
        &[],
    );

    // Show (`--kind`, `--all`), history, map, and scan clarity checks.
    let by_kind = render::show(
        &engine
            .show(&ael_engine::ShowQuery::ByKind(EntityKind::State))
            .unwrap(),
    );
    assert!(
        by_kind.starts_with("# State (1)\n\n- `state.store::cache`"),
        "{by_kind}"
    );

    let all_md = render::show(&engine.show(&ael_engine::ShowQuery::All).unwrap());
    assert_md(
        &all_md,
        &[
            "## Requirement `requirement.fast_reads`\nsource: .ael/system.k:",
            "\ntitle: \"Fast reads\"\n",
            "tradeoffs:\n  - `tradeoff.cache_vs_freshness` — Cache records in memory at the cost of explicit invalidation.\n    - rationale: Hot keys dominate traffic.",
            "\nincoming:\n  <--sides-- tradeoff.cache_vs_freshness",
        ],
        &["  title:", "  tradeoffs:", "`rationale`:"],
    );

    let history_md =
        render::history::item(&engine.history("state.store::cache", 0).unwrap(), false);
    assert_md(
        &history_md,
        &["# History: `state.store::cache`\n\n- **Kind:** State\n"],
        &[],
    );

    let map_md = render::map(&engine.map().unwrap());
    assert_md(
        &map_md,
        &["## Components\n\n! marks forbidden imports"],
        &[],
    );

    let scan_md = render::scan(
        &engine
            .scan_report(&ael_engine::ScanOptions::default())
            .unwrap(),
    );
    assert_md(
        &scan_md,
        &[
            "| Group | Files | LOC | Pub types/fns | Fan-in | Fan-out | Instability | Cycle | Commits |",
        ],
        &["| Pub T/F | Ca | Ce | I |"],
    );
}

#[test]
fn inspect_and_history_polish_inverse_relations_transitions_multi_heading_and_self_tradeoff() {
    let (_repo, mut engine) = engine_with(
        &kcl(r#"
ael.Component("group") { title = "Group", statement = "Top-level subsystem." }
ael.Component("a") { title = "A", statement = "Child A.", parent = ref.component("group") }
ael.Component("b") { title = "B", statement = "Child B.", parent = ref.component("group") }
ael.Component("c") { title = "C", statement = "Child C.", parent = ref.component("group") }
ael.Component("d") { title = "D", statement = "Child D.", parent = ref.component("group") }
ael.State(ref.component("a"), "session") {
    title = "Session"
    statement = "Tracks active session state."
    form = "cache"
    invalidation = "Expires on logout."
    phases = ["cold", "warm"]
    transitions = [
        ael.Transition {
            from = "cold"
            to = "warm"
            via = [ref.component("a").operation("warm_up")]
            condition = "First request succeeds."
        }
    ]
}
ael.Operation(ref.component("a"), "warm_up") {
    title = "Warm up"
    statement = "Loads session state."
    reads = [ref.component("a").state("session")]
    writes = [ref.component("a").state("session")]
}
ael.Requirement("fast") { title = "Fast", statement = "Stay fast." }
ael.Requirement("fresh") { title = "Fresh", statement = "Stay fresh." }
ael.Decision("dec_one") {
    title = "Decision one"
    statement = "First decision."
    rationale = "First reason."
    affects = [ref.component("a")]
}
ael.Decision("dec_two") {
    title = "Decision two"
    statement = "Second decision."
    rationale = "Second reason."
    affects = [ref.component("a")]
}
ael.Tradeoff("speed_vs_freshness") {
    title = "Speed versus freshness"
    statement = "Cache warm sessions at the cost of explicit invalidation."
    rationale = "Cold loads are expensive."
    via = [ref.component("a").state("session")]
    sides = [
        ael.TradeoffSide { item = ref.requirement("fast"), direction = "improves", explanation = "Avoids cold loads." }
        ael.TradeoffSide { item = ref.requirement("fresh"), direction = "degrades", explanation = "Needs invalidation." }
    ]
}
"#),
        &[],
    );

    // Parent component shows `parent of:` rather than `incoming parent:`.
    let group_md = render::compact_context(&inspect(
        &mut engine,
        &["component.group"],
        ContextOptions::default(),
    ));
    assert_md(
        &group_md,
        &["- parent of: `component.a`, `component.b`, `component.c`, `component.d`"],
        &["incoming parent"],
    );

    // State shows grouped `transitions:` and proper inverse labels (`read by`, `written by`, `mediates`).
    let state_md = render::compact_context(&inspect(
        &mut engine,
        &["state.a::session"],
        ContextOptions::default(),
    ));
    assert_md(
        &state_md,
        &[
            "- phases: [cold, warm]\n- transitions:\n  - `cold -> warm` via [`operation.a::warm_up`] [when: First request succeeds.]",
            "- read by: `operation.a::warm_up`",
            "- written by: `operation.a::warm_up`",
            "- mediates: `tradeoff.speed_vs_freshness`",
        ],
        &["incoming reads", "incoming writes", "incoming via"],
    );

    // >3 matched roots collapse the `# Context:` heading instead of listing every key.
    let many_md = render::compact_context(&inspect(
        &mut engine,
        &["component.a", "component.b", "component.c", "component.d"],
        ContextOptions::default(),
    ));
    assert!(
        many_md.starts_with("# Context: 4 entities\n- Component `component.a`"),
        "{many_md}"
    );

    // History on a Tradeoff inlines Via/Sides without repeating Statement/Rationale or empty decisions.
    let trd_history = render::history::item(
        &engine.history("tradeoff.speed_vs_freshness", 0).unwrap(),
        false,
    );
    assert_md(
        &trd_history,
        &[
            "- **Kind:** Tradeoff",
            "- **Via:** `state.a::session`",
            "- **Sides:**",
        ],
        &[
            "## Structural tradeoffs",
            "## Governing decisions",
            "\n\n\n",
        ],
    );
    assert_eq!(
        trd_history.matches("Cold loads are expensive.").count(),
        1,
        "{trd_history}"
    );

    // History with multiple governing decisions separates consecutive `###` sections with a blank line.
    let a_history = render::history::item(&engine.history("component.a", 0).unwrap(), false);
    assert_md(
        &a_history,
        &["- **Rationale:** First reason.\n\n### `decision.dec_two`"],
        &["\n\n\n"],
    );
}
