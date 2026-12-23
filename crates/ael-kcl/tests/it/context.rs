//! Behavioral integration tests for Context declarations (`ael.System` and `ael.Term`):
//! standalone greenfield workspaces, mixed workspaces, extension subclasses, malformed/duplicate
//! diagnostics, partial compilation, persistent compile cache round-trip, and schema docs.

use std::path::Path;

use ael_kcl::{load_ontology_reference, load_workspace};
use ael_model::{Rule, Severity};
use ael_testkit::TestRepo;

#[test]
fn standalone_system_only_and_terms_only_greenfield_workspaces_compile_cleanly() {
    let sys_repo = TestRepo::non_git();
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

    let ws = load_workspace(sys_repo.root()).expect("system-only workspace compiles");
    assert!(!ws.graph.has_errors(), "{:?}", ws.graph.diagnostics);
    assert!(ws.graph.entities.is_empty());
    assert!(ws.has_declarations());
    let sys = ws.context.system.as_ref().expect("System present");
    assert_eq!(sys.title, "Gorilla Mux");
    assert_eq!(
        sys.statement,
        "HTTP request router and URL matcher for Go net/http services."
    );
    assert!(
        sys.description
            .as_deref()
            .unwrap()
            .contains("path templates")
    );
    let loc = sys.loc.as_ref().expect("System loc captured");
    assert_eq!(loc.file, Path::new(".ael/system.k"));
    assert_eq!(loc.line, 3);
    assert!(ws.context.terms.is_empty());

    let terms_repo = TestRepo::non_git();
    terms_repo.with_kcl_mod("vocab_only", &[]).spec(
        "terms.k",
        r#"import ael

ael.Term {
    title = "Customer"
    statement = "External billing account owner."
    avoid = ["client"]
}

ael.Term {
    title = "Client"
    statement = "Outbound HTTP transport handle."
    avoid = ["consumer", "caller"]
}

ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route and parameters."
    avoid = ["URL formatting", "link generation"]
}
"#,
    );

    let ws = load_workspace(terms_repo.root()).expect("terms-only workspace compiles");
    assert!(
        !ws.graph.has_errors(),
        "cross-term avoid (`Customer` avoiding `client` alongside `Client` term) must be allowed: {:?}",
        ws.graph.diagnostics
    );
    assert!(ws.graph.entities.is_empty());
    assert!(ws.has_declarations());
    assert!(ws.context.system.is_none());
    let titles: Vec<&str> = ws.context.terms.iter().map(|t| t.title.as_str()).collect();
    assert_eq!(titles, ["Customer", "Client", "Reverse routing"]);
    assert_eq!(ws.context.terms[0].avoid, ["client"]);
    assert_eq!(
        ws.context.terms[0].loc.as_ref().unwrap().file,
        Path::new(".ael/terms.k")
    );
    assert_eq!(ws.context.terms[0].loc.as_ref().unwrap().line, 3);
    assert_eq!(ws.context.terms[1].loc.as_ref().unwrap().line, 9);
    assert_eq!(ws.context.terms[2].loc.as_ref().unwrap().line, 15);
}

#[test]
fn duplicate_system_and_duplicate_or_conflicting_terms_produce_deterministic_diagnostics() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("dups", &[])
        .spec(
            "a_context.k",
            r#"import ael

ael.System {
    title = "Primary System"
    statement = "First system declaration."
}

ael.Term {
    title = "Reverse routing"
    statement = "Build concrete URLs from named routes."
    avoid = ["link generation"]
}
"#,
        )
        .spec(
            "sub/b_context.k",
            r#"import ael

ael.System {
    title = "Second System"
    statement = "Conflicting system declaration in another directory."
}

ael.Term {
    title = "reverse   routing"
    statement = "Duplicate canonical term across directories."
}

ael.Term {
    title = "Subrouter"
    statement = "Nested route matcher."
    avoid = ["subrouter", "nested", "Nested"]
}
"#,
        );

    let ws = load_workspace(repo.root()).expect("workspace compiles with diagnostics");
    assert!(ws.graph.has_errors());
    assert_eq!(ws.context.system.as_ref().unwrap().title, "Primary System");
    assert_eq!(ws.context.terms.len(), 1);
    assert_eq!(ws.context.terms[0].title, "Reverse routing");

    let errs: Vec<&ael_model::Diagnostic> = ws
        .graph
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error && d.rule == Rule::SpecSchema)
        .collect();
    assert!(
        errs.iter().any(|d| {
            d.message.contains("duplicate ael.System")
                && d.message.contains(".ael/a_context.k:3")
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file == Path::new(".ael/sub/b_context.k") && l.line == 3)
        }),
        "expected duplicate System diagnostic with relative paths: {errs:?}"
    );
    assert!(
        errs.iter().any(|d| {
            d.message.contains("duplicate ael.Term")
                && d.message.contains(".ael/a_context.k:8")
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file == Path::new(".ael/sub/b_context.k") && l.line == 8)
        }),
        "expected duplicate Term diagnostic with relative paths: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|d| d.message.contains("own canonical title")),
        "expected self-conflict diagnostic: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|d| d.message.contains("duplicate avoid entry")),
        "expected duplicate avoid diagnostic: {errs:?}"
    );
}

#[test]
fn invalid_term_in_earlier_file_does_not_suppress_valid_duplicate_in_later_file() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("partial_dup_term", &[])
        .spec(
            "a.k",
            r#"import ael

ael.Term {
    title = "Route"
    statement = "Self-conflicting definition in earlier file."
    avoid = ["Route"]
}
"#,
        )
        .spec(
            "b.k",
            r#"import ael

ael.Term {
    title = "Route"
    statement = "Ordered matcher chain paired with a handler."
    avoid = ["endpoint"]
}
"#,
        )
        .spec(
            "c.k",
            r#"import ael

ael.Term {
    title = "route"
    statement = "Later duplicate should not replace first valid term."
}
"#,
        );

    let ws = load_workspace(repo.root()).expect("workspace compiles with diagnostics");
    let errs: Vec<&ael_model::Diagnostic> = ws
        .graph
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error && d.rule == Rule::SpecSchema)
        .collect();

    assert!(
        errs.iter().any(|d| {
            d.message.contains("own canonical title")
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file == Path::new(".ael/a.k") && l.line == 3)
        }),
        "expected self-conflict diagnostic at .ael/a.k:3: {errs:?}"
    );
    assert!(
        errs.iter().any(|d| {
            d.message.contains("duplicate ael.Term")
                && d.message.contains(".ael/a.k:3")
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file == Path::new(".ael/b.k") && l.line == 3)
        }),
        "expected duplicate diagnostic at .ael/b.k:3 citing .ael/a.k:3: {errs:?}"
    );
    assert!(
        errs.iter().any(|d| {
            d.message.contains("duplicate ael.Term")
                && d.message.contains(".ael/a.k:3")
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file == Path::new(".ael/c.k") && l.line == 3)
        }),
        "expected duplicate diagnostic at .ael/c.k:3 citing .ael/a.k:3: {errs:?}"
    );

    assert_eq!(
        ws.context.terms.len(),
        1,
        "first valid declaration (.ael/b.k) should surface in partial output: {:?}",
        ws.context.terms
    );
    let term = &ws.context.terms[0];
    assert_eq!(term.title, "Route");
    assert_eq!(
        term.statement,
        "Ordered matcher chain paired with a handler."
    );
    assert_eq!(term.avoid, ["endpoint"]);
    assert_eq!(term.loc.as_ref().unwrap().file, Path::new(".ael/b.k"));
    assert_eq!(term.loc.as_ref().unwrap().line, 3);
}

#[test]
fn malformed_blank_context_fields_fail_schema_checks() {
    for (name, snippet) in [
        (
            "blank_system_title",
            r#"import ael
ael.System { title = "   ", statement = "Valid statement." }
"#,
        ),
        (
            "blank_system_statement",
            r#"import ael
ael.System { title = "Demo", statement = "  \n " }
"#,
        ),
        (
            "blank_system_description",
            r#"import ael
ael.System { title = "Demo", statement = "Valid.", description = "   " }
"#,
        ),
        (
            "blank_term_avoid",
            r#"import ael
ael.Term { title = "Route", statement = "Valid.", avoid = ["  "] }
"#,
        ),
        (
            "term_rejects_description",
            r#"import ael
ael.Term { title = "Route", statement = "Valid.", description = "Not allowed on Term." }
"#,
        ),
        (
            "term_rejects_rationale",
            r#"import ael
ael.Term { title = "Route", statement = "Valid.", rationale = "Not allowed on Term." }
"#,
        ),
        (
            "term_missing_statement",
            r#"import ael
ael.Term { title = "Route" }
"#,
        ),
        (
            "system_missing_title",
            r#"import ael
ael.System { statement = "Missing title." }
"#,
        ),
    ] {
        let repo = TestRepo::non_git();
        repo.with_kcl_mod(name, &[]).spec("context.k", snippet);
        let ws = load_workspace(repo.root()).expect("compile returns diagnostics");
        assert!(
            ws.graph
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error && d.rule == Rule::SpecSchema),
            "{name}: expected spec/schema error, got {:?}",
            ws.graph.diagnostics
        );
    }
}

#[test]
fn partial_compilation_preserves_context_from_healthy_directories() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("partial_ctx", &[])
        .spec(
            "context.k",
            r#"import ael

ael.System {
    title = "Healthy Context"
    statement = "Survives broken sibling directories."
}

ael.Term {
    title = "Route"
    statement = "Request predicate paired with a handler."
}
"#,
        )
        .spec(
            "broken/bad.k",
            r#"import ael

ael.Component("broken") {
    title = ""
    statement = "Broken entity in sibling dir."
}
"#,
        );

    let ws = load_workspace(repo.root()).expect("partial compile succeeds");
    assert!(!ws.compile_errors().is_empty());
    assert_eq!(ws.context.system.as_ref().unwrap().title, "Healthy Context");
    assert_eq!(ws.context.terms.len(), 1);
    assert_eq!(ws.context.terms[0].title, "Route");
}

#[test]
fn context_survives_extension_subclasses_and_cache_round_trip() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("ext_ctx", &[])
        .spec(
            "ext/glossary.k",
            r#"import ael

schema DomainTerm(ael.Term):
    owner?: str
"#,
        )
        .spec(
            "system.k",
            r#"import ael
import ext

ael.System {
    title = "Cached Service"
    statement = "Verifies persistent compile cache round-trip."
}

ext.DomainTerm {
    title = "Lease"
    statement = "Time-bounded ownership grant."
    avoid = ["lock"]
    owner = "consensus"
}

ael.Component("core") {
    title = "Core"
    statement = "Core runtime."
}
"#,
        );

    // Cold compile followed by a warm compile hitting the persistent cache (v6).
    let first = load_workspace(repo.root()).expect("cold compile");
    let second = load_workspace(repo.root()).expect("cached compile");
    assert!(!first.graph.has_errors(), "{:?}", first.graph.diagnostics);
    assert_eq!(first.context, second.context);
    assert_eq!(
        second.context.system.as_ref().unwrap().title,
        "Cached Service"
    );
    assert_eq!(second.context.terms.len(), 1);
    assert_eq!(second.context.terms[0].title, "Lease");
    assert_eq!(second.context.terms[0].avoid, ["lock"]);
    assert_eq!(
        second.context.terms[0].loc.as_ref().unwrap().file,
        Path::new(".ael/system.k")
    );
    assert_eq!(second.context.terms[0].loc.as_ref().unwrap().line, 9);
}

#[test]
fn ontology_reference_places_context_before_four_facets_and_filters_system_and_term() {
    let reference = load_ontology_reference();
    let module_names: Vec<&str> = reference
        .modules
        .iter()
        .map(|m| m.module.as_str())
        .collect();
    let context_idx = module_names
        .iter()
        .position(|m| *m == "ael.context")
        .expect("ael.context module present");
    let intent_idx = module_names
        .iter()
        .position(|m| *m == "ael.intent")
        .expect("ael.intent module present");
    assert!(
        context_idx < intent_idx,
        "ael.context must precede ael.intent: {module_names:?}"
    );

    for (query, expected_schema) in [
        ("System", "System"),
        ("ael.System", "System"),
        ("Term", "Term"),
        ("ael.Term", "Term"),
    ] {
        let filtered = reference
            .filter(query)
            .unwrap_or_else(|| panic!("filter({query}) returned None"));
        assert_eq!(filtered.modules.len(), 1);
        assert_eq!(filtered.modules[0].module, "ael.context");
        assert_eq!(filtered.modules[0].schemas[0].name, expected_schema);
    }

    let ctx_mod = reference.filter("context").expect("filter(context)");
    assert_eq!(ctx_mod.modules.len(), 1);
    assert_eq!(ctx_mod.modules[0].module, "ael.context");
    assert_eq!(ctx_mod.modules[0].schemas.len(), 2);

    let system_doc = ctx_mod.modules[0]
        .schemas
        .iter()
        .find(|s| s.name == "System")
        .expect("System schema");
    assert_eq!(system_doc.parent.as_deref(), Some("Documented"));

    let term_doc = ctx_mod.modules[0]
        .schemas
        .iter()
        .find(|s| s.name == "Term")
        .expect("Term schema");
    assert_eq!(
        term_doc.parent, None,
        "Term must be standalone, not Documented"
    );
    let term_fields: Vec<&str> = term_doc.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(term_fields, ["title", "statement", "avoid"]);
    assert!(term_doc.inherited_fields.is_empty());
}
