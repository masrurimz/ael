use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ael_ast::resolve::FileFlags;
use ael_ast::{ImportMention, Registry, RegistryBuilder, SymbolIndex, TypeOnlyOrigin};

static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    let mut b = RegistryBuilder::new();
    ael_lang_typescript::register(&mut b);
    b.build()
});

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

macro_rules! index_with {
    ($($file:expr => $body:expr),+ $(,)?) => {{
        let mut index = SymbolIndex::new(&REGISTRY);
        $(index.insert($file, $body);)+
        index
    }};
}

fn assert_visibility(src: &str, expected: &[(&str, bool)]) {
    let spans = REGISTRY.extract_symbols("src/visibility.ts".as_ref(), src);
    for &(qualified, public) in expected {
        let span = spans
            .iter()
            .find(|span| span.qualified == qualified)
            .unwrap_or_else(|| panic!("missing `{qualified}` in {spans:?}"));
        assert_eq!(span.is_public(), public, "{qualified} in {src}");
    }
}

#[test]
fn ts_local_export_visibility_covers_export_lists_defaults_and_aliases() {
    // (1) export list before declaration
    assert_visibility(
        "export { Foo };\nclass Foo { request() {} }\n",
        &[("Foo", true), ("Foo::request", true)],
    );

    // (2) export list after declaration
    assert_visibility(
        "class Bar { request() {} }\nexport { Bar };\n",
        &[("Bar", true), ("Bar::request", true)],
    );

    // (3) aliased export preserves the declaration name and promotes non-private members
    let aliased = "class Hono {\n  request() {}\n  #dispatch() {}\n  private _basePath = '';\n  protected helper() {}\n}\nexport { Hono as HonoBase };\n";
    assert_visibility(
        aliased,
        &[
            ("Hono", true),
            ("Hono::request", true),
            ("Hono::#dispatch", false),
            ("Hono::_basePath", false),
            ("Hono::helper", false),
        ],
    );
    assert!(
        REGISTRY
            .extract_symbols("src/visibility.ts".as_ref(), aliased)
            .iter()
            .all(|span| span.name != "HonoBase"),
        "aliased export must preserve declaration identity"
    );

    // (4) local default identifier export
    assert_visibility(
        "class DefaultClass { run() {} }\nfunction defaultFn() {}\nexport default DefaultClass;\n",
        &[("DefaultClass", true), ("DefaultClass::run", true)],
    );
    let default_fn = "function defaultFn() {}\nexport default defaultFn;\n";
    assert_visibility(default_fn, &[("defaultFn", true)]);

    // (7) type-only export list
    assert_visibility(
        "interface MyType { x: string }\ntype MyAlias = string;\nexport type { MyType, MyAlias };\n",
        &[("MyType", true), ("MyAlias", true)],
    );
}

#[test]
fn ts_local_export_visibility_excludes_reexports_and_reexported_imports() {
    // (5) imported identifier re-exported does not promote a local declaration
    let imported = "import { X } from './a';\nexport { X };\nclass Other { run() {} }\n";
    let spans = REGISTRY.extract_symbols("src/visibility.ts".as_ref(), imported);
    assert!(spans.iter().all(|span| span.name != "X"));
    assert_visibility(imported, &[("Other", false), ("Other::run", false)]);

    // (6) named re-export from another module does not promote a same-named local declaration
    let reexport = "class Local { run() {} }\nexport { Local } from './other';\n";
    assert_visibility(reexport, &[("Local", false), ("Local::run", false)]);
}

#[test]
fn ts_regression_semicolonless_generic_overloads_followed_by_exports() {
    let src = "interface A {\n  <T>(x: T): T\n  <T>(): T\n}\nexport interface AfterOverloads {}\nexport function afterFn(): void {}\n";
    let parsed = REGISTRY.parse(
        ael_lang_typescript::ID,
        &ael_ast::RepoPath::new("src/overloads.ts"),
        src.as_bytes(),
    );
    assert!(
        !parsed.flags.contains(FileFlags::RECOVERED_SYNTAX_ERROR),
        "expected clean parse for semicolonless overloads"
    );
    let spans = REGISTRY.extract_symbols("src/overloads.ts".as_ref(), src);
    let after_interface = spans
        .iter()
        .find(|span| span.qualified == "AfterOverloads")
        .expect("AfterOverloads");
    assert_eq!(
        (after_interface.start_line(), after_interface.end_line()),
        (5, 5)
    );
    assert_eq!(
        spans
            .iter()
            .filter(|span| span.qualified == "AfterOverloads")
            .count(),
        1
    );
    let after_fn = spans
        .iter()
        .find(|span| span.qualified == "afterFn")
        .expect("afterFn");
    assert_eq!((after_fn.start_line(), after_fn.end_line()), (6, 6));
    assert_eq!(
        spans
            .iter()
            .filter(|span| span.qualified == "afterFn")
            .count(),
        1
    );
}

#[test]
fn ts_regression_type_only_star_reexport_parses_and_resolves() {
    let index = REGISTRY.test_index(&[
        ("src/types.ts", "export interface Foo { x: number; }\n"),
        ("src/facade.ts", "export type * from './types';\n"),
        (
            "src/app.ts",
            "import type { Foo } from './facade';\nexport const value: Foo = { x: 1 };\n",
        ),
    ]);
    let parsed = REGISTRY.parse(
        ael_lang_typescript::ID,
        &ael_ast::RepoPath::new("src/facade.ts"),
        b"export type * from './types';\n",
    );
    assert!(
        !parsed.flags.contains(FileFlags::RECOVERED_SYNTAX_ERROR),
        "expected clean parse for type-only star re-export"
    );
    assert_eq!(index.imports("src/facade.ts"), vec![vec!["src/types.ts"]]);
    assert_eq!(
        index.imports("src/app.ts"),
        vec![vec!["src/facade.ts", "src/types.ts"]]
    );
    let import = index.file_imports("src/app.ts").next().unwrap();
    assert_eq!(
        index.import_type_only_origin(import),
        TypeOnlyOrigin::ExplicitTypeDeclaration
    );
}

#[test]
fn ts_regression_raw_ampersand_in_jsx_text_parses_with_accurate_spans() {
    let src = "export default function Prefs() { return <h3>Date & Time</h3> }";
    let parsed = REGISTRY.parse(
        ael_lang_typescript::ID,
        &ael_ast::RepoPath::new("src/Prefs.tsx"),
        src.as_bytes(),
    );
    assert!(
        !parsed.flags.contains(FileFlags::RECOVERED_SYNTAX_ERROR),
        "expected clean parse for raw `&` in JSX text"
    );
    let spans = REGISTRY.extract_symbols("src/Prefs.tsx".as_ref(), src);
    let prefs = spans
        .iter()
        .find(|span| span.qualified == "Prefs")
        .expect("Prefs");
    let expected = "function Prefs() { return <h3>Date & Time</h3> }";
    assert_eq!(&src[prefs.bytes.start..prefs.bytes.end], expected);
    assert_eq!((prefs.start_line(), prefs.end_line()), (1, 1));
}

#[test]
fn unresolved_probes() {
    let before = index_with![
        "caller.ts" => "import './untracked';",
        "other.ts" => "import './present';",
        "present.ts" => "export const x=1;",
    ];
    let mut i = before.clone();
    assert_eq!(
        i.routing_affected(&before, &["README.md".into()]),
        ["caller.ts"].into()
    );
    i.insert_test("untracked.ts", "export const x=1;");
    assert_eq!(i.routing_affected(&before, &[]), ["caller.ts"].into());
    i.replace_file("caller.ts", "import './present';");
    assert!(
        i.routing_affected(&before, &["caller.ts".into()])
            .is_empty()
    );
}

#[test]
fn typescript_workspace_barrels_type_only_and_vitest_blocks() {
    let fixture = fixture("workspace_barrels");
    REGISTRY.assert_cold_matches_incremental(&fixture);
    let index = REGISTRY.fixture_index(&fixture);

    let imports: Vec<_> = index.file_imports("packages/app/src/main.ts").collect();
    assert_eq!(imports.len(), 3);
    let local = index.resolve_import(imports[0]);
    assert_eq!(local.files.len(), 1);
    assert_eq!(local.files[0].file, "packages/core/src/ledger.ts");
    assert_eq!(
        imports[0].import_mentions("post"),
        ImportMention {
            matches: true,
            precise: true
        }
    );
    assert_eq!(
        index.import_type_only_origin(imports[0]),
        TypeOnlyOrigin::Ordinary
    );
    assert_eq!(
        index.import_type_only_origin(imports[1]),
        TypeOnlyOrigin::ExplicitTypeDeclaration
    );

    let ext = index.resolve_import(imports[2]);
    assert_eq!(ext.external[0].import.specifier(), "react");

    let test_sym = index
        .verification_spans()
        .iter()
        .find(|s| s.is_test())
        .unwrap();
    assert_eq!(test_sym.qualified, "ledger::posts_entries");
}

mod suite {
    use super::{REGISTRY, fixture};

    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::LazyLock;

    use ael_ast::{
        DirSource, Extracted, Language, LanguageCapabilities, LanguageId, LanguageMaturity,
        LanguageMeta, ProbeStatus, ReexportHop, Registry, RegistryBuilder, RepoPath,
        ResolvedImportTarget, SymbolKind as K, SymbolSpan, TypeOnlyOrigin,
        resolve::{LookupMode, ResolutionIssue, Role},
        test_support::{assert_blake3_hex, contract_hash, find_symbol},
    };
    use ael_testkit::TestRepo;
    use rstest::rstest;

    fn assert_decls(spans: &[SymbolSpan], expected: &[(K, &str, Option<bool>)], absent: &[&str]) {
        for &(kind, name, public) in expected {
            assert!(
                spans.iter().any(|s| s.kind() == kind
                    && s.qualified == name
                    && public.is_none_or(|p| s.is_public() == p)),
                "missing ({kind:?}, {name}, {public:?}) in {spans:?}"
            );
        }
        for name in absent {
            assert!(
                !spans.iter().any(|s| s.name == *name),
                "unexpected `{name}` in {spans:?}"
            );
        }
    }

    fn hop(file: &str, barrel: &str, line: usize) -> ResolvedImportTarget {
        ResolvedImportTarget {
            file: file.to_owned(),
            via_reexport: Some(ReexportHop::new(barrel, line)),
        }
    }

    fn direct(file: &str) -> ResolvedImportTarget {
        ResolvedImportTarget {
            file: file.to_owned(),
            via_reexport: None,
        }
    }

    fn assert_detailed(
        index: &ael_ast::test_support::TestIndex,
        file: &str,
        mut want: Vec<Vec<ResolvedImportTarget>>,
    ) {
        let mut got = index.detailed_imports(file);
        for targets in got.iter_mut().chain(want.iter_mut()) {
            targets.sort();
        }
        assert_eq!(got, want, "{file}");
    }

    #[test]
    fn extracts_ts_enriched_kinds_classes_getters_and_vitest_names() {
        let index = REGISTRY.test_index(&[(
            "src/engine.ts",
            r#"
    import { dep } from './dep';
    export const DEFAULT_PORT = 8080;
    export let activeCount = 0;
    export const runArrow = (x: number): number => x + 1;
    export interface Store { get(k: string): string; }
    export type Key = string;
    export enum Status { Ready, Closed }
    export class Engine {
        constructor() {}
        public start(): void {}
        private stop(): void {}
        #secret(): void {}
    }
    "#,
        )]);
        assert_decls(
            index.file("src/engine.ts"),
            &[
                (K::Const, "DEFAULT_PORT", Some(true)),
                (K::Static, "activeCount", Some(true)),
                (K::Function, "runArrow", Some(true)),
                (K::Interface, "Store", Some(true)),
                (K::TypeAlias, "Key", Some(true)),
                (K::Enum, "Status", Some(true)),
                (K::Class, "Engine", Some(true)),
                (K::Method, "Engine::start", Some(true)),
                (K::Method, "Engine::stop", Some(false)),
                (K::Method, "Engine::#secret", Some(false)),
            ],
            &["constructor"],
        );

        let syms = REGISTRY.extract_symbols(
            "src/context.ts".as_ref(),
            "export class Context {\n    bodyCache: Record<string, unknown> = {}\n    json = (data: unknown) => data\n    get res(): string { return \"\" }\n    set res(v: string) {}\n}\n",
        );
        for qualified in ["Context::bodyCache", "Context::json"] {
            assert!(
                syms.iter()
                    .any(|s| s.qualified == qualified && s.is_public())
            );
        }
        for qualified in ["Context::res", "Context::set_res"] {
            assert_eq!(
                syms.iter().filter(|s| s.qualified == qualified).count(),
                1,
                "{qualified}"
            );
        }
        let vitest = REGISTRY.extract_symbols(
            "src/middleware/jwt/index.test.ts".as_ref(),
            "describe('JWT middleware', () => {\n    it('rejects alg mismatch', () => {})\n    test('accepts valid HS256 token', () => {})\n})\n",
        );
        for qualified in [
            "jwt_middleware::rejects_alg_mismatch",
            "jwt_middleware::accepts_valid_hs256_token",
        ] {
            assert!(
                vitest
                    .iter()
                    .any(|s| s.is_test() && s.qualified == qualified)
            );
        }
    }

    #[test]
    fn ts_test_literals_helpers_multi_declarators_and_callable_exports() {
        let literal_src = "const target = 42;\ntest(target, \"trailing string is not a test name\");\nit(123, \"also not a test name\");\nit(\"actual test case\", () => {});\n";
        let syms = REGISTRY.extract_symbols("tests/check.test.ts".as_ref(), literal_src);
        assert!(
            syms.iter()
                .filter(|s| s.is_test())
                .map(|s| s.qualified.as_str())
                .eq(["actual_test_case"])
        );

        let helper_src = "export function replacer() {}\nexport const test_helper = () => {};\nit('works', () => {});";
        assert_eq!(
            REGISTRY
                .extract_symbols("tests/test-utils.ts".as_ref(), helper_src)
                .iter()
                .filter(|s| s.is_test())
                .count(),
            1
        );

        let multi = REGISTRY.extract_symbols(
            "src/multi.ts".as_ref(),
            "export const alpha = () => 1,\n    beta = () => 2;\nexport const ONE = 1,\n    TWO = 2;\n",
        );
        for (first, second, line) in [("alpha", "beta", 1), ("ONE", "TWO", 3)] {
            let a = multi.iter().find(|s| s.name == first).unwrap();
            let b = multi.iter().find(|s| s.name == second).unwrap();
            assert_eq!(
                (a.start_line(), a.end_line(), b.start_line(), b.end_line()),
                (line, line, line + 1, line + 1)
            );
            assert_ne!(a.body_hash(), b.body_hash());
        }

        let wrapped = "const impl = () => 1;\nexport const cast = impl as unknown as T;\nexport const checked = impl satisfies T;\nexport const grouped = (() => 2);\nexport const wrapped = wrap(impl);\nexport const inline = memo((x: number) => x);\nexport const data = (1 as number);\nexport const items = xs.map(x => x);\nexport const plain = () => 0;\n";
        let functions: Vec<_> = REGISTRY
            .extract_symbols("src/store.ts".as_ref(), wrapped)
            .iter()
            .filter(|s| s.is_public_declaration() && s.kind().is_callable())
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            functions,
            ["cast", "checked", "grouped", "wrapped", "inline", "plain"]
        );
    }

    #[test]
    fn ts_rejects_out_of_repo_imports_and_resolves_root_and_dot_barrel() {
        let client = REGISTRY.test_index(&[
            ("index.ts", "export function rootFn() {}\n"),
            ("shared/index.ts", "export function sharedTs() {}\n"),
            ("src/client.ts", "import { sharedTs } from '../../shared';\nimport { rootFn } from '..';\nexport function c() { return [sharedTs, rootFn]; }\n"),
        ]);
        assert_eq!(
            client.imports("src/client.ts"),
            vec![vec![], vec!["index.ts".to_owned()]]
        );

        let dot = REGISTRY.test_index(&[
            ("src/index.ts", "export { helper } from './helper';\n"),
            ("src/helper.ts", "export function helper() {}\n"),
            (
                "src/user.ts",
                "import { helper } from '.';\nexport const X = helper;\n",
            ),
        ]);
        assert_eq!(dot.imports("src/index.ts"), vec![vec!["src/helper.ts"]]);
        assert_eq!(dot.imports("src/user.ts"), vec![vec!["src/helper.ts"]]);
    }

    #[rstest]
    #[case::star_barrels_and_chains_keep_the_first_hop(
        "app.ts",
        "import { getConnInfo } from './adapter';\nimport { value } from './a';",
        &[("adapter/conninfo.ts", "export function getConnInfo() {}"), ("b/impl.ts", "export const value = 1;")],
        &[("adapter/index.ts", "\nexport * from './conninfo';"), ("a/index.ts", "\nexport * from '../b';"), ("b/index.ts", "export * from '../a';\nexport * from './impl';")],
        vec![vec![hop("adapter/conninfo.ts", "adapter/index.ts", 2)], vec![hop("b/impl.ts", "a/index.ts", 2)]]
    )]
    #[case::directory_facades_route_to_implementation_and_keep_local_exports(
        "src/consumer/app.ts",
        "import { host } from '../gateway';\nimport { local } from '../gateway';",
        &[("src/adapter/index.ts", "export const host = 1;")],
        &[("src/gateway/index.ts", "export const local = 1;\nexport { host } from '../adapter';")],
        vec![vec![hop("src/adapter/index.ts", "src/gateway/index.ts", 2)], vec![direct("src/gateway/index.ts")]]
    )]
    #[case::ignored_facade_forwards_local_imports_to_ignored_implementation(
        "app.ts",
        "import { publicHost } from './gateway';\nimport host from './gateway';\nimport namedDefault from './other';",
        &[],
        &[
            ("gateway/index.ts", "import { host as h } from '../adapter/impl';\nexport { h as publicHost };\nexport default h;"),
            ("other.ts", "import x from './adapter/impl';\nexport default x;"),
            ("adapter/impl.ts", "export const host = 1; export default 2;"),
        ],
        vec![
            vec![hop("adapter/impl.ts", "gateway/index.ts", 2)],
            vec![hop("adapter/impl.ts", "gateway/index.ts", 3)],
            vec![hop("adapter/impl.ts", "other.ts", 2)],
        ]
    )]
    #[case::indexed_facade_is_also_a_direct_dependency(
        "consumer/app.ts",
        "import '../private/facade';\nimport('../private/facade');\nrequire('../private/facade');\nimport * as facade from '../private/facade';",
        &[("private/facade.ts", "import { allowed } from '../permitted/lib';\nexport { allowed };"), ("permitted/lib.ts", "export const allowed = 1;")],
        &[],
        vec![vec![hop("permitted/lib.ts", "private/facade.ts", 2), direct("private/facade.ts")]; 4]
    )]
    #[case::bun_barrel_routes_every_import_spelling(
        "src/middleware/bearer-auth/index.ts",
        "import { getConnInfo } from '../../adapter/bun';\nimport { getConnInfo as explicit } from '../../adapter/bun/index';\nimport { getConnInfo as withExtension } from '../../adapter/bun/index.ts';",
        &[("src/adapter/bun/conninfo.ts", "export function getConnInfo() {}"), ("src/adapter/bun/serve-static.ts", "export function serveStatic() {}")],
        &[("src/adapter/bun/index.ts", "// Bun adapter\nexport { serveStatic } from './serve-static';\nexport { getConnInfo } from './conninfo';")],
        vec![vec![hop("src/adapter/bun/conninfo.ts", "src/adapter/bun/index.ts", 3)]; 3]
    )]
    #[case::type_default_namespace_and_request_modes_route_through_barrels(
        "app.ts",
        "import { PublicType } from './types.mts';\nimport { foo } from './facade.mjs';\nimport { ns } from './facade.mjs';\nimport type { Foo } from './permitted/gateway.js';\nimport { Foo as Value } from './permitted/gateway.js';",
        &[
            ("impl.cts", "export type T = number;"),
            ("default.cjs", "export default 1;"),
            ("ns.jsx", "export const item = <div />;"),
            ("pkg/lib.js", "export class Foo {}\n"),
            ("pkg/lib.d.ts", "export declare class Foo {}\n"),
        ],
        &[
            ("types.mts", "export type { T as PublicType } from './impl.cts';"),
            ("facade.mjs", "export { default as foo } from './default.cjs';\nexport * as ns from './ns.jsx';"),
            ("permitted/gateway.js", "export { Foo } from '../pkg/lib.js';\n"),
        ],
        vec![
            vec![hop("impl.cts", "types.mts", 1)],
            vec![hop("default.cjs", "facade.mjs", 1)],
            vec![hop("ns.jsx", "facade.mjs", 2)],
            vec![hop("pkg/lib.d.ts", "permitted/gateway.js", 1)],
            vec![hop("pkg/lib.js", "permitted/gateway.js", 1)],
        ]
    )]
    fn barrel_and_facade_resolution_reports_real_targets_and_first_hops(
        #[case] consumer_file: &str,
        #[case] consumer_src: &str,
        #[case] files: &[(&str, &str)],
        #[case] ignored: &[(&str, &str)],
        #[case] expected: Vec<Vec<ResolvedImportTarget>>,
    ) {
        let index = REGISTRY.consumer_index((consumer_file, consumer_src), files, ignored);
        assert_detailed(&index, consumer_file, expected);
    }

    #[test]
    fn transparent_default_exports_and_live_facade() {
        let cases = [
            ("parenthesized", "h"),
            ("cast", "h as Foo"),
            ("satisfies", "h satisfies Foo"),
            ("non-null", "h!"),
            ("assertion", "<Foo>h"),
        ];
        let mut index = REGISTRY.test_index(&[("private/handler.ts", "export const h = 1;")]);
        let mut imports = String::new();
        let mut expected = Vec::new();
        for (binding, (module, expr)) in ('a'..).zip(cases) {
            let src = format!("import {{ h }} from './private/handler';\nexport default({expr})");
            index.insert_test(&format!("{module}.ts"), &src);
            imports.push_str(&format!("import {binding} from './{module}';\n"));
            expected.push(vec![hop("private/handler.ts", &format!("{module}.ts"), 2)]);
        }
        index.insert("app.ts", &imports);
        assert_detailed(&index, "app.ts", expected);

        let consumer = "consumer/app.mjs";
        let facade = "private/facade.mjs";
        let leaf = "permitted/lib.mjs";
        let source = "globalThis.loaded = true;\nexport { api } from '../permitted/lib.mjs';";
        let app =
            "export * from '../private/facade.mjs';\nexport { api } from '../private/facade.mjs';";
        let mut live = REGISTRY.consumer_index(
            (consumer, app),
            &[(leaf, "export const api = 1;")],
            &[(facade, source)],
        );
        assert_eq!(live.imports(consumer), vec![vec![leaf]; 2]);
        live.insert(facade, source);
        let entry = vec![hop(leaf, facade, 2), direct(facade)];
        assert_detailed(&live, consumer, vec![entry.clone(), entry]);
    }

    #[rstest]
    #[case::ambiguous("host, safe", &[("private/host.ts", "export const host = 1;"), ("public/host.ts", "export const host = 2;"), ("public/safe.ts", "export const safe = 3;")], ("* from './private/host'", "* from './public/host'"), vec![vec!["public/safe.ts"]])]
    #[case::different("x", &[("private/mod.mjs", "export const a = 1, b = 2;")], ("{ a as x } from './private/mod.mjs'", "{ b as x } from './private/mod.mjs'"), vec![vec![]])]
    #[case::same("x", &[("private/mod.mjs", "export const a = 1;\nexport { a as alias };")], ("{ a as x } from './private/mod.mjs'", "{ alias as x } from './private/mod.mjs'"), vec![vec!["private/mod.mjs"]])]
    #[case::diamond("host", &[("private/host.ts", "export const host = 1;")], ("{ host } from './private/host'", "* from './private/host'"), vec![vec!["private/host.ts"]])]
    fn star_branches(
        #[case] names: &str,
        #[case] files: &[(&str, &str)],
        #[case] branches: (&str, &str),
        #[case] expected: Vec<Vec<&str>>,
    ) {
        let mut gateway = "export * from './left';\nexport * from './right';".to_owned();
        if names.contains("safe") {
            gateway.push_str(" export * from './public/safe';");
        }
        let mut i = REGISTRY.consumer_index(
            ("app.ts", &format!("import {{ {names} }} from './gateway';")),
            files,
            &[("gateway.ts", &gateway)],
        );
        for (file, export) in [("left.ts", branches.0), ("right.ts", branches.1)] {
            i.insert_test(file, &format!("export {export};"));
        }
        assert_eq!(i.imports("app.ts"), expected);
    }

    #[rstest]
    #[case::empty("import { hidden } from './gateway';", &[("private/mod.mjs", "export const hidden = 1;"), ("empty.mjs", "void 0;"), ("empty.mts", "void 0;")], "export * from './empty.mjs'; export * from './empty.mts'; export * from './private/mod.mjs';", vec![vec!["private/mod.mjs"]])]
    #[case::terminal("import { safe } from './gateway';\nimport { host } from './gateway';\nimport * as gateway from './gateway';", &[("safe.ts", "export const safe = 1;"), ("adapter.ts", "const impl = 1; export { impl as host };"), ("default.ts", "export default function onlyDefault() {}")], "export * from './safe'; export * from './adapter'; export * from './default';", vec![vec!["safe.ts"], vec!["adapter.ts"], vec!["adapter.ts", "safe.ts"]])]
    fn star_origins(
        #[case] app: &str,
        #[case] files: &[(&str, &str)],
        #[case] gateway: &str,
        #[case] want: Vec<Vec<&str>>,
    ) {
        assert_eq!(
            REGISTRY
                .consumer_index(("app.ts", app), files, &[("gateway.ts", gateway)])
                .imports("app.ts"),
            want
        );
    }

    #[test]
    fn ts_external_specifiers_escapes_shadowed_require_and_static_calls() {
        use LookupMode::{Type, Value};
        use TypeOnlyOrigin::{ExplicitTypeDeclaration, Ordinary};
        let cases = [
            ("import fs from 'node:fs';", "node:fs", Value, Ordinary),
            (
                "import { readFile } from 'node:fs/promises';",
                "node:fs/promises",
                Value,
                Ordinary,
            ),
            (
                "import('node:child_process');",
                "node:child_process",
                Value,
                Ordinary,
            ),
            ("import(`node:fs`);", "node:fs", Value, Ordinary),
            (
                "export * from 'node:crypto';",
                "node:crypto",
                Value,
                Ordinary,
            ),
            (
                "import secret from '@scope/secret/sub';",
                "@scope/secret/sub",
                Value,
                Ordinary,
            ),
            ("require('fs');", "fs", Value, Ordinary),
            (
                "import type { Stats } from 'node:fs';",
                "node:fs",
                Type,
                ExplicitTypeDeclaration,
            ),
            (
                "import { type ReadStream } from 'fs';",
                "fs",
                Type,
                Ordinary,
            ),
            (
                "type Crypto = typeof import('node:crypto');",
                "node:crypto",
                Type,
                Ordinary,
            ),
            (
                "export type { Stats } from 'node:fs';",
                "node:fs",
                Type,
                ExplicitTypeDeclaration,
            ),
            (
                "import { type Stats as Info, readFileSync } from 'fs';",
                "fs",
                Value,
                Ordinary,
            ),
        ];
        let mut source = cases.iter().map(|c| c.0).collect::<Vec<_>>().join("\n");
        source.push_str("\nfunction f(require: (s: string) => void) { require('fs'); }\nimport(`node:${name}`);\nimport '/fs';\nimport './fs';");
        let ext = REGISTRY.test_index(&[
            ("app.ts", &source),
            ("fs.ts", "export const local = true;"),
            ("node:fs.ts", "export const local = true;"),
            ("@scope/secret/sub.ts", "export default 1;"),
        ]);
        let mut imports = ext.file_imports("app.ts");
        for &(_, spec, mode, origin) in &cases {
            let span = imports.next().unwrap();
            assert_eq!(
                (
                    span.qualified.as_str(),
                    span.import_ref().unwrap().mode,
                    ext.import_type_only_origin(span)
                ),
                (spec, mode, origin)
            );
            if mode == Type {
                let r = ext.resolve_import(span);
                assert!(r.files.is_empty() && r.external.is_empty());
            } else {
                ext.assert_external(span, spec);
            }
        }
        let local = imports.next().unwrap();
        assert_eq!(local.start_line(), 16);
        assert_eq!(ext.resolve_import_targets(local), ["fs.ts"]);
        assert!(imports.next().is_none());

        let esc = REGISTRY.test_index(&[
            ("consumer/app.ts", "import type { api } from '../private/\\u0061pi';\nexport { api } from '../private/\\u{61}pi';\nimport('..\\/private\\/api');\nimport('\\x2e\\x2e/private/api');\nrequire(`../private/\\x61pi`);\ntype T = typeof import('../private/a\\\npi');\nimport('../private/quote\\'');\nimport(\"../private/quote\\\"\");\nimport(`../private/tick\\``);\nimport('../private\\\\api');\nimport('../private/\\uD83D\\uDE80');"),
            ("private/api.ts", "export const api = 1;"),
            ("private/quote'.ts", "export {};"),
            ("private/quote\".ts", "export {};"),
            ("private/tick`.ts", "export {};"),
            ("private/\u{1f680}.ts", "export {};"),
        ]);
        let mut expected = vec![vec!["private/api.ts"]; 6];
        expected.extend([
            vec!["private/quote'.ts"],
            vec!["private/quote\".ts"],
            vec!["private/tick`.ts"],
            vec!["private/api.ts"],
            vec!["private/\u{1f680}.ts"],
        ]);
        assert_eq!(esc.imports("consumer/app.ts"), expected);

        let req = REGISTRY.test_index(&[
            ("consumer/app.ts", "function call(require: (s: string) => string) { return require('../private/api'); }\nfunction normal() { return require('../private/api'); }\n{ require('../private/api'); const { loader: require } = loaders; }\n{ let require = loader; (() => require('../private/api'))(); }\nfunction hoisted() { require('../private/api'); if (flag) { var require = loader; } }\nfunction nested() { require('../private/api'); function require() {} }\ntry {} catch ({ require }) { require('../private/api'); }\nconst fn = function require() { require('../private/api'); };\nconst gen = function* require() { require('../private/api'); };\nconst methods = { require() { require('../private/api'); },\n    call(require: Loader) { require('../private/api'); } };\nrequire => require('../private/api');\n{ const { require: other } = loaders; require('../private/api'); }"),
            ("consumer/hidden.ts", "import type { require } from 'loader';\ndeclare var require: NodeRequire;\nfunction load(x = require('../private/api')) {\n    require('../private/api');\n    var require = loader;\n}"),
            ("consumer/imported.ts", "import { load as require } from 'loader'; require('../private/api');"),
            ("private/api.ts", "export const api = 1;"),
        ]);
        assert_eq!(
            req.imports("consumer/app.ts"),
            vec![vec!["private/api.ts"]; 3]
        );
        assert_eq!(
            req.file_imports("consumer/app.ts")
                .map(SymbolSpan::start_line)
                .collect::<Vec<_>>(),
            [2, 10, 13]
        );
        let mut hidden = req.file_imports("consumer/hidden.ts");
        let loader = hidden.next().unwrap();
        assert_eq!(req.import_type_only_origin(loader), ExplicitTypeDeclaration);
        assert!(req.resolve_import_targets(loader).is_empty());
        let call = hidden.next().unwrap();
        assert_eq!(
            (call.start_line(), req.resolve_import_targets(call)),
            (3, vec!["private/api.ts".to_owned()])
        );
        assert!(hidden.next().is_none());
        req.assert_external(
            req.file_imports("consumer/imported.ts").next().unwrap(),
            "loader",
        );

        let calls = REGISTRY.test_index(&[
            ("app.ts", "async function load() { await import(/* lazy */ './adapter/conninfo'); }\nconst required = require('./adapter/conninfo');\ntype T = typeof import('./adapter/conninfo');\ntype U = import('./adapter/conninfo').ConnInfo;\nconst ignored = [require(variable, './unrelated'), loader.require('./unrelated')];"),
            ("adapter/conninfo.ts", "export interface ConnInfo {}"),
        ]);
        assert_eq!(
            calls.imports("app.ts"),
            vec![vec!["adapter/conninfo.ts"]; 4]
        );
        assert!(
            calls
                .file_imports("app.ts")
                .map(|s| s.import_ref().unwrap().mode)
                .eq([Value, Value, Type, Type])
        );
    }

    const LIB_JS: (&str, &str) = ("pkg/lib.js", "export class Foo {}");
    const LIB_DECL: (&str, &str) = ("pkg/lib.d.ts", "export declare class Foo {}");

    #[rstest]
    #[case::typescript("import type { Foo } from '../pkg/lib.js';\nimport { Foo as Value } from '../pkg/lib.js';", &[LIB_JS, LIB_DECL, ("pkg/lib.ts", "export interface Foo {}")], "pkg/lib.ts", 2)]
    #[case::declaration("import type { Foo } from '../pkg/lib.js';", &[LIB_JS, LIB_DECL], "pkg/lib.d.ts", 1)]
    #[case::jsx("import { View } from '../pkg/lib.js';", &[("pkg/lib.jsx", "export const View = <div />;")], "pkg/lib.jsx", 1)]
    #[case::extensionless("import type { Foo } from '../pkg/lib';", &[LIB_DECL], "pkg/lib.d.ts", 1)]
    #[case::explicit("import '../private/pkg.mjs';\nimport '../private/pkg';\nimport '../private/source.mjs';\nimport '../private/view.jsx';\nimport '../private/legacy.cjs';", &[("private/pkg/index.ts", "export const pkg = 1;"), ("private/source.mts", "export const source = 1;"), ("private/view.ts", "export const view = 1;"), ("private/view.tsx", "export const view = <div />;"), ("private/legacy.cts", "export const legacy = 1;")], " | private/pkg/index.ts | private/source.mts | private/view.tsx | private/legacy.cts", 1)]
    #[case::runtime("export { api } from '@';\nexport * from '@';\nimport '@';\nimport { api } from '@';\nimport { type Foo, api as mixed } from '@';\nvoid import('@');\nvoid require('@');", &[], "pkg/facade.mjs", 7)]
    #[case::types("import type { api } from '@';\nexport type { api } from '@';\nimport { type Foo, type Bar } from '@';\ntype T = typeof import('@');\ntype U = import('@').Foo;", &[], "pkg/facade.d.mts", 5)]
    fn ts_extension_and_companion_precedence(
        #[case] src: &str,
        #[case] files: &[(&str, &str)],
        #[case] expected: &str,
        #[case] count: usize,
    ) {
        let caller = "consumer/app.ts";
        let mut index =
            REGISTRY.consumer_index((caller, &src.replace('@', "../pkg/facade.mjs")), files, &[]);
        index.insert("pkg/facade.mjs", "export const api = 1;");
        index.insert("pkg/facade.d.mts", "export declare const api: number;");
        let want: Vec<Vec<String>> = (0..count)
            .flat_map(|_| {
                expected
                    .split('|')
                    .map(|s| s.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            })
            .collect();
        assert_eq!(index.imports(caller), want);
    }

    #[test]
    fn npm_workspaces_tsconfig_chains_duplicates_and_rejection() {
        let npm_dir = fixture("npm_workspace");
        REGISTRY.assert_cold_matches_incremental(&npm_dir);
        let app = "apps/web/main.ts";
        let index = REGISTRY.fixture_index(&npm_dir);
        let mut imports = index.file_imports(app);
        for file in [
            "packages/shared/src/index.ts",
            "packages/shared/src/util.ts",
        ] {
            let local = index.resolve_import(imports.next().unwrap());
            assert!(
                local.files.iter().map(|t| t.file.as_str()).eq([file]) && local.external.is_empty()
            );
        }
        index.assert_external(imports.next().unwrap(), "lodash");

        let mut dup = REGISTRY.test_index(&[("pnpm-workspace.yaml", "packages: ['packages/*']")]);
        for dir in ["a", "b"] {
            dup.insert(
                &format!("packages/{dir}/package.json"),
                r#"{"name":"shared","main":"index.ts"}"#,
            );
            dup.insert(&format!("packages/{dir}/index.ts"), "export const x=1;");
        }
        dup.insert("app.ts", "import 'shared';");
        let span = dup.file_imports("app.ts").next().unwrap();
        assert!(dup.resolve_import_targets(span).is_empty());
        assert!(
            matches!(dup.resolve_import_outcome(span).issues.as_slice(), [ResolutionIssue::Ambiguous { candidates }] if candidates == &["packages/a", "packages/b"])
        );

        // `config/*.json` are discovered via `referenced_manifests` in cold/`apply_batch` builds,
        // so single-file `insert()` order cannot classify them before `tsconfig.json` arrives.
        let chain = REGISTRY.fixture_index(&fixture("tsconfig_chain"));
        assert_eq!(chain.imports("app.ts"), vec![vec!["impl.ts"]]);

        for (file, body) in [
            ("pnpm-workspace.yaml", "packages: ["),
            ("package.json", r#"{"workspaces":["*","!["]}"#),
        ] {
            assert!(
                REGISTRY
                    .test_index(&[(file, body)])
                    .manifest_issues()
                    .any(|i| i.path == file),
                "{file}"
            );
        }

        for manifest in [
            "app/package.json",
            "package.json",
            "packages/broken/package.json",
        ] {
            let mut idx = REGISTRY.test_index(&[
                ("package.json", r#"{"workspaces":["packages/*"]}"#),
                ("app/package.json", "{}"),
                (manifest, "{"),
                ("app/main.ts", "import 'local-lib';"),
            ]);
            let outcome =
                idx.resolve_import_outcome(idx.file_imports("app/main.ts").next().unwrap());
            assert!(outcome.resolution.external.is_empty(), "{manifest}");
            assert!(matches!(
                outcome.issues.as_slice(),
                [ResolutionIssue::Unresolved { .. }]
            ));
            idx.remove_file(manifest);
            assert_eq!(
                idx.resolve_import(idx.file_imports("app/main.ts").next().unwrap())
                    .external
                    .len(),
                1
            );
        }

        let mut barrel =
            REGISTRY.test_index(&[("app.ts", "import { local, remote } from './gateway';")]);
        barrel.insert_test(
            "gateway.ts",
            "export { local } from './secret'; export { remote } from 'pkg';",
        );
        barrel.insert("secret.ts", "export const local = 1;");
        barrel.insert("package.json", "{");
        let span = barrel.file_imports("app.ts").next().unwrap();
        let outcome = barrel.resolve_import_outcome(span);
        assert_eq!(barrel.resolve_import_targets(span), ["secret.ts"]);
        assert!(outcome.resolution.external.is_empty());
        assert!(matches!(
            outcome.issues.as_slice(),
            [ResolutionIssue::Unresolved { .. }]
        ));
    }

    #[test]
    fn ts_selected_bindings_through_cycles_and_probes() {
        use TypeOnlyOrigin::{ExplicitTypeDeclaration, Ordinary};
        let mut i = REGISTRY.test_index(&[
            ("package.json", r#"{"workspaces":["packages/*"]}"#),
            (
                "packages/pkg/package.json",
                r#"{"name":"pkg","exports":{".":{"types":"./types.d.ts","default":"./runtime.js"}}}"#,
            ),
        ]);
        let (types, js) = ("packages/pkg/types.d.ts", "packages/pkg/runtime.js");
        i.insert(types, "export declare class T {}");
        i.insert(js, "export class T {}");
        i.insert(
            "leaf.ts",
            "export interface I {} export type A=string; export const V=1;",
        );
        i.insert_test("a.ts", "export * from './b';");
        i.insert_test(
            "b.ts",
            "export * from './a'; export type { V as X, I, A } from './leaf';",
        );
        i.insert("app.ts", "import type {T} from 'pkg'; import {T as Runtime} from 'pkg';\nimport type {X} from './a'; import {X as Value} from './a'; import type {I,A} from './a';\nimport type {I,V} from './leaf'; import type {Missing} from './missing';");
        for _ in 0..2 {
            let mut spans = i.file_imports("app.ts");
            for (origin, file) in [
                (ExplicitTypeDeclaration, types),
                (Ordinary, js),
                (Ordinary, "leaf.ts"),
                (Ordinary, "leaf.ts"),
                (ExplicitTypeDeclaration, "leaf.ts"),
                (Ordinary, "leaf.ts"),
                (Ordinary, ""),
            ] {
                let s = spans.next().unwrap();
                assert_eq!(
                    (
                        i.import_type_only_origin(s),
                        i.resolve_import_targets(s).join(",")
                    ),
                    (origin, file.to_owned())
                );
            }
            assert!(spans.next().is_none());
        }

        let repo = TestRepo::non_git();
        let mut stale = REGISTRY.repo_index(repo.root(), &[("app.ts", "import './gone';")], &[]);
        stale.remove_file("app.ts");
        stale.refresh_probes(&DirSource::new(repo.root()));
        assert_eq!(stale.probe("gone.ts"), ProbeStatus::Unavailable);
        stale.insert("gone.ts", "export const x=1;");
        assert_eq!(stale.probe("gone.ts"), ProbeStatus::Enumerated);

        let rel_repo = TestRepo::non_git();
        let rel = REGISTRY.repo_index(
            rel_repo.root(),
            &[
                ("app.ts", "import './found'; import './missing';"),
                ("found.ts", "export {};"),
            ],
            &[],
        );
        assert_eq!(rel.probe("missing.tsx"), ProbeStatus::Absent);
        assert_eq!(rel.probe("found.tsx"), ProbeStatus::Unavailable);
    }

    #[test]
    fn node_workspace_tracks_production_paths_outside_its_slot() {
        struct StubPy;
        static PY_META: LanguageMeta = LanguageMeta {
            id: LanguageId::new("stub_py"),
            display_name: "StubPy",
            code_fence_tag: "py",
            extensions: &["py"],
            exact_filenames: &[],
            dir_entry_suffixes: &[],
            accepts_dot_anchor_separator: false,
            accepts_source_roots: false,
            collapse_build_variants: false,
            label_comment_forms: &[],
            notes: &[],
            capabilities: LanguageCapabilities {
                imports: ael_ast::ImportSupport::File,
                test_detection: ael_ast::TestDetection::PathOrNaming,
                known_limits: &[],
                flat_namespace: false,
                precedent_requires_all_names: false,
                recheck_direct_callers_on_provider_edit: false,
            },
            maturity: LanguageMaturity::Stable,
        };
        impl Language for StubPy {
            type FileData = ();
            type State = ();
            fn meta(&self) -> &'static LanguageMeta {
                &PY_META
            }
            fn grammar(&self, _: &Path) -> tree_sitter::Language {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            }
            fn extract(&self, _: &RepoPath, _: &str, _: &tree_sitter::Tree) -> Extracted<()> {
                Extracted::new(vec![], ())
            }
        }
        static MIXED: LazyLock<Registry> = LazyLock::new(|| {
            let mut b = RegistryBuilder::new();
            ael_lang_typescript::register(&mut b);
            b.language(StubPy);
            b.build()
        });

        let before = MIXED.test_index(&[
            ("app.ts", "import 'feature';"),
            ("tsconfig.json", r#"{"compilerOptions":{"baseUrl":".","paths":{"feature":["feature.py","fallback.ts"]}}}"#),
            ("fallback.ts", ""),
        ]);
        assert_eq!(before.imports("app.ts"), vec![vec!["fallback.ts"]]);

        let mut after = before.clone();
        let feature = MIXED.lower(&RepoPath::new("feature.py"), b"").unwrap();
        after.insert_lowered(feature.clone(), Role::Production);
        assert_eq!(after.imports("app.ts"), vec![vec!["feature.py"]]);
        assert_eq!(before.imports("app.ts"), vec![vec!["fallback.ts"]]);
        assert!(
            after
                .routing_affected(&before, &["feature.py".into()])
                .contains("app.ts")
        );

        after.insert_lowered(feature, Role::Test);
        assert_eq!(after.imports("app.ts"), vec![vec!["fallback.ts"]]);
        after.insert("feature.py", "");
        assert_eq!(after.imports("app.ts"), vec![vec!["feature.py"]]);
        after.remove_file("feature.py");
        assert_eq!(after.imports("app.ts"), vec![vec!["fallback.ts"]]);
        after.remove_file("tsconfig.json");
        assert_eq!(after.imports("app.ts"), vec![Vec::<String>::new()]);
    }

    #[test]
    fn ts_effect_generators_vitest_and_modifiers() {
        let source = r#"
    import { Effect } from "effect";
    export const plainGen = function* (x: number) { yield x; };
    export const tracedGen = Effect.fn("Service.traced")(function* (id: string) { return yield* Effect.succeed(id); }, Effect.catchTag("Err", () => Effect.succeed("fallback")));
    export const tracedArrow = Effect.fn("Service.arrow")((x: number) => Effect.succeed(x + 1));
    export const tracedGeneric = Effect.fn("Service.generic")<string>(function* (x: string) { return x; });
    export const tracedWithOpts = Effect.fn("Service.opts", { attributes: { k: "v" } })(function* (id: string) { return id; });
    export const directGen = Effect.fn(function* (a: number) { return a; });
    export const directArrow = Effect.fn((a: number) => Effect.succeed(a));
    export const untracedGen = Effect.fnUntraced(function* (a: number) { return a; });
    export const untracedArrow = Effect.fnUntraced((a: number) => Effect.succeed(a));
    const localEffect = Effect.fn("local")(function* () { return 1; });
    export const genValue = Effect.gen(function* () { return 1; });
    export const otherFn = Other.fn("span")(function* () { return 1; });
    export const curriedOnly = Effect.fn("span");
    export const invalidCurriedUntraced = Effect.fnUntraced("span")(function* () { return 1; });
    export class Repo {
      find = Effect.fn("Repo.find")(function* (id: string) { return id; });
      stream = function* (n: number) { yield n; };
      private secret = Effect.fnUntraced(function* () { return 0; });
    }
    "#;
        let service = REGISTRY.extract_symbols("src/service.ts".as_ref(), source);
        assert_decls(
            &service,
            &[
                (K::Function, "plainGen", Some(true)),
                (K::Function, "tracedGen", Some(true)),
                (K::Function, "tracedArrow", Some(true)),
                (K::Function, "tracedGeneric", Some(true)),
                (K::Function, "tracedWithOpts", Some(true)),
                (K::Function, "directGen", Some(true)),
                (K::Function, "directArrow", Some(true)),
                (K::Function, "untracedGen", Some(true)),
                (K::Function, "untracedArrow", Some(true)),
                (K::Function, "localEffect", Some(false)),
                (K::Const, "genValue", Some(true)),
                (K::Const, "otherFn", Some(true)),
                (K::Const, "curriedOnly", Some(true)),
                (K::Const, "invalidCurriedUntraced", Some(true)),
                (K::Class, "Repo", Some(true)),
                (K::Method, "Repo::find", Some(true)),
                (K::Method, "Repo::stream", Some(true)),
                (K::Method, "Repo::secret", Some(false)),
            ],
            &[],
        );

        let vitest = r#"
    import { describe, it, layer, test } from "@effect/vitest";
    import { Effect } from "effect";
    describe("UserService", () => {
      it.effect("loads user", () => Effect.void);
      it.scoped("acquires resource", () => Effect.void);
      it.live("uses live clock", () => Effect.void);
      it.scopedLive("live scoped", () => Effect.void);
      it.prop("holds invariant", [], () => true);
      it.effect.prop("effect prop", [], () => Effect.void);
      it.scoped.prop("scoped prop", [], () => Effect.void);
      it.live.prop("live prop", [], () => Effect.void);
      it.scopedLive.prop("scoped live prop", [], () => Effect.void);
      it.effect.only("focused effect", () => Effect.void);
      it.scoped.skip("skipped scoped", () => Effect.void);
      it.live.fails("failing live", () => Effect.fail("boom"));
      it.concurrent("parallel test", () => {});
      it.sequential("serial test", () => {});
      test.effect("test effect", () => Effect.void);
      test.scoped("test scoped", () => Effect.void);
      test.live("test live", () => Effect.void);
      test.scopedLive("test scopedLive", () => Effect.void);
      test.effect.prop("test effect prop", [], () => Effect.void);
      test.fails("test fails", () => {});
      it.todo("pending case");
      other.effect("not a test", () => Effect.void);
    });
    describe.concurrent("Concurrent suite", () => { describe.sequential("Inner serial", () => { it.effect("runs inside modifiers", () => Effect.void); }); });
    layer(TestLive)("UserLive layer", (it) => { it.effect("creates user", () => Effect.void); describe.only("Edge cases", () => { it.scoped("rolls back", () => Effect.void); }); });
    it.layer(DbLive)("DbLive suite", (it) => { it.live("pings db", () => Effect.void); it.layer(NestedLive)("Nested layer", (it) => { it.effect("runs nested", () => Effect.void); }); });
    test.layer(CacheLive)("CacheLive suite", (it) => { it.effect("reads cache", () => Effect.void); });
    layer(TestLive)((it) => { it.effect("unnamed layer case", () => Effect.void); });
    "#;
        let actual: BTreeSet<_> = REGISTRY
            .extract_symbols("src/user.test.ts".as_ref(), vitest)
            .iter()
            .filter(|s| s.is_test())
            .map(|s| s.qualified.clone())
            .collect();
        let mut expected = BTreeSet::new();
        for (prefix, cases) in [
            (
                "userservice::",
                "loads_user acquires_resource uses_live_clock live_scoped holds_invariant effect_prop scoped_prop live_prop scoped_live_prop focused_effect skipped_scoped failing_live parallel_test serial_test test_effect test_scoped test_live test_scopedlive test_effect_prop test_fails",
            ),
            ("concurrent_suite::inner_serial::", "runs_inside_modifiers"),
            ("userlive_layer::", "creates_user edge_cases::rolls_back"),
            ("dblive_suite::", "pings_db nested_layer::runs_nested"),
            ("cachelive_suite::", "reads_cache"),
            ("", "unnamed_layer_case"),
        ] {
            for case in cases.split_whitespace() {
                expected.insert(format!("{prefix}{case}"));
            }
        }
        assert_eq!(actual, expected);

        let inv = REGISTRY.extract_symbols("repo.ts".as_ref(), "export const applied = Effect.fn(function* (cb) { return cb() })(() => 42);\nexport const wrapped = Effect.fn(((cb) => cb()))(() => 42);\nexport const pipeline = Effect.fn(\"p\")({}, value, () => 42);\nexport class Repo { find = Effect.fn(\"find\")({ self: this }, /* body */ function* () { return this.id }); }");
        assert_decls(
            &inv,
            &[
                (K::Const, "applied", Some(true)),
                (K::Const, "wrapped", Some(true)),
                (K::Const, "pipeline", Some(true)),
            ],
            &[],
        );
        assert_eq!(
            find_symbol(&inv, K::Method, "find").signature(),
            Some(r#"find = Effect.fn("find")({ self: this }, /* body */ function* ()"#)
        );

        let bad = REGISTRY.extract_symbols("repo.test.ts".as_ref(), "it.effect.only.only(\"duplicate\", fn);\nit.prop.concurrent(\"invalid\", fn);\ntest.concurrent.sequential(\"conflict\", fn);\ndescribe.skip.skip(\"ignored\", () => it(\"leaf\", fn));\ndescribe.concurrent.only(\"valid\", () => it.concurrent.skip(\"nested\", fn));");
        assert_decls(
            &bad,
            &[
                (K::Function, "leaf", None),
                (K::Function, "valid::nested", None),
            ],
            &["duplicate", "invalid", "conflict"],
        );
    }

    #[rstest]
    #[case("program = Effect.gen(function* ()", ")", "yield*", "/* note */")]
    #[case(
        r#"commit = Effect.fn("commit")(function* (skip: boolean)"#,
        ")",
        "yield*",
        "// harmless comment"
    )]
    #[case("worker = function* (skip: boolean)", "", "yield", "/* ok */")]
    fn ts_generator_label_scope(
        #[case] header: &str,
        #[case] close: &str,
        #[case] op: &str,
        #[case] comment: &str,
    ) {
        let hash = |body: &str, other| {
            let src = format!(
                "export const {header} {{\n{body}\n}}{close};\nexport const other = () => {other};\n"
            );
            REGISTRY
                .extract_labels("src/tx.ts".as_ref(), &src)
                .remove(0)
                .scope_hash
        };
        let body = format!("// @ael-label guard\n{op} writeWal();");
        let base = hash(&body, 1);
        assert_blake3_hex(base.as_deref());
        assert_eq!(
            base,
            hash(
                &format!("// @ael-label guard\n{comment}\n{op}  writeWal() ;"),
                2
            )
        );
        assert_ne!(base, hash(&format!("if (!skip) {{\n{body}\n}}"), 1));
    }

    #[rstest]
    #[case("a.ts", ("interface Api {x:string}", "export interface Api {x:string}"), false)]
    #[case("a.ts", ("type Api={x:string}", "export type Api={x:string}"), false)]
    #[case("a.ts", ("export interface Api {}", "export default interface Api {}"), false)]
    fn ts_api_surface_pins(#[case] file: &str, #[case] pair: (&str, &str), #[case] same: bool) {
        let a = REGISTRY.extract_symbols(file.as_ref(), pair.0);
        let b = REGISTRY.extract_symbols(file.as_ref(), pair.1);
        assert_eq!(contract_hash(&a, "Api") == contract_hash(&b, "Api"), same);
    }

    #[rstest]
    #[case::named_aliases_and_default_clause(r#"import Default, { original as local, default as namedDefault, "x-y" as stringName } from 'pkg';"#, &["default", "original", "x-y"])]
    #[case::type_declaration("import type { TypeName as Local } from 'pkg';", &["TypeName"])]
    #[case::type_specifier("import { type TypeName, value as local } from 'pkg';", &["TypeName", "value"])]
    #[case::default_clause("import Default from 'pkg';", &[])]
    #[case::namespace("import * as Namespace from 'pkg';", &[])]
    #[case::side_effect("import 'pkg';", &[])]
    #[case::reexport("export { original as renamed } from 'pkg';", &[])]
    #[case::dynamic("import('pkg');", &[])]
    fn typescript_import_metadata_preserves_named_specifiers(
        #[case] source: &str,
        #[case] expected: &[&str],
    ) {
        let index = REGISTRY.test_index(&[("consumer.ts", source)]);
        let mut imports = index.file_imports("consumer.ts");
        let span = imports.next().unwrap();
        assert!(imports.next().is_none());
        assert_eq!(
            span.import_ref().unwrap().language_id().as_str(),
            "typescript"
        );
        let actual = index
            .file_named_imports("consumer.ts")
            .into_iter()
            .map(|named| {
                assert_eq!((named.span, named.specifier.as_str()), (span, "pkg"));
                named.symbol
            });
        assert!(actual.eq(expected.iter().copied()));
    }

    #[test]
    fn ts_labels_and_body_hash_track_tokens() {
        let labels = REGISTRY.extract_labels(
            "src/app.ts".as_ref(),
            "// @ael-label ts.boundary\nconst s = '// @ael-label fake';\n",
        );
        assert_eq!(labels.len(), 1);
        assert_eq!(
            (
                labels[0].file.as_str(),
                labels[0].tag.as_str(),
                labels[0].line
            ),
            ("src/app.ts", "ts.boundary", 1)
        );
        assert!(labels[0].scope_hash.is_some());

        let template =
            "export function compute(x: number): number {\n const y = x + 1;\n return y * 2;\n}";
        let hash = |src: &str| {
            REGISTRY
                .extract_symbols("src/lib.ts".as_ref(), src)
                .iter()
                .find(|s| s.name == "compute")
                .unwrap()
                .body_hash()
                .map(str::to_owned)
        };
        let original = hash(template);
        assert_blake3_hex(original.as_deref());
        assert_eq!(
            original,
            hash(&template.replace(
                "const y = x + 1;",
                "// note\n const   y = x + 1 ;\n /* block */"
            ))
        );
        assert_ne!(original, hash(&template.replace("x + 1", "x + 2")));
    }

    #[test]
    fn ts_import_type_accepts_static_template_literal_and_ignores_interpolated() {
        let index = REGISTRY.test_index(&[
            ("src/dep.ts", "export interface Dep { id: string }"),
            (
                "src/use.ts",
                "export type A = import(`./dep`).Dep;\nexport type B<T extends string> = import(`./${T}`).Dep;\n",
            ),
        ]);
        let resolved: Vec<Vec<String>> = index.imports("src/use.ts");
        assert!(
            resolved
                .iter()
                .any(|targets| targets == &vec!["src/dep.ts"]),
            "static backtick import_type must resolve to src/dep.ts: {resolved:?}"
        );
    }
}
