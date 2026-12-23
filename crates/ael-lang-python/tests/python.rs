use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ael_ast::{IndexConfig, Registry, RegistryBuilder, SymbolIndex, SymbolKind};
use rstest::rstest;

static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    let mut b = RegistryBuilder::new();
    ael_lang_python::register(&mut b);
    b.build()
});

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn targets(index: &SymbolIndex, file: &str) -> Vec<Vec<String>> {
    index
        .file_imports(file)
        .map(|s| index.resolve_import_targets(s))
        .collect()
}

#[rstest]
#[case("a/pkg/__init__.py")]
#[case("a/pkg.py")]
fn concrete_python_prefix_blocks_later_children(#[case] parent: &str) {
    let mut index = SymbolIndex::new(&REGISTRY);
    let config = IndexConfig::from_exclude_patterns_in(REGISTRY.schema(), &[])
        .try_with_source_roots(&[("python".into(), vec!["a".into(), "b".into()])].into())
        .unwrap();
    index.set_source_roots(config.source_roots());
    index.insert("app.py", "import pkg.sub\nfrom pkg import sub\n");
    index.insert("b/pkg/sub.py", "");
    index.insert("a/pkg/other.py", "");
    assert_eq!(targets(&index, "app.py")[0], ["b/pkg/sub.py"]);
    index.insert(parent, "");
    let routes = targets(&index, "app.py");
    assert!(routes[0].is_empty());
    assert_eq!(routes[1], [parent]);
}

#[test]
fn python_declarations_labels_and_pyproject_roots() {
    let fixture = fixture("pyproject_billing");
    REGISTRY.assert_cold_matches_incremental(&fixture);
    let index = REGISTRY.fixture_index(&fixture);
    assert_eq!(
        targets(&index, "src/billing/api.py"),
        [vec!["src/billing/ledger.py"], vec![]]
    );
    let post = index.resolve("Ledger.post").next().unwrap();
    assert_eq!(post.kind(), SymbolKind::Method);
    assert!(post.is_public());
    let labels = REGISTRY.extract_labels(
        Path::new("src/billing/ledger.py"),
        "def post(x):\n    # @ael-label audit\n    return x\n",
    );
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].tag, "audit");
    assert!(labels[0].scope_hash.is_some());
}

mod suite {
    use super::{REGISTRY, fixture};

    use std::collections::{BTreeMap, BTreeSet};

    use ael_ast::{
        ReexportHop, RepoPath, ResolvedImportTarget, SymbolKind as K, SymbolSpan,
        TypeOnlyOrigin::*, test_support::assert_blake3_hex,
    };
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

    fn names(list: &[&str]) -> Option<Vec<String>> {
        Some(list.iter().map(|name| (*name).to_owned()).collect())
    }

    #[test]
    fn extracts_python_enriched_kinds_and_relative_imports() {
        let index = REGISTRY.test_index(&[(
            "app/service.py",
            r#"
    from pkg import util
    MAX_RETRIES = 3
    cache_state = {}
    type UserId = int
    class Service:
        def serve(self):
            inner_const = 1
            return inner_const
        def _internal(self):
            pass
    def entrypoint():
        pass
    "#,
        )]);
        assert_decls(
            index.file("app/service.py"),
            &[
                (K::Const, "MAX_RETRIES", Some(true)),
                (K::Static, "cache_state", Some(true)),
                (K::TypeAlias, "UserId", Some(true)),
                (K::Class, "Service", Some(true)),
                (K::Method, "Service::serve", Some(true)),
                (K::Method, "Service::_internal", Some(false)),
                (K::Function, "entrypoint", Some(true)),
            ],
            &["inner_const"],
        );

        let rel = REGISTRY.test_index(&[
            ("pkg/__init__.py", "def init_fn(): pass\n"),
            ("pkg/sibling.py", "def sib(): pass\n"),
            (
                "pkg/mod.py",
                "from . import sibling\nfrom . import init_fn\nclass C:\n    @staticmethod\n    def make(): pass\n",
            ),
        ]);
        let by_line: Vec<(String, BTreeSet<String>)> = rel
            .file_imports("pkg/mod.py")
            .map(|s| {
                (
                    s.imported_module().into_owned(),
                    rel.resolve_import_targets(s).into_iter().collect(),
                )
            })
            .collect();
        assert_eq!(
            by_line,
            vec![
                (".sibling".into(), BTreeSet::from(["pkg/sibling.py".into()])),
                (
                    ".init_fn".into(),
                    BTreeSet::from(["pkg/__init__.py".into()])
                ),
            ]
        );
        assert_decls(rel.file("pkg/mod.py"), &[(K::Method, "C::make", None)], &[]);
    }

    #[test]
    fn python_rejects_out_of_repo_relative_imports() {
        let index = REGISTRY.test_index(&[
            ("shared/__init__.py", "def shared_py(): pass\n"),
            ("src/client.py", "from ...shared import shared_py\nfrom ..shared import shared_py as ok_py\ndef c(): return ok_py\n"),
        ]);
        let targets = |pred: fn(&str) -> bool| -> BTreeSet<String> {
            index
                .file_imports("src/client.py")
                .filter(|s| pred(&s.name))
                .flat_map(|s| index.resolve_import_targets(s))
                .collect()
        };
        assert!(targets(|n| n.starts_with("...")).is_empty());
        assert_eq!(
            targets(|n| n.starts_with("..") && !n.starts_with("...")),
            BTreeSet::from(["shared/__init__.py".into()])
        );
    }

    #[test]
    fn python_named_imports_route_through_ignored_src_package_barrels() {
        let caller = "app.py";
        let barrel = "src/pkg/__init__.py";
        let nested = "src/pkg/inner/__init__.py";
        let index = REGISTRY.consumer_index(
            (caller, "from pkg import secret as chosen\nfrom pkg import inner\nfrom pkg.sub import secret\nimport pkg as api\napi.secret()\nfrom pathlib import Path\n"),
            &[
                ("src/pkg/sub.py", "def secret(): pass\n"),
                ("src/pkg/other/mod.py", "def walk(): pass\n"),
                ("src/pkg/noise.py", "def unused(): pass\n"),
                ("src/pkg/pathlib.py", "class Path: pass\n"),
            ],
            &[
                (barrel, "from .sub import secret\nfrom . import inner\nfrom .noise import unused\n__all__ = ['secret', 'inner']\n"),
                (nested, "from ..other.mod import walk\nfrom .. import inner\n"),
            ],
        );
        assert!(index.file(barrel).is_empty() && index.file(nested).is_empty());
        assert_detailed(
            &index,
            caller,
            vec![
                vec![hop("src/pkg/sub.py", "src/pkg/__init__.py", 1)],
                vec![hop("src/pkg/other/mod.py", "src/pkg/__init__.py", 2)],
                vec![direct("src/pkg/sub.py")],
                vec![
                    direct("src/pkg/__init__.py"),
                    hop("src/pkg/noise.py", "src/pkg/__init__.py", 3),
                    hop("src/pkg/other/mod.py", "src/pkg/__init__.py", 2),
                    hop("src/pkg/sub.py", "src/pkg/__init__.py", 1),
                ],
                vec![],
            ],
        );
    }

    #[rstest]
    #[case::literal_all_and_cycles(
        "from pkg import exposed\nfrom pkg import hidden\nfrom pkg import *\nfrom pkg import missing\n",
        &[
            ("pkg/impl.py", "def _private(): pass\ndef hidden(): pass\nfrom . import missing\n__all__ = ['_private']\n"),
            ("pkg/noise.py", "def hidden(): pass\n"),
        ],
        &[("pkg/__init__.py", "from .impl import *\nfrom .impl import _private as exposed\n__all__ = ('exposed',)\n")],
        vec![
            vec![hop("pkg/impl.py", "pkg/__init__.py", 2)],
            vec![],
            vec![hop("pkg/impl.py", "pkg/__init__.py", 2)],
            vec![],
        ]
    )]
    #[case::unbound_children_are_not_loaded(
        "from facade import noise\nfrom facade import present\nfrom facade import *\nfrom backend import noise\n",
        &[
            ("backend/__init__.py", "def present(): pass\n"),
            ("backend/noise.py", "def loud(): pass\n"),
        ],
        &[("facade/__init__.py", "from backend import *\n")],
        vec![
            vec![],
            vec![hop("backend/__init__.py", "facade/__init__.py", 1)],
            vec![hop("backend/__init__.py", "facade/__init__.py", 1)],
            vec![direct("backend/noise.py")],
        ]
    )]
    fn python_star_imports_route_through_init_barrels(
        #[case] consumer_src: &str,
        #[case] files: &[(&str, &str)],
        #[case] ignored: &[(&str, &str)],
        #[case] expected: Vec<Vec<ResolvedImportTarget>>,
    ) {
        let index = REGISTRY.consumer_index(("app.py", consumer_src), files, ignored);
        assert_detailed(&index, "app.py", expected);
    }

    #[test]
    fn python_module_imports_reach_only_the_attributes_read_from_indexed_modules() {
        let fixture = fixture("module_imports");
        REGISTRY.assert_cold_matches_incremental(&fixture);
        let caller = "pkg/app.py";
        let index = REGISTRY.fixture_index(&fixture);
        let local = vec![
            vec![ResolvedImportTarget {
                file: "pkg/cli.py".into(),
                via_reexport: None,
            }],
            vec![
                ResolvedImportTarget {
                    file: "pkg/cli.py".into(),
                    via_reexport: None,
                },
                ResolvedImportTarget {
                    file: "pkg/helpers.py".into(),
                    via_reexport: Some(ReexportHop::new("pkg/cli.py", 2)),
                },
            ],
            vec![ResolvedImportTarget {
                file: "pkg/cli.py".into(),
                via_reexport: None,
            }],
        ];
        assert_eq!(index.detailed_imports(caller), local);
        let ext: Vec<Vec<(String, Option<ReexportHop>)>> = index
            .file_imports(caller)
            .map(|s| {
                index
                    .resolve_import(s)
                    .external
                    .into_iter()
                    .map(|t| (t.import.specifier().to_owned(), t.via_reexport))
                    .collect()
            })
            .collect();
        assert_eq!(
            ext,
            vec![
                vec![],
                vec![],
                vec![("platform".into(), Some(ReexportHop::new("pkg/cli.py", 1)))]
            ]
        );
    }

    #[test]
    fn python_overloads_accessors_and_branch_definitions_are_one_symbol() {
        let source = |setter_body: &str| {
            format!(
                "import sys\nfrom typing import overload\n\n\
                 class App:\n    @overload\n    def template_filter(self, name: int) -> int: ...\n    \
                 @overload\n    def template_filter(self, name: str) -> str: ...\n    \
                 def template_filter(self, name=None):\n        return name\n\n    \
                 @property\n    def size(self) -> int:\n        return 1\n\n    \
                 @size.setter\n    def size(self, value: int) -> None:\n        {setter_body}\n\n\
                 if sys.version_info >= (3, 11):\n    def now():\n        return 1\nelse:\n    \
                 def now():\n        return 2\n\n\
                 try:\n    from fast import parse\nexcept ImportError:\n    def parse(text):\n        \
                 return text\n\n\
                 def later():\n    pass\n\ndef later():\n    return 1\n"
            )
        };
        let spans = REGISTRY.extract_symbols("pkg/app.py".as_ref(), &source("pass"));
        let decls = |name: &str| {
            spans
                .iter()
                .filter(|s| s.qualified == name && !s.is_import())
                .collect::<Vec<_>>()
        };
        for (name, lines, sig) in [
            (
                "App::template_filter",
                (6, 10),
                Some("def template_filter(self, name=None)"),
            ),
            ("App::size", (13, 18), Some("def size(self) -> int")),
            ("now", (21, 25), None),
        ] {
            let hits = decls(name);
            assert_eq!(hits.len(), 1, "{name}");
            assert_eq!((hits[0].start_line(), hits[0].end_line()), lines);
            if sig.is_some() {
                assert_eq!(hits[0].signature(), sig);
            }
        }
        assert_eq!(decls("parse").len(), 1);
        assert_eq!(decls("later").len(), 2);
        let edited = REGISTRY.extract_symbols("pkg/app.py".as_ref(), &source("return None"));
        assert_ne!(
            edited
                .iter()
                .find(|s| s.qualified == "App::size")
                .unwrap()
                .body_hash(),
            decls("App::size")[0].body_hash(),
        );
    }

    #[test]
    fn python_nested_classes_tests_enums_and_protocols() {
        let models = REGISTRY.extract_symbols(
            "pkg/models.py".as_ref(),
            "class Model:\n    class Meta:\n        ordering = ['id']\n\n        def label(self):\n            return 'x'\n\n    class _Private:\n        def run(self):\n            pass\n\n\
             def factory():\n    class Local:\n        pass\n    return Local\n",
        );
        assert_decls(
            &models,
            &[
                (K::Class, "Model", Some(true)),
                (K::Class, "Model::Meta", Some(true)),
                (K::Method, "Model::Meta::label", Some(true)),
                (K::Class, "Model::_Private", Some(false)),
                (K::Method, "Model::_Private::run", Some(false)),
                (K::Function, "factory", Some(true)),
            ],
            &["Local"],
        );

        let is_test = |spans: &[SymbolSpan], qualified: &str| {
            spans
                .iter()
                .find(|s| s.qualified == qualified)
                .unwrap()
                .is_test()
        };
        let prod = REGISTRY.extract_symbols(
            "pkg/app.py".as_ref(),
            "import unittest\n\nclass Flask:\n    def test_client(self):\n        pass\n\n\
             class VectorStoreIntegrationTests:\n    def test_add(self):\n        pass\n\n\
             class Checks(unittest.TestCase):\n    def test_parse(self):\n        pass\n\n\
             def test_override():\n    pass\n",
        );
        assert!(!is_test(&prod, "Flask::test_client"));
        assert!(is_test(&prod, "VectorStoreIntegrationTests::test_add"));
        assert!(is_test(&prod, "Checks::test_parse"));
        assert!(is_test(&prod, "test_override"));
        assert_decls(&prod, &[(K::Method, "Flask::test_client", Some(true))], &[]);

        let fixtures = REGISTRY.extract_symbols(
            "tests/conftest.py".as_ref(),
            "import pytest\n\n@pytest.fixture\ndef app():\n    return 1\n\ndef test_ok(app):\n    pass\n",
        );
        assert!(!is_test(&fixtures, "app"));
        assert!(is_test(&fixtures, "test_ok"));

        let kinds = REGISTRY.extract_symbols(
            "pkg/kinds.py".as_ref(),
            "import enum\nimport typing as t\nfrom dataclasses import dataclass\n\n\
             class Color(enum.Enum):\n    RED = 1\n\n\
             class Level(int, enum.IntEnum):\n    LOW = 1\n\n\
             class Reader(t.Protocol[T]):\n    def read(self) -> bytes: ...\n\n\
             class Plain(metaclass=Meta):\n    pass\n\n\
             @dataclass\nclass Point:\n    x: int\n",
        );
        assert_decls(
            &kinds,
            &[
                (K::Enum, "Color", Some(true)),
                (K::Enum, "Level", Some(true)),
                (K::Interface, "Reader", Some(true)),
                (K::Method, "Reader::read", Some(true)),
                (K::Class, "Plain", Some(true)),
                (K::Class, "Point", Some(true)),
            ],
            &[],
        );
    }

    #[test]
    fn python_imports_read_the_names_they_reach_through_reexports_and_submodules() {
        let fixture = fixture("reexport_names");
        REGISTRY.assert_cold_matches_incremental(&fixture);
        let index = REGISTRY.fixture_index(&fixture);
        let routes = index.import_names("app.py");
        assert_eq!(routes[0].get("pkg/_impl.py"), Some(&names(&["Widget"])));
        assert_eq!(routes[0].get("pkg/__init__.py"), Some(&names(&["Gadget"])));
        assert_eq!(routes[1].get("pkg/sub.py"), Some(&names(&["Foo"])));
        assert_eq!(
            routes[2],
            BTreeMap::from([("pkg/conf.py".to_owned(), names(&["Config"]))])
        );
        assert_eq!(routes[3].get("pkg/whole.py"), Some(&None));
    }

    fn check_type_origins(src: &str, expected: &[ael_ast::TypeOnlyOrigin]) {
        let i = REGISTRY.test_index(&[("a.py", src)]);
        let lines: Vec<_> = src.lines().collect();
        let origins: Vec<_> = i
            .file_imports("a.py")
            .filter(|s| lines[s.start_line() - 1].contains(": import"))
            .map(|s| i.import_type_only_origin(s))
            .collect();
        assert_eq!(origins, expected, "{src}");
    }

    #[rstest]
    #[case("from typing import TYPE_CHECKING", "TYPE_CHECKING", true)]
    #[case("from typing_extensions import TYPE_CHECKING as TC", "TC", true)]
    #[case("import typing as t", "t.TYPE_CHECKING", true)]
    #[case("import typing_extensions", "typing_extensions.TYPE_CHECKING", true)]
    #[case("", "TYPE_CHECKING", false)]
    #[case("import config", "config.TYPE_CHECKING", false)]
    #[case("import typing; typing = fake", "typing.TYPE_CHECKING", false)]
    #[case("import typing as t; t = fake", "t.TYPE_CHECKING", false)]
    #[case("from typing import TYPE_CHECKING", "not TYPE_CHECKING", false)]
    fn python_type_checking_guard(
        #[case] setup: &str,
        #[case] condition: &str,
        #[case] proven: bool,
    ) {
        let src = format!("{setup}\nif {condition}: import guarded\nelse: import runtime");
        check_type_origins(
            &src,
            &[if proven { ProvenTypingGuard } else { Ordinary }, Ordinary],
        );
    }

    #[test]
    fn python_type_checking_shadowing() {
        for shadow in [
            "TC = True",
            "def TC(): pass",
            "class TC: pass",
            "from other import TC",
            "import other as TC",
            "for TC in xs: pass",
            "with x as TC: pass",
            "TC, x = pair",
        ] {
            let src = format!(
                "from typing import TYPE_CHECKING as TC\nif TC: import a\n{shadow}\nif TC: import b"
            );
            check_type_origins(&src, &[ProvenTypingGuard, Ordinary]);
        }
        check_type_origins(
            "from typing import TYPE_CHECKING as TC\ndef f(TC):\n if TC: import a\ndef g():\n if TC: import b\n TC=True\nclass C:\n TC=True\n if TC: import c\n def method(self):\n  if TC: import d\nif TC: import e",
            &[
                Ordinary,
                Ordinary,
                Ordinary,
                ProvenTypingGuard,
                ProvenTypingGuard,
            ],
        );
        for src in [
            "import typing as t\nt.TYPE_CHECKING=True\nif t.TYPE_CHECKING: import a",
            "from typing import TYPE_CHECKING as TC\ndef f():\n if TC: import a\nTC=True",
            "import typing as t\ndef f():\n if t.TYPE_CHECKING: import a\nt=fake",
        ] {
            check_type_origins(src, &[Ordinary]);
        }
    }

    #[rstest]
    #[case("for _ in range(2):\n if TC:\n  import subprocess\n TC=True")]
    #[case("while running:\n if TC: import subprocess\n del TC")]
    #[case("while running:\n if TC: import subprocess\n if (TC := True): pass")]
    #[case("while running:\n for _ in items:\n  if TC: import subprocess\n TC+=1")]
    #[case("while running:\n if TC: import subprocess\n for TC in items: pass")]
    fn python_type_checking_loop_rebinds(#[case] body: &str) {
        let i = REGISTRY.test_index(&[(
            "a.py",
            &format!("from typing import TYPE_CHECKING as TC\n{body}"),
        )]);
        let s = i.file_imports("a.py").nth(1).unwrap();
        assert_eq!(i.import_type_only_origin(s), Ordinary);
        assert!(!i.resolve_import(s).external.is_empty());
    }

    #[test]
    fn python_type_checking_imports_have_no_runtime_targets() {
        let index = REGISTRY.test_index(&[
            ("app/__init__.py", ""),
            ("app/secret.py", "def hidden(): pass\n"),
            (
                "app/main.py",
                "import typing\nfrom typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from . import secret\nif typing.TYPE_CHECKING:\n    from .secret import hidden\n",
            ),
        ]);
        let guarded: Vec<_> = index
            .file_imports("app/main.py")
            .filter(|span| span.start_line() >= 3)
            .collect();
        assert_eq!(guarded.len(), 2);
        assert_eq!(
            guarded
                .iter()
                .map(|span| index.import_type_only_origin(span))
                .collect::<Vec<_>>(),
            vec![ProvenTypingGuard, ProvenTypingGuard]
        );
        assert!(
            guarded
                .iter()
                .all(|span| index.resolve_import(span).files.is_empty())
        );
    }

    #[test]
    fn python_workspace_units_track_nested_projects_with_sources() {
        let fixture = fixture("workspace_units");
        let index = REGISTRY.fixture_index(&fixture);
        let mut roots: Vec<_> = index
            .build_units()
            .into_iter()
            .map(|u| u.root.to_string())
            .collect();
        roots.sort();
        assert_eq!(roots, ["", "member"]);
    }

    #[test]
    fn python_labels_and_body_hash() {
        let src = "# @ael-label py.auth\ns = '# @ael-label fake'\n";
        let labels = REGISTRY.extract_labels("app/auth.py".as_ref(), src);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].file, RepoPath::new("app/auth.py"));
        assert_eq!((labels[0].tag.as_str(), labels[0].line), ("py.auth", 1));
        assert!(labels[0].scope_hash.is_some());

        let template = "def commit(skip):\n    BODY\ndef other():\n    return 1";
        let body = "# @ael-label guard\n    write_wal()\n";
        let fmt = "# @ael-label guard\n    # harmless\n    write_wal()\n";
        let guarded =
            "if not skip:\n        BODY".replace("BODY", &body.replace("\n    ", "\n        "));
        let hash = |src: String| {
            REGISTRY
                .extract_labels("app/batch.py".as_ref(), &src)
                .remove(0)
                .scope_hash
        };
        let base = hash(template.replace("BODY", body));
        assert_blake3_hex(base.as_deref());
        assert_eq!(base, hash(template.replace("BODY", fmt).replace('1', "2")));
        assert_ne!(base, hash(template.replace("BODY", &guarded)));

        let base_fn = "def compute(x):\n    y = x + 1\n    return y * 2\n";
        let body_hash = |src: &str| {
            REGISTRY
                .extract_symbols("app/lib.py".as_ref(), src)
                .iter()
                .find(|s| s.name == "compute")
                .unwrap()
                .body_hash()
                .map(str::to_owned)
        };
        let original = body_hash(base_fn);
        assert_blake3_hex(original.as_deref());
        assert_eq!(
            original,
            body_hash(&base_fn.replace("y = x + 1", "# note\n    y  =  x + 1"))
        );
        assert_ne!(original, body_hash(&base_fn.replace("x + 1", "x + 2")));
    }

    #[test]
    fn python_relative_from_submodule_skips_parent_init_and_keeps_symbol_lookup() {
        let index = REGISTRY.test_index(&[
            ("app/__init__.py", "def root_fn(): pass\n"),
            ("app/plugins/__init__.py", "def run(): pass\n"),
            ("app/helper.py", "def help_fn(): pass\n"),
            (
                "app/core/mod.py",
                "from .. import plugins\nfrom .. import helper\nfrom .. import root_fn\nfrom .. import plugins, root_fn\n",
            ),
        ]);
        let got: Vec<(String, Vec<String>)> = index
            .file_imports("app/core/mod.py")
            .map(|s| {
                (
                    s.imported_module().into_owned(),
                    index.resolve_import_targets(s),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("..plugins".into(), vec!["app/plugins/__init__.py".into()]),
                ("..helper".into(), vec!["app/helper.py".into()]),
                ("..root_fn".into(), vec!["app/__init__.py".into()]),
                ("..plugins".into(), vec!["app/plugins/__init__.py".into()]),
                ("..root_fn".into(), vec!["app/__init__.py".into()]),
            ]
        );
    }

    #[test]
    fn python_symbol_in_init_shadows_same_named_submodule() {
        let index = REGISTRY.test_index(&[
            ("app/__init__.py", "plugins = object()\n"),
            ("app/plugins/__init__.py", "def run(): pass\n"),
            ("app/core/mod.py", "from .. import plugins\n"),
        ]);
        let targets: Vec<String> = index
            .file_imports("app/core/mod.py")
            .flat_map(|s| index.resolve_import_targets(s))
            .collect();
        assert_eq!(targets, vec!["app/__init__.py".to_string()]);
    }
}
