//! Java declarations and explicit imports, independent of source-root layout.

use ael_ast::RepoPath;
use ael_ast::core::{self, LanguageMeta, ModelViews};
use ael_ast::resolve::{ResolutionOutcome, Role};
use std::path::Path;
use std::sync::LazyLock;

use tree_sitter::{Node, Query, Tree};

use ael_ast::model::{
    DeclKind, ImportRef, ImportResolution, ImportSupport, LanguageCapabilities, LanguageLimit,
    LanguageMaturity, SymbolSpan, TestDetection,
};
use ael_ast::query::{DeclSpec, NodeExt, SpanBuilder, Visibility, compile_query, qualify};
use std::collections::BTreeSet;

pub const ID: core::LanguageId = core::LanguageId::new("java");
fn is_java_test_path(path: &str) -> bool {
    let norm = ael_ast::normalize_repo_path(path);
    if !norm.ends_with(".java") {
        return false;
    }
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    name.ends_with("Test.java")
        || name.ends_with("Tests.java")
        || name.ends_with("Bench.java")
        || name.ends_with("Benchmark.java")
        || norm.contains("/src/test/")
        || norm.starts_with("src/test/")
        || ael_ast::paths::has_dir_segment(&norm, &["tests", "test", "benches", "bench"])
}

pub static META: LanguageMeta = LanguageMeta {
    id: ID,
    exact_filenames: &[],
    collapse_build_variants: false,
    display_name: "Java",
    code_fence_tag: "java",
    extensions: &["java"],
    dir_entry_suffixes: &[],
    accepts_dot_anchor_separator: true,
    accepts_source_roots: false,
    label_comment_forms: &["// @ael-label <tag>", "/* @ael-label <tag> */"],
    notes: &[
        "Experimental. Add `experimental = [\"lang:java\"]` under `[ael]` in `.ael/kcl.mod` to enable Java.",
        "Anchor methods through their declared package and enclosing types, such as `app.Service.calculate`. Overloads with the same name are ambiguous.",
        "Explicit imports, including static and wildcard imports, follow declared packages and types. Production imports exclude `src/test/`. Without a build classpath, duplicate providers can produce multiple targets.",
        "AEL does not infer implicit same-package references, fully qualified expressions or generated members.",
    ],
    capabilities: LanguageCapabilities {
        imports: ImportSupport::Symbol,
        test_detection: TestDetection::Attribute,
        known_limits: &[
            LanguageLimit::SamePackageReferences,
            LanguageLimit::VirtualDispatchAndReflection,
        ],
        flat_namespace: false,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: false,
    },
    maturity: LanguageMaturity::Experimental,
};

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.language(JavaLang);
}

const SYMBOLS: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> =
    LazyLock::new(|| compile_query(&tree_sitter_java::LANGUAGE.into(), SYMBOLS));

/// Tree-sitter language adapter for Java compilation units.
#[derive(Debug, Default, Clone, Copy)]
pub struct JavaLang;

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> Vec<SymbolSpan> {
    let root = tree.root_node();
    let package = root
        .named_child_iter()
        .find(|n| n.kind() == "package_declaration")
        .and_then(|n| dotted_name(n, source))
        .unwrap_or_default();
    let mut out = SpanBuilder::new(syntax, path, canonical(&package), source);
    root.for_each_match(&QUERY, source, |tag, captures| {
        let node = captures[0].node;
        let kind = match tag {
            "import" => {
                if let Some(mut path) = dotted_name(node, source) {
                    if node.has_child_kind("asterisk") {
                        path.push_str(".*");
                    }
                    let mut import = ImportRef::simple(ID, path.as_str());
                    if let Some((owner, name)) = path.rsplit_once('.')
                        && name != "*"
                    {
                        import = import
                            .with_named_module(owner)
                            .with_flags(core::ImportFlags::PRECISE_MENTION)
                            .with_named_symbols([name]);
                    }
                    out.push_import(
                        node,
                        path,
                        import.with_data(JavaImport {
                            is_static: node.has_child_kind("static"),
                        }),
                    );
                }
                return;
            }
            "class" => DeclKind::Class,
            "interface" => DeclKind::Interface,
            "enum" => DeclKind::Enum,
            "method" => DeclKind::Method,
            "field"
                if node.kind() == "constant_declaration"
                    || (modifier(node, "static") && modifier(node, "final")) =>
            {
                DeclKind::Const
            }
            "field" => return,
            _ => unreachable!("bundled Java query"),
        };
        let Some((prefix, visibility)) = enclosing_types(node, source) else {
            return;
        };
        let mut declare = |item, name: &str, signature| {
            let is_test = kind == DeclKind::Method && has_test_annotation(item, source);
            out.push_decl(
                DeclSpec::new(item, kind, name)
                    .qualified(qualify(&prefix, name))
                    .public(visibility == Visibility::Public)
                    .restricted(visibility == Visibility::Restricted)
                    .role(if is_test {
                        Role::Test
                    } else {
                        Role::Production
                    })
                    .test_entry(is_test)
                    .signature(signature),
            );
        };
        let header = |field| node.header_before(source, node.child_by_field_name(field));
        if kind == DeclKind::Const {
            let header = header("declarator");
            for field in node.field_children("declarator") {
                if let Some(name) = field.field_str("name", source) {
                    let signature = header.as_ref().map(|h| format!("{h} {name}"));
                    declare(field, name, signature);
                }
            }
        } else if let Some(name) = node.field_str("name", source) {
            declare(node, name, header("body"));
        }
    });
    out.finish()
}

fn canonical(name: &str) -> String {
    name.replace('.', "::")
}

fn has_test_annotation(node: Node<'_>, source: &str) -> bool {
    let Some(modifiers) = node
        .named_child_iter()
        .find(|child| child.kind() == "modifiers")
    else {
        return false;
    };
    modifiers.named_child_iter().any(|child| {
        if !matches!(child.kind(), "marker_annotation" | "annotation") {
            return false;
        }
        let raw = child
            .field_str("name", source)
            .unwrap_or_else(|| child.text(source));
        let raw = raw.trim_start_matches('@');
        let name = raw.split('(').next().unwrap_or(raw);
        let leaf = name.rsplit('.').next().unwrap_or(name);
        matches!(
            leaf,
            "Test" | "ParameterizedTest" | "RepeatedTest" | "TestFactory"
        )
    })
}

fn modifier(node: Node<'_>, kind: &str) -> bool {
    node.named_child(0)
        .is_some_and(|n| n.kind() == "modifiers" && n.has_child_kind(kind))
}

// Only the direct name belongs to the package/import, excluding package annotations.
fn dotted_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut name = node
        .named_child_iter()
        .find(|n| matches!(n.kind(), "identifier" | "scoped_identifier"))?;
    let mut parts = Vec::new();
    while name.kind() == "scoped_identifier" {
        parts.push(name.field_str("name", source)?);
        name = name.child_by_field_name("scope")?;
    }
    parts.push(name.text(source));
    parts.reverse();
    Some(parts.join("."))
}

// Only named type bodies may intervene between a member and the compilation unit.
// This excludes local declarations, anonymous classes and enum constant bodies.
fn enclosing_types(mut node: Node<'_>, source: &str) -> Option<(String, Visibility)> {
    let mut names = Vec::new();
    let mut visibility = Visibility::Public;
    loop {
        let mut parent = node.parent()?;
        if parent.kind() == "enum_body_declarations" {
            parent = parent.parent()?;
        }
        let implicit = matches!(parent.kind(), "interface_body" | "annotation_type_body");
        visibility = visibility.min(if modifier(node, "private") {
            Visibility::Private
        } else if implicit || modifier(node, "public") {
            Visibility::Public
        } else {
            Visibility::Restricted
        });
        match parent.kind() {
            "program" => break,
            "class_body" | "interface_body" | "annotation_type_body" | "enum_body" => {
                node = parent.parent()?;
                if node.kind() == "enum_constant" {
                    return None;
                }
                names.push(node.field_str("name", source)?);
            }
            _ => return None,
        }
    }
    names.reverse();
    Some((names.join("::"), visibility))
}

#[derive(Debug)]
struct JavaImport {
    is_static: bool,
}

impl core::ImportData for JavaImport {
    fn sort_key(&self) -> &str {
        if self.is_static { "static" } else { "type" }
    }
}

impl core::Language for JavaLang {
    type FileData = Vec<Target>;
    type State = core::ImportProviders<Target>;

    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn classify_path(&self, path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        let p = path.as_str();
        if is_java_test_path(p) {
            Role::Test
        } else if ael_ast::paths::has_dir_segment(p, &["examples", "example"]) {
            Role::Irrelevant
        } else {
            Role::Production
        }
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        tree_sitter_java::LANGUAGE.into()
    }

    fn extract(
        &self,
        file: &RepoPath,
        source: &str,
        tree: &Tree,
    ) -> core::Extracted<Self::FileData> {
        let spans = extract(Path::new(file.as_str()), source, tree, self.syntax());
        let keys = targets(&spans);
        core::Extracted::new(spans, keys)
    }

    fn resolve(
        &self,
        cx: &core::ResolveCx<'_, Self>,
        span: &SymbolSpan,
        import: &core::ImportRef,
    ) -> ResolutionOutcome {
        let request = import.data::<JavaImport>().unwrap();
        let path = import.specifier.as_str();
        let targets = match (request.is_static, path.rsplit_once('.')) {
            (true, Some((owner, _))) => vec![Target::Type(canonical(owner))],
            (true, None) => vec![],
            (false, Some((owner, "*"))) => vec![
                Target::Package(canonical(owner)),
                Target::Type(canonical(owner)),
            ],
            (false, _) => vec![Target::Type(canonical(path))],
        };
        let test = |path: &str| is_java_test_path(path);
        let include_tests = test(&span.file);
        let files = targets
            .iter()
            .flat_map(|key| cx.state.resolve(key))
            .filter(|file| include_tests || !test(file))
            .cloned()
            .collect::<BTreeSet<_>>();
        let external = core::ExternalImport::new(ID, import.specifier.clone(), |ext, name| {
            ext.specifier()
                .strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        });
        let mut result = ImportResolution::files_or_external(files, external);
        cx.select_names(path, &mut result);
        result.into()
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            comment_kinds: &["line_comment", "block_comment"],
            label_scope_kinds: &[
                "method_declaration",
                "constructor_declaration",
                "compact_constructor_declaration",
            ],
            anonymous_scope_kinds: &["lambda_expression"],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn insert(&self, state: &mut Self::State, file: &RepoPath, _: Role, data: &Self::FileData) {
        state.insert(file, data.clone());
    }

    fn remove(&self, state: &mut Self::State, file: &RepoPath, _: Role, _: &Self::FileData) {
        state.remove(file);
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Target {
    Type(String),
    Package(String),
}

pub(crate) fn targets(spans: &[SymbolSpan]) -> Vec<Target> {
    let mut keys = Vec::new();
    for span in spans.iter().filter(|s| s.kind().is_type()) {
        if keys.is_empty() {
            keys.push(Target::Package(span.module_path.clone()));
        }
        keys.push(Target::Type(span.canonical_name().into_owned()));
    }
    keys
}

trait JavaCxExt {
    fn select_names(&self, path: &str, resolution: &mut ImportResolution);
}

impl JavaCxExt for core::ResolveCx<'_, JavaLang> {
    fn select_names(&self, path: &str, resolution: &mut ImportResolution) {
        if path.ends_with(".*") || !path.contains('.') {
            return;
        }
        let path = canonical(path);
        for target in &resolution.files {
            // A package can have different lengths across providers of the same dotted path.
            let Target::Package(package) = &self.file_data(&target.file).unwrap()[0] else {
                unreachable!()
            };
            let qualified = path.strip_prefix(package).unwrap().trim_start_matches("::");
            resolution
                .names
                .insert(target.file.clone(), [qualified.to_owned()].into());
        }
    }
}
