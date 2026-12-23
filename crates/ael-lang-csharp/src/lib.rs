//! C# namespace, type and member declarations and explicit using directives.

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
use ael_ast::query::{
    DeclSpec, NodeExt, SpanBuilder, Visibility, compile_query, declarator_signature,
    path_module_parts, qualify,
};

pub const ID: core::LanguageId = core::LanguageId::new("csharp");
fn is_csharp_test_path(path: &str) -> bool {
    let norm = ael_ast::normalize_repo_path(path);
    if !norm.ends_with(".cs") {
        return false;
    }
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    name.ends_with("Test.cs")
        || name.ends_with("Tests.cs")
        || name.ends_with("Bench.cs")
        || name.ends_with("Benchmark.cs")
        || name.ends_with("Benchmarks.cs")
        || ael_ast::paths::has_dir_segment(&norm, &["tests", "test", "benches", "bench"])
}

pub static META: LanguageMeta = LanguageMeta {
    id: ID,
    exact_filenames: &[],
    collapse_build_variants: false,
    display_name: "C#",
    code_fence_tag: "csharp",
    extensions: &["cs"],
    dir_entry_suffixes: &[],
    accepts_dot_anchor_separator: true,
    accepts_source_roots: false,
    label_comment_forms: &["// @ael-label <tag>", "/* @ael-label <tag> */"],
    notes: &[
        "Experimental. Add `experimental = [\"lang:csharp\"]` under `[ael]` in `.ael/kcl.mod` to enable C#.",
        "Explicit `using` directives, including aliases and static imports, follow declared namespaces and types. Duplicate providers can produce multiple targets.",
    ],
    capabilities: LanguageCapabilities {
        imports: ImportSupport::File,
        test_detection: TestDetection::Attribute,
        known_limits: &[
            LanguageLimit::NamespaceImports,
            LanguageLimit::NamespaceDispatch,
        ],
        flat_namespace: false,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: true,
    },
    maturity: LanguageMaturity::Experimental,
};

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.language(CSharpLang);
}

const SYMBOLS: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> =
    LazyLock::new(|| compile_query(&tree_sitter_c_sharp::LANGUAGE.into(), SYMBOLS));

/// Tree-sitter language adapter for C# compilation units.
#[derive(Debug, Default, Clone, Copy)]
pub struct CSharpLang;

trait CSharpCxExt {
    fn namespace_files(&self, import: &ImportRef) -> &[String];
}

impl CSharpCxExt for core::ResolveCx<'_, CSharpLang> {
    fn namespace_files(&self, import: &ImportRef) -> &[String] {
        let path = import.specifier.as_str();
        let mut namespace = import
            .data::<Using>()
            .unwrap()
            .enclosing
            .as_deref()
            .unwrap_or_default();
        while !namespace.is_empty() {
            let files = self.state.resolve(&qualify(namespace, path));
            if !files.is_empty() {
                return files;
            }
            namespace = namespace.rsplit_once("::").map_or("", |(outer, _)| outer);
        }
        self.state.resolve(&path.to_owned())
    }
}

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> (Vec<SymbolSpan>, Vec<String>) {
    let mut out = SpanBuilder::new(
        syntax,
        path,
        path_module_parts(path, META.extensions).join("::"),
        source,
    );
    let mut providers = Vec::new();
    let mut file_namespace = String::new();
    let test_file = is_csharp_test_path(&path.to_string_lossy());
    tree.root_node()
        .for_each_match(&QUERY, source, |tag, captures| {
            let node = captures[0].node;
            let scope = Scope::of(node, source, &file_namespace);
            if tag == "using" {
                // The optional name field is the alias. Only the right-hand type or namespace routes.
                if let Some(target) = node.named_child_iter().filter(|n| !n.is_extra()).last() {
                    let mut pending = vec![target];
                    while let Some(ty) = pending.pop() {
                        if (ty == target
                            || ty
                                .parent()
                                .is_some_and(|p| p.kind() == "type_argument_list"))
                            && let Some(target) = canonical_path(ty, source)
                        {
                            let import =
                                ImportRef::simple(ID, target.path.as_str()).with_data(Using {
                                    enclosing: (!target.is_global).then(|| scope.namespace.clone()),
                                });
                            out.push_import(node, target.path, import);
                        }
                        pending.extend(ty.named_child_iter());
                    }
                }
                return;
            }
            if tag == "namespace" {
                if let Some(local) = namespace_name(node, source) {
                    let full = qualify(&scope.namespace, &local.path);
                    if node.kind() == "file_scoped_namespace_declaration" {
                        file_namespace.clone_from(&full);
                    }
                    let leaf = local.path.rsplit("::").next().unwrap();
                    out.push_module(
                        node,
                        scope.namespace,
                        leaf,
                        full.clone(),
                        true,
                        Role::Production,
                    );
                    providers.push(full);
                }
                return;
            }
            let kind = match tag {
                "class" => DeclKind::Class,
                "struct" => DeclKind::Struct,
                "interface" => DeclKind::Interface,
                "enum" => DeclKind::Enum,
                "record" if node.has_child_kind("struct") => DeclKind::Struct,
                "record" => DeclKind::Class,
                "delegate" => DeclKind::TypeAlias,
                "method" => DeclKind::Method,
                "field" if node.has_child_eq(source, "modifier", "const") => DeclKind::Const,
                "field" if node.has_child_eq(source, "modifier", "static") => DeclKind::Static,
                "field" => return,
                _ => unreachable!("bundled C# query"),
            };
            let (name, signature) = if tag == "field" {
                let ident = captures[1].node;
                let declarator = ident.parent().unwrap();
                let variables = declarator.parent().unwrap();
                let first = variables
                    .named_child_iter()
                    .find(|n| n.kind() == "variable_declarator")
                    .unwrap();
                (
                    ident.text(source),
                    Some(declarator_signature(source, node, first, declarator)),
                )
            } else {
                let Some(name) = node.field_str("name", source) else {
                    return;
                };
                (name, node.header_before(source, node.body()))
            };
            let name = name.trim_start_matches('@');
            let qualified = qualify(&scope.types, name);
            if kind.is_type() {
                providers.push(qualify(&scope.namespace, &qualified));
            }
            let test = kind == DeclKind::Method
                && ((test_file && name.starts_with("Test")) || has_test_attribute(node, source));
            let mut decl = DeclSpec::new(node, kind, name)
                .qualified(qualified)
                .public(scope.visibility == Visibility::Public)
                .restricted(scope.visibility == Visibility::Restricted)
                .test(test)
                .test_entry(test)
                .signature(signature);
            if !scope.namespace.is_empty() {
                decl = decl.module_path(scope.namespace);
            }
            out.push_decl(decl);
        });
    (out.finish(), providers)
}

struct QualifiedPath {
    path: String,
    is_global: bool,
}

fn namespace_name(node: Node<'_>, source: &str) -> Option<QualifiedPath> {
    canonical_path(node.child_by_field_name("name")?, source)
}

fn canonical_path(mut node: Node<'_>, source: &str) -> Option<QualifiedPath> {
    let mut parts = Vec::new();
    let mut is_global = false;
    loop {
        let leaf = match node.kind() {
            "qualified_name" | "alias_qualified_name" => node.child_by_field_name("name")?,
            _ => node,
        };
        let ident = match leaf.kind() {
            "generic_name" => leaf.named_child_iter().find(|n| n.kind() == "identifier")?,
            "identifier" => leaf,
            _ => return None,
        };
        if ident.is_missing() {
            return None;
        }
        parts.push(ident.text(source).trim_start_matches('@'));
        match node.kind() {
            "qualified_name" => node = node.child_by_field_name("qualifier")?,
            "alias_qualified_name" => {
                let alias = node.child_by_field_name("alias")?;
                if alias.text(source) != "global" {
                    return None;
                }
                is_global = true;
                break;
            }
            _ => break,
        }
    }
    parts.reverse();
    Some(QualifiedPath {
        path: parts.join("::"),
        is_global,
    })
}

struct Scope {
    namespace: String,
    types: String,
    visibility: Visibility,
}

impl Scope {
    fn of(node: Node<'_>, source: &str, file_namespace: &str) -> Self {
        let mut namespaces = Vec::new();
        let mut types = Vec::new();
        let mut visibility = access(node, source);
        for owner in node.ancestors() {
            match owner.kind() {
                "namespace_declaration" => {
                    namespaces.extend(namespace_name(owner, source).map(|ns| ns.path))
                }
                "class_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "enum_declaration"
                | "interface_declaration" => {
                    types.extend(owner.field_str("name", source));
                    visibility = visibility.min(access(owner, source));
                }
                _ => {}
            }
        }
        if !file_namespace.is_empty() {
            namespaces.push(file_namespace.to_owned());
        }
        namespaces.reverse();
        types.reverse();
        Self {
            namespace: namespaces.join("::"),
            types: types.join("::"),
            visibility,
        }
    }
}

fn access(node: Node<'_>, source: &str) -> Visibility {
    let owner = node.parent().and_then(|n| n.parent());
    let mut visibility = match owner.map(|n| n.kind()) {
        Some("interface_declaration") => Visibility::Public,
        Some("class_declaration" | "struct_declaration" | "record_declaration") => {
            Visibility::Private
        }
        _ => Visibility::Restricted,
    };
    for modifier in node.named_child_iter().filter(|n| n.kind() == "modifier") {
        match modifier.text(source) {
            "public" => return Visibility::Public,
            "private" | "file" => return Visibility::Private,
            "internal" | "protected" => visibility = Visibility::Restricted,
            _ => {}
        }
    }
    visibility
}

fn has_test_attribute(node: Node<'_>, source: &str) -> bool {
    node.named_child_iter()
        .filter(|n| n.kind() == "attribute_list")
        .any(|list| {
            list.named_child_iter()
                .filter_map(|attr| attr.child_by_field_name("name"))
                .any(|name| {
                    let leaf = name.text(source).rsplit('.').next().unwrap();
                    matches!(
                        leaf.strip_suffix("Attribute").unwrap_or(leaf),
                        "Fact" | "Theory" | "Test" | "TestMethod" | "TestCase"
                    )
                })
        })
}

#[derive(Debug)]
struct Using {
    enclosing: Option<String>,
}

impl core::ImportData for Using {
    fn sort_key(&self) -> &str {
        self.enclosing.as_deref().unwrap_or("global::")
    }
}

impl core::Language for CSharpLang {
    type FileData = Vec<String>;
    type State = core::ImportProviders<String>;

    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            label_scope_kinds: &[
                "method_declaration",
                "constructor_declaration",
                "destructor_declaration",
                "operator_declaration",
                "conversion_operator_declaration",
                "local_function_statement",
            ],
            anonymous_scope_kinds: &["lambda_expression", "anonymous_method_expression"],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn classify_path(&self, path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        let p = path.as_str();
        if is_csharp_test_path(p) {
            Role::Test
        } else if ael_ast::paths::has_dir_segment(p, &["examples", "example"]) {
            Role::Irrelevant
        } else {
            Role::Production
        }
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        tree_sitter_c_sharp::LANGUAGE.into()
    }

    fn extract(
        &self,
        file: &RepoPath,
        source: &str,
        tree: &Tree,
    ) -> core::Extracted<Self::FileData> {
        let (spans, data) = extract(Path::new(file.as_str()), source, tree, self.syntax());
        core::Extracted::new(spans, data)
    }

    fn resolve(
        &self,
        cx: &core::ResolveCx<'_, Self>,
        _span: &SymbolSpan,
        import: &ImportRef,
    ) -> ResolutionOutcome {
        let files = cx.namespace_files(import);
        let external = core::ExternalImport::new(ID, import.specifier.clone(), |ext, name| {
            let mut parts = ext.specifier.split("::");
            name.split("::")
                .flat_map(|part| part.split('.'))
                .all(|part| parts.next() == Some(part))
        });
        ImportResolution::files_or_external(files.iter().cloned(), external).into()
    }

    fn insert(&self, state: &mut Self::State, file: &RepoPath, _: Role, data: &Self::FileData) {
        state.insert(file, data.clone());
    }

    fn remove(&self, state: &mut Self::State, file: &RepoPath, _: Role, _: &Self::FileData) {
        state.remove(file);
    }
}
