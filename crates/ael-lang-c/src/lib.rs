//! C (`*.c`, `*.h`) Tree-sitter query adapter and `#include` resolver.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::LazyLock;

use tree_sitter::{Node, Query, Tree};

use ael_ast::core::{self, ImportFlags, LanguageMeta, ModelViews, ResolveCx};
use ael_ast::model::{
    DeclKind, ExternalImport, ImportDestination, ImportRef, ImportResolution, ImportSupport,
    LanguageCapabilities, LanguageLimit, LanguageMaturity, LineSpan, MappingProvenance, RepoPath,
    SymbolSpan, TestDetection,
};
use ael_ast::paths::{dir_of, normalize_rel_path};
use ael_ast::query::{
    DeclSpec, NodeExt, SpanBuilder, compile_query, normalize_whitespace, path_module_parts,
};
use ael_ast::resolve::{ResolutionOutcome, Role};

pub const ID: core::LanguageId = core::LanguageId::new("c");

fn is_c_test_path(path: &str) -> bool {
    let norm = ael_ast::normalize_repo_path(path);
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    stem.starts_with("test_")
        || stem.starts_with("bench_")
        || stem.ends_with("_test")
        || stem.ends_with("_bench")
        || ael_ast::paths::has_dir_segment(&norm, &["tests", "test", "benches", "bench"])
}

pub static META: LanguageMeta = LanguageMeta {
    id: ID,
    exact_filenames: &[],
    collapse_build_variants: false,
    display_name: "C",
    code_fence_tag: "c",
    extensions: &["c", "h"],
    dir_entry_suffixes: &[],
    accepts_dot_anchor_separator: false,
    accepts_source_roots: true,
    label_comment_forms: &["// @ael-label <tag>", "/* @ael-label <tag> */"],
    notes: &[
        "Imports follow local `#include` chains through umbrella headers.",
        "Symbols have no namespace. Add `file = \"src/...\"` to an anchor to choose between duplicate names such as `main` or static helpers.",
        "An anchor on a C name picks the definition over prototypes, `extern` declarations and forward declarations.",
        "Do not list a component inside an umbrella header's include closure in `forbids`: every file that includes the header triggers `arch/forbidden-dep`. State those boundaries with a `Decision`, `effects.forbids` or `visibility = \"internal\"`, and keep `forbids` for isolated leaves, tools and external headers.",
    ],
    capabilities: LanguageCapabilities {
        imports: ImportSupport::TransitiveInclude,
        test_detection: TestDetection::PathOrNaming,
        known_limits: &[
            LanguageLimit::FlatHeaderNamespace,
            LanguageLimit::ConditionalMacros,
            LanguageLimit::HeuristicTestPaths,
        ],
        flat_namespace: true,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: false,
    },
    maturity: LanguageMaturity::Stable,
};

impl core::Language for CLang {
    type FileData = Vec<Include>;
    type State = ();
    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            label_scope_kinds: &["function_definition"],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn classify_path(&self, path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        let p = path.as_str();
        if is_c_test_path(p) {
            Role::Test
        } else if ael_ast::paths::has_dir_segment(p, &["examples", "example"]) {
            Role::Irrelevant
        } else {
            Role::Production
        }
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        tree_sitter_c::LANGUAGE.into()
    }

    fn extract(
        &self,
        file: &RepoPath,
        source: &str,
        tree: &Tree,
    ) -> core::Extracted<Self::FileData> {
        let (spans, includes) = extract(Path::new(file.as_str()), source, tree, self.syntax());
        core::Extracted::new(spans, includes)
    }

    fn resolve(
        &self,
        cx: &ResolveCx<'_, Self>,
        span: &SymbolSpan,
        import: &core::ImportRef,
    ) -> ResolutionOutcome {
        let target = import.data::<Include>().unwrap();
        cx.walk_header(&span.file, target).into()
    }

    fn unresolved_source_root_hint(
        &self,
        cx: &ResolveCx<'_, Self>,
        ext: &core::ExternalImport,
    ) -> Option<ael_ast::model::SourceRootHint> {
        let suffix = format!("/{}", ext.specifier());
        cx.slot_files().find_map(|(file, _, _)| {
            let root = ael_ast::normalize_source_root(file.strip_suffix(&suffix)?).ok()?;
            (!cx.roots.contains(&root)).then(|| ael_ast::model::SourceRootHint {
                resolver: ID.as_str(),
                suggested_root: root.to_string(),
                candidate_file: file.to_owned(),
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Include {
    path: String,
    local: bool,
    line: usize,
}

impl core::ImportData for Include {
    fn sort_key(&self) -> &str {
        if self.local { "local" } else { "system" }
    }
}

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.language(CLang);
}

const SYMBOLS_SCM: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> =
    LazyLock::new(|| compile_query(&tree_sitter_c::LANGUAGE.into(), SYMBOLS_SCM));

/// Tree-sitter language adapter for C sources and headers (`*.c`, `*.h`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CLang;

struct CExtractor<'a> {
    source: &'a str,
    is_header: bool,
    path_is_test: bool,
    includes: Vec<Include>,
    out: SpanBuilder<'a>,
}

impl<'a> CExtractor<'a> {
    fn new(path: &Path, source: &'a str, syntax: &'static core::SyntaxRules) -> Self {
        let module = path_module_parts(path, META.extensions).join("::");
        Self {
            source,
            is_header: path.extension().and_then(|e| e.to_str()) == Some("h"),
            path_is_test: is_c_test_path(&path.to_string_lossy()),
            includes: Vec::new(),
            out: SpanBuilder::new(syntax, path, module, source),
        }
    }

    fn push_function(
        &mut self,
        node: Node<'_>,
        name: &str,
        signature: Option<String>,
        is_definition: bool,
    ) {
        let is_public = !node.has_child_eq(self.source, "storage_class_specifier", "static");
        let test_named = name.starts_with("test_") || name.starts_with("bench_");
        self.out.push_decl(
            DeclSpec::new(node, DeclKind::Function, name)
                .public(is_public)
                .test(test_named || self.path_is_test)
                .test_entry(test_named)
                .definition(is_definition)
                .signature(signature),
        );
    }

    fn push_type(&mut self, info: DeclSpec<'_>) {
        let span = LineSpan::from_node(info.node);
        // Deduplicate `typedef struct Foo { ... } Foo;` producing two type spans on overlapping lines.
        if let Some(existing) = self.out.spans_mut().iter_mut().find(|s| {
            s.as_decl().is_some_and(|d| d.kind.is_type())
                && s.name == info.name
                && s.span.overlaps(span)
        }) {
            existing.span = existing.span.union(span);
            let replace = info.kind == DeclKind::TypeAlias || existing.signature().is_none();
            let decl = existing.as_decl_mut().unwrap();
            if decl.kind == DeclKind::TypeAlias {
                decl.kind = info.kind;
            }
            decl.is_definition |= info.is_definition;
            if replace && info.signature.is_some() {
                decl.replace_header(info.signature);
            }
        } else {
            self.out.push_decl(info);
        }
    }

    fn push_include(&mut self, node: Node<'_>, path_node: Node<'_>) {
        if let Some((display, header)) = include(path_node, self.source, node.start_line()) {
            let mut flags = ImportFlags::TRANSITIVE_INCLUDE;
            if header.local {
                flags = flags.union(ImportFlags::RELATIVE);
            }
            let import = ImportRef::simple(ID, header.path.as_str())
                .with_flags(flags)
                .with_data(header.clone());
            self.includes.push(header);
            self.out.push_import(node, display, import);
        }
    }
}

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> (Vec<SymbolSpan>, Vec<Include>) {
    let mut cx = CExtractor::new(path, source, syntax);

    tree.root_node()
        .for_each_match(&QUERY, source, |tag, captures| {
            // Each pattern captures the item first, then at most one detail.
            let node = captures[0].node;
            let detail = captures.get(1).map(|capture| capture.node);
            if tag != "include" && !is_c_top_level(node) {
                return;
            }

            match tag {
                "function_def" => {
                    if let Some(decl) = detail
                        && let Some(fn_decl) = declarator(decl, "function_declarator")
                        && let Some(name) = extract_c_ident(fn_decl, source, "identifier")
                    {
                        let sig = node.brace_or_semi_signature(source, node.body());
                        cx.push_function(node, name, sig, true);
                    }
                }
                "declaration" => {
                    let sig = node.brace_or_semi_signature(source, None);
                    let is_const = node.has_child_eq(source, "type_qualifier", "const");
                    let is_extern = node.has_child_eq(source, "storage_class_specifier", "extern");
                    for decl in node.field_children("declarator") {
                        if let Some(fn_decl) = declarator(decl, "function_declarator")
                            && let Some(name) = extract_c_ident(fn_decl, source, "identifier")
                        {
                            cx.push_function(node, name, sig.clone(), false);
                        } else if let Some(name) = extract_c_ident(decl, source, "identifier") {
                            let kind = if is_const {
                                DeclKind::Const
                            } else {
                                DeclKind::Static
                            };
                            cx.out.push_decl(
                                DeclSpec::new(node, kind, name)
                                    .public(!node.has_child_eq(
                                        source,
                                        "storage_class_specifier",
                                        "static",
                                    ))
                                    .definition(!is_extern)
                                    .signature(sig.clone()),
                            );
                        }
                    }
                }
                "struct" | "union" | "enum" => {
                    if let Some(name) = detail.map(|n| n.text(source)) {
                        let sig = node.brace_or_semi_signature(source, node.body());
                        let kind = if tag == "enum" {
                            DeclKind::Enum
                        } else {
                            DeclKind::Struct
                        };
                        cx.push_type(
                            DeclSpec::new(node, kind, name)
                                .public(cx.is_header)
                                .signature(sig),
                        );
                    }
                }
                "typedef" => {
                    let sig = c_typedef_signature(node, source);
                    let is_forward_typedef = node.child_by_field_name("type").is_some_and(|t| {
                        matches!(
                            t.kind(),
                            "struct_specifier" | "union_specifier" | "enum_specifier"
                        ) && t.body().is_none()
                    });
                    for decl in node.field_children("declarator") {
                        if let Some(name) = extract_c_ident(decl, source, "type_identifier") {
                            cx.push_type(
                                DeclSpec::new(node, DeclKind::TypeAlias, name)
                                    .public(cx.is_header)
                                    .definition(!is_forward_typedef)
                                    .signature(sig.clone()),
                            );
                        }
                    }
                }
                "macro_const" => {
                    if let Some(name) = detail.map(|n| n.text(source)) {
                        let sig = Some(normalize_whitespace(node.text(source)));
                        cx.out.push_decl(
                            DeclSpec::new(node, DeclKind::Const, name)
                                .public(cx.is_header)
                                .signature(sig),
                        );
                    }
                }
                "include" => {
                    if let Some(path) = detail {
                        cx.push_include(node, path);
                    }
                }
                _ => {}
            }
        });

    (cx.out.finish(), cx.includes)
}

trait CCxExt {
    fn walk_header(&self, from: &str, header: &Include) -> ImportResolution;
    fn resolve_header(
        &self,
        from: &str,
        header: &Include,
        mappings: &mut BTreeSet<MappingProvenance>,
    ) -> Option<ImportDestination>;
}

impl CCxExt for ResolveCx<'_, CLang> {
    fn walk_header(&self, from: &str, header: &Include) -> ImportResolution {
        let mut resolution = ImportResolution::default();
        let first = match self.resolve_header(from, header, &mut resolution.mappings) {
            Some(ImportDestination::File(file)) => file,
            Some(external) => {
                resolution.add(external, None);
                return resolution;
            }
            None => return resolution,
        };

        // Breadth-first traversal retains the first source-order hop among equally short routes.
        let mut visited = BTreeSet::from([from.to_owned(), first.clone()]);
        let mut external = BTreeSet::new();
        let mut pending = VecDeque::from([(first, None::<ael_ast::ReexportHop>)]);
        while let Some((file, hop)) = pending.pop_front() {
            let mut forwards = false;
            for include in self.file_data(&file).unwrap() {
                let first_hop = || {
                    hop.clone()
                        .unwrap_or_else(|| ael_ast::ReexportHop::new(file.clone(), include.line))
                };
                match self.resolve_header(&file, include, &mut resolution.mappings) {
                    Some(ImportDestination::File(next)) => {
                        forwards = true;
                        if visited.insert(next.clone()) {
                            pending.push_back((next, Some(first_hop())));
                        }
                    }
                    Some(ImportDestination::External(import))
                        if external.insert(import.clone()) =>
                    {
                        resolution.add(ImportDestination::External(import), Some(first_hop()));
                    }
                    _ => {}
                }
            }
            if self.files.contains_production(&file) || !forwards {
                resolution.add(ImportDestination::File(file), hop);
            }
        }
        resolution
    }

    fn resolve_header(
        &self,
        from: &str,
        header: &Include,
        mappings: &mut BTreeSet<MappingProvenance>,
    ) -> Option<ImportDestination> {
        let path = &header.path;
        let first = header.local.then(|| dir_of(from));
        let defaults = header
            .local
            .then_some(["include", "src", "."])
            .into_iter()
            .flatten();
        if !path.is_empty() && !Path::new(path).is_absolute() {
            for (dir, configured) in self.search_roots(first, defaults) {
                let Some(file) = normalize_rel_path(dir, path) else {
                    // A quoted path escaping the checkout at its origin is not a local request.
                    if first == Some(dir) {
                        return None;
                    }
                    continue;
                };
                if self.has_slot_file(&file) {
                    if let Some(root) = configured {
                        mappings.insert(MappingProvenance {
                            root: root.clone(),
                            import: external(path),
                        });
                    }
                    return Some(ImportDestination::File(file));
                }
            }
        }
        (!header.local).then(|| ImportDestination::External(external(path)))
    }
}

fn is_c_top_level(node: Node<'_>) -> bool {
    !node.ancestors().any(|p| {
        matches!(
            p.kind(),
            "compound_statement"
                | "field_declaration_list"
                | "enumerator_list"
                | "parameter_list"
                | "for_statement"
        )
    })
}

// Declarator wrappers can nest arbitrarily deep. Visit the declarator before
// its children, excluding attributes and parameter names.
fn declarator<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.kind() == kind {
            return Some(node);
        }
        match node.kind() {
            "function_declarator" => stack.extend(node.child_by_field_name("declarator")),
            "pointer_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator"
            | "array_declarator"
            | "init_declarator" => {
                if let Some(inner) = node.child_by_field_name("declarator") {
                    stack.push(inner);
                } else {
                    let start = stack.len();
                    stack.extend(node.named_child_iter().filter(|child| {
                        !matches!(
                            child.kind(),
                            "attribute_declaration"
                                | "attribute_specifier"
                                | "ms_call_modifier"
                                | "comment"
                        )
                    }));
                    stack[start..].reverse();
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_c_ident<'a>(node: Node<'_>, source: &'a str, kind: &str) -> Option<&'a str> {
    declarator(node, kind).map(|n| n.text(source))
}

fn c_typedef_signature(node: Node<'_>, source: &str) -> Option<String> {
    let end = node
        .last_child()
        .filter(|child| child.kind() == ";")
        .map_or(node.end_byte(), |semi| semi.start_byte());
    if let Some(body) = node
        .child_by_field_name("type")
        .and_then(NodeExt::body)
        .filter(|body| body.start_byte() >= node.start_byte() && body.end_byte() <= end)
    {
        let prefix = &source[node.start_byte()..body.start_byte()];
        let suffix = &source[body.end_byte()..end];
        return Some(normalize_whitespace(&format!("{prefix} {suffix}")));
    }
    Some(normalize_whitespace(&source[node.start_byte()..end]))
}

fn include(node: Node<'_>, source: &str, line: usize) -> Option<(String, Include)> {
    let text = node.text(source).trim();
    let (open, close) = match node.kind() {
        "string_literal" => ('"', '"'),
        "system_lib_string" => ('<', '>'),
        _ => return None,
    };
    let local = open == '"';
    let path = text
        .strip_prefix(open)
        .and_then(|s| s.strip_suffix(close))
        .unwrap_or(text)
        .replace('\\', "/");
    let display = if local { path.clone() } else { text.to_owned() };
    Some((display, Include { path, local, line }))
}

fn external(path: &str) -> ExternalImport {
    ael_ast::core::ExternalImport::new(ID, path, |ext, name| {
        name.strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .unwrap_or(name)
            == ext.specifier()
    })
}
