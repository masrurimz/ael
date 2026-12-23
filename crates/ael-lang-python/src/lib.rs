//! Python (`*.py`) Tree-sitter query adapter and module import resolver.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{LazyLock, OnceLock};

use tree_sitter::{Node, Query, Tree};

use ael_ast::core::{self, ImportFlags, LanguageMeta, ModelViews, ResolveCx};
use ael_ast::model::{
    DeclKind, ExternalImport, ImportDestination, ImportResolution, ImportSupport,
    LanguageCapabilities, LanguageLimit, LanguageMaturity, LineSpan, MappingProvenance, RepoPath,
    SymbolDetails, SymbolSpan, TestDetection,
};
use ael_ast::paths::{dir_of, enclosing_dirs, nearest_ancestor};
use ael_ast::query::{DeclSpec, NodeExt, SpanBuilder, compile_query, path_module_parts};

use ael_ast::resolve::{ResolutionOutcome, Role};

mod pyproject;
pub(crate) use pyproject::{PYPROJECT_MODEL_ID, PyProjectModel};

pub const ID: core::LanguageId = core::LanguageId::new("python");

fn is_python_test_path(path: &str) -> bool {
    let norm = ael_ast::normalize_repo_path(path);
    if !norm.ends_with(".py") {
        return false;
    }
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    name.starts_with("test_")
        || name.starts_with("bench_")
        || name.ends_with("_test.py")
        || name.ends_with("_bench.py")
        || ael_ast::paths::has_dir_segment(&norm, &["tests", "test", "benches", "bench"])
}

pub static META: LanguageMeta = LanguageMeta {
    id: ID,
    exact_filenames: &[],
    collapse_build_variants: false,
    display_name: "Python",
    code_fence_tag: "python",
    extensions: &["py"],
    dir_entry_suffixes: &["/__init__.py"],
    accepts_dot_anchor_separator: true,
    accepts_source_roots: true,
    label_comment_forms: &["# @ael-label <tag>"],
    notes: &[
        "Imports follow re-exports through `__init__.py`. `import pkg` reaches only the names the file reads as attributes of `pkg`, unless `pkg` is ignored or a test module, which forwards every name it binds.",
        "Imports under a proven `if TYPE_CHECKING:` guard are type-only and do not count as runtime dependencies for `arch/forbidden-dep`.",
        "Absolute imports search configured `source_roots`, the importer's project, and the repository root in order. A different project can supply a package only if it is the sole provider.",
        "Nested classes qualify through their enclosing classes: `Outer::Inner::method`. `@overload` stubs and their implementation, a property and its setter and deleter, and a name defined in each branch of an `if` or `try` are one symbol.",
        "Functions named `test_*` are test symbols. So are `test_*` methods of a class named `Test*`, `*Test`, `*Tests`, `*TestCase` or `*TestSuite`, of a class derived from a `TestCase`, or of any class in a test file.",
    ],
    capabilities: LanguageCapabilities {
        imports: ImportSupport::SymbolReexport,
        test_detection: TestDetection::BlockOrNaming,
        known_limits: &[
            LanguageLimit::DynamicAttributes,
            LanguageLimit::RuntimeImports,
        ],
        flat_namespace: false,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: false,
    },
    maturity: LanguageMaturity::Stable,
};

#[derive(Clone, Default)]
pub struct PythonState {
    python_candidates: OnceLock<BTreeMap<String, Vec<String>>>,
    python_providers: OnceLock<BTreeMap<String, BTreeSet<(String, String)>>>,
}

impl core::Language for PythonLang {
    type FileData = PythonModule;
    type State = PythonState;
    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            label_scope_kinds: &["function_definition"],
            anonymous_scope_kinds: &["lambda"],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn models(&self) -> &'static [core::ProjectModelId] {
        &[PYPROJECT_MODEL_ID]
    }

    fn classify_path(&self, path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        let p = path.as_str();
        if is_python_test_path(p) {
            Role::Test
        } else if ael_ast::paths::has_dir_segment(p, &["examples", "example"]) {
            Role::Irrelevant
        } else {
            Role::Production
        }
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        tree_sitter_python::LANGUAGE.into()
    }

    fn extract(
        &self,
        file: &RepoPath,
        source: &str,
        tree: &Tree,
    ) -> core::Extracted<Self::FileData> {
        let (spans, module) = extract(Path::new(file.as_str()), source, tree, self.syntax());
        core::Extracted::new(spans, module)
    }

    fn insert(&self, state: &mut Self::State, _: &RepoPath, _: Role, _: &Self::FileData) {
        self.invalidate(state);
    }

    fn remove(&self, state: &mut Self::State, _: &RepoPath, _: Role, _: &Self::FileData) {
        self.invalidate(state);
    }

    fn invalidate(&self, state: &mut Self::State) {
        state.python_candidates.take();
        state.python_providers.take();
    }

    fn resolve(
        &self,
        cx: &ResolveCx<'_, Self>,
        span: &SymbolSpan,
        import: &core::ImportRef,
    ) -> ResolutionOutcome {
        let target = import.data::<PythonImport>().unwrap();
        cx.resolve_import(&span.file, target, span).into()
    }

    fn import_names(
        &self,
        cx: &ResolveCx<'_, Self>,
        span: &SymbolSpan,
    ) -> Option<BTreeSet<String>> {
        let module = cx.file_data(&span.file)?;
        module
            .selection(span)
            .names(&module.uses_of(span.start_line(), &span.name))
    }

    fn import_type_only_origin(
        &self,
        cx: &ResolveCx<'_, Self>,
        span: &SymbolSpan,
    ) -> ael_ast::model::TypeOnlyOrigin {
        use ael_ast::model::TypeOnlyOrigin;
        if cx
            .file_data(&span.file)
            .is_some_and(|m| m.type_only.contains(&span.start_line()))
        {
            TypeOnlyOrigin::ProvenTypingGuard
        } else {
            TypeOnlyOrigin::Ordinary
        }
    }

    fn unresolved_source_root_hint(
        &self,
        cx: &ResolveCx<'_, Self>,
        ext: &core::ExternalImport,
    ) -> Option<ael_ast::model::SourceRootHint> {
        use ael_ast::model::SourceRootHint;
        let path = ext.specifier();
        let candidates = cx.candidates();
        let find_hint = |target: &str| {
            let name = target.rsplit('/').next()?;
            let module = format!("/{target}.py");
            let package = format!("/{target}/__init__.py");
            candidates.get(name)?.iter().find_map(|file| {
                let root = file
                    .strip_suffix(&package)
                    .or_else(|| file.strip_suffix(&module))?;
                let root = ael_ast::normalize_source_root(root).ok()?;
                (!cx.roots.contains(&root)).then(|| SourceRootHint {
                    resolver: ID.as_str(),
                    suggested_root: root.to_string(),
                    candidate_file: file.clone(),
                })
            })
        };
        find_hint(path).or_else(|| {
            ext.member()
                .and_then(|sub| find_hint(&format!("{path}/{sub}")))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PythonImport {
    path: String,
    /// Number of leading dots, zero for absolute imports.
    level: usize,
}
impl core::ImportData for PythonImport {
    fn sort_key(&self) -> &str {
        if self.level == 0 {
            "absolute"
        } else {
            "relative"
        }
    }
}

impl PythonImport {
    fn lower(self) -> core::ImportRef {
        let mut flags = ImportFlags::DYNAMIC_NAMES;
        if self.level > 0 {
            flags = flags.union(ImportFlags::RELATIVE);
        }
        let dotted = ".".repeat(self.level) + &self.path.replace('/', ".");
        core::ImportRef::simple(ID, self.path.as_str())
            .with_display_module(dotted)
            .with_flags(flags)
            .with_data(self)
    }
}

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.model(PyProjectModel);
    b.language(PythonLang);
}

const SYMBOLS_SCM: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> =
    LazyLock::new(|| compile_query(&tree_sitter_python::LANGUAGE.into(), SYMBOLS_SCM));

/// Tree-sitter language adapter for Python (`*.py`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonLang;

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> (Vec<SymbolSpan>, PythonModule) {
    let mut module = PythonModule::default();
    let mut parts = path_module_parts(path, &["py"]);
    let stem = parts.pop().unwrap_or_default();
    if parts.is_empty() || stem != "__init__" {
        parts.push(stem);
    }
    let mut out = SpanBuilder::new(syntax, path, parts.join("::"), source);

    let path_is_test = is_python_test_path(&path.to_string_lossy());
    let mut variants = Vec::new();
    let mut guards = BTreeMap::new();

    tree.root_node()
        .for_each_match(&QUERY, source, |tag, captures| {
            // Each pattern captures the item first, then at most one detail.
            let node = captures[0].node;
            let detail = captures.get(1).map(|capture| capture.node);

            match tag {
                "function" | "class" => {
                    let Some(name) = detail.map(|n| n.text(source)) else {
                        return;
                    };
                    let container = unwrap_decorated(node);
                    let Some((scope, branch)) = binding_scope(container) else {
                        return;
                    };
                    let sig = node.header_before_trim(source, node.body(), &[':']);
                    let Some((qualified, scope_public)) = scoped_name(scope, name, source) else {
                        return;
                    };
                    if matches!(scope, Scope::Module) {
                        module.bind(node, name, None);
                    }
                    let (kind, test) = match scope {
                        _ if tag == "class" => {
                            (class_kind(node, source), is_test_class(node, source))
                        }
                        Scope::Module => (DeclKind::Function, name.starts_with("test_")),
                        Scope::Class(class) => (
                            DeclKind::Method,
                            name.starts_with("test_")
                                && (path_is_test || is_test_class(class, source)),
                        ),
                    };
                    out.push_decl(
                        DeclSpec::new(node, kind, name)
                            .qualified(qualified.clone())
                            .public(scope_public && !path_is_test && !name.starts_with('_'))
                            .test(test)
                            .test_entry(test)
                            .signature(sig),
                    );
                    variants.push(Variant::new(
                        node, container, name, qualified, branch, source,
                    ));
                }
                "type_alias" | "assignment"
                    if node.parent().is_some_and(|p| p.kind() == "module") =>
                {
                    let alias = tag == "type_alias";
                    let name = if alias {
                        node.child_by_field_name("left")
                            .and_then(|n| n.first_descendant_text("identifier", source))
                    } else {
                        detail.map(|n| n.text(source))
                    };
                    let Some(name) = name else { return };
                    module.bind(node, name, None);
                    if !alias && name == "__all__" {
                        module.all = python_export_list(node, source);
                    }
                    let trimmed = name.trim_matches('_');
                    let is_const = !trimmed.is_empty()
                        && trimmed.chars().any(|c| c.is_ascii_uppercase())
                        && !trimmed.chars().any(|c| c.is_ascii_lowercase());
                    let kind = if alias {
                        DeclKind::TypeAlias
                    } else if is_const {
                        DeclKind::Const
                    } else {
                        DeclKind::Static
                    };
                    let text = node.text(source);
                    let sig = if alias {
                        Some(text)
                    } else {
                        text.lines().next()
                    };
                    out.push_decl(
                        DeclSpec::new(node, kind, name)
                            .public(!name.starts_with('_') && !path_is_test)
                            .signature(sig.map(str::to_owned)),
                    );
                }
                "import" | "import_from" => {
                    if is_type_checking_only(node, source, &mut guards) {
                        module.type_only.insert(node.start_line());
                    }
                    if tag == "import" {
                        module.extract_import(node, &mut out);
                    } else {
                        module.extract_from(node, &mut out);
                    }
                }
                _ => {}
            }
        });

    module.bindings.sort_by_key(|binding| binding.position);
    module.collect_attributes(tree.root_node(), source);
    let mut spans = out.finish();
    merge_variants(&mut spans, variants);
    (spans, module)
}
fn unwrap_decorated(node: Node<'_>) -> Node<'_> {
    node.parent()
        .filter(|p| p.kind() == "decorated_definition")
        .unwrap_or(node)
}

/// Where a `def` or `class` binds its name.
#[derive(Clone, Copy)]
enum Scope<'a> {
    Module,
    /// The body of this `class_definition`.
    Class(Node<'a>),
}

/// The scope a decorated-or-plain definition binds in, and the outermost `if`, `try` or `with`
/// statement it sits in below that scope. Those bodies bind in the enclosing scope; function and
/// loop bodies are not indexed.
fn binding_scope(container: Node<'_>) -> Option<(Scope<'_>, Option<Node<'_>>)> {
    let mut node = container;
    let mut branch = None;
    loop {
        let parent = node.parent()?;
        match parent.kind() {
            "module" => return Some((Scope::Module, branch)),
            "block" => {
                let owner = parent.parent()?;
                match owner.kind() {
                    "class_definition" => return Some((Scope::Class(owner), branch)),
                    "if_statement" | "try_statement" | "with_statement" => {
                        branch = Some(owner);
                        node = owner;
                    }
                    "elif_clause"
                    | "else_clause"
                    | "except_clause"
                    | "except_group_clause"
                    | "finally_clause" => node = owner,
                    _ => return None,
                }
            }
            // A clause's statement, such as the `if` holding an `else:`.
            "if_statement" | "try_statement" => {
                branch = Some(parent);
                node = parent;
            }
            _ => return None,
        }
    }
}

/// The name a definition binds in `scope`, qualified through its enclosing classes, and whether
/// every enclosing class is public.
fn scoped_name(scope: Scope<'_>, name: &str, source: &str) -> Option<(String, bool)> {
    match scope {
        Scope::Module => Some((name.to_owned(), true)),
        Scope::Class(class) => {
            let classes = class_path(class, source)?;
            let public = classes.iter().all(|class| !class.starts_with('_'));
            Some((format!("{}::{name}", classes.join("::")), public))
        }
    }
}

/// The kind a class declares by its bases: an `Enum` subclass is an enum and a `Protocol`
/// subclass an interface. Other classes, dataclasses included, are classes.
fn class_kind(class: Node<'_>, source: &str) -> DeclKind {
    let Some(bases) = class.child_by_field_name("superclasses") else {
        return DeclKind::Class;
    };
    let names: Vec<&str> = bases
        .named_child_iter()
        .filter(|base| base.kind() != "keyword_argument")
        .map(|base| {
            let base = base.text(source);
            let base = base.split('[').next().unwrap_or(base);
            base.rsplit('.').next().unwrap_or(base)
        })
        .collect();
    if names.iter().any(|name| {
        matches!(
            *name,
            "Enum" | "IntEnum" | "StrEnum" | "Flag" | "IntFlag" | "ReprEnum"
        )
    }) {
        DeclKind::Enum
    } else if names.contains(&"Protocol") {
        DeclKind::Interface
    } else {
        DeclKind::Class
    }
}

/// Whether a class holds tests by its name (`TestApp`, `AppTests`, `AppTestCase`,
/// `AppTestSuite`) or by inheriting a `…TestCase`. Outside test files, a `test_*` method is a test
/// only in such a class: `Flask.test_client` is API, `VectorStoreIntegrationTests.test_add` is not.
fn is_test_class(class: Node<'_>, source: &str) -> bool {
    let Some(name) = class.field_str("name", source) else {
        return false;
    };
    let named_like_tests = name.starts_with("Test")
        || ["Test", "Tests", "TestCase", "TestSuite"]
            .iter()
            .any(|suffix| name.ends_with(suffix));
    named_like_tests
        || class
            .child_by_field_name("superclasses")
            .is_some_and(|bases| {
                bases
                    .named_child_iter()
                    .any(|base| base.text(source).ends_with("TestCase"))
            })
}

/// The names of `class` and the classes enclosing it, outermost first, when every one of them
/// binds in the module or in its enclosing class.
fn class_path<'a>(class: Node<'_>, source: &'a str) -> Option<Vec<&'a str>> {
    let mut class = class;
    let mut path = Vec::new();
    loop {
        path.push(class.field_str("name", source)?);
        match binding_scope(unwrap_decorated(class))?.0 {
            Scope::Module => break,
            Scope::Class(parent) => class = parent,
        }
    }
    path.reverse();
    Some(path)
}

/// One definition of a name, kept so repeated definitions of the name can become one symbol.
struct Variant {
    qualified: String,
    start: usize,
    /// Decorated `@overload`.
    overload: bool,
    /// Decorated `@property`.
    property: bool,
    /// Decorated `@name.setter`, `@name.getter` or `@name.deleter`.
    accessor: bool,
    /// Start byte of the outermost `if`, `try` or `with` statement holding the definition.
    branch: Option<usize>,
}

impl Variant {
    fn new(
        node: Node<'_>,
        container: Node<'_>,
        name: &str,
        qualified: String,
        branch: Option<Node<'_>>,
        src: &str,
    ) -> Self {
        let mut decorators = Vec::new();
        if container != node {
            decorators.extend(
                container
                    .named_child_iter()
                    .filter(|child| child.kind() == "decorator")
                    .filter_map(|child| Some(child.named_child(0)?.text(src))),
            );
        }
        // `overload`, `typing.overload` and `t.overload` are all the same decorator.
        let named = |suffix: &str| {
            decorators
                .iter()
                .any(|decorator| decorator.rsplit('.').next() == Some(suffix))
        };
        Self {
            qualified,
            start: node.start_line(),
            overload: named("overload"),
            property: named("property"),
            accessor: decorators.iter().any(|decorator| {
                decorator
                    .strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('.'))
                    .is_some_and(|accessor| matches!(accessor, "setter" | "getter" | "deleter"))
            }),
            branch: branch.map(|node| node.start_byte()),
        }
    }
}

/// Make each name that is defined more than once in one scope a single symbol when the
/// definitions belong together: `@overload` stubs and their implementation, a property and its
/// accessors, or definitions in the branches of one `if` or `try` statement. The symbol spans
/// all of them, its signature is the implementation's (or the first definition's), and its body
/// hash covers every definition. Other repeated definitions stay separate.
fn merge_variants(spans: &mut Vec<SymbolSpan>, variants: Vec<Variant>) {
    let mut groups: BTreeMap<&str, Vec<&Variant>> = BTreeMap::new();
    for variant in &variants {
        groups.entry(&variant.qualified).or_default().push(variant);
    }
    for (qualified, mut group) in groups {
        if group.len() < 2 {
            continue;
        }
        group.sort_by_key(|variant| variant.start);
        let (last, init) = group.split_last().expect("two or more definitions");
        let overloads = init.iter().all(|variant| variant.overload);
        let property = group[0].property && group[1..].iter().all(|variant| variant.accessor);
        let branch = group[0].branch;
        let branches = branch.is_some() && group.iter().all(|variant| variant.branch == branch);
        if !(overloads || property || branches) {
            continue;
        }
        let starts: BTreeSet<usize> = group.iter().map(|variant| variant.start).collect();
        let is_member = |span: &SymbolSpan| {
            span.qualified == qualified
                && span.as_decl().is_some()
                && starts.contains(&span.start_line())
        };
        let members: Vec<SymbolSpan> = spans
            .iter()
            .filter(|span| is_member(span))
            .cloned()
            .collect();
        if members.len() != group.len() {
            continue;
        }
        spans.retain(|span| !is_member(span));
        let signature_from = if overloads && !property && !branches {
            members.iter().find(|span| span.start_line() == last.start)
        } else {
            members.first()
        }
        .and_then(|span| span.signature().map(ael_ast::NormalizedSignature::new));
        let mut hasher = blake3::Hasher::new();
        for member in &members {
            hasher.update(member.body_hash().unwrap_or_default().as_bytes());
        }
        let mut merged = members[0].clone();
        merged.span = LineSpan::new(
            members[0].start_line(),
            members.iter().map(SymbolSpan::end_line).max().unwrap_or(0),
        );
        if let SymbolDetails::Decl(decl) = &mut merged.details {
            decl.replace_header(signature_from);
            decl.body = None;
            decl.body_hash = Some(hasher.finalize().to_hex().to_string());
        }
        spans.push(merged);
    }
    spans.sort_by_key(SymbolSpan::start_line);
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PythonModule {
    bindings: Vec<PythonBinding>,
    all: Option<BTreeSet<String>>,
    // The public import ref identifies the source module. Named requests also need the
    // requested member, which is independent of the local alias and the source path.
    members: BTreeMap<usize, BTreeMap<String, Selection>>,
    /// The local name each import statement binds, keyed like `members`.
    locals: BTreeMap<usize, BTreeMap<String, LocalName>>,
    /// Attribute paths read from imported local names: `cli.AppGroup()` records `["AppGroup"]`
    /// under `cli`.
    attributes: BTreeMap<String, Uses>,
    /// Lines of imports that only run for type checkers, under `if TYPE_CHECKING:`.
    type_only: BTreeSet<usize>,
}

fn is_type_checking_only(node: Node<'_>, src: &str, guards: &mut BTreeMap<usize, bool>) -> bool {
    let mut child = node;
    while let Some(parent) = child.parent() {
        if parent.kind() == "if_statement"
            && parent.child_by_field_name("consequence") == Some(child)
            && let Some(condition) = parent.child_by_field_name("condition")
            && *guards
                .entry(condition.id())
                .or_insert_with(|| proven_guard(condition, src))
        {
            return true;
        }
        child = parent;
    }
    false
}

fn proven_guard(condition: Node<'_>, src: &str) -> bool {
    let receiver = match condition.kind() {
        "identifier" => condition,
        "attribute" if condition.field_str("attribute", src) == Some("TYPE_CHECKING") => {
            let Some(object) = condition
                .child_by_field_name("object")
                .filter(|n| n.kind() == "identifier")
            else {
                return false;
            };
            object
        }
        _ => return false,
    };
    let name = receiver.text(src);
    let mut nested = false;
    let mut deferred = false;
    for scope in condition.ancestors() {
        let function = scope.kind() == "function_definition";
        if scope.kind() == "class_definition" && nested {
            // Class namespaces do not enclose methods or nested classes.
            continue;
        }
        if !matches!(
            scope.kind(),
            "module" | "function_definition" | "class_definition"
        ) {
            continue;
        }
        nested = true;
        if let Some(proven) =
            guard_binding(scope, condition, name, receiver != condition, deferred, src)
        {
            return proven;
        }
        // A closure can observe later rebindings in its enclosing scopes.
        deferred |= function;
    }
    false
}

fn guard_binding(
    scope: Node<'_>,
    condition: Node<'_>,
    name: &str,
    qualified: bool,
    deferred: bool,
    src: &str,
) -> Option<bool> {
    // A later write in any enclosing loop can reach the next evaluation.
    let cutoff = condition
        .ancestors()
        .take_while(|node| *node != scope)
        .filter(|node| matches!(node.kind(), "for_statement" | "while_statement"))
        .map(|node| node.end_byte())
        .last()
        .unwrap_or(condition.start_byte());
    let mut binding = None;
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        let before = node.start_byte() < condition.start_byte();
        // A function-local binding shadows outer names throughout the function.
        if node.start_byte() >= cutoff
            && !deferred
            && (scope.kind() != "function_definition" || binding.is_some())
        {
            continue;
        }
        let field = |key| node.child_by_field_name(key);
        match node.kind() {
            "function_definition" | "class_definition" if node != scope => {
                // Nested locals cannot rebind the enclosing name. Global writes
                // and mutations of the typing module can escape their scope.
                let mut nested = vec![node];
                while let Some(child) = nested.pop() {
                    if (matches!(child.kind(), "global_statement" | "nonlocal_statement")
                        && binds_name(child, name, src))
                        || (matches!(child.kind(), "assignment" | "augmented_assignment")
                            && child.child_by_field_name("left").is_some_and(|n| {
                                n.kind() == "attribute"
                                    && n.field_str("attribute", src) == Some("TYPE_CHECKING")
                            }))
                    {
                        return Some(false);
                    }
                    nested.extend(child.named_child_iter());
                }
                if node.field_str("name", src) == Some(name) {
                    binding = Some(false);
                }
                continue;
            }
            "import_statement" | "import_from_statement" => {
                let module = node.field_str("module_name", src);
                for item in node.field_children("name") {
                    let source = import_name(item).text(src);
                    let local = item
                        .field_str("alias", src)
                        .unwrap_or_else(|| source.split('.').next().unwrap());
                    if local == name {
                        // A conditional import cannot establish a binding after its block.
                        let dominates = node
                            .parent()
                            .is_some_and(|block| block.end_byte() >= condition.end_byte());
                        binding = Some(
                            before
                                && dominates
                                && match module {
                                    Some("typing" | "typing_extensions") => {
                                        !qualified && source == "TYPE_CHECKING"
                                    }
                                    None => {
                                        qualified
                                            && matches!(source, "typing" | "typing_extensions")
                                    }
                                    _ => false,
                                },
                        );
                    }
                }
                if node.text(src).ends_with('*') {
                    binding = Some(false);
                }
                continue;
            }
            _ => {}
        }
        let target = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" => field("left"),
            "named_expression" => field("name"),
            "as_pattern" => field("alias"),
            "type_alias_statement" => field("left"),
            "parameters" | "delete_statement" | "global_statement" | "nonlocal_statement"
            | "case_pattern" => Some(node),
            _ => None,
        };
        if target.is_some_and(|target| binds_name(target, name, src)) {
            binding = Some(false);
        }
        let start = pending.len();
        pending.extend(node.named_child_iter());
        pending[start..].reverse();
    }
    binding
}

fn binds_name(node: Node<'_>, name: &str, src: &str) -> bool {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "identifier" if n.text(src) == name => return true,
            "default_parameter" | "typed_default_parameter" => {
                stack.extend(n.child_by_field_name("name"))
            }
            "attribute" => {
                if n.field_str("attribute", src) == Some("TYPE_CHECKING") {
                    return true;
                }
            }
            "subscript" | "type" => {}
            _ => stack.extend(n.named_child_iter()),
        }
    }
    false
}

/// The name an import binds in the importing file, and the dotted path that the name reaches
/// the imported module through: `import a.b.c` binds `a` and reaches the module as `a.b.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalName {
    name: String,
    through: Vec<String>,
}

/// Attribute paths read from an imported module object.
type Uses = BTreeSet<Vec<String>>;

/// The first attribute of each path in `uses`: the names read from the module object itself.
fn first_attributes(uses: &Uses) -> BTreeSet<String> {
    uses.iter()
        .filter_map(|path| path.first())
        .cloned()
        .collect()
}

/// The attribute paths that continue after `name` within `uses`.
fn uses_after(uses: &Uses, name: &str) -> Uses {
    uses.iter()
        .filter_map(|path| match path.split_first() {
            Some((head, rest)) if head == name && !rest.is_empty() => Some(rest.to_vec()),
            _ => None,
        })
        .collect()
}

impl PythonModule {
    fn selection(&self, span: &SymbolSpan) -> &Selection {
        self.members
            .get(&span.start_line())
            .and_then(|names| names.get(&span.name))
            .unwrap_or(&Selection::Module)
    }

    fn extract_import(&mut self, node: Node<'_>, out: &mut SpanBuilder<'_>) {
        let src = out.source();
        for child in node.field_children("name") {
            let path = dotted_path(import_name(child), src);
            if path.is_empty() {
                continue;
            }
            let target = PythonImport {
                level: 0,
                path: path.clone(),
            };
            let alias = child.field_str("alias", src);
            let mut parts = path.split('/');
            let root = parts.next().unwrap();
            let local = alias.unwrap_or(root);
            let through = if alias.is_some() {
                vec![]
            } else {
                parts.map(str::to_owned).collect()
            };
            let binding = LocalName {
                name: local.to_owned(),
                through,
            };
            self.locals
                .entry(node.start_line())
                .or_default()
                .insert(path.clone(), binding);
            if matches!(binding_scope(node), Some((Scope::Module, _))) {
                let bound = if alias.is_some() { path.as_str() } else { root };
                let source = PythonImport {
                    level: 0,
                    path: bound.to_owned(),
                };
                self.bind(child, local, Some((source, Selection::Module)));
            }
            out.push_import(node, path, target.lower());
        }
    }

    fn extract_from(&mut self, node: Node<'_>, out: &mut SpanBuilder<'_>) {
        let src = out.source();
        let Some(source) = node.child_by_field_name("module_name") else {
            return;
        };
        let (level, path) = if source.kind() == "relative_import" {
            let Some(prefix) = source.named_child(0).map(|n| n.text(src)) else {
                return;
            };
            let level = prefix.matches('.').count();
            if level == 0 {
                return;
            }
            (
                level,
                source
                    .named_child(1)
                    .map(|n| dotted_path(n, src))
                    .unwrap_or_default(),
            )
        } else {
            (0, dotted_path(source, src))
        };
        let display = ".".repeat(level) + &path;
        let bare_relative = level > 0 && path.is_empty();
        let target = PythonImport { level, path };
        let import = target.clone().lower();
        for child in node.named_child_iter().filter(|child| *child != source) {
            if !matches!(
                child.kind(),
                "wildcard_import" | "dotted_name" | "aliased_import"
            ) {
                continue;
            }
            let member = import_name(child).text(src);
            let selection = if member == "*" {
                Selection::Star
            } else {
                Selection::Named(member.to_owned(), Lookup::Import)
            };
            let name = format!("{display} import {member}");
            let line = node.start_line();
            self.members
                .entry(line)
                .or_default()
                .insert(name.clone(), selection.clone());
            let local = child.field_str("alias", src).unwrap_or(member);
            if member != "*" {
                self.locals.entry(line).or_default().insert(
                    name.clone(),
                    LocalName {
                        name: local.to_owned(),
                        through: Vec::new(),
                    },
                );
            }
            if matches!(binding_scope(node), Some((Scope::Module, _))) {
                self.bind(child, local, Some((target.clone(), selection)));
            }
            let member_import = if bare_relative && member != "*" {
                import
                    .clone()
                    .with_display_module(format!("{display}{member}"))
            } else {
                import.clone()
            };
            out.push_import(node, name, member_import);
        }
    }

    fn bind(&mut self, node: Node<'_>, name: &str, source: Option<(PythonImport, Selection)>) {
        self.bindings.push(PythonBinding {
            name: name.to_owned(),
            position: node.start_byte(),
            line: node.start_line(),
            source,
        });
    }

    fn exports(&self, name: &str) -> bool {
        self.all
            .as_ref()
            .map_or_else(|| !name.starts_with('_'), |all| all.contains(name))
    }

    /// The attribute paths the importing file reads from the module bound by one import span.
    fn uses_of(&self, line: usize, name: &str) -> Uses {
        let Some(local) = self.locals.get(&line).and_then(|locals| locals.get(name)) else {
            return Uses::new();
        };
        self.attributes
            .get(&local.name)
            .into_iter()
            .flatten()
            .filter_map(|path| path.strip_prefix(local.through.as_slice()))
            .filter(|rest| !rest.is_empty())
            .map(<[String]>::to_vec)
            .collect()
    }

    /// Record every attribute path read from a name that an import binds.
    fn collect_attributes(&mut self, root: Node<'_>, src: &str) {
        let names: BTreeSet<&str> = self
            .locals
            .values()
            .flat_map(BTreeMap::values)
            .map(|local| local.name.as_str())
            .collect();
        if names.is_empty() && self.all.is_none() {
            return;
        }
        let mut attributes: BTreeMap<String, Uses> = BTreeMap::new();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            pending.extend(node.named_child_iter());
            if node.kind() != "identifier" {
                continue;
            }
            let name = node.text(src);
            if name == "__all__"
                && node.parent().is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "attribute" | "augmented_assignment" | "delete_statement" | "subscript"
                    )
                })
            {
                self.all = None;
            }
            if names.contains(name) {
                let mut path = Vec::new();
                let mut object = node;
                while let Some(parent) = object.parent()
                    && parent.kind() == "attribute"
                    && parent.child_by_field_name("object") == Some(object)
                    && let Some(attr) = parent.field_str("attribute", src)
                {
                    path.push(attr.to_owned());
                    object = parent;
                }
                if !path.is_empty() {
                    attributes.entry(name.to_owned()).or_default().insert(path);
                }
            }
        }
        self.attributes = attributes;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PythonBinding {
    name: String,
    position: usize,
    line: usize,
    source: Option<(PythonImport, Selection)>,
}

fn python_export_list(node: Node<'_>, src: &str) -> Option<BTreeSet<String>> {
    let list = node.named_child(0)?.child_by_field_name("right")?;
    if !matches!(list.kind(), "list" | "tuple") {
        return None;
    }
    list.named_child_iter()
        .filter(|child| child.kind() != "comment")
        .map(|child| {
            let content = child.named_child(1)?;
            if child.kind() != "string" || content.kind() != "string_content" {
                return None;
            }
            Some(content.text(src).to_owned())
        })
        .collect()
}

fn dotted_path(node: Node<'_>, src: &str) -> String {
    node.named_child_iter()
        .filter(|child| child.kind() == "identifier")
        .map(|child| child.text(src))
        .collect::<Vec<_>>()
        .join("/")
}

fn import_name(node: Node<'_>) -> Node<'_> {
    node.child_by_field_name("name").unwrap_or(node)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Selection {
    Module,
    Star,
    Named(String, Lookup),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Lookup {
    Import,
    Attribute,
}

/// The names a Python import reads: those `from m import a, b` binds, or the attributes read
/// from the module object `import m` binds. `None` when it can read any name: a star import or a
/// module object used whole.
impl Selection {
    fn names(&self, uses: &Uses) -> Option<BTreeSet<String>> {
        match self {
            Self::Named(name, _) => Some(BTreeSet::from([name.clone()])),
            Self::Module if !uses.is_empty() => Some(first_attributes(uses)),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PythonImportRequest {
    file: String,
    selection: Selection,
    uses: Uses,
}

use ael_ast::model::ReexportHop;

#[derive(Clone, Default)]
struct PythonTargets {
    targets: BTreeMap<ImportDestination, Option<ReexportHop>>,
    /// True when `from pkg import name` resolved to a child submodule `pkg/name`
    /// rather than a binding defined or re-exported in `pkg/__init__.py`.
    direct_submodule: bool,
}

impl PythonTargets {
    fn single(dest: ImportDestination, hop: Option<ReexportHop>) -> Self {
        Self {
            targets: BTreeMap::from([(dest, hop)]),
            direct_submodule: false,
        }
    }

    fn insert(&mut self, dest: ImportDestination, hop: Option<ReexportHop>) {
        self.targets.insert(dest, hop);
    }

    fn extend(&mut self, other: Self) {
        self.targets.extend(other.targets);
    }

    fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    fn forward(mut self, file: &str, line: usize) -> Self {
        for hop in self.targets.values_mut() {
            *hop = Some(ReexportHop {
                file: file.to_owned(),
                line,
            });
        }
        self.direct_submodule = false;
        self
    }
}

impl IntoIterator for PythonTargets {
    type Item = (ImportDestination, Option<ReexportHop>);
    type IntoIter = std::collections::btree_map::IntoIter<ImportDestination, Option<ReexportHop>>;

    fn into_iter(self) -> Self::IntoIter {
        self.targets.into_iter()
    }
}

struct PythonResolver<'a> {
    index: &'a ResolveCx<'a, PythonLang>,
    mappings: BTreeSet<MappingProvenance>,
    active: BTreeSet<PythonImportRequest>,
    cache: BTreeMap<PythonImportRequest, PythonTargets>,
    cycle_cuts: usize,
    /// The names read from each file reached: the definitions found there and the attributes
    /// read from it as a module.
    names: BTreeMap<String, BTreeSet<String>>,
    /// Files reached as a module that is used whole or star-imported, so any name can be read.
    whole: BTreeSet<String>,
}

impl PythonResolver<'_> {
    fn lookup(
        &mut self,
        from: &str,
        import: &PythonImport,
        member: Option<&str>,
    ) -> Option<String> {
        let (file, root) = self.index.find_module(from, import, member)?;
        if let (Some(root), PythonImport { level: 0, path }) = (root, import) {
            self.mappings.insert(MappingProvenance {
                root: root.clone(),
                import: external(path.clone(), member.map(str::to_owned)),
            });
        }
        Some(file)
    }

    /// Resolve `selection` from `import`. `uses` are the attribute paths read from the module
    /// object the request binds, if it binds one.
    fn follow(
        &mut self,
        from: &str,
        import: &PythonImport,
        selection: Selection,
        uses: &Uses,
        direct: bool,
    ) -> PythonTargets {
        if let Some(file) = self.lookup(from, import, None) {
            let mut hits = self.resolve(&file, selection.clone(), uses);
            let retain = (direct || selection == Selection::Module)
                && !hits.direct_submodule
                && self.index.files.contains_production(&file);
            if retain {
                self.read_module(&file, &selection, uses);
                hits.insert(ImportDestination::File(file), None);
            }
            hits
        } else {
            if let Selection::Named(name, Lookup::Import) = &selection
                && let Some(file) = self.lookup(from, import, Some(name))
            {
                return self.follow_submodule(&file, uses);
            }
            let PythonImport { level: 0, path } = import else {
                return PythonTargets::default();
            };
            // A local parent module also shadows a fully qualified external import of its child.
            if path
                .rmatch_indices('/')
                .any(|(i, _)| self.index.find_absolute(from, &path[..i]).is_some())
            {
                return PythonTargets::default();
            }
            let member = match selection {
                Selection::Named(name, Lookup::Import) => Some(name),
                _ => None,
            };
            PythonTargets::single(
                ImportDestination::External(external(path.clone(), member)),
                None,
            )
        }
    }

    fn resolve(&mut self, file: &str, selection: Selection, uses: &Uses) -> PythonTargets {
        let key = PythonImportRequest {
            file: file.to_owned(),
            selection,
            uses: uses.clone(),
        };
        if let Some(cached) = self.cache.get(&key) {
            return cached.clone();
        }
        let cuts = self.cycle_cuts;
        if !self.active.insert(key.clone()) {
            self.cycle_cuts += 1;
            return PythonTargets::default();
        }
        let module = self.index.file_data(file).unwrap();
        let mut hits = PythonTargets::default();
        match &key.selection {
            Selection::Named(name, lookup) => {
                hits = self.resolve_member(file, module, name, *lookup, uses);
            }
            selection => {
                // Production modules are checked at their own imports. Ignored modules forward every binding.
                let (names, lookup) = match (selection, &module.all) {
                    (Selection::Module, _) if self.index.files.contains_production(file) => {
                        (first_attributes(uses), Lookup::Import)
                    }
                    (Selection::Star, Some(all)) => (all.clone(), Lookup::Import),
                    _ => (
                        self.candidate_names(file, selection == &Selection::Star),
                        Lookup::Attribute,
                    ),
                };
                for name in names {
                    let after = uses_after(uses, &name);
                    hits.extend(self.resolve(file, Selection::Named(name, lookup), &after));
                }
                if selection == &Selection::Module
                    && module.bindings.is_empty()
                    && !self.index.files.contains_production(file)
                {
                    hits.insert(ImportDestination::File(file.to_owned()), None);
                }
            }
        }
        self.active.remove(&key);
        // A branch cut by an active ancestor can resolve differently from another caller.
        if self.cycle_cuts == cuts {
            self.cache.insert(key, hits.clone());
        }
        hits
    }

    fn resolve_member(
        &mut self,
        file: &str,
        module: &PythonModule,
        name: &str,
        lookup: Lookup,
        uses: &Uses,
    ) -> PythonTargets {
        for binding in module.bindings.iter().rev() {
            if binding.name == name {
                let hits = match &binding.source {
                    None => {
                        self.names
                            .entry(file.to_owned())
                            .or_default()
                            .insert(name.to_owned());
                        return PythonTargets::single(
                            ImportDestination::File(file.to_owned()),
                            None,
                        );
                    }
                    Some((import, Selection::Named(member, Lookup::Import)))
                        if member == name
                            && self
                                .index
                                .find_module(file, import, None)
                                .is_some_and(|(path, _)| path == file) =>
                    {
                        let Some((child, _)) = self.index.find_module(file, import, Some(member))
                        else {
                            continue;
                        };
                        self.follow_submodule(&child, uses)
                    }
                    Some((import, selection)) => {
                        self.follow(file, import, selection.clone(), uses, false)
                    }
                };
                return hits.forward(file, binding.line);
            }
            if binding.name == "*"
                && let Some((import, _)) = &binding.source
                && let Some((source, _)) = self.index.find_module(file, import, None)
            {
                let source_module = self.index.file_data(&source).unwrap();
                if !source_module.exports(name) {
                    continue;
                }
                // A wildcard only loads unbound package children named by __all__.
                let lookup = if source_module.all.is_some() {
                    Lookup::Import
                } else {
                    Lookup::Attribute
                };
                let hits = self.resolve(&source, Selection::Named(name.to_owned(), lookup), uses);
                if !hits.is_empty() {
                    return hits.forward(file, binding.line);
                }
            }
        }
        if lookup == Lookup::Import
            && let Some(package) = file.strip_suffix("/__init__.py")
            && let ModuleLookup::Found(child) = self.index.find_in_roots(name, [package])
        {
            let mut hits = self.follow_submodule(&child, uses);
            hits.direct_submodule = true;
            return hits;
        }
        PythonTargets::default()
    }

    fn follow_submodule(&mut self, file: &str, uses: &Uses) -> PythonTargets {
        let mut hits = self.resolve(file, Selection::Module, uses);
        if self.index.files.contains_production(file) {
            self.read_module(file, &Selection::Module, uses);
            hits.insert(ImportDestination::File(file.to_owned()), None);
        }
        hits
    }

    /// Record what an import reads from the module object or names it binds from `file`.
    fn read_module(&mut self, file: &str, selection: &Selection, uses: &Uses) {
        if let Some(names) = selection.names(uses) {
            self.names.entry(file.to_owned()).or_default().extend(names);
        } else {
            self.whole.insert(file.to_owned());
        }
    }

    fn candidate_names(&self, file: &str, public_only: bool) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        let mut pending = vec![file.to_owned()];
        let mut visited = BTreeSet::new();
        while let Some(file) = pending.pop() {
            if !visited.insert(file.clone()) {
                continue;
            }
            for binding in &self.index.file_data(&file).unwrap().bindings {
                if binding.name == "*" {
                    if let Some((import, _)) = &binding.source
                        && let Some((source, _)) = self.index.find_module(&file, import, None)
                    {
                        if let Some(all) = &self.index.file_data(&source).unwrap().all {
                            names.extend(
                                all.iter()
                                    .filter(|name| !public_only || !name.starts_with('_'))
                                    .cloned(),
                            );
                        } else {
                            pending.push(source);
                        }
                    }
                } else if !public_only || !binding.name.starts_with('_') {
                    names.insert(binding.name.clone());
                }
            }
        }
        names
    }
}

trait PythonCxExt {
    fn resolve_import(
        &self,
        from: &str,
        import: &PythonImport,
        span: &SymbolSpan,
    ) -> ImportResolution;
    fn find_module(
        &self,
        from: &str,
        import: &PythonImport,
        member: Option<&str>,
    ) -> Option<(String, Option<&RepoPath>)>;
    fn find_absolute(&self, from: &str, path: &str) -> Option<(String, Option<&RepoPath>)>;
    fn candidates(&self) -> &BTreeMap<String, Vec<String>>;
    fn providers(&self) -> &BTreeMap<String, BTreeSet<(String, String)>>;
    fn find_in_roots<'a>(
        &self,
        path: &str,
        roots: impl IntoIterator<Item = &'a str>,
    ) -> ModuleLookup;
}

impl PythonCxExt for ResolveCx<'_, PythonLang> {
    fn resolve_import(
        &self,
        from: &str,
        import: &PythonImport,
        span: &SymbolSpan,
    ) -> ImportResolution {
        let importer = self.file_data(from);
        let selection = importer.map_or(Selection::Module, |m| m.selection(span).clone());
        let uses = importer
            .map(|module| module.uses_of(span.start_line(), &span.name))
            .unwrap_or_default();
        let mut resolver = PythonResolver {
            index: self,
            active: BTreeSet::new(),
            cache: BTreeMap::new(),
            cycle_cuts: 0,
            names: BTreeMap::new(),
            whole: BTreeSet::new(),
            mappings: BTreeSet::new(),
        };
        let mut resolution = ImportResolution::default();
        for (destination, hop) in resolver.follow(from, import, selection, &uses, true) {
            if !matches!(&destination, ImportDestination::File(file) if file == from) {
                resolution.add(destination, hop);
            }
        }
        // A proven `if TYPE_CHECKING:` guard is type-only: it contributes no runtime dependency edges.
        if importer.is_some_and(|m| m.type_only.contains(&span.start_line())) {
            resolution.files.clear();
            resolution.external.clear();
        }
        resolution.mappings = resolver.mappings;
        for target in &resolution.files {
            if !resolver.whole.contains(&target.file)
                && let Some(names) = resolver.names.remove(&target.file)
            {
                resolution.names.insert(target.file.clone(), names);
            }
        }
        resolution
    }

    fn find_module(
        &self,
        from: &str,
        import: &PythonImport,
        member: Option<&str>,
    ) -> Option<(String, Option<&RepoPath>)> {
        let append = |path: &str| match member {
            Some(name) if path.is_empty() => name.to_owned(),
            Some(name) => format!("{path}/{name}"),
            None => path.to_owned(),
        };
        if import.level == 0 {
            return self.find_absolute(from, &append(&import.path));
        }
        // Each dot after the first climbs one package.
        let dir = dir_of(from);
        let mut parts: Vec<_> = dir
            .split('/')
            .filter(|p| !p.is_empty() && dir != ".")
            .collect();
        parts.truncate(parts.len().checked_sub(import.level - 1)?);
        parts.extend(import.path.split('/').filter(|p| !p.is_empty()));
        self.find_in_roots(&append(&parts.join("/")), [""])
            .file()
            .map(|file| (file, None))
    }

    /// A different project can supply a missing package only when it is the sole provider.
    fn find_absolute(&self, from: &str, path: &str) -> Option<(String, Option<&RepoPath>)> {
        let projects = &self.models.get::<PyProjectModel>().data.0;
        let own = nearest_ancestor(projects, from).map(|(dir, _)| dir);
        let project = own.filter(|dir| !dir.is_empty());
        let src = project.map(|dir| format!("{dir}/src"));
        let defaults = project
            .into_iter()
            .chain(src.as_deref())
            .chain([".", "src"]);
        // Probe each explicit root for the whole request. A default package must not
        // displace an earlier configured namespace. Defaults retain Python's joint search.
        let mut implicit = Vec::new();
        for (dir, configured) in self.search_roots(None, defaults) {
            let dir = if dir == "." { "" } else { dir };
            if let Some(root) = configured {
                match self.find_in_roots(path, [dir]) {
                    ModuleLookup::Found(file) => return Some((file, Some(root))),
                    ModuleLookup::Shadowed => return None,
                    ModuleLookup::Missing => {}
                }
            } else {
                implicit.push(dir);
            }
        }
        match self.find_in_roots(path, implicit) {
            ModuleLookup::Found(file) => return Some((file, None)),
            ModuleLookup::Shadowed => return None,
            ModuleLookup::Missing => {}
        }
        let head = path.split('/').next()?;
        let mut providers = self
            .providers()
            .get(head)
            .into_iter()
            .flatten()
            .filter(|(project, _)| Some(project.as_str()) != own);
        let (_, root) = providers.next()?;
        if providers.next().is_some() {
            return None;
        }
        self.find_in_roots(path, [root.as_str()])
            .file()
            .map(|file| (file, None))
    }

    /// Group by final module name so advisory suffix lookups do not scan every file per import.
    fn candidates(&self) -> &BTreeMap<String, Vec<String>> {
        self.python_candidates.get_or_init(|| {
            let mut candidates: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (file, _, _) in self.slot_files() {
                let module = file
                    .strip_suffix("/__init__.py")
                    .or_else(|| file.strip_suffix(".py"))
                    .unwrap_or(file);
                let name = module.rsplit('/').next().unwrap();
                candidates
                    .entry(name.to_owned())
                    .or_default()
                    .push(file.to_owned());
            }
            candidates
        })
    }

    /// The `(project, root)` pairs, `root` being `project` or `project/src`, that hold a module,
    /// package or namespace directory with each top-level name. The repository root is not a project
    /// here: `find_absolute` searches it first.
    fn providers(&self) -> &BTreeMap<String, BTreeSet<(String, String)>> {
        self.python_providers.get_or_init(|| {
            let projects = &self.models.get::<PyProjectModel>().data.0;
            let mut providers: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
            for (file, _, _) in self.slot_files() {
                for root in enclosing_dirs(file).filter(|dir| !dir.is_empty()) {
                    let rest = &file[root.len() + 1..];
                    let head = rest
                        .split_once('/')
                        .map_or_else(|| rest.strip_suffix(".py").unwrap_or(rest), |(dir, _)| dir);
                    for project in [Some(root), root.strip_suffix("/src")]
                        .into_iter()
                        .flatten()
                        .filter(|p| projects.contains_key(*p))
                    {
                        providers
                            .entry(head.to_owned())
                            .or_default()
                            .insert((project.to_owned(), root.to_owned()));
                    }
                }
            }
            providers
        })
    }

    fn find_in_roots<'a>(
        &self,
        path: &str,
        roots: impl IntoIterator<Item = &'a str>,
    ) -> ModuleLookup {
        use ModuleLookup::{Found, Missing, Shadowed};
        let mut miss = Missing;
        if path.is_empty() {
            return if self.has_slot_file("__init__.py") {
                Found("__init__.py".to_owned())
            } else {
                Missing
            };
        }
        let mut roots: Vec<String> = roots.into_iter().map(str::to_owned).collect();
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            let mut namespaces = Vec::new();
            for root in roots {
                let dir = if root.is_empty() {
                    part.to_owned()
                } else {
                    format!("{root}/{part}")
                };
                let package = format!("{dir}/__init__.py");
                if self.has_slot_file(&package) {
                    if parts.peek().is_none() {
                        return Found(package);
                    }
                    miss = Shadowed;
                    namespaces = vec![dir];
                    break;
                }
                let module = format!("{dir}.py");
                if self.has_slot_file(&module) {
                    return if parts.peek().is_none() {
                        Found(module)
                    } else {
                        Shadowed
                    };
                }
                namespaces.push(dir);
            }
            roots = namespaces;
        }
        miss
    }
}

enum ModuleLookup {
    Found(String),
    /// A concrete prefix owns the remainder of the path, even if the child is absent.
    Shadowed,
    Missing,
}

impl ModuleLookup {
    fn file(self) -> Option<String> {
        match self {
            Self::Found(file) => Some(file),
            Self::Shadowed | Self::Missing => None,
        }
    }
}

fn external(path: String, member: Option<String>) -> ExternalImport {
    ael_ast::core::ExternalImport::new(ID, path, |ext, name| {
        let mut parts = ext.specifier().split('/').chain(ext.member());
        name.split(['.', '/']).all(|p| parts.next() == Some(p))
    })
    .with_member(member.map(Into::into))
}
