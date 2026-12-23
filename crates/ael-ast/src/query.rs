//! Shared Tree-sitter parsing, query compilation, header normalization, span construction,
//! AST traversal helpers, and `@ael-label` comment scanning.

use std::cell::RefCell;
use std::path::{Component, Path};

use itertools::Itertools;
use tree_sitter::{
    Language, Node, Parser, Query, QueryCapture, QueryCursor, StreamingIterator, Tree,
};

use crate::model::{
    ByteSpan, DeclDetails, DeclKind, ImportBinding, ImportDetails, ImportRef, LabelSpan, LineSpan,
    NormalizedSignature, RepoPath, Signature, SymbolDetails, SymbolSpan,
};
use crate::resolve::Role;

struct CachedParser {
    parser: Parser,
    language: Option<Language>,
}

thread_local! {
    static PARSER_CACHE: RefCell<CachedParser> = RefCell::new(CachedParser {
        parser: Parser::new(),
        language: None,
    });
}

pub fn parse_tree(language: &Language, source: &str) -> Option<Tree> {
    PARSER_CACHE.with(|cell| {
        let mut cached = cell.borrow_mut();
        if cached.language.as_ref() != Some(language) {
            cached
                .parser
                .set_language(language)
                .expect("compiled Tree-sitter grammar");
            cached.language = Some(language.clone());
        }
        cached.parser.parse(source, None)
    })
}

/// # Panics
///
/// Panics if the bundled query string has a syntax or node-type error for `language`.
pub fn compile_query(language: &Language, source: &str) -> Query {
    Query::new(language, source).expect("bundled Tree-sitter query must be valid")
}

/// Collapse all ASCII/Unicode whitespace runs to single spaces and trim ends.
pub fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().join(" ")
}

pub fn strip_quotes(raw: &str) -> &str {
    let text = raw.trim();
    match text.as_bytes() {
        [quote @ (b'"' | b'\'' | b'`'), .., end] if quote == end => &text[1..text.len() - 1],
        _ => text,
    }
}

/// Extract normalized [`Component::Normal`] path segments with any matching extension stripped
/// from the final segment (safely ignoring leading `./`).
pub fn path_module_parts<'a>(path: &'a Path, extensions: &[&str]) -> Vec<&'a str> {
    let mut parts: Vec<&'a str> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();
    if let Some(last) = parts.last_mut() {
        for ext in extensions {
            if let Some(stem) = last.strip_suffix(ext).and_then(|s| s.strip_suffix('.')) {
                *last = stem;
                break;
            }
        }
    }
    parts
}

/// Combine a shared declaration prefix with just the selected declarator.
pub fn declarator_signature(
    source: &str,
    declaration: Node<'_>,
    first: Node<'_>,
    selected: Node<'_>,
) -> String {
    let prefix = &source[declaration.start_byte()..first.start_byte()];
    format!("{prefix}{}", &source[selected.byte_range()])
}

/// Define a `Copy` struct of pre-resolved named Tree-sitter `u16` kind IDs.
///
/// Each field defaults to looking up its own identifier name; use `field = "kind"` to override.
#[macro_export]
macro_rules! define_kind_ids {
    ($vis:vis struct $name:ident { $($field:ident $(= $kind:literal)?),* $(,)? }) => {
        #[derive(Clone, Copy)]
        $vis struct $name {
            $($field: u16,)*
        }

        impl $name {
            fn new(lang: &::tree_sitter::Language) -> Self {
                Self {
                    $($field: $crate::define_kind_ids!(@id lang, $field $(, $kind)?),)*
                }
            }
        }
    };
    (@id $lang:expr, $field:ident) => {
        $crate::define_kind_ids!(@lookup $lang, stringify!($field))
    };
    (@id $lang:expr, $field:ident, $kind:literal) => {
        $crate::define_kind_ids!(@lookup $lang, $kind)
    };
    (@lookup $lang:expr, $kind:expr) => {{
        let kind = $kind;
        let id = $lang.id_for_node_kind(kind, true);
        assert_ne!(id, 0, "unknown Tree-sitter node kind `{kind}`");
        id
    }};
}

/// Stateful single-level child iterator over a [`Node`] backed by one [`tree_sitter::TreeCursor`].
pub struct ChildCursor<'tree> {
    cursor: tree_sitter::TreeCursor<'tree>,
    done: bool,
}

impl<'tree> ChildCursor<'tree> {
    #[inline]
    pub fn new(node: Node<'tree>) -> Self {
        let mut cursor = node.walk();
        let done = !cursor.goto_first_child();
        Self { cursor, done }
    }
}

impl<'tree> Iterator for ChildCursor<'tree> {
    type Item = Node<'tree>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let node = self.cursor.node();
        self.done = !self.cursor.goto_next_sibling();
        Some(node)
    }
}

/// Zero-allocation direct-child iterator filtered to a Tree-sitter field name.
pub struct FieldChildCursor<'tree> {
    cursor: tree_sitter::TreeCursor<'tree>,
    field_id: Option<std::num::NonZeroU16>,
    done: bool,
}

impl<'tree> FieldChildCursor<'tree> {
    #[inline]
    pub fn new(node: Node<'tree>, field: &str) -> Self {
        let field_id = node.language().field_id_for_name(field);
        let mut cursor = node.walk();
        let done = field_id.is_none() || !cursor.goto_first_child();
        Self {
            cursor,
            field_id,
            done,
        }
    }
}

impl<'tree> Iterator for FieldChildCursor<'tree> {
    type Item = Node<'tree>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let target = self.field_id?;
        while !self.done {
            let matched = self.cursor.field_id() == Some(target);
            let node = self.cursor.node();
            self.done = !self.cursor.goto_next_sibling();
            if matched {
                return Some(node);
            }
        }
        None
    }
}

/// Stateless traversal, field, text, header, and query helpers over [`tree_sitter::Node`].
pub trait NodeExt<'tree>: Sized {
    fn child_iter(self) -> ChildCursor<'tree>;
    fn named_child_iter(self) -> impl Iterator<Item = Node<'tree>>;
    fn field_children(self, field: &str) -> FieldChildCursor<'tree>;
    /// First direct non-extra named child.
    fn first_named(self) -> Option<Node<'tree>>;
    fn last_child(self) -> Option<Node<'tree>>;
    fn body(self) -> Option<Node<'tree>>;
    /// 1-indexed starting line number.
    fn start_line(self) -> usize;
    fn ancestors(self) -> impl Iterator<Item = Node<'tree>>;
    /// Iterative pre-order walk; return `false` from `visit` to skip a subtree.
    fn walk_preorder(self, visit: impl FnMut(Node<'tree>) -> bool);
    /// Run `query` on `self`, passing `(first_capture_name, captures)` per match.
    fn for_each_match(
        self,
        query: &Query,
        source: &str,
        visit: impl FnMut(&str, &[QueryCapture<'tree>]),
    );
    /// Slice `source` by this node's byte range (input is already UTF-8 via `parse_tree`).
    fn text(self, source: &str) -> &str;
    /// Direct field child's text slice when present and not missing.
    fn field_str<'s>(self, field: &str, source: &'s str) -> Option<&'s str>;
    fn field_kind(self, field: &str, kind_id: u16) -> Option<Node<'tree>>;
    fn has_child_kind(self, kind: &str) -> bool;
    /// True if any direct child has `kind` and trimmed text equal to `expected`.
    fn has_child_eq(self, source: &str, kind: &str, expected: &str) -> bool;
    fn first_descendant_text<'s>(self, target_kind: &str, source: &'s str) -> Option<&'s str>;
    /// Normalized slice from start up to `body` (or node end), trimming `trim_chars`.
    fn header_before_trim(
        self,
        source: &str,
        body: Option<Node<'_>>,
        trim_chars: &[char],
    ) -> Option<String>;
    fn header_before(self, source: &str, body: Option<Node<'_>>) -> Option<String>;
    /// Normalized signature up to an opening `{` body or trailing `;`.
    fn brace_or_semi_signature(self, source: &str, body: Option<Node<'_>>) -> Option<String>;
}

impl<'tree> NodeExt<'tree> for Node<'tree> {
    #[inline]
    fn child_iter(self) -> ChildCursor<'tree> {
        ChildCursor::new(self)
    }

    #[inline]
    fn named_child_iter(self) -> impl Iterator<Item = Node<'tree>> {
        self.child_iter().filter(Node::is_named)
    }

    #[inline]
    fn field_children(self, field: &str) -> FieldChildCursor<'tree> {
        FieldChildCursor::new(self, field)
    }

    #[inline]
    fn first_named(self) -> Option<Node<'tree>> {
        self.named_child_iter().find(|child| !child.is_extra())
    }

    #[inline]
    fn last_child(self) -> Option<Node<'tree>> {
        self.child_count()
            .checked_sub(1)
            .and_then(|idx| self.child(idx))
    }

    #[inline]
    fn body(self) -> Option<Node<'tree>> {
        self.child_by_field_name("body")
    }

    #[inline]
    fn start_line(self) -> usize {
        self.start_position().row + 1
    }

    #[inline]
    fn ancestors(self) -> impl Iterator<Item = Node<'tree>> {
        std::iter::successors(self.parent(), Node::parent)
    }

    #[inline]
    fn walk_preorder(self, mut visit: impl FnMut(Node<'tree>) -> bool) {
        let mut cursor = self.walk();
        loop {
            let node = cursor.node();
            if visit(node) && cursor.goto_first_child() {
                continue;
            }
            if node == self {
                return;
            }
            if cursor.goto_next_sibling() {
                continue;
            }
            loop {
                if !cursor.goto_parent() || cursor.node() == self {
                    return;
                }
                if cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }

    fn for_each_match(
        self,
        query: &Query,
        source: &str,
        mut visit: impl FnMut(&str, &[QueryCapture<'tree>]),
    ) {
        let mut cursor = QueryCursor::new();
        let names = query.capture_names();
        let mut matches = cursor.matches(query, self, source.as_bytes());
        while let Some(m) = matches.next() {
            let captures = m.captures();
            let tag = names[captures[0].index as usize];
            visit(tag, captures);
        }
    }

    #[inline]
    fn text(self, source: &str) -> &str {
        &source[self.byte_range()]
    }

    #[inline]
    fn field_str<'s>(self, field: &str, source: &'s str) -> Option<&'s str> {
        let child = self.child_by_field_name(field)?;
        (!child.is_missing()).then(|| child.text(source))
    }

    #[inline]
    fn field_kind(self, field: &str, kind_id: u16) -> Option<Node<'tree>> {
        self.child_by_field_name(field)
            .filter(|child| child.kind_id() == kind_id)
    }

    #[inline]
    fn has_child_kind(self, kind: &str) -> bool {
        self.child_iter().any(|child| child.kind() == kind)
    }

    #[inline]
    fn has_child_eq(self, source: &str, kind: &str, expected: &str) -> bool {
        self.child_iter()
            .any(|child| child.kind() == kind && child.text(source).trim() == expected)
    }

    fn first_descendant_text<'s>(self, target_kind: &str, source: &'s str) -> Option<&'s str> {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if node.kind() == target_kind {
                return Some(node.text(source));
            }
            let start = stack.len();
            stack.extend(node.named_child_iter());
            stack[start..].reverse();
        }
        None
    }

    fn header_before_trim(
        self,
        source: &str,
        body: Option<Node<'_>>,
        trim_chars: &[char],
    ) -> Option<String> {
        let end = body.map_or(self.end_byte(), |b| b.start_byte());
        let slice = source.get(self.start_byte()..end)?;
        let cleaned = normalize_whitespace(slice.trim().trim_end_matches(trim_chars).trim());
        (!cleaned.is_empty()).then_some(cleaned)
    }

    #[inline]
    fn header_before(self, source: &str, body: Option<Node<'_>>) -> Option<String> {
        self.header_before_trim(source, body, &[';', '{', ' '])
    }

    fn brace_or_semi_signature(self, source: &str, body: Option<Node<'_>>) -> Option<String> {
        let boundary = body
            .filter(|body| source.as_bytes().get(body.start_byte()) == Some(&b'{'))
            .or_else(|| self.last_child().filter(|child| child.kind() == ";"));
        self.header_before_trim(source, boundary, &[])
    }
}

pub fn qualify(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}::{name}")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Visibility {
    Private,
    Restricted,
    Public,
}

#[derive(Debug, Clone)]
#[must_use]
pub struct DeclSpec<'a> {
    pub node: Node<'a>,
    pub body: Option<ByteSpan>,
    pub kind: DeclKind,
    pub name: &'a str,
    pub qualified: String,
    pub module_path: Option<String>,
    pub is_public: bool,
    pub restricted_visibility: bool,
    pub role: Role,
    pub is_test_entry: bool,
    pub is_definition: bool,
    pub signature: Option<NormalizedSignature>,
}

macro_rules! declaration_flags {
    ($($method:ident => $field:ident,)*) => {$(
        pub const fn $method(mut self, value: bool) -> Self {
            self.$field = value;
            self
        }
    )*};
}

impl<'a> DeclSpec<'a> {
    /// Defaults to a private definition in the file module.
    pub fn new(node: Node<'a>, kind: DeclKind, name: &'a str) -> Self {
        Self {
            node,
            body: node.body().map(ByteSpan::from_node),
            kind,
            name,
            qualified: name.to_string(),
            module_path: None,
            is_public: false,
            restricted_visibility: false,
            role: Role::Production,
            is_test_entry: false,
            is_definition: true,
            signature: None,
        }
    }

    pub fn qualified(mut self, qualified: String) -> Self {
        self.qualified = qualified;
        self
    }

    /// Override the enclosing module path (defaults to [`SpanBuilder`]'s file module path).
    pub fn module_path(mut self, module_path: String) -> Self {
        self.module_path = Some(module_path);
        self
    }

    /// Set the symbol role explicitly.
    pub const fn role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }

    /// Mark whether this declaration is a recognized runnable test entry point.
    pub const fn test_entry(mut self, is_test_entry: bool) -> Self {
        self.is_test_entry = is_test_entry;
        self
    }

    /// Set the declaration role for test code without implying it is a runnable test entry.
    /// Packs must call [`Self::test_entry`] separately when they recognize an entry point.
    pub const fn test(self, test: bool) -> Self {
        self.role(if test { Role::Test } else { Role::Production })
    }

    declaration_flags! {
        public => is_public,
        restricted => restricted_visibility,
        definition => is_definition,
    }

    /// Use the nested callable's body when the declaration wraps an initializer.
    pub fn body(mut self, body: Option<Node<'_>>) -> Self {
        self.body = body.map(ByteSpan::from_node);
        self
    }

    pub fn signature(mut self, signature: Option<String>) -> Self {
        self.signature = signature.map(|sig| NormalizedSignature::new(&sig));
        self
    }
}

#[derive(Clone, Copy)]
struct KindIdSet<const N: usize> {
    ids: [u16; N],
    len: usize,
}

impl<const N: usize> KindIdSet<N> {
    fn from_names(language: &Language, kinds: &[&str]) -> Self {
        let mut ids = [0u16; N];
        let mut len = 0;
        for &kind in kinds {
            for named in [true, false] {
                let id = language.id_for_node_kind(kind, named);
                if id != 0 && !ids[..len].contains(&id) && len < N {
                    ids[len] = id;
                    len += 1;
                }
            }
        }
        Self { ids, len }
    }

    #[inline]
    fn contains(&self, id: u16) -> bool {
        self.ids[..self.len].contains(&id)
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Clone, Copy)]
struct HashKindIds {
    comments: KindIdSet<8>,
    hidden: KindIdSet<8>,
}

impl HashKindIds {
    fn new(language: &Language, comments: &[&str], hidden: &[&str]) -> Self {
        Self {
            comments: KindIdSet::from_names(language, comments),
            hidden: KindIdSet::from_names(language, hidden),
        }
    }
}

pub struct SpanBuilder<'a> {
    file: RepoPath,
    syntax: &'static crate::core::SyntaxRules,
    pub test_verifiers_only: bool,
    module_path: String,
    package_paths: Vec<String>,
    source: &'a str,
    hash_kinds: Option<HashKindIds>,
    out: Vec<SymbolSpan>,
}

impl<'a> SpanBuilder<'a> {
    /// Start a builder seeded, for named modules, with the file-level [`SymbolDetails::Module`] span.
    pub fn new(
        syntax: &'static crate::core::SyntaxRules,
        path: &Path,
        module_path: String,
        source: &'a str,
    ) -> Self {
        let file = RepoPath::from_path(path);
        let mut out = Vec::new();
        if !module_path.is_empty() {
            out.push(SymbolSpan {
                file: file.clone(),
                module_path: module_path.clone(),
                name: module_path
                    .rsplit("::")
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                qualified: module_path.clone(),
                span: LineSpan::new(1, source.lines().count().max(1)),
                bytes: ByteSpan::new(0, source.len()),
                details: SymbolDetails::Module {
                    is_public: false,
                    role: Role::Production,
                },
                lang: None,
            });
        }
        Self {
            file,
            syntax,
            test_verifiers_only: false,
            module_path,
            package_paths: Vec::new(),
            source,
            hash_kinds: None,
            out,
        }
    }

    pub fn file(&self) -> &RepoPath {
        &self.file
    }

    pub const fn source(&self) -> &'a str {
        self.source
    }

    pub fn spans_mut(&mut self) -> &mut Vec<SymbolSpan> {
        &mut self.out
    }

    pub fn push_module(
        &mut self,
        node: Node<'_>,
        module_path: String,
        name: &str,
        qualified: String,
        is_public: bool,
        role: Role,
    ) {
        self.out.push(SymbolSpan {
            file: self.file.clone(),
            module_path,
            name: name.to_string(),
            qualified,
            span: LineSpan::from_node(node),
            bytes: ByteSpan::from_node(node),
            details: SymbolDetails::Module { is_public, role },
            lang: None,
        });
    }

    /// Name every later declaration through these package paths as well as its module path.
    pub fn set_package_paths(&mut self, package_paths: Vec<String>) {
        self.package_paths = package_paths;
    }

    pub fn push_decl(&mut self, spec: DeclSpec<'_>) {
        let node = spec.node;
        let kind = spec.kind;
        let signature_mode = (self.syntax.signature_mode)(kind);
        let module_path = spec.module_path.unwrap_or_else(|| self.module_path.clone());
        let canonical = qualify(&module_path, &spec.qualified);
        let hash_kinds = *self.hash_kinds.get_or_insert_with(|| {
            HashKindIds::new(
                &node.language(),
                self.syntax.comment_kinds,
                self.syntax.hidden_literal_kinds,
            )
        });
        let src_bytes = self.source.as_bytes();
        self.out.push(SymbolSpan {
            file: self.file.clone(),
            module_path,
            name: spec.name.to_string(),
            qualified: spec.qualified,
            span: LineSpan::from_node(node),
            bytes: ByteSpan::from_node(node),
            details: SymbolDetails::Decl(DeclDetails {
                canonical,
                verifier_eligible: kind.as_symbol_kind().is_callable()
                    && (spec.role == Role::Test || !self.test_verifiers_only),
                is_test_entry: spec.is_test_entry,
                parts: Vec::new(),
                kind,
                is_public: spec.is_public,
                restricted_visibility: spec.restricted_visibility,
                role: spec.role,
                is_definition: spec.is_definition,
                signature: Signature::new(spec.signature, signature_mode, || {
                    self.syntax.hash_contract.expect("contract hashing rule")(node, src_bytes)
                }),
                body: spec.body,
                body_hash: Some(hash_ast_tokens_with_ids(node, self.source, &hash_kinds)),
                package_paths: self.package_paths.clone(),
            }),
            lang: None,
        });
    }

    /// Push an import span in the file's default module path.
    pub fn push_import(&mut self, node: Node<'_>, display: String, import_ref: ImportRef) {
        let module_path = self.module_path.clone();
        self.push_import_in(
            node,
            module_path,
            display,
            import_ref,
            None,
            Role::Production,
        );
    }

    /// Push an import span in the file's default module path with an explicit role.
    pub fn push_import_with_role(
        &mut self,
        node: Node<'_>,
        display: String,
        import_ref: ImportRef,
        role: Role,
    ) {
        let module_path = self.module_path.clone();
        self.push_import_in(node, module_path, display, import_ref, None, role);
    }

    /// Push an import span with an explicit module path, carrying optional local-binding,
    /// re-export, and role metadata.
    pub fn push_import_in(
        &mut self,
        node: Node<'_>,
        module_path: String,
        display: String,
        import_ref: ImportRef,
        binding: Option<ImportBinding>,
        role: Role,
    ) {
        self.out.push(SymbolSpan {
            file: self.file.clone(),
            module_path,
            name: display.clone(),
            qualified: display,
            span: LineSpan::from_node(node),
            bytes: ByteSpan::from_node(node),
            details: SymbolDetails::Import(ImportDetails {
                import_ref,
                binding,
                role,
            }),
            lang: None,
        });
    }

    pub fn finish(self) -> Vec<SymbolSpan> {
        self.out
    }
}

/// Extract `@ael-label <tag>` anchors from an already-parsed Tree-sitter root node.
pub fn extract_comment_labels_from_tree(
    root: Node<'_>,
    path: &Path,
    source: &str,
    syntax: &crate::core::SyntaxRules,
) -> Vec<LabelSpan> {
    if memchr::memmem::find(source.as_bytes(), b"@ael-label").is_none() {
        return Vec::new();
    }
    let mut labels = Vec::new();
    let file = RepoPath::from_path(path);
    let kinds = HashKindIds::new(
        &root.language(),
        syntax.comment_kinds,
        syntax.hidden_literal_kinds,
    );

    root.walk_preorder(|node| {
        if !kinds.comments.contains(node.kind_id()) {
            return true;
        }
        if let Some(text) = source.get(node.byte_range())
            && memchr::memmem::find(text.as_bytes(), b"@ael-label").is_some()
        {
            let scope_hash = std::cell::LazyCell::new(|| {
                scope_node(node, syntax)
                    .map(|scope| hash_ast_tokens_with_ids(scope, source, &kinds))
            });
            for (offset, line) in text.lines().enumerate() {
                for rest in line.split("@ael-label").skip(1) {
                    let Some(rest) = rest.strip_prefix(char::is_whitespace) else {
                        continue;
                    };
                    let tag = rest
                        .trim_start()
                        .split(|ch: char| {
                            !(ch.is_ascii_alphanumeric()
                                || matches!(ch, '_' | '.' | ':' | '-' | '#'))
                        })
                        .next()
                        .unwrap();
                    if !tag.is_empty() {
                        labels.push(LabelSpan {
                            file: file.clone(),
                            tag: tag.to_owned(),
                            line: node.start_position().row + 1 + offset,
                            scope_hash: (*scope_hash).clone(),
                        });
                    }
                }
            }
        }
        false
    });
    labels
}

// Prefer a named enclosing callable so guard changes affect the label hash.
fn scope_node<'a>(comment: Node<'a>, syntax: &crate::core::SyntaxRules) -> Option<Node<'a>> {
    let mut anonymous_callable = None;
    for parent in comment.ancestors() {
        let kind = parent.kind();
        if syntax.label_scope_kinds.contains(&kind) {
            return Some(parent);
        }
        if anonymous_callable.is_none() && syntax.anonymous_scope_kinds.contains(&kind) {
            anonymous_callable = Some(parent);
        }
    }
    let mut siblings =
        std::iter::successors(comment.next_named_sibling(), Node::next_named_sibling);
    anonymous_callable
        .or_else(|| siblings.find(|node| !syntax.comment_kinds.contains(&node.kind())))
        .or_else(|| comment.parent().filter(|parent| parent.parent().is_some()))
}

/// Frame tokens by byte length so neither whitespace nor adjacent token boundaries
/// are inferred from the contents of a literal.
pub fn hash_token(hasher: &mut blake3::Hasher, token: &[u8]) {
    hasher.update(&(token.len() as u64).to_le_bytes());
    hasher.update(token);
}

// Some grammars expose only quotes or a unit suffix. Keep the hidden bytes
// between matching quotes verbatim and ignore trivia outside quotes.
fn hash_literal(hasher: &mut blake3::Hasher, node: Node<'_>, src: &[u8], comments: &KindIdSet<8>) {
    let mut start = node.start_byte();
    let mut quoted = false;
    for child in node.children(&mut node.walk()) {
        let gap = &src[start..child.start_byte()];
        let payload = if quoted { gap } else { gap.trim_ascii() };
        if !payload.is_empty() {
            hash_token(hasher, payload);
        }
        if !comments.contains(child.kind_id()) {
            hash_token(hasher, &src[child.byte_range()]);
            if matches!(child.kind(), "'" | "\"") {
                quoted = !quoted;
            }
        }
        start = child.end_byte();
    }
}

fn hash_ast_tokens_with_ids(node: Node<'_>, source: &str, kinds: &HashKindIds) -> String {
    let src = source.as_bytes();
    let mut hasher = blake3::Hasher::new();
    node.walk_preorder(|cur| {
        let kind_id = cur.kind_id();
        if kinds.comments.contains(kind_id) {
            return false;
        }
        if !kinds.hidden.is_empty() && cur.child_count() > 0 && kinds.hidden.contains(kind_id) {
            hash_literal(&mut hasher, cur, src, &kinds.comments);
            return false;
        }
        if cur.child_count() == 0 {
            let range = cur.byte_range();
            let bytes = &src[range.clone()];
            if !bytes.is_empty() && bytes.iter().all(|&b| b > b' ' && b < 0x7f) {
                hash_token(&mut hasher, bytes);
            } else if let Some(text) = source.get(range) {
                for word in text.split_whitespace() {
                    hash_token(&mut hasher, word.as_bytes());
                }
            }
            return false;
        }
        true
    });
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_preserve_tuples_types_and_literals() {
        let wrapped = "f(\n x:T,\n) -> (T,)";
        assert_eq!(NormalizedSignature::new(wrapped).as_str(), "f(x:T) -> (T,)");
        assert_eq!(NormalizedSignature::new("f(\n x:T\n)").as_str(), "f(x:T)");
        let literal = r#"f("( a , )")"#;
        assert_eq!(NormalizedSignature::new(literal).as_str(), literal);
        assert_ne!(
            NormalizedSignature::new("(T,)"),
            NormalizedSignature::new("(T)")
        );
        assert_ne!(
            NormalizedSignature::new("f(x:T)"),
            NormalizedSignature::new("f(x:U)")
        );
    }
}
