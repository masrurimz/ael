//! Experimental Blood anchors. Declarations take the file `namespace` as their qualifier.

use ael_ast::{
    RepoPath,
    core::{self, LanguageMeta, ModelViews},
    model::{LanguageCapabilities, LanguageMaturity},
    resolve::Role,
};

use std::path::Path;
use std::sync::LazyLock;

use tree_sitter::{Node, Query, Tree};

use ael_ast::model::{DeclKind, SymbolSpan};
use ael_ast::query::{DeclSpec, NodeExt, SpanBuilder, compile_query, qualify, strip_quotes};

pub const ID: core::LanguageId = core::LanguageId::new("blood");

pub static META: LanguageMeta = LanguageMeta {
    id: ID,
    exact_filenames: &[],
    collapse_build_variants: false,
    display_name: "Blood",
    code_fence_tag: "blood",
    extensions: &["blood"],
    dir_entry_suffixes: &[],
    accepts_dot_anchor_separator: true,
    accepts_source_roots: false,
    label_comment_forms: &["// @ael-label <tag>"],
    notes: &[
        "Experimental. Add `experimental = [\"lang:blood\"]` under `[ael]` in `.ael/kcl.mod` to enable Blood.",
        "Anchor declarations through the file `namespace`, such as `core::totp_counter`, and `test` blocks through their title slug. AEL does not resolve Blood package dependencies.",
    ],
    capabilities: LanguageCapabilities {
        symbol_level_imports: false,
        has_transitive_includes: false,
        flat_namespace: false,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: false,
    },
    maturity: LanguageMaturity::Experimental,
};

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.language(BloodLang);
}

unsafe extern "C" {
    fn tree_sitter_blood() -> *const ();
}

/// Vendored `anomalyco/tree-sitter-blood` grammar (ABI 15), compiled by `build.rs`.
#[must_use]
pub fn language() -> tree_sitter::Language {
    tree_sitter::Language::new(unsafe {
        tree_sitter_language::LanguageFn::from_raw(tree_sitter_blood)
    })
}

const SYMBOLS: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> = LazyLock::new(|| compile_query(&language(), SYMBOLS));

/// Experimental Blood declarations and `test` blocks for `.blood` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct BloodLang;

fn clean_name(text: &str) -> &str {
    text.strip_prefix("r#").unwrap_or(text)
}

fn is_name_kind(kind: &str) -> bool {
    matches!(kind, "identifier" | "raw_identifier")
}

fn namespace_of(root: Node<'_>, source: &str) -> String {
    let Some(item) = root
        .named_child_iter()
        .find(|node| node.kind() == "namespace_item")
    else {
        return String::new();
    };
    item.named_child_iter()
        .filter(|node| is_name_kind(node.kind()))
        .map(|node| clean_name(node.text(source)))
        .collect::<Vec<_>>()
        .join("::")
}

fn is_public(node: Node<'_>, source: &str) -> bool {
    node.child_iter()
        .any(|child| child.kind() == "visibility" && child.text(source).trim() == "pub")
}

/// The declared name after `keyword`: identifier segments of a bare path, so a
/// dotted declaration path keeps every segment joined with `::`.
fn decl_name(node: Node<'_>, source: &str, keyword: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let mut seen_keyword = false;
    for child in node.child_iter() {
        if !seen_keyword {
            seen_keyword = child.kind() == keyword;
            continue;
        }
        if is_name_kind(child.kind()) {
            parts.push(clean_name(child.text(source)));
        } else if parts.is_empty() || child.kind() == "." {
            continue;
        } else {
            break;
        }
    }
    (!parts.is_empty()).then(|| parts.join("::"))
}

fn slugify_test_name(raw: &str) -> String {
    raw.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase()
}

fn test_name(node: Node<'_>, source: &str) -> Option<String> {
    let title = node
        .child_by_field_name("name")
        .filter(|title| matches!(title.kind(), "string" | "raw_string" | "block_string"))
        .map(|title| strip_quotes(title.text(source)))
        .or_else(|| {
            node.named_child_iter()
                .find(|child| matches!(child.kind(), "string" | "raw_string" | "block_string"))
                .map(|title| strip_quotes(title.text(source)))
        })?;
    let slug = slugify_test_name(title);
    (!slug.is_empty()).then_some(slug)
}

/// Text up to the first `{` body opener, for items whose body is a brace block.
fn brace_signature(node: Node<'_>, source: &str) -> Option<String> {
    let brace = node.child_iter().find(|child| child.kind() == "{");
    node.header_before_trim(source, brace, &[';', '{', ' '])
}

fn signature(node: Node<'_>, source: &str, kind: DeclKind) -> Option<String> {
    match kind {
        DeclKind::Function => node.header_before(source, node.child_by_field_name("body")),
        DeclKind::Struct | DeclKind::Enum | DeclKind::Trait | DeclKind::Class => {
            brace_signature(node, source)
        }
        _ => node.header_before(source, None),
    }
}

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> Vec<SymbolSpan> {
    let root = tree.root_node();
    let namespace = namespace_of(root, source);
    let mut out = SpanBuilder::new(syntax, path, String::new(), source);
    root.for_each_match(&QUERY, source, |_, captures| {
        let node = captures[0].node;
        let (kind, keyword) = match node.kind() {
            "fn_item" => (DeclKind::Function, "fn"),
            "struct_item" => (DeclKind::Struct, "struct"),
            "enum_item" => (DeclKind::Enum, "enum"),
            "trait_item" => (DeclKind::Trait, "trait"),
            "type_item" => (DeclKind::TypeAlias, "type"),
            "const_item" => (DeclKind::Const, "const"),
            "service_item" => (DeclKind::Trait, "service"),
            "layer_item" => (DeclKind::Class, "layer"),
            "test_item" => (DeclKind::Function, "test"),
            _ => return,
        };
        let is_test = node.kind() == "test_item";
        let Some(name) = (if is_test {
            test_name(node, source)
        } else {
            decl_name(node, source, keyword)
        }) else {
            return;
        };
        let qualified = qualify(&namespace, &name);
        let sig = if is_test {
            None
        } else {
            signature(node, source, kind)
        };
        let is_definition =
            !matches!(node.kind(), "fn_item") || node.child_by_field_name("body").is_some();
        out.push_decl(
            DeclSpec::new(node, kind, &name)
                .qualified(qualified)
                .public(is_public(node, source))
                .test(is_test)
                .definition(is_definition)
                .signature(sig),
        );
    });
    out.finish()
}

impl core::Language for BloodLang {
    type FileData = ();
    type State = ();

    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            comment_kinds: &["line_comment", "doc_comment"],
            label_scope_kinds: &[
                "fn_item",
                "test_item",
                "struct_item",
                "enum_item",
                "trait_item",
                "type_item",
                "const_item",
                "service_item",
                "layer_item",
            ],
            anonymous_scope_kinds: &[],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn classify_path(&self, _path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        Role::Production
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        language()
    }

    fn extract(
        &self,
        file: &RepoPath,
        source: &str,
        tree: &Tree,
    ) -> core::Extracted<Self::FileData> {
        core::Extracted::new(
            extract(Path::new(file.as_str()), source, tree, self.syntax()),
            (),
        )
    }
}
