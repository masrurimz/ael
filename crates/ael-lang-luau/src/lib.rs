//! Luau declarations and literal module requests.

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
use ael_ast::paths::{dir_of, normalize_rel_path};
use ael_ast::query::{
    DeclSpec, NodeExt, SpanBuilder, compile_query, path_module_parts, strip_quotes,
};

pub const ID: core::LanguageId = core::LanguageId::new("luau");
fn is_luau_test_path(path: &str) -> bool {
    let norm = ael_ast::normalize_repo_path(path);
    norm.ends_with(".spec.luau")
        || norm.ends_with(".spec.lua")
        || norm.ends_with(".test.luau")
        || norm.ends_with(".test.lua")
        || norm.ends_with("_test.luau")
        || norm.ends_with("_test.lua")
        || norm.ends_with("_bench.luau")
        || norm.ends_with("_bench.lua")
        || ael_ast::paths::has_dir_segment(&norm, &["tests", "test", "benches", "bench"])
}

pub static META: LanguageMeta = LanguageMeta {
    id: ID,
    exact_filenames: &[],
    collapse_build_variants: false,
    display_name: "Luau",
    code_fence_tag: "luau",
    extensions: &["luau", "lua"],
    dir_entry_suffixes: &["/init.luau", "/init.lua"],
    accepts_dot_anchor_separator: true,
    accepts_source_roots: false,
    label_comment_forms: &["-- @ael-label <tag>"],
    notes: &[
        "Experimental. Add `experimental = [\"lang:luau\"]` under `[ael]` in `.ael/kcl.mod` to enable Luau.",
        "Only this opt-in claims `.lua` files. Relative string-literal `require` calls try `.luau`, `.lua`, `init.luau` and `init.lua` in order. Instance paths are unsupported.",
    ],
    capabilities: LanguageCapabilities {
        imports: ImportSupport::File,
        test_detection: TestDetection::PathOrNaming,
        known_limits: &[
            LanguageLimit::DynamicRequire,
            LanguageLimit::MetatableDispatch,
        ],
        flat_namespace: false,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: true,
    },
    maturity: LanguageMaturity::Experimental,
};

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.language(LuauLang);
}

const SYMBOLS: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> =
    LazyLock::new(|| compile_query(&tree_sitter_luau::LANGUAGE.into(), SYMBOLS));

/// Tree-sitter language adapter for Luau and Lua source files.
#[derive(Debug, Default, Clone, Copy)]
pub struct LuauLang;

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> Vec<SymbolSpan> {
    let mut out = SpanBuilder::new(
        syntax,
        path,
        path_module_parts(path, META.extensions).join("::"),
        source,
    );
    let test_file = is_luau_test_path(&path.to_string_lossy());
    tree.root_node()
        .for_each_match(&QUERY, source, |tag, captures| {
            let node = captures[0].node;
            match tag {
                "require" => {
                    let literal = captures[2].node;
                    let raw = literal.text(source);
                    if literal
                        .named_child_iter()
                        .any(|n| n.kind() == "interpolation")
                    {
                        return;
                    }
                    let Some(module) = byte_string_path(raw) else {
                        return;
                    };
                    if !module.is_empty() {
                        let mut import = ImportRef::simple(ID, module.as_str());
                        if module.starts_with("./")
                            || module.starts_with("../")
                            || module.starts_with("@self/")
                        {
                            import = import.with_flags(core::ImportFlags::RELATIVE);
                        }
                        out.push_import(node, module, import);
                    }
                }
                "local" => {
                    let ident = captures[1].node;
                    let name = ident.text(source);
                    let kind = if ident.next_named_sibling().is_some_and(|attr| {
                        attr.kind() == "attribute" && attr.text(source) == "<const>"
                    }) {
                        DeclKind::Const
                    } else {
                        DeclKind::Static
                    };
                    out.push_decl(
                        DeclSpec::new(node, kind, name)
                            .signature(local_signature(node, ident, source)),
                    );
                }
                "type_alias" => {
                    let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|n| n.first_descendant_text("identifier", source))
                    else {
                        return;
                    };
                    let equals = node.child_iter().find(|n| n.kind() == "=");
                    out.push_decl(
                        DeclSpec::new(node, DeclKind::TypeAlias, name)
                            .public(starts_with(node, "export") && !name.starts_with('_'))
                            .signature(node.header_before(source, equals)),
                    );
                }
                "function" => {
                    if let Some(decl) = function(node, source, test_file) {
                        out.push_decl(decl);
                    }
                }
                _ => unreachable!("bundled Luau query"),
            }
        });
    out.finish()
}

trait LuauCxExt {
    fn module_file(&self, from: &str, import: &ImportRef) -> Option<String>;
}

impl LuauCxExt for core::ResolveCx<'_, LuauLang> {
    fn module_file(&self, from: &str, import: &ImportRef) -> Option<String> {
        if !import.flags.contains(core::ImportFlags::RELATIVE) {
            return None;
        }
        let relative = match import.specifier.strip_prefix("@self/") {
            Some(child) if Path::new(from).file_stem()? == "init" => child,
            Some(_) => return None,
            None => &import.specifier,
        };
        let base = normalize_rel_path(dir_of(from), relative)?;
        if base
            .rsplit_once('.')
            .is_some_and(|(_, ext)| META.extensions.contains(&ext))
            && self.files.has_indexed(&base)
        {
            return Some(base);
        }
        META.extensions
            .iter()
            .map(|ext| format!("{base}.{ext}"))
            .chain(
                META.dir_entry_suffixes
                    .iter()
                    .map(|suffix| format!("{base}{suffix}")),
            )
            .find(|path| self.files.has_indexed(path))
    }
}

fn local_signature(node: Node<'_>, ident: Node<'_>, source: &str) -> Option<String> {
    let list = ident.parent().unwrap();
    // Attributes and type annotations belong to the name up to the next comma.
    let mut position = 0;
    let mut end = list.end_byte();
    for comma in list.child_iter().filter(|n| n.kind() == ",") {
        if comma.start_byte() > ident.start_byte() {
            end = comma.start_byte();
            break;
        }
        position += 1;
    }
    if position == 0 && end == list.end_byte() {
        return node.header_before(source, None);
    }
    let binding = source[ident.start_byte()..end].trim_end();
    let value = std::iter::successors(list.next_named_sibling(), Node::next_named_sibling)
        .find(|n| n.kind() == "expression_list")
        .and_then(|values| {
            values
                .named_child_iter()
                .filter(|n| !n.is_extra())
                .nth(position)
        });
    Some(match value {
        Some(value) => format!("local {binding} = {}", value.text(source)),
        None => format!("local {binding}"),
    })
}

fn starts_with(node: Node<'_>, keyword: &str) -> bool {
    node.child(0).is_some_and(|n| n.kind() == keyword)
}

fn function<'a>(node: Node<'a>, source: &'a str, test_file: bool) -> Option<DeclSpec<'a>> {
    if node.ancestors().any(|owner| {
        matches!(
            owner.kind(),
            "function_declaration" | "function_definition" | "function_expression"
        )
    }) {
        return None;
    }
    let mut target = node.child_by_field_name("name")?;
    let kind = if target.kind() == "method_index_expression" {
        DeclKind::Method
    } else {
        DeclKind::Function
    };
    let mut parts = Vec::new();
    while let Some(table) = target.child_by_field_name("table") {
        let field = target
            .child_by_field_name("field")
            .or_else(|| target.child_by_field_name("method"))?;
        parts.push(field.text(source));
        target = table;
    }
    parts.push(target.text(source));
    let name = parts[0];
    parts.reverse();
    let body = node
        .body()
        .or_else(|| node.child_iter().find(|n| n.kind() == "end"));
    let test_named = name.starts_with("test_") || name.starts_with("bench_");
    Some(
        DeclSpec::new(node, kind, name)
            .qualified(parts.join("::"))
            .public(!starts_with(node, "local") && !name.starts_with('_'))
            .test(test_file || test_named)
            .test_entry(test_named)
            .signature(node.header_before(source, body)),
    )
}

fn byte_string_path(token: &str) -> Option<String> {
    if let Some(inner) = token.strip_prefix('[') {
        let (eq, body) = inner.split_once('[')?;
        let body = body.strip_suffix(&format!("]{eq}]"))?;
        return Some(
            body.strip_prefix("\r\n")
                .or_else(|| body.strip_prefix('\n'))
                .unwrap_or(body)
                .to_owned(),
        );
    }

    let raw = strip_quotes(token);
    let mut bytes = Vec::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(mut ch) = chars.next() {
        if ch == '\\' {
            ch = match chars.next()? {
                'x' => {
                    let byte = chars.next()?.to_digit(16)? * 16 + chars.next()?.to_digit(16)?;
                    bytes.push(byte as u8);
                    continue;
                }
                'u' => {
                    let braced = chars.next_if_eq(&'{').is_some();
                    let mut value = 0u32;
                    for _ in 0..if braced { 8 } else { 4 } {
                        value = value
                            .checked_mul(16)?
                            .checked_add(chars.next()?.to_digit(16)?)?;
                        if braced && chars.peek() == Some(&'}') {
                            break;
                        }
                    }
                    if braced {
                        chars.next_if_eq(&'}')?;
                    }
                    char::from_u32(value)?
                }
                'z' => {
                    while chars.next_if(char::is_ascii_whitespace).is_some() {}
                    continue;
                }
                c @ '0'..='9' => {
                    let mut value = c.to_digit(10)?;
                    for _ in 0..2 {
                        let Some(digit) = chars.next_if(char::is_ascii_digit) else {
                            break;
                        };
                        value = value * 10 + digit.to_digit(10)?;
                    }
                    bytes.push(u8::try_from(value).ok()?);
                    continue;
                }
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                'a' => '\x07',
                'b' => '\x08',
                'f' => '\x0c',
                'v' => '\x0b',
                c => c,
            };
        }
        bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
    }
    String::from_utf8(bytes).ok()
}

impl core::Language for LuauLang {
    type FileData = ();
    type State = ();

    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            label_scope_kinds: &["function_declaration"],
            anonymous_scope_kinds: &["function_definition"],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn classify_path(&self, path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        let p = path.as_str();
        if is_luau_test_path(p) {
            Role::Test
        } else if ael_ast::paths::has_dir_segment(p, &["examples", "example"]) {
            Role::Irrelevant
        } else {
            Role::Production
        }
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        tree_sitter_luau::LANGUAGE.into()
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

    fn resolve(
        &self,
        cx: &core::ResolveCx<'_, Self>,
        span: &SymbolSpan,
        import: &core::ImportRef,
    ) -> ResolutionOutcome {
        ImportResolution::files_or_external(
            cx.module_file(&span.file, import),
            core::ExternalImport::slash(ID, import.specifier.clone()),
        )
        .into()
    }
}
