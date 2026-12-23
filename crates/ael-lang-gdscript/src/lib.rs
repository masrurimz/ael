//! GDScript script classes, nested declarations and literal resource dependencies.

use ael_ast::RepoPath;
use ael_ast::core::{self, LanguageMeta, ModelViews};
use ael_ast::resolve::{ResolutionOutcome, Role};
use std::path::Path;
use std::sync::LazyLock;

use tree_sitter::{Query, Tree};

use ael_ast::model::{
    DeclKind, ImportRef, ImportResolution, ImportSupport, LanguageCapabilities, LanguageLimit,
    LanguageMaturity, SymbolSpan, TestDetection,
};
use ael_ast::paths::{dir_of, enclosing_dirs, normalize_rel_path};
use ael_ast::query::{
    DeclSpec, NodeExt, SpanBuilder, compile_query, path_module_parts, strip_quotes,
};

pub const ID: core::LanguageId = core::LanguageId::new("gdscript");
fn is_gdscript_test_path(path: &str) -> bool {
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
    display_name: "GDScript",
    code_fence_tag: "gdscript",
    extensions: &["gd"],
    dir_entry_suffixes: &[],
    accepts_dot_anchor_separator: true,
    accepts_source_roots: false,
    label_comment_forms: &["# @ael-label <tag>"],
    notes: &[
        "Experimental. Add `experimental = [\"lang:gdscript\"]` under `[ael]` in `.ael/kcl.mod` to enable GDScript.",
        "Named bases resolve through `class_name`. Literal paths in `extends`, `preload` and `load` resolve relative to the script or via a matching `res://` project suffix.",
    ],
    capabilities: LanguageCapabilities {
        imports: ImportSupport::File,
        test_detection: TestDetection::PathOrNaming,
        known_limits: &[LanguageLimit::DynamicLoads, LanguageLimit::SceneDispatch],
        flat_namespace: false,
        precedent_requires_all_names: false,
        recheck_direct_callers_on_provider_edit: true,
    },
    maturity: LanguageMaturity::Experimental,
};

pub fn register(b: &mut ael_ast::core::RegistryBuilder) {
    b.language(GdScriptLang);
}

const SYMBOLS: &str = include_str!("symbols.scm");
static QUERY: LazyLock<Query> =
    LazyLock::new(|| compile_query(&tree_sitter_gdscript::LANGUAGE.into(), SYMBOLS));

/// Tree-sitter language adapter for GDScript.
#[derive(Debug, Default, Clone, Copy)]
pub struct GdScriptLang;

trait GdScriptCxExt {
    fn resource_files(&self, from: &str, resource: &str) -> Vec<String>;
}

impl GdScriptCxExt for core::ResolveCx<'_, GdScriptLang> {
    fn resource_files(&self, from: &str, resource: &str) -> Vec<String> {
        if let Some(path) = resource.strip_prefix("res://") {
            let Some(path) = normalize_rel_path(".", path.trim_start_matches('/')) else {
                return vec![];
            };
            let files = self.files.files_with_suffix(&path);
            for dir in enclosing_dirs(from).filter(|dir| !dir.is_empty()) {
                let candidate = format!("{dir}/{path}");
                if files.contains(&candidate) {
                    return vec![candidate];
                }
            }
            return files;
        }
        normalize_rel_path(dir_of(from), resource)
            .filter(|path| self.files.has_indexed(path))
            .into_iter()
            .collect()
    }
}

fn extract(
    path: &Path,
    source: &str,
    tree: &Tree,
    syntax: &'static core::SyntaxRules,
) -> (Vec<SymbolSpan>, Vec<String>) {
    let root = tree.root_node();
    let script = root
        .named_child_iter()
        .find(|n| n.kind() == "class_name_statement")
        .and_then(|n| n.field_str("name", source));
    let mut out = SpanBuilder::new(
        syntax,
        path,
        path_module_parts(path, META.extensions).join("::"),
        source,
    );
    let test_file = is_gdscript_test_path(&path.to_string_lossy());
    root.for_each_match(&QUERY, source, |tag, captures| {
        let node = captures[0].node;
        if matches!(tag, "extends" | "load") {
            let target = captures.last().unwrap();
            let raw = target.node.text(source);
            let raw = if raw.starts_with("r\"") || raw.starts_with("r'") {
                &raw[1..]
            } else {
                raw
            };
            let resource = strip_quotes(raw).trim_matches(['\'', '"']);
            if !resource.is_empty() && !resource.starts_with("uid://") {
                let mut import = ImportRef::simple(ID, resource);
                if QUERY.capture_names()[target.index as usize] != "class_ref" {
                    import = import.with_flags(core::ImportFlags::RELATIVE);
                }
                out.push_import(node, resource.to_owned(), import);
            }
            return;
        }
        let Some(name) = node.field_str("name", source) else {
            return;
        };
        let mut names = Vec::new();
        for owner in node.ancestors() {
            match owner.kind() {
                "function_definition" | "lambda" => return,
                "class_definition" => names.extend(owner.field_str("name", source)),
                _ => {}
            }
        }
        if tag != "class_name" {
            names.extend(script);
        }
        let kind = match tag {
            "class_name" | "class" => DeclKind::Class,
            "function" if names.is_empty() => DeclKind::Function,
            "function" => DeclKind::Method,
            "enum" => DeclKind::Enum,
            "const" | "signal" => DeclKind::Const,
            "static" => DeclKind::Static,
            _ => unreachable!("bundled GDScript query"),
        };
        names.reverse();
        names.push(name);
        let signature = node.header_before_trim(source, node.body(), &[':']);
        let test_named = name.starts_with("test_") || name.starts_with("bench_");
        out.push_decl(
            DeclSpec::new(node, kind, name)
                .qualified(names.join("::"))
                .public(!name.starts_with('_'))
                .test(tag == "function" && (test_file || test_named))
                .test_entry(tag == "function" && test_named)
                .signature(signature),
        );
    });
    (
        out.finish(),
        script.into_iter().map(str::to_owned).collect(),
    )
}

impl core::Language for GdScriptLang {
    type FileData = Vec<String>;
    type State = core::ImportProviders<String>;

    fn meta(&self) -> &'static LanguageMeta {
        &META
    }

    fn syntax(&self) -> &'static core::SyntaxRules {
        &core::SyntaxRules {
            label_scope_kinds: &["function_definition", "constructor_definition"],
            anonymous_scope_kinds: &["lambda"],
            ..core::SyntaxRules::DEFAULT
        }
    }

    fn classify_path(&self, path: &RepoPath, _models: &ModelViews<'_>) -> Role {
        let p = path.as_str();
        if is_gdscript_test_path(p) {
            Role::Test
        } else if ael_ast::paths::has_dir_segment(p, &["examples", "example"]) {
            Role::Irrelevant
        } else {
            Role::Production
        }
    }

    fn grammar(&self, _: &Path) -> tree_sitter::Language {
        tree_sitter_gdscript::LANGUAGE.into()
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
        span: &SymbolSpan,
        import: &core::ImportRef,
    ) -> ResolutionOutcome {
        let files = if import.flags.contains(core::ImportFlags::RELATIVE) {
            cx.resource_files(&span.file, &import.specifier)
        } else {
            cx.state.resolve(&import.specifier.to_string()).to_vec()
        };
        if files.len() > 1 && import.specifier.starts_with("res://") {
            return ResolutionOutcome::ambiguous(files);
        }
        ImportResolution::files_or_external(
            files,
            core::ExternalImport::slash(ID, import.specifier.clone()),
        )
        .into()
    }

    fn watches_provider(&self, _: Option<core::LanguageId>) -> bool {
        true
    }

    fn insert(&self, state: &mut Self::State, file: &RepoPath, _: Role, data: &Self::FileData) {
        state.insert(file, data.clone());
    }

    fn remove(&self, state: &mut Self::State, file: &RepoPath, _: Role, _: &Self::FileData) {
        state.remove(file);
    }
}
