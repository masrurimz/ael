use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use tree_sitter::{Node, Parser};

fn module_root(path: &Path) -> bool {
    matches!(
        path.file_stem().unwrap().to_str(),
        Some("mod" | "lib" | "main")
    )
}

fn core_reference(kind: &str, name: &str) -> bool {
    if matches!(kind, "string_literal" | "raw_string_literal") {
        let id = name
            .trim_start_matches('r')
            .trim_matches('#')
            .trim_matches('"');
        return "c go rust cargo typescript npm solidity foundry python pyproject gomod java csharp gdscript luau cuda"
            .split_whitespace()
            .any(|word| word == id);
    }
    let crates = "langs ael_langs toml cargo_toml gomod_parser oxc_resolver serde_saphyr json_strip_comments";
    crates.split_whitespace().any(|word| word == name)
        || name.starts_with("tree_sitter_")
        || name.starts_with("ael_lang_")
        || name == "ael_project_npm"
        || (name.ends_with("Model") || name.ends_with("Lang")) && name != "ProjectModel"
}

fn consumer_reference(node: Node<'_>, src: &str, name: &str) -> bool {
    let forbidden = "BuildUnitKind ResolverId LanguageSpec infer_name_from_toml infer_name_from_package_json infer_name_from_go_mod";
    if forbidden.split_whitespace().any(|id| id == name)
        || name.starts_with("ael_lang_")
        || name == "ael_project_npm"
    {
        return true;
    }
    // Macro arguments expose path components as sibling tokens.
    let Some(sep) = node.prev_sibling() else {
        return false;
    };
    sep.kind() == "::"
        && sep
            .prev_sibling()
            .is_some_and(|path| src[path.byte_range()].rsplit("::").next() == Some("LanguageId"))
        && name.chars().all(|c| c.is_ascii_uppercase() || c == '_')
}

fn inspect(node: Node<'_>, src: &str, path: &Path, core: bool, tests: &mut Vec<PathBuf>) {
    let code = |n: Node<'_>| &src[n.byte_range()];
    if node.kind().ends_with("identifier") || node.kind().ends_with("string_literal") {
        let name = code(node)
            .strip_prefix("r#")
            .filter(|_| node.kind().ends_with("identifier"))
            .unwrap_or(code(node));
        let forbidden = if core {
            core_reference(node.kind(), name)
        } else {
            consumer_reference(node, src, name)
        };
        assert!(
            !forbidden,
            "{}:{}: {name}",
            path.display(),
            node.start_position().row + 1
        );
    }
    // Outer attributes are siblings of the item they govern.
    let mut test = false;
    for child in node.named_children(&mut node.walk()) {
        match child.kind() {
            "attribute_item" => {
                test |= code(child).split_whitespace().collect::<String>() == "#[cfg(test)]";
                continue;
            }
            "line_comment" | "block_comment" => continue,
            "mod_item" if test && child.child_by_field_name("body").is_some() => (),
            "mod_item" if test => {
                let name = code(child.child_by_field_name("name").unwrap());
                let base = if module_root(path) {
                    path.parent().unwrap().to_owned()
                } else {
                    path.with_extension("")
                };
                tests.push(base.join(format!("{name}.rs")));
                tests.push(base.join(name));
            }
            _ => inspect(child, src, path, core, tests),
        }
        test = false;
    }
}

fn scan(parser: &mut Parser, dir: &Path, core: bool, tests: &mut Vec<PathBuf>) {
    let mut paths = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect::<Vec<_>>();
    // Read module declarations before descending into their files.
    paths.sort_by_key(|p| (p.is_dir(), !module_root(p)));
    for path in paths {
        if tests.contains(&path) {
            continue;
        }
        if path.is_dir() {
            scan(parser, &path, core, tests);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let src = fs::read_to_string(&path).unwrap();
            let tree = parser.parse(&src, None).unwrap();
            assert!(!tree.root_node().has_error(), "{}", path.display());
            inspect(tree.root_node(), &src, &path, core, tests);
        }
    }
}

fn manifest_deps(manifest_path: &Path) -> BTreeSet<String> {
    let raw = fs::read_to_string(manifest_path).unwrap();
    let parsed: toml::Value = toml::from_str(&raw).unwrap();
    parsed
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default()
}

#[test]
fn language_boundaries_and_pack_crate_isolation() {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = root.parent().unwrap();

    scan(
        &mut parser,
        &crates_dir.join("ael-ast/src"),
        true,
        &mut vec![],
    );
    for dir in ["ael-engine/src", "ael-kcl/src"] {
        scan(&mut parser, &crates_dir.join(dir), false, &mut vec![]);
    }

    let core_deps = manifest_deps(&crates_dir.join("ael-ast/Cargo.toml"));
    for dep in &core_deps {
        assert!(
            !dep.starts_with("tree-sitter-")
                && !dep.starts_with("ael-lang-")
                && !matches!(
                    dep.as_str(),
                    "ael-langs"
                        | "ael-project-npm"
                        | "cargo_toml"
                        | "oxc_resolver"
                        | "gomod-parser"
                        | "serde-saphyr"
                        | "json-strip-comments"
                        | "toml"
                ),
            "forbidden dependency `{dep}` in ael-ast"
        );
    }

    let npm_deps = manifest_deps(&crates_dir.join("ael-project-npm/Cargo.toml"));
    assert!(
        npm_deps.iter().all(|d| !d.starts_with("ael-lang-")
            && !d.starts_with("tree-sitter")
            && d != "ael-langs"),
        "ael-project-npm dependencies violated isolation: {npm_deps:?}"
    );

    let catalog_deps = manifest_deps(&root.join("Cargo.toml"));
    assert!(
        catalog_deps
            .iter()
            .all(|d| d == "ael-ast" || d.starts_with("ael-lang-")),
        "ael-langs must depend only on ael-ast and ael-lang-*: {catalog_deps:?}"
    );

    assert!(
        !fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("pub use")
    );
    let engine = manifest_deps(&crates_dir.join("ael-engine/Cargo.toml"));
    assert!(engine.contains("ael-ast") && engine.contains("ael-langs"));
    assert!(
        engine
            .iter()
            .all(|d| !d.starts_with("ael-lang-") && d != "ael-project-npm")
    );

    let mut seen_packs = 0usize;
    for entry in fs::read_dir(crates_dir).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("ael-lang-") {
            continue;
        }
        seen_packs += 1;
        let deps = manifest_deps(&path.join("Cargo.toml"));
        assert!(deps.contains("ael-ast"), "{name} must depend on ael-ast");
        for dep in &deps {
            assert!(
                !dep.starts_with("ael-lang-"),
                "{name} must not depend on sibling language crate `{dep}`"
            );
            assert!(
                dep != "ael-langs",
                "{name} must not depend on catalog `ael-langs`"
            );
            if dep == "ael-project-npm" {
                assert!(
                    matches!(name, "ael-lang-typescript" | "ael-lang-solidity"),
                    "{name} must not depend on ael-project-npm"
                );
            }
        }
    }
    assert_eq!(seen_packs, 12, "expected 12 ael-lang-* pack crates");
}
