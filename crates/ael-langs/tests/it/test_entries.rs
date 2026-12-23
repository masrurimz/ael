use std::collections::BTreeSet;
use std::fs;

use ael_ast::SymbolIndex;

fn build_index(files: &[(&str, &str)]) -> (tempfile::TempDir, SymbolIndex) {
    let dir = tempfile::tempdir().expect("tempdir");
    for (rel, content) in files {
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&path, content).expect("write fixture");
    }
    let index = SymbolIndex::build_with_registry(
        dir.path(),
        &ael_langs::builtins().default_config(),
        ael_langs::builtins(),
    );
    (dir, index)
}

#[test]
fn byte_spans_disambiguate_same_line_declarations() {
    let (_dir, index) = build_index(&[(
        "src/lib.rs",
        "pub fn alpha() -> i32 { 1 } pub fn beta() -> i32 { 2 }\n",
    )]);
    let spans: Vec<_> = index
        .file("src/lib.rs")
        .iter()
        .filter(|span| span.as_decl().is_some())
        .collect();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].span, spans[1].span);
    assert_ne!(spans[0].bytes, spans[1].bytes);
    assert!(spans[0].bytes.end <= spans[1].bytes.start);
}

#[test]
fn rust_test_entry_distinguishes_helpers_explicit_attrs_and_macro_suites() {
    let (_dir, index) = build_index(&[
        (
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/lib.rs",
            r#"
#[contest]
pub fn not_a_test() {}

#[cfg(test)]
mod tests {
    fn helper_setup() {}

    #[test]
    fn unit_ok() {
        helper_setup();
    }

    #[bench]
    fn bench_ok() {}

    #[test_case(1)]
    fn case_ok() {}

    #[rstest]
    fn rstest_ok() {}
}
"#,
        ),
        (
            "tests/macro_only.rs",
            r#"
macro_rules! rgtest {
    ($name:ident, $body:block) => {
        #[test]
        fn $name() $body
    };
}

rgtest!(generated_case, { assert_eq!(1, 1); });
"#,
        ),
    ]);

    let prod_names: BTreeSet<&str> = index
        .file("src/lib.rs")
        .iter()
        .filter(|s| s.as_decl().is_some() && s.is_production())
        .map(|s| s.name.as_str())
        .collect();
    assert!(
        prod_names.contains("not_a_test"),
        "#[contest] must remain production, not a test entry"
    );

    let entries: BTreeSet<&str> = index
        .file_test_entries("src/lib.rs")
        .into_iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(
        entries,
        BTreeSet::from(["unit_ok", "bench_ok", "case_ok", "rstest_ok"]),
        "helpers in #[cfg(test)] must not be flagged as runnable test entries"
    );

    let test_files: BTreeSet<&str> = index.test_role_files().collect();
    assert!(
        test_files.contains("tests/macro_only.rs"),
        "zero-entry Role::Test files must remain visible in test_role_files()"
    );
    assert!(
        index.file_test_entries("tests/macro_only.rs").is_empty(),
        "macro-generated test file has zero indexed test entries"
    );
}
