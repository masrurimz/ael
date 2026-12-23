use std::path::Path;
use std::sync::LazyLock;

use ael_ast::{Registry, RegistryBuilder};

static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    let mut b = RegistryBuilder::new();
    ael_lang_blood::register(&mut b);
    b.build()
});

const SOURCE: &str = r#"namespace core

// @ael-label totp-counter
pub fn totp_counter(unix_seconds: u64, period: u64) -> u64 {
    unix_seconds / period
}

fn helper(x: u64) -> u64 {
    x + 1
}

pub struct Pair {
    first: u64
}

pub enum Mode {
    Read
    Write
}

pub trait Counter {
    fn next() -> u64;
}

pub type Count = u64;

pub const LIMIT: u64 = 3;

pub service Store {
    fn get() -> u64 = "store_get";
}

pub layer Memory: Store {
    fn get() -> u64 = "memory_get";
}

test "totp counter matches RFC 6238 appendix B" {
    assert totp_counter(59, 30) == 1
}
"#;

#[test]
fn blood_symbols_labels_and_publicity() {
    let path = Path::new("core/lib.blood");
    let symbols = REGISTRY.extract_symbols(path, SOURCE);
    let declarations: Vec<_> = symbols.iter().filter(|s| s.as_decl().is_some()).collect();
    let qualified: Vec<&str> = declarations.iter().map(|s| s.qualified.as_str()).collect();
    assert_eq!(
        qualified,
        [
            "core::totp_counter",
            "core::helper",
            "core::Pair",
            "core::Mode",
            "core::Counter",
            "core::next",
            "core::Count",
            "core::LIMIT",
            "core::Store",
            "core::get",
            "core::Memory",
            "core::get",
            "core::totp_counter_matches_rfc_6238_appendix_b",
        ]
    );
    let by_name = |name: &str| {
        declarations
            .iter()
            .find(|s| s.qualified == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    };
    assert!(by_name("core::totp_counter").is_public());
    assert!(!by_name("core::helper").is_public());
    assert!(by_name("core::Pair").is_public());
    assert!(by_name("core::totp_counter_matches_rfc_6238_appendix_b").is_test());
    assert_eq!(
        format!("{:?}", by_name("core::Pair").kind()).to_ascii_lowercase(),
        "struct"
    );

    let labels = REGISTRY.extract_labels(path, SOURCE);
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].tag, "totp-counter");
    assert_eq!(labels[0].line, 3);
}

#[test]
fn blood_function_signature_stops_at_body() {
    let path = Path::new("core/lib.blood");
    let symbols = REGISTRY.extract_symbols(path, SOURCE);
    let counter = symbols
        .iter()
        .find(|s| s.qualified == "core::totp_counter")
        .expect("totp_counter symbol");
    let changed = SOURCE.replace("period: u64", "period: u32");
    let changed_symbols = REGISTRY.extract_symbols(path, &changed);
    let changed_counter = changed_symbols
        .iter()
        .find(|s| s.qualified == "core::totp_counter")
        .expect("changed totp_counter symbol");
    assert_ne!(
        counter.signature(),
        changed_counter.signature(),
        "parameter change must alter the pinned signature"
    );
    let body_changed = SOURCE.replace("unix_seconds / period", "unix_seconds / (period + 1)");
    let body_symbols = REGISTRY.extract_symbols(path, &body_changed);
    let body_counter = body_symbols
        .iter()
        .find(|s| s.qualified == "core::totp_counter")
        .expect("body-changed totp_counter symbol");
    assert_eq!(
        counter.signature(),
        body_counter.signature(),
        "body change must not alter the pinned signature"
    );
}
