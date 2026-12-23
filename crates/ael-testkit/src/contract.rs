//! Shared contract projection fixtures.
use crate::{TestRepo, kcl};

/// Repository with whole-file, symbol-pinned, and unpinned test files.
#[must_use]
pub fn protection_repo() -> TestRepo {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("protection", &[])
        .write("src/lib.rs", "pub fn run() {}\n")
        .write("tests/whole.rs", "#[test] fn whole_case() {}\n")
        .write("tests/pinned.rs", "#[test] fn pinned_case() {}\n")
        .write("tests/unpinned.rs", "#[test] fn unpinned_case() {}\n")
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("core") { title = "Core", statement = "Runs core work." }
impl.Bind(ref.component("core")) { code = [impl.glob("src/**")] }
ael.Invariant("whole_a") {
    title = "Whole A", statement = "Whole file check A."
    scope = [ref.component("core")]
}
ael.Invariant("whole_b") {
    title = "Whole B", statement = "Whole file check B."
    scope = [ref.component("core")]
}
ael.Invariant("whole_c") {
    title = "Whole C", statement = "Whole file check C."
    scope = [ref.component("core")]
}
ael.Invariant("whole_d") {
    title = "Whole D", statement = "Whole file check D."
    scope = [ref.component("core")]
}
impl.Bind(ref.invariant("whole_a")) { verifiers = [impl.file("tests/whole.rs")] }
impl.Bind(ref.invariant("whole_b")) { verifiers = [impl.file("tests/whole.rs")] }
impl.Bind(ref.invariant("whole_c")) { verifiers = [impl.file("tests/whole.rs")] }
impl.Bind(ref.invariant("whole_d")) { verifiers = [impl.file("tests/whole.rs")] }
ael.Invariant("pinned") {
    title = "Pinned", statement = "Pinned symbols are checked."
    scope = [ref.component("core")]
}
impl.Bind(ref.invariant("pinned")) {
    verifiers = [
        impl.symbol("pinned_one", "tests/pinned.rs")
        impl.symbol("pinned_two", "tests/pinned.rs")
    ]
}
"#),
        );
    repo
}
