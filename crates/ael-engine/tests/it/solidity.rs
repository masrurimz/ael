use crate::{assert_diag, assert_no_rule, index_config::configure, open_engine};
use ael_engine::{DiffTarget::Worktree, GitRev, ScanOptions, collect_auto_ignores};
use ael_model::Rule::*;
use ael_testkit::{TestRepo, kcl};
use rstest::rstest;
use std::path::Path;

fn project(ignore: &str) -> TestRepo {
    let r = TestRepo::new();
    let settings = format!("experimental=['lang:solidity']\nignore=[{ignore}]");
    configure(&r, &settings);
    r
}
const PROFILE: &str = "[profile.default]";
const MAP: &str = "remappings.txt";
const TOML: &str = "foundry.toml";
const CORE: &str = "src/core/Vault.sol";
const APP: &str = "src/app/Router.sol";

#[rstest]
#[case::adjacent("")]
#[case::unrelated_method("function setAdmin(address a) external { owner = a; }")]
fn vault(#[case] gap: &str) -> anyhow::Result<()> {
    let mut r = project("");
    let spec = kcl(r#"
ael.Component("core") { title="Vault", statement="Vault", forbids=[ref.component("app"),ref.component("forge")] }
ael.Component("app") { title="App", statement="App", forbids=[ref.component("oz")] }
ael.Component("oz") { title="Oz", statement="Contracts", external=True }
ael.Component("forge") { title="Forge", statement="Test", external=True }
ael.Operation(ref.component("core"),"deposit") { title="Deposit", statement="Deposit", preserves=[ref.invariant("owner")] }
ael.Invariant("owner") { title="Owner", category="safety", statement="Owner only", scope=[ref.component("core").operation("deposit")] }
impl.Bind(ref.component("core")) { code = [impl.glob("src/core/**")] }
impl.Bind(ref.component("app")) { code = [impl.glob("src/app/**")] }
impl.Bind(ref.component("oz")) { code = [impl.package("@openzeppelin/contracts")] }
impl.Bind(ref.component("forge")) { code = [impl.package("forge-std")] }
impl.Bind(ref.component("core").operation("deposit")) {
    code=[impl.symbol(name,file="src/core/Vault.sol") for name in ["Vault::deposit","Vault.deposit","Vault::onlyOwner","Vault::Deposit"]]
}
impl.Bind(ref.invariant("owner")) { verifiers=[impl.symbol("VaultTest::test_Deposit",file="test/Vault.t.sol")] }
"#);
    let vault = r#"interface IVault { function deposit(uint256 n) external; }
contract Vault is IVault {
    address owner;
    event Deposit(uint256 n);
    modifier onlyOwner() { require(msg.sender==owner); _; }
    function deposit(uint256 n) external override onlyOwner { emit Deposit(n); }
    GAP
    function deposit() external { emit Deposit(1); }
    function _debit(uint256 n) internal {}
    function _secret() private pure {}
}"#
    .replace("GAP", gap);
    let router = "import '@core/Vault.sol';\ncontract Router { function run(Vault v) external { v.deposit(); } }";
    let test = "test/Vault.t.sol";
    let sibling = "src/core/Vault.t.sol";
    let suite = "import 'forge-std/Test.sol';\nimport '@core/Vault.sol';\ncontract VaultTest is Test { function test_Deposit() public {} }";
    r.spec("system.k", &spec).write(TOML, PROFILE);
    r.write(MAP, "@core/=src/core/\n@app/=src/app/");
    r.write(CORE, &vault).write(APP, router).write(test, suite);
    r.write(
        sibling,
        "contract SiblingTest { function test_Debit() public {} }",
    );
    let mut e = open_engine(&r);
    let clean = e.check(&Default::default())?;
    assert_eq!(clean.error_count(), 0, "{clean:?}");
    for rule in [BindUnboundFile, BindBrokenAnchor, BindMissingVerifier] {
        assert_no_rule(clean.diagnostics(), rule, test);
    }
    let ev = clean.evaluated().unwrap();
    assert_eq!((ev.resolved_verifiers, ev.total_verifiers), (1, 1));
    let idx = e.cached_index().unwrap();
    assert!(!idx.contains_file(test));
    let spans = idx.file_verification_spans(test);
    let verifier = "VaultTest::test_Deposit";
    assert!(spans.iter().any(|s| s.qualified == verifier));
    for internal in [false, true] {
        let scan = e.scan_report(&ScanOptions {
            symbols: true,
            internal,
            ..Default::default()
        })?;
        assert_eq!(scan.file_count, 2);
        let rows = scan.symbols.unwrap().items;
        assert!(rows.iter().all(|r| !r.file.ends_with(".t.sol")));
        let find = |f: &str, n: &str| rows.iter().find(|r| r.file == f && r.symbol == n);
        for name in ["IVault", "IVault::deposit", "Vault", "Vault::deposit"] {
            assert!(find(CORE, name).is_some());
        }
        assert!(find(APP, "Router").is_some() && find(APP, "Router::run").is_some());
        let debit = find(CORE, "Vault::_debit");
        assert_eq!(debit.map(|r| r.internal), internal.then_some(true));
    }
    let anchors = e.scan_anchors_report(&ael_engine::AnchorScanOptions {
        path: Some(CORE.into()),
        internal: true,
        ..Default::default()
    })?;
    assert!(
        anchors
            .declarations
            .items
            .iter()
            .any(|row| row.qualified == "Vault::_debit")
    );
    assert!(
        anchors
            .declarations
            .items
            .iter()
            .all(|row| row.file == CORE)
    );
    assert!(
        !anchors
            .declarations
            .items
            .iter()
            .any(|row| row.file == sibling)
    );
    e.pin()?;
    let base = GitRev::parse(r.commit("snapshot"))?;
    let edits = [
        ("Deposit(1)", "Deposit(2)"),
        ("owner = a;", "owner = msg.sender;"),
    ];
    for (from, to) in edits {
        r.write(CORE, &vault.replace(from, to));
        let diff = e.diff(&base, &Worktree)?;
        let ds = diff.drift_findings;
        let rerun = ds.iter().any(|d| d.rule == VerifyRerunRequired);
        assert_eq!(rerun, from == "Deposit(1)");
    }
    for edit in [
        vault.replace("n) external override", "n, bool b) external override"),
        vault.replace("deposit() external", "deposit() public"),
    ] {
        r.write(CORE, &edit);
        let report = e.check(&Default::default())?;
        assert_diag(report.diagnostics(), DriftSignatureChanged, None, "", CORE);
    }
    let bad = "// vault\nimport '@app/Router.sol';\nimport 'forge-std/console2.sol';";
    let oz = "// router\n\n\nimport '@openzeppelin/contracts/token/ERC20/ERC20.sol';";
    r.write(CORE, &format!("{bad}\n{vault}"))
        .write(APP, &format!("{oz}\n{router}"));
    let report = e.check(&Default::default())?;
    edges(&report, &[(CORE, "app"), (CORE, "forge"), (APP, "oz")]);
    let toml = |dir: &str| format!("{PROFILE}\nremappings=['@dep/=src/{dir}/']");
    let caller = format!("// caller\nimport '@dep/Router.sol';\n{vault}");
    r.write(CORE, &caller);
    r.write(APP, router)
        .write(TOML, &toml("core"))
        .write(MAP, "@dep/=src/core/");
    r.write("src/core/Router.sol", "contract Local {}");
    for (p, value) in [(MAP, "@dep/=src/app/"), (TOML, &toml("app"))] {
        assert_eq!(e.check(&Default::default())?.error_count(), 0);
        let base = GitRev::parse(r.commit("snapshot"))?;
        r.write(p, value);
        let report = e.check(&Default::default())?;
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.diagnostics()[0].rule, ArchForbiddenDep);
        for diff in crate::snapshot_diffs(&mut e, &base, crate::index_config::commit(&mut r)) {
            assert!(diff.has_breaking_changes());
            let d = &diff.drift_findings[0];
            assert_eq!(diff.drift_findings.len(), 1);
            assert_eq!(d.rule, ArchForbiddenDep);
            assert!(d.message.contains("component.app"));
            let loc = d.loc.as_ref().unwrap();
            assert_eq!((&*loc.file, loc.line), (Path::new(CORE), 2));
        }
        r.remove(p);
    }
    Ok(())
}

fn edges(report: &ael_engine::CheckReport, expected: &[(&str, &str)]) {
    let ds = report.diagnostics();
    let mut hits: Vec<_> = ds.iter().filter(|d| d.rule == ArchForbiddenDep).collect();
    hits.sort_by_key(|d| d.loc.as_ref().unwrap().line);
    assert_eq!(hits.len(), expected.len(), "{ds:?}");
    for (i, (d, (file, id))) in hits.iter().zip(expected).enumerate() {
        let loc = d.loc.as_ref().unwrap();
        assert_eq!(loc.file, Path::new(file));
        assert_eq!(loc.line, i as u64 + 2);
        assert!(d.message.contains(&format!("component.{id}")), "{d:?}");
        assert!(*id != "hardhat" || !d.message.contains("component.npm"));
    }
}

#[rstest]
#[case::hardhat("", "@acme/core/contracts/V.sol hardhat/console.sol", "core hardhat")]
#[case::normalized(
    "@oz-sub/=lib/openzeppelin-contracts/contracts/ @oz-alias/=lib/other/contracts/ @oz-npm/=node_modules/@openzeppelin/contracts/",
    "@openzeppelin/contracts/../../hardhat/console.sol @openzeppelin/./contracts/T.sol @openzeppelin//contracts/T.sol @acme//core/contracts/V.sol @oz-sub/T.sol @oz-alias/T.sol @oz-npm/T.sol",
    "hardhat npm npm core sub alias npm"
)]
#[case::installed(
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/ @solmate/=dependencies/solmate-6.0/src/",
    "forge-std/console2.sol @openzeppelin/contracts/T.sol ../../lib/forge-std/src/console2.sol @solmate/ERC20.sol",
    "forge sub forge solmate"
)]
#[case::hoisted(
    "forge-std/=../../lib/forge-std/src/ @uni/=modules/v3-core/contracts/ @oz/=lib/openzeppelin-contracts/contracts/",
    "forge-std/Test.sol @uni/Pool.sol @oz/../../forge-std/src/Test.sol",
    "forge uni forge"
)]
fn boundaries(
    #[case] maps: &str,
    #[case] imports: &str,
    #[case] expected: &str,
) -> anyhow::Result<()> {
    let r = project("'hardhat.config.ts','lib/**','dependencies/**'");
    let installed = maps.starts_with("@openzeppelin");
    let app = "packages/app/contracts/R.sol";
    let caller = if installed { CORE } else { app };
    let mut spec = kcl(r#"
ael.Component("core") { title="Core", statement="Core" }
ael.Component("app") { title="App", statement="App", forbids=[ref.component(n) for n in ["core","hardhat","npm","sub","alias","forge","solmate","uni"]] }
impl.Bind(ref.component("core")) { code = [impl.glob("packages/core/**")] }
impl.Bind(ref.component("app")) { code = [impl.glob("packages/app/contracts/**"),impl.glob("src/core/**")] }
"#);
    let deps = "hardhat:hardhat npm:@openzeppelin/contracts sub:openzeppelin-contracts alias:@oz-alias forge:forge-std solmate:solmate-6.0 uni:v3-core";
    for dep in deps.split_whitespace() {
        let (id, pkg) = dep.split_once(':').unwrap();
        let names = match (installed, id) {
            (true, "sub") => {
                "impl.package('@openzeppelin/contracts'), impl.package('openzeppelin-contracts')"
                    .into()
            }
            (true, "npm") => "impl.package('unused')".into(),
            _ => format!("impl.package('{pkg}')"),
        };
        spec += &format!(
            "\nael.Component('{id}') {{ title='{id}', statement='External', external=True }}\nimpl.Bind(ref.component('{id}')) {{ code=[{names}] }}\n"
        );
    }

    r.spec("system.k", &spec);
    let body = imports.replace(' ', "';\nimport '");
    r.write(
        caller,
        &format!("pragma solidity ^0.8.24;\nimport '{body}';"),
    );
    if installed {
        r.write(TOML, PROFILE).write(MAP, &maps.replace(' ', "\n"));
        r.write("lib/forge-std/foundry.toml", PROFILE)
            .write("lib/forge-std/src/console2.sol", "library console2 {}");
        let token = "contract T {}";
        r.write("lib/openzeppelin-contracts/contracts/T.sol", token);
        r.write("dependencies/solmate-6.0/src/ERC20.sol", token);
    } else {
        r.write("package.json", r#"{"workspaces":["packages/*"]}"#)
            .write("packages/app/package.json", r#"{"name":"@acme/app"}"#)
            .write("packages/core/package.json", r#"{"name":"@acme/core"}"#)
            .write("packages/core/contracts/V.sol", "contract V {}");
        if maps.is_empty() {
            r.write("hardhat.config.ts", "export default {}");
            assert!(
                !collect_auto_ignores(r.root(), &[])?.contains(&"hardhat.config.ts".into()),
                "hardhat.config.ts is classified as irrelevant rather than auto-ignored"
            );
        } else {
            r.write("packages/app/foundry.toml", PROFILE)
                .write("packages/app/remappings.txt", &maps.replace(' ', "\n"));
        }
    }
    let mut e = open_engine(&r);
    let check = e.check(&Default::default())?;
    assert_no_rule(check.diagnostics(), BindUnboundFile, caller);
    let targets = expected.split_whitespace().map(|id| (caller, id));
    edges(&check, &targets.collect::<Vec<_>>());
    if maps.is_empty() {
        let pnpm = "pnpm-workspace.yaml";
        let excludes = "packages:\n  - 'packages/*'\n  - '!packages/core'";
        for (p, s) in [(MAP, "@acme/core/=missing/"), (MAP, ""), (pnpm, excludes)] {
            r.write(p, s);
            let warm = e.check(&Default::default())?;
            let cold = open_engine(&r).check(&Default::default())?;
            assert_eq!(warm.diagnostics(), cold.diagnostics());
            let idx = e.cached_index().unwrap();
            let route = idx.resolve_import_outcome(idx.file_imports(caller).next().unwrap());
            let res = route.resolution;
            if p == pnpm {
                assert!(res.files.is_empty());
                assert!(res.external[0].import.matches_declared("@acme/core"));
            } else if s.is_empty() {
                assert_eq!(res.files[0].file, "packages/core/contracts/V.sol");
            } else {
                use ael_ast::resolve::ResolutionIssue::ClaimedLocalMiss;
                assert!(matches!(route.issues.as_slice(), [ClaimedLocalMiss { .. }]));
                assert!(res.files.is_empty() && res.external.is_empty());
            }
        }
    }
    Ok(())
}

#[test]
fn discovery() -> anyhow::Result<()> {
    let r = project("");
    r.write("lib/math.ts", "export const x=1;")
        .write("vault/foundry.toml", PROFILE)
        .write("vault/src/V.sol", "contract V {}");
    let scan = open_engine(&r).scan_report(&Default::default())?;
    assert_eq!(scan.build_units.items.len(), 1);
    let unit = &scan.build_units.items[0];
    assert_eq!(unit.kind, "foundry");
    assert_eq!(unit.name, "vault");
    let ignores = || collect_auto_ignores(r.root(), &[]).unwrap();
    assert!(!ignores().contains(&"lib/**".into()));
    let manifest = |libs: &str| format!("\u{feff}{PROFILE}\nlibs=[{libs}]");
    r.write(TOML, &manifest("'./lib','vendor_libs'"));
    let local = manifest("'lib','lib[x]','../b','tmp/../src','/src'");
    r.write("a/foundry.toml", &local);
    r.write("a/lib/dep/foundry.toml", &manifest("'../../../b','inner'"));
    let libs = "lib vendor_libs dependencies a/lib a/dependencies";
    let dirs = format!("{libs} a/lib/dep/inner a/lib[x] a/libx a/src b");
    for dir in dirs.split_whitespace() {
        r.write(&format!("{dir}/X.sol"), "contract X {}");
    }
    let patterns = ignores();
    let mut expected = libs.split_whitespace().map(|d| format!("{d}/**"));
    assert!(expected.all(|p| patterns.contains(&p)));
    assert!(!patterns.iter().any(|p| p.starts_with("a/lib/dep/")));
    let filter = ael_ast::IgnoreFilter::new(patterns);
    let ignored = |dir: &str| filter.is_ignored(&format!("{dir}/X.sol"));
    assert!(ignored("a/lib[x]") && ignored("a/lib/dep/inner"));
    assert!(!["a/libx", "a/src", "b"].into_iter().any(ignored));
    Ok(())
}
