//! Thin CLI wrapper around the per-worktree AEL daemon and [`ael_engine::Engine`].

mod daemon;
mod docs;
mod doctor;
mod hook;
mod install;
mod render;
mod runtime;
mod setup;
mod skill;
mod watch;

pub(crate) use runtime::{RayonMode, configure_rayon};

use std::collections::HashSet;
use std::io::{self, IsTerminal as _, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ael_engine::schema::{RenderedContext, SchemaIndex, schema_by_name, schema_registry};
use ael_engine::{
    CheckOptions, ContextScope, DEFAULT_GIT_WINDOW, DEFAULT_HISTORY_COMMIT_LIMIT,
    DEFAULT_VET_LIMIT, EditContractItem, Engine, EngineConfig, EngineError, GitRepo, GitRev,
    HistoryBatch, HistoryBatchItem, KclError, MapReport, ScanGroupBy, ScanOptions, TargetSpec,
    VetOptions, init_workspace_with_auto_ignores,
};
use ael_model::diff::render_change_rules_help;
use ael_model::{EntityKey, EntityKind, ItemErrorCode, PackId, Rule};
use anyhow::{Context, Result};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::Value;

use crate::daemon::client::{ClientError, DaemonPaths, ensure_daemon, stop_existing_daemon};
use crate::daemon::protocol::{
    ApiErrorCode, ApiErrorDetail, CliContextRequest, CliContractsRequest, CliDiffImpactRequest,
    CliDiffRequest, CliHistoryRequest, CliMapRequest, CliPinRequest, CliRefsScanRequest, CliRpc,
    CliScanJsonlRequest, CliScanRequest, CliShowRequest, DaemonInfo, ScanPath,
};
use crate::daemon::{
    DEFAULT_IDLE_SECS, DaemonRunConfig, ExposeMode, NamedWorkspace, ServerMode, UiMode, block_on,
    run_daemon_blocking,
};
use crate::render::{MermaidOptions, render_architecture_mermaid, render_check_sarif_string};

const USAGE_OR_LOOKUP_EXIT_CODE: u8 = 2;
const SPEC_CHANGE_EXIT_CODE: u8 = 3;
const PARTIAL_BATCH_EXIT_CODE: u8 = 4;
const INTERNAL_ERROR_EXIT_CODE: u8 = 70;
const DEFAULT_SERVE_PORT: u16 = 5273;

/// Every exit code the binary returns. `ael --help` prints this table.
const EXIT_CODES: &[(u8, &str)] = &[
    (0, "pass"),
    (
        1,
        "check or breaking-diff failure; `pin` refused (spec does not compile or anchors are unresolved); failed `doctor`; or `serve --status` when stopped",
    ),
    (
        USAGE_OR_LOOKUP_EXIT_CODE,
        "usage error, unknown `doc` topic or entity, or `map`, `contract`, `inspect` or `history` with no `.ael/`",
    ),
    (
        SPEC_CHANGE_EXIT_CODE,
        "`.ael/` differs from the base and the change was not accepted (`spec/readonly`)",
    ),
    (
        PARTIAL_BATCH_EXIT_CODE,
        "`contract` or `history` batch contains item errors",
    ),
    (
        INTERNAL_ERROR_EXIT_CODE,
        "internal tool, I/O, or engine failure",
    ),
];

fn exit_codes_help() -> String {
    let mut help = String::from("Exit codes:");
    for (code, meaning) in EXIT_CODES {
        help.push_str(&format!("\n {code:>2}  {meaning}"));
    }
    help
}

#[derive(Parser)]
#[command(
    name = "ael",
    version,
    about = "AEL (Agentic Engineering Language): a typed description of a system's intent, architecture, behavior, and reasoning, bound to its code and checked deterministically with zero LLM calls.",
    after_help = exit_codes_help()
)]
struct Cli {
    /// Repository root. Defaults to the nearest .ael workspace in this Git worktree.
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    /// Run in-process without the worktree daemon (also `AEL_NO_DAEMON=1`).
    #[arg(long, global = true, overrides_with = "no_daemon")]
    no_daemon: bool,

    #[command(subcommand)]
    command: Commands,
}

/// Shared output flags.
#[derive(Args)]
struct OutputArgs {
    /// Print JSON instead of Markdown.
    #[arg(long)]
    json: bool,
    /// Pretty-print JSON output.
    #[arg(long, requires = "json")]
    pretty: bool,
}

/// How to read a list given as `-` on stdin.
#[derive(Args)]
struct StdinArgs {
    /// Format of the list read from stdin when an argument is `-`. `lines` takes one item per
    /// line and also accepts JSON strings or objects on a line; `json` takes one JSON array.
    #[arg(long, value_enum, default_value_t = StdinFormat::Lines)]
    stdin_format: StdinFormat,
}

#[derive(Args)]
struct ContractArgs {
    /// Expand the Markdown contract with titles, rationale and navigation.
    #[arg(long)]
    full: bool,
    /// Repository paths, `FILE#SYMBOL`, qualified or bare symbols. Paths may be prospective.
    /// `-` reads a list from stdin, such as the output of `ael check --ndjson`. A JSON object names
    /// its file in `file`, `path` or `loc.file`.
    #[arg(required_unless_present = "symbols", value_name = "FILE")]
    files: Vec<String>,
    /// Focus one symbol by qualified or bare name (repeatable; searches production and test spans).
    #[arg(long = "symbol", value_name = "NAME")]
    symbols: Vec<String>,
    #[command(flatten)]
    stdin: StdinArgs,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("inspect_query")
        .required(true)
        .multiple(true)
        .args(["targets", "kind", "all", "mermaid"])
))]
struct InspectArgs {
    /// Entity keys (`component.storage`), ids, or search text. `-` reads a list from
    /// stdin. A JSON object names its entity in `entity`, or is an entity key itself.
    #[arg(value_name = "ID")]
    targets: Vec<String>,
    #[command(flatten)]
    stdin: StdinArgs,
    /// List every entity of one kind, such as `invariant` or `component`.
    #[arg(long, conflicts_with_all = ["targets", "all", "snippets", "mermaid"])]
    kind: Option<EntityKind>,
    /// Print every entity with its bindings and edges. Large; prefer `--json` in scripts.
    #[arg(long, conflicts_with_all = ["targets", "kind", "snippets", "mermaid"])]
    all: bool,
    /// Include the source of each matched entity's own anchors.
    #[arg(long)]
    snippets: bool,
    /// Select full context or just roots, direct invariants, constraints and root decisions.
    #[arg(long, value_name = "full|essential", conflicts_with_all = ["kind","all","mermaid"])]
    scope: Option<ContextScope>,
    /// Shorthand for `--scope full`: expand the full semantic neighborhood instead of direct relations.
    #[arg(long, conflicts_with_all = ["scope","kind","all","mermaid"])]
    full: bool,
    #[command(flatten)]
    output: OutputArgs,
    /// Draw a Mermaid flowchart of the workspace, or of one component's neighborhood.
    #[arg(long, conflicts_with_all = ["json"])]
    mermaid: bool,
    /// Overlay architecture violations found by the current workspace check.
    #[arg(long, requires = "mermaid")]
    with_check: bool,
}

#[derive(Args)]
struct HistoryArgs {
    /// Entity keys or ids. `-` reads a list from stdin. A JSON object names its entity
    /// in `entity`, or is an entity key itself.
    #[arg(required = true, value_name = "ID")]
    targets: Vec<String>,
    #[command(flatten)]
    stdin: StdinArgs,
    /// Most commits to read per entity.
    #[arg(long, default_value_t = DEFAULT_HISTORY_COMMIT_LIMIT, value_name = "N")]
    commits: usize,
    /// Include whole commit messages.
    #[arg(long)]
    full: bool,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum StdinFormat {
    Lines,
    Json,
}

#[derive(Subcommand)]
enum HookClient {
    /// Handle a Claude Code lifecycle event.
    ClaudeCode {
        #[arg(value_enum)]
        event: HookEvent,
        /// Base revision for checks [default: HEAD].
        #[arg(long, env = "AEL_BASE", value_name = "REV")]
        base: Option<GitRev>,
    },
    /// Handle a pi agent hook, as the AEL pi extension runs it.
    ///
    /// Run it in the session's folder. It prints nothing, or one JSON line
    /// `{"decision": "block" | "context" | "notice", "message": "..."}`.
    Pi {
        #[arg(value_enum)]
        event: HookEvent,
        /// The pi session id; hook state is kept per session.
        #[arg(long, value_name = "ID")]
        session_id: String,
        /// A blocked stop continued the run, so this stop does not block again.
        #[arg(long)]
        stop_hook_active: bool,
        /// Include the full system map in the session-start response.
        #[arg(long)]
        include_map: bool,
        /// Base revision for checks [default: HEAD].
        #[arg(long, env = "AEL_BASE", value_name = "REV")]
        base: Option<GitRev>,
    },
    #[command(flatten)]
    Manage(hook::Manage),
}

#[derive(Clone, Copy, ValueEnum)]
enum HookEvent {
    SessionStart,
    PostToolUse,
    Stop,
}

impl HookEvent {
    const fn claude_name(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliRefsDirection {
    In,
    Out,
    Both,
}

impl From<CliRefsDirection> for ael_engine::RefsDirection {
    fn from(value: CliRefsDirection) -> Self {
        match value {
            CliRefsDirection::In => Self::In,
            CliRefsDirection::Out => Self::Out,
            CliRefsDirection::Both => Self::Both,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliScanGroupBy {
    Unit,
    Dir,
    File,
}

impl From<CliScanGroupBy> for ScanGroupBy {
    fn from(value: CliScanGroupBy) -> Self {
        match value {
            CliScanGroupBy::Unit => Self::Unit,
            CliScanGroupBy::Dir => Self::Dir,
            CliScanGroupBy::File => Self::File,
        }
    }
}

#[derive(Subcommand)]
enum DevCommand {
    /// Print JSON schemas for agent-facing output.
    JsonSchema {
        /// Registered schema name.
        #[arg(required_unless_present_any = ["list", "all"], conflicts_with_all = ["list", "all"])]
        name: Option<String>,
        /// List registered schemas.
        #[arg(long, conflicts_with = "all")]
        list: bool,
        /// Print every registered schema keyed by name.
        #[arg(long)]
        all: bool,
        /// Print the index as JSON.
        #[arg(long)]
        json: bool,
        /// Pretty-print JSON output.
        #[arg(long)]
        pretty: bool,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Start here to initialize the spec and install agent skills.
    ///
    /// Creates `.ael/kcl.mod` with auto-detected ignores when `.ael/` is missing and leaves an
    /// existing `.ael/` untouched. Installs the AEL agent skills, then ends with a summary of the
    /// repository and a prompt for your agent to author the spec. Setup installs no hooks: see
    /// `ael hook install`. To install only the skills, run `ael skill install`. Use
    /// `--non-interactive` to apply the planned changes without prompting.
    Setup(setup::SetupArgs),
    /// Read agent workflows or manage project skills.
    #[command(subcommand)]
    Skill(skill::Command),
    /// Print the system map: workspace Context (`ael.System` and `ael.Term`), each component's
    /// ownership, forbids and statement, then the rules that apply across the system.
    ///
    /// Pass optional keyword(s) to filter the map to matching components, rules, context, and
    /// entities.
    /// The header says whether `.ael/ael.pins` is present; the map does not check it. The map
    /// ends with the commands to run next. It reads the spec only, never the code.
    Map {
        /// Optional keyword(s) filtering components, rules, context, and entities in the map.
        #[arg(value_name = "QUERY")]
        query: Vec<String>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Print the edit contract of each file: what to obey before you edit it.
    ///
    /// A contract names the owning components, the imports and effects they forbid, the pinned
    /// code in the file, the invariants and constraints in scope, and the verifiers to run after
    /// editing.
    /// When no verifier covers the file, it lists the verifiers of its component. "Also in
    /// scope" lists the ids of other operations, rules and decisions in scope; expand them with
    /// `ael inspect`. Files that do not exist yet get the contract of their future owner. Exit
    /// code 4 means some items in the batch failed; the others still print.
    Contract(ContractArgs),
    /// Look up entities by id or search text, or list them with `--kind` or `--all`.
    ///
    /// For ids, prints each matched entity with its neighborhood: boundaries, invariants,
    /// verifiers, anchors and rationale. Exit code 2 means nothing
    /// matched.
    Inspect(InspectArgs),
    /// Explain entities: their decisions, rejected alternatives, active changes, and the commits
    /// that touched their spec.
    ///
    /// Exit code 2 means no target matched; exit code 4 means some items in the batch failed and
    /// the others still print.
    History(HistoryArgs),
    /// Check the code against `.ael/`: boundaries, anchors, verifiers, and pins.
    ///
    /// Changes to a protected spec exit 3 (`spec/readonly`) pending human review.
    #[command(group(ArgGroup::new("check_format").args(["json", "sarif"])))]
    Check {
        /// Print the check report as JSON.
        #[arg(long)]
        json: bool,
        /// Print one compact JSON object per diagnostic.
        #[arg(long, conflicts_with = "check_format")]
        ndjson: bool,
        /// Print a SARIF 2.1.0 report for code scanning.
        #[arg(long)]
        sarif: bool,
        /// Indent the machine-readable report.
        #[arg(long, requires = "check_format")]
        pretty: bool,
        /// Accept a `.ael/` change against the base. Without it, a terminal asks [y/N]; without a terminal, the check exits 3.
        #[arg(short = 'y', long, hide = true)]
        allow_spec_edit: bool,
        /// Report and fail only on diagnostics absent from the base.
        #[arg(long)]
        incremental: bool,
        /// Fail on warnings as well as errors.
        #[arg(long)]
        strict: bool,
        /// Base revision. `.ael/` is read-only when the base contains it [default: HEAD].
        #[arg(long, env = "AEL_BASE", value_name = "REV")]
        base: Option<GitRev>,
        /// Emit a compact post-edit verification and change review (non-interactive).
        #[arg(long)]
        review: bool,
    },
    /// Compare two snapshots: structural breaks, drift, and review-required deltas.
    ///
    /// Signatures, verifiers, and labels repinned in `.ael/ael.pins`, and removed or repointed
    /// base verifiers, are also `review required`; they come from the pin comparison, not the rules
    /// below. Protect `/.ael/` with `CODEOWNERS`.
    #[command(after_long_help = render_change_rules_help())]
    Diff {
        /// Base revision.
        #[arg(long, env = "AEL_BASE", value_name = "REV", default_value = "HEAD")]
        base: GitRev,
        /// Target revision [default: working tree].
        head: Option<GitRev>,
        /// Exit 1 on structural breaks or unwaived blocking drift; `review required` items pass. Use it as the PR review and CI gate.
        #[arg(long)]
        fail_on_breaking: bool,
        /// Print JSON instead of Markdown.
        #[arg(long)]
        json: bool,
        /// Print GitHub Markdown, or nothing when review is unnecessary.
        #[arg(long, conflicts_with = "json")]
        pr_comment: bool,
        /// Also write the GitHub comment to FILE (empty for a clean comparison).
        #[arg(long, value_name = "FILE", conflicts_with = "pr_comment")]
        pr_comment_out: Option<PathBuf>,
        /// Report source/import/test impact across both snapshots (works without `.ael/`).
        #[arg(long, conflicts_with_all = ["pr_comment", "pr_comment_out"])]
        impact: bool,
        /// With `--impact`, restrict to a file or directory prefix (repeatable).
        #[arg(long = "path", requires = "impact", value_name = "FILE")]
        paths: Vec<String>,
    },
    /// Stream live architecture check results as the workspace changes.
    Watch(watch::WatchArgs),
    /// Record accepted signature, label, and verifier hashes in `.ael/ael.pins`.
    ///
    /// The pinfile holds BLAKE3 hashes of the signatures of anchored code, of bound tests and proofs, and of `@ael-label` sections. It holds no code bodies.
    ///
    /// The output lists each signature, verifier, and label that changed since the last pin. Review each one before you commit.
    ///
    /// `ael pin` refuses to write, and exits 1, while `.ael/` fails to compile or has `bind/broken-anchor` or `bind/missing-verifier` errors; it exits 2 when an unmigrated `.ael/ael.lock` is present.
    ///
    /// The new pin file is a `.ael/` change, so `ael check` asks to accept it when the base contains `.ael/`.
    Pin {
        /// Preview the exact pin changes without writing the pinfile.
        #[arg(long, conflicts_with = "migrate")]
        dry_run: bool,
        /// Upgrade a clean pinfile to the current scheme. Refuse stale or missing pins.
        #[arg(long)]
        migrate: bool,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Neutral repository fact queries (works with or without `.ael/`).
    Scan {
        /// Grouping level (`unit`, `dir`, or `file`; default: `unit` if multi-unit manifest exists, else `dir`).
        #[arg(long = "group-by", value_enum)]
        group_by: Option<CliScanGroupBy>,
        #[command(flatten)]
        path: ScanPath,
        /// Resolve import-level incoming/outgoing references for a file, symbol, or `file#symbol`.
        #[arg(
            long,
            value_name = "TARGET",
            conflicts_with_all = ["path", "anchors", "symbols", "tests", "jsonl", "section"]
        )]
        refs: Option<String>,
        /// With `--refs`, select direction (`in`, `out`, or `both`; default: `in`).
        #[arg(long, value_enum, requires = "refs", default_value_t = CliRefsDirection::In)]
        direction: CliRefsDirection,
        /// Restrict output to one section (`units`, `files`, `groups`, `one-way`, `external`, `hotspots`, `cochange`, `symbols`, `tests`, `fidelity`).
        #[arg(long, value_name = "NAME")]
        section: Option<String>,
        /// Shortcut for `--section symbols`. Combine with `--tests` for the overview with both tables.
        #[arg(long)]
        symbols: bool,
        /// With `--symbols` or `--anchors`, include visibility-labeled internal declarations.
        #[arg(long)]
        internal: bool,
        /// Shortcut for `--section tests` (detected tests and test-to-production imports).
        #[arg(long)]
        tests: bool,
        /// Max recent first-parent commits for churn/co-change (`0` = off).
        #[arg(long, value_name = "N")]
        git_window: Option<usize>,
        /// Print structured JSON report.
        #[arg(long, conflicts_with = "jsonl")]
        json: bool,
        /// Stream normalized relational rows as NDJSON (one JSON object per line).
        #[arg(long, conflicts_with = "json")]
        jsonl: bool,
    },
    /// Vet the spec against live imports, git co-change, and modeling quality.
    ///
    /// Works without `.ael/`, on empty workspaces (zero `.k` files) and partial, ownership-only drafts without
    /// aborting on `bind/unbound-file` or `arch/forbidden-dep`.
    Vet {
        /// Focus edges, cohesion, and co-change on the named component(s) and immediate neighbors (repeatable).
        #[arg(long = "component", value_name = "ID")]
        components: Vec<String>,
        /// Page into one truncated section (`coverage`, `multi-owned`, `agreements`, `divergences`, `absences`, `failing-forbids`, `one-way`, `cochange`, `cohesion`, `gaps`, `questions`, `evidence`). Select `questions` to include unconditioned configs.
        #[arg(long, value_name = "NAME")]
        section: Option<String>,
        /// Starting row offset within `--section`.
        #[arg(long, default_value_t = 0, requires = "section", value_name = "N")]
        offset: usize,
        /// Max rows per ranked section (`0` = unlimited).
        #[arg(long, default_value_t = DEFAULT_VET_LIMIT, value_name = "N")]
        limit: usize,
        /// Max recent first-parent commits for cross-boundary co-change (`0` disables Git signals).
        #[arg(long, default_value_t = DEFAULT_GIT_WINDOW, value_name = "N")]
        git_window: usize,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Initialize only the spec files for manual authoring. Skip this after `ael setup`.
    Init {
        /// KCL package name [default: from project manifest or directory name].
        #[arg(long)]
        name: Option<String>,
        /// Enable a built-in pack such as `security` (repeatable).
        #[arg(long = "pack")]
        packs: Vec<PackId>,
        /// Skip ownership checks for this repo-relative glob. Tests stay indexed for `verifiers` (repeatable).
        #[arg(long = "ignore", value_name = "GLOB")]
        ignores: Vec<String>,
    },
    /// Read the handbook, compact KCL templates, rules, and command reference.
    Doc {
        /// Handbook (`overview`, `onboarding`, `authoring`, `workflow`), `kcl.mod`, `schema`, `rules`, `languages`, schema/rule names, or `commands`. Omit for index.
        topics: Vec<String>,
        /// Show full schema tables, examples, and unabridged rule guidance.
        #[arg(long)]
        full: bool,
        /// Print JSON instead of Markdown.
        #[arg(long)]
        json: bool,
    },
    /// Developer and integrator utilities.
    #[command(subcommand)]
    Dev(DevCommand),
    /// Run or manage AEL hooks.
    ///
    /// Hooks start or reuse this worktree's daemon. Set `AEL_NO_DAEMON=1` in the hook environment, or pass `--no-daemon`, to run in process.
    Hook {
        #[command(subcommand)]
        client: HookClient,
    },
    /// Run or manage this worktree's background server and local workbench UI.
    Serve {
        /// HTTP bind address.
        #[arg(long, default_value = "127.0.0.1", conflicts_with_all = ["uds_only", "stop", "status"])]
        host: IpAddr,
        /// HTTP port (0 = pick a free port).
        #[arg(long, default_value_t = DEFAULT_SERVE_PORT, conflicts_with_all = ["uds_only", "stop", "status"])]
        port: u16,
        /// Listen on the worktree's Unix socket only; exit when idle.
        #[arg(long, conflicts_with_all = ["api_only", "tailscale", "stop", "status"])]
        uds_only: bool,
        /// Serve `/api/*` without static UI assets.
        #[arg(long, conflicts_with_all = ["uds_only", "stop", "status"])]
        api_only: bool,
        /// Serve built UI assets from this directory instead of the embedded Workbench.
        #[arg(long, conflicts_with_all = ["uds_only", "api_only", "stop", "status"])]
        ui_dir: Option<PathBuf>,
        /// Also serve the workspace in DIR as NAME (repeatable). `--root` is always `self`.
        #[arg(
            long = "workspace",
            value_name = "NAME=DIR",
            conflicts_with_all = ["uds_only", "stop", "status"]
        )]
        workspaces: Vec<NamedWorkspace>,
        /// Auto-exit after this many idle seconds [default: 900 with --uds-only, 0 for HTTP].
        #[arg(long, conflicts_with_all = ["stop", "status"])]
        idle_secs: Option<u64>,
        /// Expose the local HTTP server over Tailscale HTTPS.
        #[arg(long, conflicts_with_all = ["host", "uds_only", "stop", "status"])]
        tailscale: bool,
        /// Stop this worktree's server.
        #[arg(long, conflicts_with = "status")]
        stop: bool,
        /// Report this worktree's server status; exit 1 when stopped.
        #[arg(long, conflicts_with = "stop")]
        status: bool,
        /// With --status, print JSON whether the server is running or stopped.
        #[arg(long, requires = "status")]
        json: bool,
    },
    /// List compiled languages and packs with their effective workspace settings and capabilities.
    Features {
        /// Filter to a single language adapter (e.g. `rust` or `lang:rust`).
        #[arg(long, value_name = "ID")]
        lang: Option<String>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Diagnose workspace readiness without starting the daemon.
    Doctor {
        /// Print a machine-readable report.
        #[arg(long)]
        json: bool,
        /// Print indented JSON.
        #[arg(long)]
        pretty: bool,
    },
}

fn workspace_root(cli: &mut Cli) -> Result<PathBuf> {
    let explicit = cli.root.is_some();
    let root = discover_workspace_root(cli)?;
    if let Commands::Scan { path, .. } = &mut cli.command
        && !path.targets.is_empty()
    {
        let base = std::path::absolute(&root)?;
        let cwd = if explicit {
            base.clone()
        } else {
            std::env::current_dir()?
        };
        for target in &mut path.targets {
            match TargetSpec::in_workspace(&cwd, target) {
                TargetSpec::Symbol(_) => {}
                TargetSpec::File(file) => {
                    let candidate = cwd.join(&file);
                    if (file.contains('/') || candidate.is_file())
                        && let Some(key) = candidate
                            .to_str()
                            .and_then(|p| ael_engine::lexical_path_key(Some(&base), p))
                    {
                        *target = key;
                    }
                }
                TargetSpec::FileSymbol { file, symbol } => {
                    let candidate = cwd.join(&file);
                    if let Some(key) = candidate
                        .to_str()
                        .and_then(|p| ael_engine::lexical_path_key(Some(&base), p))
                    {
                        *target = format!("{key}#{symbol}");
                    }
                }
            }
        }
    }
    Ok(root)
}

fn discover_workspace_root(cli: &mut Cli) -> Result<PathBuf> {
    if let Some(root) = cli.root.take() {
        return Ok(root);
    }
    if matches!(cli.command, Commands::Hook { .. }) {
        return Ok(".".into());
    }
    let cwd = std::env::current_dir()?;
    let Some(top) = GitRepo::discover_worktree_root(&cwd) else {
        return Ok(cwd);
    };
    if !cwd
        .canonicalize()
        .is_ok_and(|canonical| canonical.starts_with(&top))
    {
        return Ok(cwd);
    }
    for dir in cwd.ancestors() {
        let at_top = dir.canonicalize().ok().as_deref() == Some(top.as_path());
        let spec = dir.join(".ael");
        match spec.symlink_metadata() {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if at_top {
                    break;
                }
                continue;
            }
            Err(err) => return Err(err).with_context(|| format!("reading {}", spec.display())),
            Ok(meta) if !meta.is_dir() => anyhow::bail!(
                "{} must be a directory, not a symlink or file",
                spec.display()
            ),
            Ok(_) => {}
        }
        if dir != cwd {
            let prefix = cwd.strip_prefix(dir)?;
            let rebase = |file: &mut String| -> Result<()> {
                *file = prefix
                    .join(&*file)
                    .into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("file path is not UTF-8"))?;
                Ok(())
            };
            let rebase_target = |raw: &mut String| -> Result<()> {
                match TargetSpec::in_workspace(Path::new("."), raw) {
                    TargetSpec::Symbol(_) => {}
                    TargetSpec::File(_) => rebase(raw)?,
                    TargetSpec::FileSymbol { mut file, symbol } => {
                        rebase(&mut file)?;
                        *raw = format!("{file}#{symbol}");
                    }
                }
                Ok(())
            };
            // Only command-line paths are cwd-relative. Piped findings are workspace-relative.
            match &mut cli.command {
                Commands::Init { .. } => anyhow::bail!(
                    "existing workspace at {}. Use `ael --root . init` to create a nested workspace",
                    spec.display()
                ),
                Commands::Contract(args) => {
                    for file in &mut args.files {
                        if file == "-" {
                            continue;
                        }
                        rebase_target(file)?;
                    }
                }
                Commands::Scan { path, refs, .. } => {
                    if let Some(target) = refs {
                        rebase_target(target)?;
                    }
                    if let Some(file) = &mut path.path {
                        rebase(file)?;
                        *file = ael_engine::lexical_path_key(Some(dir), file)
                            .context("scan path must be inside the workspace")?;
                    }
                }
                _ => {}
            }
        }
        return Ok(dir.to_owned());
    }
    Ok(cwd)
}

fn main() -> ExitCode {
    let mut cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            if err.exit_code() != 0
                && let Some(hint) = legacy_cli_hint(std::env::args().skip(1))
            {
                eprintln!("hint: {hint}");
            }
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    let root = match workspace_root(&mut cli) {
        Ok(root) => root,
        Err(err) => {
            eprintln!("error: {err:#}");
            return ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE);
        }
    };
    let use_daemon = !cli.no_daemon && !env_flag("AEL_NO_DAEMON");

    match cli.command {
        Commands::Setup(args) => match setup::run(&root, args) {
            Ok(code) => code,
            Err(err) => {
                setup::print_error(format_args!("{err:#}"));
                command_error_exit(&err, CommandFailurePolicy::Default)
            }
        },
        Commands::Watch(args) => match watch::run(&root, args) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err:#}");
                command_error_exit(&err, CommandFailurePolicy::Default)
            }
        },
        Commands::Serve {
            host,
            port,
            uds_only,
            api_only,
            ui_dir,
            workspaces,
            idle_secs,
            tailscale,
            stop: false,
            status: false,
            ..
        } => {
            if uds_only && tailscale {
                eprintln!(
                    "error: --tailscale requires an HTTP listener (cannot be combined with --uds-only)"
                );
                return ExitCode::from(INTERNAL_ERROR_EXIT_CODE);
            }
            let mode = if uds_only {
                ServerMode::UdsOnly
            } else {
                let ui = if api_only {
                    UiMode::ApiOnly
                } else if let Some(dir) = ui_dir {
                    UiMode::Dir(dir)
                } else {
                    UiMode::Embedded
                };
                ServerMode::Http {
                    addr: SocketAddr::new(host, port),
                    ui,
                    expose: if tailscale {
                        ExposeMode::Tailscale
                    } else {
                        ExposeMode::Local
                    },
                }
            };
            let effective_idle = idle_secs.unwrap_or(if uds_only { DEFAULT_IDLE_SECS } else { 0 });
            match run_daemon_blocking(DaemonRunConfig {
                root,
                workspaces,
                mode,
                idle_secs: effective_idle,
                foreground: !uds_only,
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    ExitCode::from(INTERNAL_ERROR_EXIT_CODE)
                }
            }
        }
        other => {
            let policy = match &other {
                Commands::Hook { .. } => CommandFailurePolicy::Hook,
                Commands::Pin { .. } | Commands::Vet { .. } | Commands::Diff { .. } => {
                    CommandFailurePolicy::RejectInvalidSpec
                }
                Commands::Map { .. }
                | Commands::Contract(_)
                | Commands::Inspect(_)
                | Commands::History(_) => CommandFailurePolicy::ReadLookup,
                _ => CommandFailurePolicy::Default,
            };
            let mut output = Vec::new();
            let result = dispatch(&root, other, use_daemon, &mut output).and_then(|code| {
                let mut stdout = io::stdout().lock();
                match stdout.write_all(&output).and_then(|()| stdout.flush()) {
                    Ok(()) => Ok(code),
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(code),
                    Err(err) => Err(err).context("writing to stdout"),
                }
            });

            match result {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    command_error_exit(&err, policy)
                }
            }
        }
    }
}

fn dispatch(
    root: &Path,
    command: Commands,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    match command {
        Commands::Doctor { json, pretty } => doctor::run(root, json, pretty, use_daemon, out),
        Commands::Init {
            name,
            packs,
            ignores,
        } => {
            let report = init_workspace_with_auto_ignores(root, name.as_deref(), &packs, &ignores)
                .map_err(|err| match err.downcast_ref::<KclError>() {
                    Some(KclError::InitConflict(_)) => {
                        EngineError::InvalidInput(err.to_string()).into()
                    }
                    _ => err,
                })?;
            writeln!(
                out,
                "Initialized AEL workspace `{}` in {}",
                report.package_name,
                report.ael_dir.display()
            )?;
            for file in &report.created_files {
                writeln!(out, "  created {}", file.display())?;
            }
            if !report.packs.is_empty() {
                let names: Vec<&str> = report.packs.iter().map(AsRef::as_ref).collect();
                writeln!(out, "  packs: {}", names.join(", "))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve { stop: true, .. } => {
            let canon = root
                .canonicalize()
                .with_context(|| format!("resolving root {}", root.display()))?;
            let stopped = block_on(stop_existing_daemon(&DaemonPaths::new(&canon)));
            if stopped {
                writeln!(out, "Stopped ael server for {}", canon.display())?;
            } else {
                writeln!(out, "No running ael server for {}", canon.display())?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve {
            status: true, json, ..
        } => {
            let canon = root
                .canonicalize()
                .with_context(|| format!("resolving root {}", root.display()))?;
            if let Some(info) = DaemonPaths::new(&canon).read_info() {
                let alive = block_on(
                    crate::daemon::client::DaemonClient::new(info.socket.clone()).health(),
                )
                .is_ok();
                if alive {
                    if json {
                        let status = ServeStatus::Running {
                            running: true,
                            info,
                        };
                        writeln!(out, "{}", serde_json::to_string_pretty(&status)?)?;
                    } else {
                        writeln!(out, "ael server running (pid {})", info.pid)?;
                        writeln!(out, "  root:   {}", info.root.display())?;
                        writeln!(out, "  socket: {}", info.socket.display())?;
                        if let Some(url) = info.http_url {
                            writeln!(out, "  http:   {url}")?;
                        }
                    }
                    return Ok(ExitCode::SUCCESS);
                }
            }
            if json {
                let stopped = ServeStatus::Stopped {
                    running: false,
                    root: canon,
                    socket: None,
                    pid: None,
                };
                writeln!(out, "{}", serde_json::to_string_pretty(&stopped)?)?;
            } else {
                writeln!(out, "No running ael server for {}", canon.display())?;
            }
            Ok(ExitCode::FAILURE)
        }
        Commands::Serve { .. } | Commands::Watch(_) | Commands::Setup(_) => {
            unreachable!("main runs serve, watch and setup directly")
        }
        Commands::Skill(command) => {
            command.run(root, out)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doc { topics, full, json } => match docs::doc_report(&topics, full) {
            Ok(report) => {
                write_report(out, json, true, &report, || report.render_markdown())?;
                Ok(ExitCode::SUCCESS)
            }
            Err(ref err @ EngineError::UnknownTopic(ref topic)) => {
                eprintln!("error: {err}");
                if topic.trim().eq_ignore_ascii_case("skill") {
                    eprintln!(
                        "Use `ael skill list` or `ael skill show <ael-understand|ael-init|ael-edit|ael-code>`."
                    );
                }
                Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE))
            }
            Err(err) => Err(err.into()),
        },
        Commands::Check {
            json,
            ndjson,
            sarif,
            pretty,
            allow_spec_edit,
            incremental,
            strict,
            base,
            review,
        } => {
            let format = CheckOutputFormat::from_flags(json, ndjson, sarif, pretty);
            let mut request = CheckOptions {
                strict,
                base,
                allow_spec_edit,
                incremental,
                review,
            };
            let mut report = call_or_local(root, use_daemon, &request)?;
            if matches!(format, CheckOutputFormat::Text)
                && report.is_readonly_spec_violation()
                && !review
                && io::stdin().is_terminal()
                && io::stderr().is_terminal()
                && accept_spec_change(&report)?
            {
                // Answering "y" continues exactly as `--allow-spec-edit` would.
                request.allow_spec_edit = true;
                report = call_or_local(root, use_daemon, &request)?;
            }
            let exit = if report.is_readonly_spec_violation() {
                ExitCode::from(SPEC_CHANGE_EXIT_CODE)
            } else {
                exit_from_bool(report.passed())
            };
            match format {
                CheckOutputFormat::Ndjson => {
                    for diagnostic in report.diagnostics() {
                        serde_json::to_writer(&mut *out, diagnostic)?;
                        writeln!(out)?;
                    }
                }
                CheckOutputFormat::Sarif { pretty } => {
                    writeln!(out, "{}", render_check_sarif_string(&report, pretty)?)?;
                }
                CheckOutputFormat::Json => {
                    write_json(out, &report, true)?;
                }
                CheckOutputFormat::Text => {
                    if review && let Some(review_data) = &report.review {
                        write!(
                            out,
                            "{}",
                            ael_engine::render_check_review_markdown(&report, review_data)
                        )?;
                    } else {
                        write!(out, "{}", render::check(&report))?;
                    }
                }
            }
            Ok(exit)
        }
        Commands::Pin {
            json,
            migrate,
            dry_run,
        } => {
            // An older daemon would treat a migration as unconditional acceptance.
            let report = if migrate {
                configure_rayon(RayonMode::Cli);
                open_engine(root)?.migrate_pins()?
            } else {
                call_or_local(root, use_daemon, &CliPinRequest { dry_run })?
            };
            write_report(out, json, true, &report, || {
                if dry_run {
                    render::pin_preview(&report)
                } else {
                    render::pin(&report)
                }
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            base,
            head,
            fail_on_breaking,
            json,
            pr_comment,
            pr_comment_out,
            impact,
            paths,
        } => {
            if impact {
                let request = CliDiffImpactRequest { base, head, paths };
                let report = call_or_local(root, use_daemon, &request)?;
                write_report(out, json, false, &report, || {
                    ael_engine::render_diff_impact_markdown(&report)
                })?;
                return Ok(exit_from_bool(
                    !(fail_on_breaking && report.has_breaking_changes),
                ));
            }
            let report = call_or_local(root, use_daemon, &CliDiffRequest { base, head })?;
            if let Some(path) = pr_comment_out {
                std::fs::write(path, render::pr_comment(&report))?;
            }
            write_report(out, json, true, &report, || {
                if pr_comment {
                    render::pr_comment(&report)
                } else {
                    render::diff(&report, fail_on_breaking)
                }
            })?;
            Ok(exit_from_bool(
                !(fail_on_breaking && report.has_breaking_changes()),
            ))
        }
        Commands::Features { lang, output } => {
            let mut features = ael_engine::workspace_features(root)?;
            if let Some(filter) = lang {
                let target = format!("lang:{}", filter.strip_prefix("lang:").unwrap_or(&filter));
                features.retain(|f| f.id.eq_ignore_ascii_case(&target));
                if features.is_empty() {
                    return Err(EngineError::InvalidInput(format!(
                        "unknown language `{filter}`; run `ael features` to list available languages"
                    ))
                    .into());
                }
            }
            write_report(out, output.json, output.pretty, &features, || {
                render::features(&features)
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Map { query, output } => {
            let joined = query.join(" ");
            let filter = (!joined.trim().is_empty()).then_some(joined);
            let report = system_map(root, filter, use_daemon)?;
            write_report(out, output.json, output.pretty, &report, || {
                render::map(&report)
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Contract(args) => contract(root, args, use_daemon, out),
        Commands::Inspect(args) => inspect(root, args, use_daemon, out),
        Commands::History(args) => history(root, args, use_daemon, out),
        Commands::Dev(DevCommand::JsonSchema {
            name,
            list,
            all,
            json,
            pretty,
        }) => {
            if list {
                let index = SchemaIndex::from_registry();
                if json || pretty {
                    write_json(out, &index, pretty)?;
                } else {
                    for schema in index.schemas {
                        writeln!(out, "- `{}` (`{}`)", schema.name, schema.cli_command)?;
                    }
                }
            } else if all {
                let schemas = schema_registry()
                    .iter()
                    .map(|entry| (entry.name.to_owned(), (entry.generate)()))
                    .collect::<serde_json::Map<_, _>>();
                write_json(out, &schemas, pretty)?;
            } else {
                let name = name.expect("clap requires a schema selector");
                let Some(schema) = schema_by_name(&name) else {
                    eprintln!("error: unknown schema `{name}`; run 'ael dev json-schema --list'");
                    return Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE));
                };
                write_json(out, &schema, pretty)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Hook {
            client: HookClient::ClaudeCode { event, base },
        } => {
            let request = HookRequest::Claude(hook::ClaudeHookInput::read(io::stdin().lock())?);
            agent_hook_exit(run_agent_hook(root, request, event, base, use_daemon, out))
        }
        Commands::Hook {
            client:
                HookClient::Pi {
                    event,
                    session_id,
                    stop_hook_active,
                    include_map,
                    base,
                },
        } => {
            let request = HookRequest::Pi {
                session_id,
                stop_hook_active,
                include_map,
            };
            agent_hook_exit(run_agent_hook(root, request, event, base, use_daemon, out))
        }
        Commands::Hook {
            client: HookClient::Manage(command),
        } => {
            command.run(root, out)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Vet {
            components,
            section,
            offset,
            limit,
            git_window,
            output,
        } => {
            let request = VetOptions {
                components,
                section,
                offset,
                limit,
                git_window,
            };
            let report = call_or_local(root, use_daemon, &request)?;
            write_report(out, output.json, output.pretty, &report, || {
                render::vet(&report)
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scan {
            group_by,
            path,
            refs,
            direction,
            section,
            symbols,
            internal,
            tests,
            git_window,
            json,
            jsonl,
        } => {
            if let Some(target) = refs {
                let request = CliRefsScanRequest {
                    options: ael_engine::RefsScanOptions {
                        target,
                        direction: direction.into(),
                    },
                };
                let report = call_or_local(root, use_daemon, &request)?;
                write_report(out, json, false, &report, || {
                    ael_engine::render_refs_markdown(&report)
                })?;
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(mut request) = path.anchor_request(internal) {
                if path.stdin {
                    for line in io::stdin().lines() {
                        let line = line.context("reading anchor targets")?;
                        if !line.trim().is_empty() {
                            request.options.targets.push(line.trim().to_owned());
                        }
                    }
                    if request.options.targets.is_empty() {
                        return Err(EngineError::InvalidInput(
                            "expected an anchor target on stdin".to_owned(),
                        )
                        .into());
                    }
                }
                let report = call_or_local(root, use_daemon, &request)?;
                write_report(out, json, false, &report, || {
                    if path.compact {
                        report.render_compact()
                    } else {
                        ael_engine::render_anchor_scan_markdown(&report)
                    }
                })?;
                return Ok(ExitCode::SUCCESS);
            }
            let options = ScanOptions {
                group_by: group_by.map_or(ScanGroupBy::Auto, Into::into),
                path: path.as_deref().map(str::to_owned),
                section,
                symbols,
                internal,
                tests,
                git_window: git_window.unwrap_or(DEFAULT_GIT_WINDOW),
            };
            if jsonl {
                let request = CliScanJsonlRequest { options };
                write!(out, "{}", call_or_local(root, use_daemon, &request)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            let request = CliScanRequest { options };
            let scan = call_or_local(root, use_daemon, &request)?;
            write_report(out, json, false, &scan, || render::scan(&scan))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn contract(
    root: &Path,
    args: ContractArgs,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let ContractArgs {
        full,
        files,
        symbols,
        stdin,
        output,
    } = args;
    let files = expand_stdin(files, stdin.stdin_format, true)?;
    let canonical_root = root.canonicalize().ok();
    // Keep the first spelling for item errors. The engine resolves filesystem aliases and validates
    // confinement, while this key collapses lexical aliases and `(path, symbol)` duplicates before
    // serializing the request.
    let paths = dedup_targets(files, |raw| {
        contract_target_key(canonical_root.as_deref(), raw)
    });
    let symbols = dedup_targets(symbols, |raw| raw.trim().to_owned());
    let request = CliContractsRequest { paths, symbols };
    let batch = call_or_local(root, use_daemon, &request)?;
    write_report(out, output.json, output.pretty, &batch, || {
        render::contract(&batch, full)
    })?;
    if batch.items.len() == 1
        && let Some(EditContractItem::Error { error, .. }) = batch.items.first()
        && matches!(
            error.code,
            ItemErrorCode::UnknownTarget | ItemErrorCode::AmbiguousTarget
        )
    {
        eprintln!("error: {}", error.message);
        return Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE));
    }
    let errors = batch.items.iter().filter_map(|item| match item {
        EditContractItem::Error { file, .. } => Some(file.as_str()),
        EditContractItem::Ok { .. } => None,
    });
    Ok(batch_exit_code(
        "ael contract",
        errors,
        batch.items.len(),
        "edit contracts",
    ))
}

fn dedup_targets(values: Vec<String>, key: impl Fn(&str) -> String) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|raw| !raw.trim().is_empty())
        .filter(|raw| seen.insert(key(raw)))
        .collect()
}

fn contract_target_key(root: Option<&Path>, raw: &str) -> String {
    let key = |path: String| ael_engine::lexical_path_key(root, &path).unwrap_or(path);
    match TargetSpec::in_workspace(root.unwrap_or(Path::new(".")), raw) {
        TargetSpec::File(path) => format!("P:{}", key(path)),
        TargetSpec::FileSymbol { file, symbol } => format!("S:{}#{symbol}", key(file)),
        TargetSpec::Symbol(symbol) => format!("S:{symbol}"),
    }
}

fn inspect(
    root: &Path,
    args: InspectArgs,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let InspectArgs {
        targets,
        stdin,
        kind,
        all,
        snippets,
        scope,
        full,
        output,
        mermaid,
        with_check,
    } = args;
    let targets = expand_stdin(targets, stdin.stdin_format, false)?;
    if mermaid {
        write_mermaid(root, &targets, with_check, out)?;
        return Ok(ExitCode::SUCCESS);
    }
    if kind.is_some() || all {
        let request = CliShowRequest { kind };
        let report = call_or_local(root, use_daemon, &request)?;
        write_report(out, output.json, output.pretty, &report, || {
            render::show(&report)
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    // Keep the existing machine-readable envelope unless a scope was requested.
    let compact = !full && scope.is_none() && !output.json;
    let query_display = targets.join(", ");
    let request = CliContextRequest {
        targets,
        snippets,
        compact,
        scope: if compact {
            ContextScope::Essential
        } else {
            scope.unwrap_or_default()
        },
    };
    let RenderedContext { envelope, markdown } = call_or_local(root, use_daemon, &request)?;
    if envelope.roots.is_empty() {
        eprintln!("error: no entity matched `{query_display}`");
        if !envelope.compile_errors.is_empty() {
            eprintln!(
                "warning: spec failed to compile ({} compile {}); run `ael check` for details",
                envelope.compile_errors.len(),
                if envelope.compile_errors.len() == 1 {
                    "error"
                } else {
                    "errors"
                }
            );
        }
        eprintln!(
            "hint: run 'ael scan --symbols' to locate code symbols, or 'ael contract FILE' for a file's edit contract"
        );
        return Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE));
    }
    write_report(out, output.json, output.pretty, &envelope, || markdown)?;
    Ok(ExitCode::SUCCESS)
}

fn history(
    root: &Path,
    args: HistoryArgs,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let HistoryArgs {
        targets,
        stdin,
        commits,
        full,
        output,
    } = args;
    let request = CliHistoryRequest {
        targets: expand_stdin(targets, stdin.stdin_format, false)?,
        commits,
    };
    let batch: HistoryBatch = if request.targets.is_empty() {
        HistoryBatch { items: Vec::new() }
    } else {
        call_or_local(root, use_daemon, &request)?
    };
    write_report(out, output.json, output.pretty, &batch, || {
        render::history(&batch, full)
    })?;
    let errors = batch.items.iter().filter_map(|item| match item {
        HistoryBatchItem::Error { target, .. } => Some(target.as_str()),
        HistoryBatchItem::Ok { .. } => None,
    });
    let all_unknown = !batch.items.is_empty()
        && batch.items.iter().all(|item| {
            matches!(
                item,
                HistoryBatchItem::Error { error, .. }
                    if error.code == ItemErrorCode::UnknownTarget
            )
        });
    let exit = batch_exit_code("ael history", errors, batch.items.len(), "history lookups");
    Ok(if all_unknown {
        ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE)
    } else {
        exit
    })
}

/// Replace each `-` in `values` with the list read from stdin.
fn expand_stdin(values: Vec<String>, format: StdinFormat, paths: bool) -> Result<Vec<String>> {
    if !values.iter().any(|value| value == "-") {
        return Ok(values);
    }
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("reading stdin")?;
    let mut entries = match format {
        StdinFormat::Json if !input.trim().is_empty() => {
            let records: Vec<Value> = serde_json::from_str(&input).map_err(|err| {
                EngineError::InvalidInput(format!(
                    "stdin expects a JSON array of strings or objects: {err}"
                ))
            })?;
            records
                .iter()
                .enumerate()
                .map(|(index, record)| {
                    stdin_entry(record, paths).ok_or_else(|| {
                        let expected = if paths {
                            "a file path"
                        } else {
                            "an entity target"
                        };
                        EngineError::InvalidInput(format!(
                            "stdin JSON item {} must describe {expected}",
                            index + 1
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        StdinFormat::Json => Vec::new(),
        StdinFormat::Lines => {
            let mut entries = Vec::new();
            for (index, line) in input.lines().map(str::trim).enumerate() {
                if line.is_empty() {
                    continue;
                }
                if line.starts_with(['{', '"']) {
                    let record: Value = serde_json::from_str(line).map_err(|err| {
                        EngineError::InvalidInput(format!(
                            "invalid JSON on stdin line {}: {err}",
                            index + 1
                        ))
                    })?;
                    entries.extend(
                        stdin_entry(&record, paths).filter(|value| !value.trim().is_empty()),
                    );
                } else {
                    entries.push(line.to_owned());
                }
            }
            entries
        }
    };
    let mut expanded = Vec::new();
    for value in values {
        if value == "-" {
            expanded.append(&mut entries);
        } else {
            expanded.push(value);
        }
    }
    Ok(expanded)
}

fn stdin_entry(record: &Value, paths: bool) -> Option<String> {
    if let Some(text) = record.as_str() {
        return Some(text.to_owned());
    }
    if paths {
        return record["file"]
            .as_str()
            .or_else(|| record["path"].as_str())
            .or_else(|| record["loc"]["file"].as_str())
            .map(str::to_owned);
    }
    let entity = record.get("entity").unwrap_or(record);
    entity.as_str().map(str::to_owned).or_else(|| {
        EntityKey::deserialize(entity)
            .ok()
            .map(|key| key.to_string())
    })
}

fn batch_exit_code<'a>(
    command: &str,
    mut failures: impl Iterator<Item = &'a str>,
    total: usize,
    items: &str,
) -> ExitCode {
    let mut names: Vec<_> = failures
        .by_ref()
        .take(3)
        .map(|name| name.escape_debug().to_string())
        .collect();
    if names.is_empty() {
        ExitCode::SUCCESS
    } else {
        let remaining = failures.count();
        let errors = names.len() + remaining;
        if remaining > 0 {
            names.push("...".into());
        }
        eprintln!(
            "{command}: {errors} of {total} {items} failed ({})",
            names.join(", ")
        );
        ExitCode::from(PARTIAL_BATCH_EXIT_CODE)
    }
}

fn write_mermaid(
    root: &Path,
    targets: &[String],
    with_check: bool,
    out: &mut impl Write,
) -> Result<()> {
    let target = match targets {
        [] => None,
        [target] => Some(target),
        _ => {
            return Err(EngineError::InvalidInput(
                "`ael inspect --mermaid` accepts at most one component id".into(),
            )
            .into());
        }
    };
    configure_rayon(RayonMode::Cli);
    let mut engine = open_engine(root)?;
    let violations = if with_check {
        engine
            .check(&CheckOptions::default())?
            .diagnostics()
            .to_vec()
    } else {
        Vec::new()
    };
    if engine.cached_workspace().is_none() {
        engine.refresh_if_stale()?;
    }
    let workspace = engine.cached_workspace().ok_or(EngineError::MissingSpec)?;
    let focus = target
        .map(|target| {
            let entity = workspace.graph.resolve_unique(target)?;
            if entity.key.kind != EntityKind::Component {
                return Err(EngineError::InvalidInput(format!(
                    "`{}` is not a component",
                    entity.key
                )));
            }
            Ok(entity.key.clone())
        })
        .transpose()?;
    let diagram =
        render_architecture_mermaid(&workspace.graph, &MermaidOptions { focus, violations });
    write!(out, "{diagram}")?;
    Ok(())
}

fn nearest_committed_spec_root(anchor: &Path, base: Option<&GitRev>) -> Result<Option<PathBuf>> {
    let git_top = GitRepo::discover_worktree_root(anchor);
    for dir in anchor.ancestors() {
        if GitRepo::new(dir).base_has_spec_k_files(base)? {
            return Ok(Some(dir.to_path_buf()));
        }
        if git_top.as_deref() == Some(dir) {
            break;
        }
    }
    Ok(None)
}

fn resolve_claude_hook_root(
    cli_root: &Path,
    input: &hook::ClaudeHookInput,
    base: Option<&GitRev>,
) -> Result<Option<PathBuf>> {
    let cwd = input
        .cwd
        .as_deref()
        .and_then(|cwd| Path::new(cwd).canonicalize().ok());
    // Anchor on `CLAUDE_PROJECT_DIR` first so moving `cwd` into a nested `git init` subdir
    // cannot escape or silence the session's repository hooks.
    if let Some(project_dir) = std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|v| !v.is_empty())
        .and_then(|v| PathBuf::from(v).canonicalize().ok())
    {
        if let Some(found) = nearest_committed_spec_root(&project_dir, base)? {
            return Ok(Some(found));
        }
        if let Some(cwd) = cwd.as_deref().filter(|c| c.starts_with(&project_dir)) {
            return nearest_committed_spec_root(cwd, base);
        }
        return Ok(None);
    }
    if let Some(cwd) = cwd.as_deref() {
        return nearest_committed_spec_root(cwd, base);
    }
    let fallback = cli_root
        .canonicalize()
        .unwrap_or_else(|_| cli_root.to_path_buf());
    nearest_committed_spec_root(&fallback, base)
}

/// The agent that runs a hook, with the input that agent gives it.
enum HookRequest {
    /// Claude Code writes its hook JSON to stdin and reads Claude Code hook JSON.
    Claude(hook::ClaudeHookInput),
    /// The pi extension passes the session id in flags and reads `Response::into_pi`.
    Pi {
        session_id: String,
        stop_hook_active: bool,
        include_map: bool,
    },
}

impl HookRequest {
    /// The session whose open error counts the hook keeps.
    fn session_id(&self) -> &str {
        match self {
            Self::Claude(input) => &input.session_id,
            Self::Pi { session_id, .. } => session_id,
        }
    }

    /// The repository root the hook checks, or `None` when the committed base has no spec.
    fn root(&self, cli_root: &Path, base: Option<&GitRev>) -> Result<Option<PathBuf>> {
        match self {
            Self::Claude(input) => resolve_claude_hook_root(cli_root, input, base),
            // pi runs the hook in the session folder, which `cd` in a tool call does not move.
            Self::Pi { .. } => {
                let anchor = cli_root
                    .canonicalize()
                    .context("resolving the pi session folder")?;
                nearest_committed_spec_root(&anchor, base)
            }
        }
    }

    fn stop_hook_active(&self) -> bool {
        match self {
            Self::Claude(input) => input.stop_hook_active,
            Self::Pi {
                stop_hook_active, ..
            } => *stop_hook_active,
        }
    }

    /// Render a hook response in the agent's own wire format.
    fn encode(&self, event: HookEvent, response: hook::Response) -> Value {
        match self {
            Self::Claude(_) => response.into_claude(event.claude_name()),
            Self::Pi { .. } => response.into_pi(),
        }
    }
}

/// A repository without a compiled spec has nothing to check.
fn agent_hook_exit(result: Result<ExitCode>) -> Result<ExitCode> {
    match result {
        Ok(code) => Ok(code),
        Err(err) if command_error_code(&err) == Some(ApiErrorCode::MissingSpec) => {
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => Err(err),
    }
}

fn run_agent_hook(
    root: &Path,
    request: HookRequest,
    event: HookEvent,
    base: Option<GitRev>,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    // Gate all agent hooks on whether the committed Git base has `.ael/**/*.k`.
    let Some(resolved_root) = request.root(root, base.as_ref())? else {
        return Ok(ExitCode::SUCCESS);
    };
    let root = resolved_root.as_path();
    let allow_spec_edit = env_flag("AEL_ALLOW_SPEC_EDIT");
    if matches!(event, HookEvent::SessionStart) {
        let check_request = CheckOptions {
            strict: false,
            base: base.clone(),
            allow_spec_edit,
            incremental: true,
            review: false,
        };
        let state_path = hook::session_state_path(root, request.session_id())?;
        let response = hook::with_session_state(&state_path, |state| {
            match call_or_local(root, use_daemon, &check_request) {
                Ok(report) => {
                    if report.is_readonly_spec_violation() && !allow_spec_edit {
                        let rev = base.unwrap_or_else(GitRev::head);
                        let notice = format!(
                            "AEL: `spec/readonly` — `.ael/` differs from `{rev}` ({} file(s)). Ask the user to review intentional changes.",
                            report.diagnostics().len()
                        );
                        return Ok(Some(request.encode(event, hook::Response::Context(notice))));
                    }
                    let check = hook::HookCheck::new(report);
                    let seeded = hook::seed_session_start(&check, state);
                    let wants_map = matches!(
                        &request,
                        HookRequest::Pi {
                            include_map: true,
                            ..
                        }
                    ) || env_flag("AEL_HOOK_MAP");
                    if wants_map {
                        let map = system_map(root, None, use_daemon)?;
                        return Ok(Some(
                            request.encode(event, hook::Response::Context(render::map(&map))),
                        ));
                    }
                    if let Some(response) = seeded {
                        return Ok(Some(request.encode(event, response)));
                    }
                    if matches!(&request, HookRequest::Claude(_)) {
                        return Ok(Some(request.encode(
                            event,
                            hook::Response::Context(
                                "AEL protects this repository. Use `ael map` or `ael contract <file>` when exploring; edits are checked automatically."
                                    .into(),
                            ),
                        )));
                    }
                    Ok(None)
                }
                Err(err) => {
                    if !allow_spec_edit {
                        let rev = base.unwrap_or_else(GitRev::head);
                        if let Ok(diags) = GitRepo::new(root).check_readonly_spec(&rev)
                            && !diags.is_empty()
                        {
                            let notice = format!(
                                "AEL: `spec/readonly` — `.ael/` differs from `{rev}` ({} file(s)). Ask the user to review intentional changes.",
                                diags.len()
                            );
                            return Ok(Some(
                                request.encode(event, hook::Response::Context(notice)),
                            ));
                        }
                    }
                    Err(err)
                }
            }
        })?;
        hook::write_output(out, response)?;
        return Ok(ExitCode::SUCCESS);
    }
    let check_request = CheckOptions {
        strict: false,
        base,
        allow_spec_edit,
        incremental: true,
        review: false,
    };
    let state_path = hook::session_state_path(root, request.session_id())?;
    let (response, blocked) = hook::with_session_state(&state_path, |state| {
        let report = call_or_local(root, use_daemon, &check_request)?;
        let blocked = report.verification_blocked();
        let check = hook::HookCheck::new(report);
        let response = match (&request, event) {
            (_, HookEvent::SessionStart) => unreachable!("session start handled above"),
            (HookRequest::Claude(_), HookEvent::PostToolUse) => {
                hook::handle_post_tool_use(&check, state)
            }
            (_, HookEvent::PostToolUse) => {
                hook::post_tool_use(&check, state).map(|r| request.encode(event, r))
            }
            (_, HookEvent::Stop) => hook::stop(request.stop_hook_active(), &check, state)
                .map(|r| request.encode(event, r)),
        };
        Ok((response, blocked))
    })?;
    hook::write_output(out, response)?;
    Ok(exit_from_bool(!blocked))
}

fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Dispatch a CLI request through the worktree's warm daemon over its per-worktree Unix domain
/// socket when enabled and `.ael/` exists. Fall back to in-process execution if the daemon is
/// unavailable or transport fails, and propagate structured server errors directly.
fn call_or_local<R: CliRpc>(root: &Path, use_daemon: bool, request: &R) -> Result<R::Response> {
    if use_daemon
        && let Ok(canon) = root.canonicalize()
        && canon.join(".ael").is_dir()
    {
        let res = block_on(async {
            let client = ensure_daemon(&canon).await.ok()?;
            Some(client.post_json_rpc(R::PATH, request).await)
        });
        match res {
            Some(Ok(value)) => return Ok(value),
            Some(Err(ClientError::Server(err))) => return Err(err),
            Some(Err(ClientError::Transport(_))) | None => {}
        }
    }
    if R::INDEXES_CODE {
        configure_rayon(RayonMode::Cli);
    }
    Ok(request.evaluate(&mut open_engine(root)?)?)
}

fn open_engine(root: &Path) -> Result<Engine> {
    Ok(Engine::new(EngineConfig::new(root))?)
}

fn system_map(root: &Path, query: Option<String>, use_daemon: bool) -> Result<MapReport> {
    call_or_local(root, use_daemon, &CliMapRequest { query })
}

/// List the `.ael/` files that differ from the base and ask on the terminal whether to accept them.
fn accept_spec_change(report: &ael_engine::CheckReport) -> Result<bool> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "`.ael/` differs from the base:")?;
    for diag in report.diagnostics() {
        if diag.rule == Rule::SpecReadonly
            && let Some(loc) = &diag.loc
        {
            writeln!(
                stderr,
                "  {}:{} {}",
                loc.file.display(),
                loc.line,
                diag.message
            )?;
        }
    }
    write!(stderr, "Allow spec edit? [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .context("reading the answer")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn write_json(out: &mut impl Write, value: &impl serde::Serialize, pretty: bool) -> Result<()> {
    if pretty {
        serde_json::to_writer_pretty(&mut *out, value)?;
    } else {
        serde_json::to_writer(&mut *out, value)?;
    }
    writeln!(out)?;
    Ok(())
}

/// Print `report` as JSON when `json` is set, otherwise the text `render` returns.
fn write_report(
    out: &mut impl Write,
    json: bool,
    pretty: bool,
    report: &impl serde::Serialize,
    render: impl FnOnce() -> String,
) -> Result<()> {
    if json {
        write_json(out, report, pretty)
    } else {
        write!(out, "{}", render())?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum CheckOutputFormat {
    Text,
    Json,
    Ndjson,
    Sarif { pretty: bool },
}

impl CheckOutputFormat {
    const fn from_flags(json: bool, ndjson: bool, sarif: bool, pretty: bool) -> Self {
        if ndjson {
            Self::Ndjson
        } else if sarif {
            Self::Sarif { pretty }
        } else if json {
            Self::Json
        } else {
            Self::Text
        }
    }
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum ServeStatus {
    Running {
        running: bool,
        #[serde(flatten)]
        info: DaemonInfo,
    },
    Stopped {
        running: bool,
        root: PathBuf,
        socket: Option<PathBuf>,
        pid: Option<u32>,
    },
}

#[derive(Clone, Copy)]
enum CommandFailurePolicy {
    Default,
    ReadLookup,
    RejectInvalidSpec,
    Hook,
}

fn command_error_code(err: &anyhow::Error) -> Option<ApiErrorCode> {
    err.downcast_ref::<EngineError>()
        .map(|e| ApiErrorCode::from(e.code()))
        .or_else(|| {
            err.downcast_ref::<ApiErrorDetail>()
                .map(|detail| detail.code)
        })
}

/// Map a structured command error to its CLI exit code according to the failing command's policy:
/// a missing spec is a lookup error only for read commands, and a spec that `ael pin`
/// or `ael vet` refuses is a failure the user fixes.
fn command_error_exit(err: &anyhow::Error, policy: CommandFailurePolicy) -> ExitCode {
    if matches!(policy, CommandFailurePolicy::Hook) {
        return ExitCode::from(INTERNAL_ERROR_EXIT_CODE);
    }
    let inspecting = matches!(policy, CommandFailurePolicy::ReadLookup);
    let rejects_invalid_spec = matches!(policy, CommandFailurePolicy::RejectInvalidSpec);
    match command_error_code(err) {
        Some(ApiErrorCode::MissingSpec) if !inspecting => ExitCode::FAILURE,
        Some(ApiErrorCode::CompileError) if rejects_invalid_spec => ExitCode::FAILURE,
        Some(
            ApiErrorCode::InvalidInput
            | ApiErrorCode::FileNotFound
            | ApiErrorCode::EntityNotFound
            | ApiErrorCode::EntityAmbiguous
            | ApiErrorCode::MissingSpec,
        ) => ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE),
        _ => ExitCode::from(INTERNAL_ERROR_EXIT_CODE),
    }
}

fn exit_from_bool(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Return a concise migration hint when CLI parsing fails on a removed 0.2.0 command or flag.
/// Never suggests spec-edit acceptance flags.
fn legacy_cli_hint(args: impl IntoIterator<Item = String>) -> Option<&'static str> {
    let args: Vec<String> = args.into_iter().collect();
    let subcommand = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str);
    let has_flag = |flag: &str| {
        args.iter().any(|a| {
            a.strip_prefix(flag)
                .is_some_and(|r| r.is_empty() || r.starts_with('='))
        })
    };
    match subcommand {
        Some("lock") => Some("`ael lock` was renamed to `ael pin` in AEL 0.3."),
        Some("schema") => Some("`ael schema` moved to `ael dev json-schema` in AEL 0.3."),
        Some("reconcile") => Some("`ael reconcile` was renamed to `ael vet` in AEL 0.3."),
        _ if has_flag("--only-new") => {
            Some("`--only-new` was renamed to `--incremental` in AEL 0.3.")
        }
        _ if has_flag("--depth") => Some("`ael check --depth` moved to `ael vet` in AEL 0.3."),
        _ if has_flag("--max-tokens") => {
            Some("`--max-tokens` was replaced by `--full` or `--scope essential|full` in AEL 0.3.")
        }
        Some("setup") if has_flag("--yes") || args.iter().any(|a| a == "-y") => {
            Some("`ael setup --yes` was renamed to `ael setup --non-interactive` in AEL 0.3.")
        }
        Some("setup") if has_flag("--mode") => Some(
            "`ael setup --mode` was removed in AEL 0.3. `ael setup` initializes `.ael/` when missing and installs agent skills; your coding agent writes the first spec. To install only the skills, run `ael skill install`.",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use ael_model::diff::CHANGE_RULES;

    use super::{Cli, EXIT_CODES};

    #[test]
    fn clap_definition_passes_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn diff_long_help_prints_every_change_rule_and_short_help_does_not() {
        let mut cmd = Cli::command();
        let diff = cmd.find_subcommand_mut("diff").expect("diff subcommand");
        let long = diff.render_long_help().to_string();
        let flat = long.split_whitespace().collect::<Vec<_>>().join(" ");
        for row in CHANGE_RULES {
            assert!(flat.contains(row.statement), "missing `{}`", row.statement);
        }
        let short = diff.render_help().to_string();
        assert!(
            !short.contains("Breaking-change rules"),
            "`ael diff -h` should stay short:\n{short}"
        );
    }

    #[test]
    fn exit_code_table_is_the_help_text() {
        let help = Cli::command().render_help().to_string();
        assert!(
            help.contains("Exit codes:"),
            "missing legend in help:\n{help}"
        );
        for (code, meaning) in EXIT_CODES {
            assert!(
                help.contains(meaning),
                "exit code {code} meaning `{meaning}` missing from help:\n{help}"
            );
        }
    }
}
