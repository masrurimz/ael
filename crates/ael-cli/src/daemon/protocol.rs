//! Shared JSON request/response types for CLI-to-daemon UDS RPC and HTTP UI endpoints.

use std::{fmt, path::PathBuf};

use ael_engine::schema::RenderedContext;
use ael_engine::{
    CheckOptions, CheckReport, ContextScope, DiffImpactReport, DiffReport, DiffTarget,
    EditContractBatch, Engine, EngineResult, GitRev, HistoryBatch, MapReport, PinReport, RepoScan,
    ScanOptions, ShowQuery, ShowReport, SnippetOptions, VetOptions, VetReport,
};
use ael_model::EntityKind;
use clap::Args;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// A CLI request: the daemon answers it at `PATH`, and the CLI evaluates it in process when no
/// daemon is available. Both run [`CliRpc::evaluate`].
pub(crate) trait CliRpc: Serialize + DeserializeOwned + Send + 'static {
    const PATH: &'static str;
    /// Whether in-process evaluation indexes repository code (and therefore benefits from Rayon).
    const INDEXES_CODE: bool = true;
    type Response: Serialize + DeserializeOwned + Send + 'static;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<Self::Response>;
}

/// Persisted metadata for an active per-worktree daemon (`daemon.json` in the runtime dir)
/// and health payload returned by `GET /_daemon/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DaemonInfo {
    pub(crate) pid: u32,
    pub(crate) binary_id: String,
    pub(crate) root: PathBuf,
    pub(crate) socket: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http_url: Option<String>,
}

/// Closed set of machine-readable error codes returned by daemon HTTP endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApiErrorCode {
    InvalidRepoRoot,
    MissingSpec,
    InvalidInput,
    FileNotFound,
    EntityNotFound,
    EntityAmbiguous,
    CompileError,
    GitError,
    IoError,
    BadRequest,
    MethodNotAllowed,
    NotFound,
    UnknownWorkspace,
    EngineError,
    SerializationError,
}

impl From<ael_engine::ErrorCode> for ApiErrorCode {
    fn from(code: ael_engine::ErrorCode) -> Self {
        match code {
            ael_engine::ErrorCode::InvalidRepoRoot => Self::InvalidRepoRoot,
            ael_engine::ErrorCode::MissingSpec => Self::MissingSpec,
            ael_engine::ErrorCode::InvalidInput => Self::InvalidInput,
            ael_engine::ErrorCode::FileNotFound => Self::FileNotFound,
            ael_engine::ErrorCode::EntityNotFound => Self::EntityNotFound,
            ael_engine::ErrorCode::EntityAmbiguous => Self::EntityAmbiguous,
            ael_engine::ErrorCode::CompileError => Self::CompileError,
            ael_engine::ErrorCode::GitError => Self::GitError,
            ael_engine::ErrorCode::IoError => Self::IoError,
        }
    }
}

/// Structured JSON error envelope returned by all daemon HTTP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApiErrorEnvelope {
    pub(crate) error: ApiErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApiErrorDetail {
    pub(crate) code: ApiErrorCode,
    pub(crate) message: String,
}

impl fmt::Display for ApiErrorDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiErrorDetail {}

impl ApiErrorEnvelope {
    pub(crate) fn new(code: impl Into<ApiErrorCode>, message: impl Into<String>) -> Self {
        Self {
            error: ApiErrorDetail {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}

impl CliRpc for CheckOptions {
    const PATH: &'static str = "/_cli/check";
    type Response = CheckReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<CheckReport> {
        engine.check(self)
    }
}

/// Request body for `POST /_cli/pin`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliPinRequest {
    #[serde(default)]
    pub dry_run: bool,
}

impl CliRpc for CliPinRequest {
    const PATH: &'static str = "/_cli/pin";
    type Response = PinReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<PinReport> {
        if self.dry_run {
            engine.preview_pins()
        } else {
            engine.pin()
        }
    }
}

/// Request body for `POST /_cli/map`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliMapRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) query: Option<String>,
}

impl CliRpc for CliMapRequest {
    const PATH: &'static str = "/_cli/map";
    const INDEXES_CODE: bool = false;
    type Response = MapReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<MapReport> {
        engine.map_filtered(self.query.as_deref())
    }
}

/// Request body for `POST /_cli/diff`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliDiffRequest {
    pub(crate) base: GitRev,
    pub(crate) head: Option<GitRev>,
}

impl CliRpc for CliDiffRequest {
    const PATH: &'static str = "/_cli/diff";
    type Response = DiffReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<DiffReport> {
        let head = self
            .head
            .clone()
            .map_or(DiffTarget::Worktree, DiffTarget::Revision);
        engine.diff(&self.base, &head)
    }
}

/// Request body for `POST /_cli/diff_impact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliDiffImpactRequest {
    pub(crate) base: GitRev,
    pub(crate) head: Option<GitRev>,
    #[serde(default)]
    pub(crate) paths: Vec<String>,
}

impl CliRpc for CliDiffImpactRequest {
    const PATH: &'static str = "/_cli/diff_impact";
    type Response = DiffImpactReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<DiffImpactReport> {
        let head = self
            .head
            .clone()
            .map_or(DiffTarget::Worktree, DiffTarget::Revision);
        engine.diff_impact(&self.base, &head, &self.paths)
    }
}

/// Request body for `POST /_cli/show`: `ael inspect --kind`, or `ael inspect --all` when `kind`
/// is absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliShowRequest {
    pub(crate) kind: Option<EntityKind>,
}

impl CliRpc for CliShowRequest {
    const PATH: &'static str = "/_cli/show";
    const INDEXES_CODE: bool = false;
    type Response = ShowReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<ShowReport> {
        let query = match self.kind {
            Some(kind) => ShowQuery::ByKind(kind),
            None => ShowQuery::All,
        };
        engine.show(&query)
    }
}

/// Request body for `POST /_cli/contracts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliContractsRequest {
    pub(crate) paths: Vec<String>,
    #[serde(default)]
    pub(crate) symbols: Vec<String>,
}

impl CliRpc for CliContractsRequest {
    const PATH: &'static str = "/_cli/contracts";
    type Response = EditContractBatch;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<EditContractBatch> {
        engine.edit_contracts_with_symbols(&self.paths, &self.symbols)
    }
}

/// Request body for `POST /_cli/history`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliHistoryRequest {
    pub(crate) targets: Vec<String>,
    pub(crate) commits: usize,
}

impl CliRpc for CliHistoryRequest {
    const PATH: &'static str = "/_cli/history";
    const INDEXES_CODE: bool = false;
    type Response = HistoryBatch;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<HistoryBatch> {
        engine.history_batch(&self.targets, self.commits)
    }
}

/// Request body for `POST /_cli/context`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliContextRequest {
    #[serde(default)]
    pub(crate) compact: bool,
    pub(crate) targets: Vec<String>,
    pub(crate) snippets: bool,
    pub(crate) scope: ContextScope,
}

impl CliRpc for CliContextRequest {
    const PATH: &'static str = "/_cli/context";
    type Response = RenderedContext;

    /// Render here, where the engine ran: the envelope's rendering inputs do not serialize.
    fn evaluate(&self, engine: &mut Engine) -> EngineResult<RenderedContext> {
        let envelope = engine.context_for_display(
            &self.targets,
            self.snippets.then(SnippetOptions::default),
            (!self.compact).then_some(self.scope),
        )?;
        Ok(RenderedContext {
            markdown: if self.compact {
                crate::render::compact_context(&envelope)
            } else {
                crate::render::context(&envelope)
            },
            envelope,
        })
    }
}

impl CliRpc for VetOptions {
    const PATH: &'static str = "/_cli/vet";
    type Response = VetReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<VetReport> {
        engine.vet(self)
    }
}

/// Request body for `POST /_cli/scan`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliScanRequest {
    #[serde(flatten)]
    pub(crate) options: ScanOptions,
}

impl CliRpc for CliScanRequest {
    const PATH: &'static str = "/_cli/scan";
    type Response = RepoScan;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<RepoScan> {
        engine.scan_report(&self.options)
    }
}

/// Request body for `POST /_cli/scan_jsonl`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliScanJsonlRequest {
    #[serde(flatten)]
    pub(crate) options: ScanOptions,
}

impl CliRpc for CliScanJsonlRequest {
    const PATH: &'static str = "/_cli/scan_jsonl";
    type Response = String;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<String> {
        engine.scan_jsonl(&self.options)
    }
}

#[derive(Debug, Clone, Default, Args)]
pub(crate) struct ScanPath {
    /// Scope to files under this path, relative to the current directory or explicit --root.
    #[arg(long, value_name = "PREFIX")]
    pub(crate) path: Option<String>,
    /// Print paste-ready bindings for matching declarations, labels and files.
    #[arg(long, conflicts_with_all = ["symbols", "tests", "jsonl", "section", "git_window"])]
    pub(crate) anchors: bool,
    /// Rank declarations containing NAME.
    #[arg(long = "match", requires = "anchors", value_name = "NAME")]
    anchor_match: Option<String>,
    /// Find a qualified or leaf name exactly, including internal declarations.
    #[arg(
        long = "exact",
        requires = "anchors",
        conflicts_with = "anchor_match",
        value_name = "NAME"
    )]
    anchor_exact: Option<String>,
    /// Resolve a file, file#symbol or exact symbol. Repeat for a batch.
    #[arg(long = "target", requires = "anchors", conflicts_with_all = ["path", "anchor_match", "anchor_exact"], value_name = "SPEC")]
    pub(crate) targets: Vec<String>,
    /// Append one target per non-empty stdin line (paths relative to the workspace).
    #[arg(long, requires = "anchors", conflicts_with_all = ["path", "anchor_match", "anchor_exact"])]
    pub(crate) stdin: bool,
    /// Print just anchor recipes in Markdown.
    #[arg(long, requires = "anchors", conflicts_with = "json")]
    pub(crate) compact: bool,
}

impl ScanPath {
    pub(crate) fn as_deref(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub(crate) fn anchor_request(&self, internal: bool) -> Option<CliAnchorScanRequest> {
        self.anchors.then(|| CliAnchorScanRequest {
            options: ael_engine::AnchorScanOptions {
                path: self.path.clone(),
                match_name: self
                    .anchor_exact
                    .clone()
                    .or_else(|| self.anchor_match.clone()),
                exact: self.anchor_exact.is_some(),
                targets: self.targets.clone(),
                internal,
            },
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliAnchorScanRequest {
    #[serde(flatten)]
    pub(crate) options: ael_engine::AnchorScanOptions,
}

impl CliRpc for CliAnchorScanRequest {
    const PATH: &'static str = "/_cli/anchors";
    type Response = ael_engine::AnchorScanReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<Self::Response> {
        engine.scan_anchors_report(&self.options)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliRefsScanRequest {
    #[serde(flatten)]
    pub(crate) options: ael_engine::RefsScanOptions,
}

impl CliRpc for CliRefsScanRequest {
    const PATH: &'static str = "/_cli/refs";
    type Response = ael_engine::RefsScanReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<Self::Response> {
        engine.scan_refs_report(&self.options)
    }
}
