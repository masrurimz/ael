//! Unified `axum` router backing both the per-worktree Unix domain socket (CLI + control) and
//! the read-only HTTP server (`ael serve`: `/api/*` + static SPA assets).

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ael_engine::schema::RenderedDiff;
use ael_engine::{
    CheckOptions, DEFAULT_HISTORY_COMMIT_LIMIT, DiffTarget, EditContractItem, Engine, EngineConfig,
    EngineError, GitRev, SharedEngineCache, ShowQuery, VetOptions,
};
use ael_model::ResolveEntityError;
use ael_model::views::ItemErrorCode;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify};

use super::protocol::{
    ApiErrorEnvelope, CliAnchorScanRequest, CliContextRequest, CliContractsRequest,
    CliDiffImpactRequest, CliDiffRequest, CliHistoryRequest, CliMapRequest, CliPinRequest,
    CliRefsScanRequest, CliRpc, CliScanJsonlRequest, CliScanRequest, CliShowRequest, DaemonInfo,
};

type EngineSlot = Arc<Mutex<Option<Engine>>>;

struct Workspace {
    root: PathBuf,
    shared: SharedEngineCache,
    general: EngineSlot,
    // Checks keep their own incremental check baselines and clean-source caches while sharing
    // the compiled workspace, source index, ownership, and lowering cache with read endpoints.
    check: EngineSlot,
}

impl Workspace {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            shared: SharedEngineCache::new(),
            general: EngineSlot::default(),
            check: EngineSlot::default(),
        }
    }
}

/// Shared daemon state holding lazy per-workspace engines.
pub(crate) struct DaemonState {
    pub(crate) root: PathBuf,
    pub(crate) binary_id: String,
    pub(crate) socket: PathBuf,
    pub(crate) http_url: Option<String>,
    workspaces: BTreeMap<String, Workspace>,
    ui_dir: Option<PathBuf>,
    api_only: bool,
    last_activity: AtomicU64,
    shutdown: Arc<Notify>,
}

impl DaemonState {
    /// Create daemon state serving `root` as `self`.
    pub(crate) fn new(
        root: PathBuf,
        binary_id: String,
        socket: PathBuf,
        http_url: Option<String>,
        ui_dir: Option<PathBuf>,
        api_only: bool,
        shutdown: Arc<Notify>,
    ) -> Self {
        Self {
            workspaces: BTreeMap::from([("self".to_owned(), Workspace::new(root.clone()))]),
            root,
            binary_id,
            socket,
            http_url,
            ui_dir,
            api_only,
            last_activity: AtomicU64::new(now_epoch_secs()),
            shutdown,
        }
    }

    /// Also serve each workspace in `named` (resolved by [`resolve_named_workspaces`]).
    #[must_use]
    pub(crate) fn with_named_workspaces(mut self, named: BTreeMap<String, PathBuf>) -> Self {
        self.workspaces.extend(
            named
                .into_iter()
                .map(|(name, root)| (name, Workspace::new(root))),
        );
        self
    }

    pub(crate) fn touch(&self) {
        self.last_activity
            .store(now_epoch_secs(), Ordering::Relaxed);
    }

    pub(crate) fn idle_secs(&self) -> u64 {
        now_epoch_secs().saturating_sub(self.last_activity.load(Ordering::Relaxed))
    }

    pub(crate) fn request_shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    fn workspace(&self, ws: &str) -> Result<&Workspace, ApiRejection> {
        self.workspaces.get(ws).ok_or_else(|| {
            ApiRejection::new(
                StatusCode::NOT_FOUND,
                super::protocol::ApiErrorCode::UnknownWorkspace,
                format!("no workspace `{ws}`"),
            )
        })
    }

    async fn spawn_engine<T, F>(&self, root: PathBuf, f: F) -> Result<(PathBuf, T), ApiRejection>
    where
        T: Send + 'static,
        F: FnOnce() -> ael_engine::EngineResult<T> + Send + 'static,
    {
        let result = tokio::task::spawn_blocking(f).await.map_err(|err| {
            ApiRejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                super::protocol::ApiErrorCode::EngineError,
                format!("engine task failed: {err}"),
            )
        })?;
        result
            .map(|val| (root.clone(), val))
            .map_err(|err| ApiRejection::from_engine(err, &root))
    }

    async fn run_stateless<T, F>(&self, ws: &str, f: F) -> Result<(PathBuf, T), ApiRejection>
    where
        T: Send + 'static,
        F: FnOnce(&Engine) -> ael_engine::EngineResult<T> + Send + 'static,
    {
        self.touch();
        let root = self.workspace(ws)?.root.clone();
        let work_root = root.clone();
        self.spawn_engine(root, move || f(&Engine::new(EngineConfig::new(work_root))?))
            .await
    }

    async fn run_shared_read<T, F>(&self, ws: &str, f: F) -> Result<(PathBuf, T), ApiRejection>
    where
        T: Send + 'static,
        F: FnOnce(&mut Engine) -> ael_engine::EngineResult<T> + Send + 'static,
    {
        self.touch();
        let workspace = self.workspace(ws)?;
        let root = workspace.root.clone();
        let shared = workspace.shared.clone();
        let work_root = root.clone();
        self.spawn_engine(root, move || {
            let mut engine = Engine::with_shared_cache(EngineConfig::new(work_root), shared)?;
            f(&mut engine)
        })
        .await
    }

    async fn run_engine<T, F>(&self, ws: &str, f: F) -> Result<(PathBuf, T), ApiRejection>
    where
        T: Send + 'static,
        F: FnOnce(&mut Engine) -> ael_engine::EngineResult<T> + Send + 'static,
    {
        self.run_in_slot(ws, |engines| &engines.general, f).await
    }

    async fn run_check<T, F>(&self, ws: &str, f: F) -> Result<(PathBuf, T), ApiRejection>
    where
        T: Send + 'static,
        F: FnOnce(&mut Engine) -> ael_engine::EngineResult<T> + Send + 'static,
    {
        self.run_in_slot(ws, |engines| &engines.check, f).await
    }

    async fn run_in_slot<T, F>(
        &self,
        ws: &str,
        slot: impl FnOnce(&Workspace) -> &EngineSlot,
        f: F,
    ) -> Result<(PathBuf, T), ApiRejection>
    where
        T: Send + 'static,
        F: FnOnce(&mut Engine) -> ael_engine::EngineResult<T> + Send + 'static,
    {
        self.touch();
        let workspace = self.workspace(ws)?;
        let mut guard = Arc::clone(slot(workspace)).lock_owned().await;
        let root = workspace.root.clone();
        let shared = workspace.shared.clone();
        let work_root = root.clone();
        self.spawn_engine(root, move || {
            let engine = match guard.as_mut() {
                Some(engine) => engine,
                None => guard.insert(Engine::with_shared_cache(
                    EngineConfig::new(work_root),
                    shared,
                )?),
            };
            f(engine)
        })
        .await
    }
}

/// Build the Unix-domain-socket router (control + CLI RPC + read-only UI API).
pub(crate) fn build_uds_router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/_daemon/health", get(daemon_health))
        .route("/_daemon/shutdown", post(daemon_shutdown))
        .route(CheckOptions::PATH, post(cli_rpc::<CheckOptions>))
        .route(CliPinRequest::PATH, post(cli_rpc_unit::<CliPinRequest>))
        .route(CliDiffRequest::PATH, post(cli_rpc::<CliDiffRequest>))
        .route(
            CliDiffImpactRequest::PATH,
            post(cli_rpc::<CliDiffImpactRequest>),
        )
        .route(CliShowRequest::PATH, post(cli_rpc::<CliShowRequest>))
        .route(CliMapRequest::PATH, post(cli_rpc_unit::<CliMapRequest>))
        .route(
            CliContractsRequest::PATH,
            post(cli_rpc::<CliContractsRequest>),
        )
        .route(CliContextRequest::PATH, post(cli_rpc::<CliContextRequest>))
        .route(CliHistoryRequest::PATH, post(cli_rpc::<CliHistoryRequest>))
        .route(VetOptions::PATH, post(cli_rpc::<VetOptions>))
        .route(CliScanRequest::PATH, post(cli_rpc::<CliScanRequest>))
        .route(
            CliScanJsonlRequest::PATH,
            post(cli_rpc::<CliScanJsonlRequest>),
        )
        .route(
            CliAnchorScanRequest::PATH,
            post(cli_rpc::<CliAnchorScanRequest>),
        )
        .route(
            CliRefsScanRequest::PATH,
            post(cli_rpc::<CliRefsScanRequest>),
        )
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .merge(api_router())
        .with_state(state)
}

/// Build the TCP HTTP router for `ael serve` (read-only `/api/*` + static SPA assets).
pub(crate) fn build_http_router(state: Arc<DaemonState>) -> Router {
    let configured_host = state
        .http_url
        .as_deref()
        .and_then(|url| url.parse::<Uri>().ok())
        .and_then(|uri| uri.host().map(Arc::<str>::from));
    api_router()
        .fallback(get(serve_static))
        .layer(middleware::from_fn_with_state(
            configured_host,
            guard_http_host,
        ))
        .layer(middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                response
            },
        ))
        .with_state(state)
}

async fn guard_http_host(
    State(configured_host): State<Option<Arc<str>>>,
    request: Request,
    next: Next,
) -> Response {
    let allowed = |authority: &Authority| {
        let host = authority.host();
        let Some(suffix) = authority.as_str().strip_prefix(host) else {
            return false;
        };
        let valid_port = suffix.is_empty()
            || authority
                .port()
                .is_some_and(|port| suffix.strip_prefix(':') == Some(port.as_str()));
        valid_port
            && (host.eq_ignore_ascii_case("localhost")
                || matches!(host, "127.0.0.1" | "[::1]")
                || configured_host
                    .as_deref()
                    .is_some_and(|configured| host.eq_ignore_ascii_case(configured)))
    };
    let mut hosts = request.headers().get_all(header::HOST).iter();
    if !hosts.next().is_none_or(|value| {
        value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<Authority>().ok())
            .is_some_and(|host| allowed(&host))
    }) || hosts.next().is_some()
        || !request.uri().authority().is_none_or(allowed)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

fn get_only<H, T>(handler: H) -> MethodRouter<Arc<DaemonState>>
where
    H: axum::handler::Handler<T, Arc<DaemonState>>,
    T: 'static,
{
    get(handler).fallback(method_not_allowed)
}

async fn method_not_allowed() -> Response {
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        ApiErrorEnvelope::new(super::protocol::ApiErrorCode::MethodNotAllowed, "GET only"),
    )
}

fn api_router() -> Router<Arc<DaemonState>> {
    Router::new()
        .route("/api/workspaces", get_only(api_workspaces))
        .route("/api/w/{ws}/graph", get_only(api_graph))
        .route("/api/w/{ws}/map", get_only(api_map))
        .route("/api/w/{ws}/contract", get_only(api_contract))
        .route("/api/w/{ws}/scan", get_only(api_scan))
        .route("/api/w/{ws}/check", get_only(api_check))
        .route("/api/w/{ws}/history/{key}", get_only(api_history))
        .route("/api/w/{ws}/context", get_only(api_context_keys))
        .route("/api/w/{ws}/context/{key}", get_only(api_context))
        .route("/api/w/{ws}/diff", get_only(api_diff))
        .route("/api/w/{ws}/source", get_only(api_source))
        .route("/api/w/{ws}/git", get_only(api_git))
        .route("/api/w/{ws}/revisions", get_only(api_revisions))
        .route("/api/{*rest}", any(api_fallback))
        .route("/api", any(api_fallback))
}

async fn api_fallback(method: Method) -> Response {
    if method != Method::GET {
        return method_not_allowed().await;
    }
    json_response(
        StatusCode::NOT_FOUND,
        ApiErrorEnvelope::new(super::protocol::ApiErrorCode::NotFound, "no such endpoint"),
    )
}

// ---------------------------------------------------------------------------
// Daemon control handlers
// ---------------------------------------------------------------------------

async fn daemon_health(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    state.touch();
    Json(DaemonInfo {
        pid: std::process::id(),
        binary_id: state.binary_id.clone(),
        root: state.root.clone(),
        socket: state.socket.clone(),
        http_url: state.http_url.clone(),
    })
}

async fn daemon_shutdown(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    state.request_shutdown();
    Json(json!({ "ok": true }))
}

// ---------------------------------------------------------------------------
// CLI RPC handlers (raw engine reports, exact CLI semantics)
// ---------------------------------------------------------------------------

/// Answer `R` with the raw engine report, exactly as the CLI evaluates it in process.
async fn cli_rpc<R: CliRpc>(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<R>,
) -> Result<Response, ApiRejection> {
    let (_, response) = state
        .run_engine("self", move |engine| req.evaluate(engine))
        .await?;
    Ok(json_response(StatusCode::OK, response))
}

/// Answer `R`, a request without fields, whatever body the caller sent.
async fn cli_rpc_unit<R: CliRpc + Default>(
    state: State<Arc<DaemonState>>,
) -> Result<Response, ApiRejection> {
    cli_rpc(state, Json(R::default())).await
}

// ---------------------------------------------------------------------------
// UI read-only HTTP API handlers (`/api/*`, workspace-relative paths)
// ---------------------------------------------------------------------------

async fn api_workspaces(State(state): State<Arc<DaemonState>>) -> Response {
    state.touch();
    // `self` comes first; the others follow in name order.
    let (own, named): (Vec<&String>, Vec<&String>) =
        state.workspaces.keys().partition(|name| *name == "self");
    json_response(
        StatusCode::OK,
        ael_engine::schema::WorkspacesReport {
            workspaces: own.into_iter().chain(named).cloned().collect(),
        },
    )
}

async fn api_graph(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
) -> Result<Response, ApiRejection> {
    let (root, report) = state
        .run_shared_read(&ws, |engine| engine.show(&ShowQuery::All))
        .await?;
    Ok(relativized_json_response(&report, &root))
}

async fn api_map(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
) -> Result<Response, ApiRejection> {
    let (root, map) = state.run_shared_read(&ws, Engine::map).await?;
    Ok(relativized_json_response(&map, &root))
}

async fn api_contract(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
    Query(mut params): Query<HashMap<String, String>>,
) -> Result<Response, ApiRejection> {
    let file = params
        .remove("file")
        .filter(|file| !file.trim().is_empty() && !file.starts_with(['/', '\\']))
        .ok_or_else(|| ApiRejection::bad_request("expected a repository-relative file path"))?;
    let (root, batch) = state
        .run_shared_read(&ws, move |engine| engine.edit_contracts(&[file]))
        .await?;
    if let [EditContractItem::Error { error, .. }] = batch.items.as_slice()
        && matches!(
            error.code,
            ItemErrorCode::OutsideRepo | ItemErrorCode::InvalidPath
        )
    {
        return Err(ApiRejection::bad_request(error.message.clone()));
    }
    Ok(relativized_json_response(&batch, &root))
}

async fn api_scan(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
) -> Result<Response, ApiRejection> {
    let (root, scan) = state.run_engine(&ws, Engine::scan).await?;
    Ok(relativized_json_response(&scan, &root))
}

/// `GET /api/w/{ws}/check[?strict=true][&base=<rev>]`, with the same semantics as
/// `ael check`: `.ael/` is read-only against `base` (default `HEAD`) when the base contains it.
async fn api_check(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, ApiRejection> {
    let strict = parse_flag(params.get("strict").map(String::as_str), false, "strict")?;
    let base = parse_revision(params.get("base").map(String::as_str))?;
    let (root, report) = state
        .run_check(&ws, move |engine| {
            engine.check(&CheckOptions {
                strict,
                base,
                ..CheckOptions::default()
            })
        })
        .await?;
    Ok(relativized_json_response(&report, &root))
}

async fn api_history(
    State(state): State<Arc<DaemonState>>,
    AxumPath((ws, key)): AxumPath<(String, String)>,
) -> Result<Response, ApiRejection> {
    validate_entity_key(&key)?;
    let (root, report) = state
        .run_engine(&ws, move |engine| {
            engine.history(&key, DEFAULT_HISTORY_COMMIT_LIMIT)
        })
        .await?;
    Ok(relativized_json_response(&report, &root))
}

/// `GET /api/w/{ws}/context/{key}`: the entity's context envelope (see [`ContextQuery`]).
async fn api_context(
    State(state): State<Arc<DaemonState>>,
    AxumPath((ws, key)): AxumPath<(String, String)>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiRejection> {
    validate_entity_key(&key)?;
    let query = ContextQuery::parse(&params)?;
    context_response(&state, &ws, vec![key], query).await
}

/// `GET /api/w/{ws}/context?key=<entity>[&key=…]`: one context envelope for several entity keys
/// (see [`ContextQuery`]). At least one key is required.
async fn api_context_keys(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiRejection> {
    let query = ContextQuery::parse(&params)?;
    let keys: Vec<String> = params
        .iter()
        .filter(|(k, _)| k == "key")
        .map(|(_, v)| v.clone())
        .collect();
    if keys.len() > MAX_CONTEXT_KEYS {
        return Err(ApiRejection::bad_request(format!(
            "at most {MAX_CONTEXT_KEYS} keys"
        )));
    }
    for key in &keys {
        validate_entity_key(key)?;
    }
    if keys.is_empty() {
        return Err(ApiRejection::bad_request("key required"));
    }
    context_response(&state, &ws, keys, query).await
}

/// Most `key` parameters one context request may seed.
const MAX_CONTEXT_KEYS: usize = 512;

/// Context defaults to full scope with snippets. Markdown wraps the envelope alongside its rendering.
struct ContextQuery {
    scope: ael_engine::ContextScope,
    snippets: bool,
    markdown: bool,
}

impl ContextQuery {
    fn parse(params: &[(String, String)]) -> Result<Self, ApiRejection> {
        let single = |name: &str| -> Result<Option<&str>, ApiRejection> {
            let mut values = params
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v.as_str());
            let first = values.next();
            if values.next().is_some() {
                return Err(ApiRejection::bad_request(format!(
                    "{name} given more than once"
                )));
            }
            Ok(first)
        };
        Ok(Self {
            scope: single("scope")?
                .unwrap_or("full")
                .parse()
                .map_err(|_| ApiRejection::bad_request("scope must be full or essential"))?,
            snippets: parse_flag(single("snippets")?, true, "snippets")?,
            markdown: parse_markdown_format(single("format")?)?,
        })
    }
}

/// The context envelope for `targets`, as JSON or as `{ envelope, markdown }`.
async fn context_response(
    state: &DaemonState,
    ws: &str,
    targets: Vec<String>,
    query: ContextQuery,
) -> Result<Response, ApiRejection> {
    let ContextQuery {
        scope,
        snippets,
        markdown,
    } = query;
    let request = CliContextRequest {
        compact: false,
        targets,
        snippets,
        scope,
    };
    let (root, rendered) = state
        .run_shared_read(ws, move |engine| request.evaluate(engine))
        .await?;
    if markdown {
        Ok(relativized_json_response(&rendered, &root))
    } else {
        Ok(relativized_json_response(&rendered.envelope, &root))
    }
}

/// `GET /api/w/{ws}/diff[?a=<rev>][&b=<rev>][&format=markdown]`: `a` defaults to `HEAD`, `b` to
/// the worktree. `format=markdown` wraps the report as `{ report, markdown }` with the Markdown
/// `ael diff --fail-on-breaking` prints, gate line included.
async fn api_diff(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, ApiRejection> {
    let a = parse_revision(params.get("a").map(String::as_str))?;
    let b = parse_revision(params.get("b").map(String::as_str))?;
    let markdown = parse_markdown_format(params.get("format").map(String::as_str))?;
    let base = a.unwrap_or_else(GitRev::head);
    let head = b.map_or(DiffTarget::Worktree, DiffTarget::Revision);
    let (root, (report, rendered)) = state
        .run_engine(&ws, move |engine| {
            let report = engine.diff(&base, &head)?;
            let rendered = markdown.then(|| crate::render::diff(&report, true));
            Ok((report, rendered))
        })
        .await?;
    match rendered {
        None => Ok(relativized_json_response(&report, &root)),
        Some(markdown) => Ok(relativized_json_response(
            &RenderedDiff { report, markdown },
            &root,
        )),
    }
}

async fn api_source(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, ApiRejection> {
    let file = params.get("file").cloned().unwrap_or_default();
    let start = parse_positive_line(params.get("start").map(String::as_str))?;
    let end = parse_positive_line(params.get("end").map(String::as_str))?;
    if end < start {
        return Err(ApiRejection::bad_request("end precedes start"));
    }
    let (_, slice) = state
        .run_stateless(&ws, move |engine| {
            engine.read_source_slice(&file, start, end)
        })
        .await?;
    Ok(json_response(StatusCode::OK, slice))
}

async fn api_git(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
) -> Result<Response, ApiRejection> {
    let (_, git) = state
        .run_stateless(&ws, |engine| Ok(engine.git_state()))
        .await?;
    Ok(json_response(StatusCode::OK, git))
}

/// Local branches and tags (at most this many each) offered as `diff` endpoints.
const REVISION_REF_LIMIT: usize = 50;
/// Recent HEAD commits offered as `diff` endpoints.
const REVISION_COMMIT_LIMIT: usize = 30;

/// `GET /api/w/{ws}/revisions`: branches, tags, and recent commits for revision pickers.
async fn api_revisions(
    State(state): State<Arc<DaemonState>>,
    AxumPath(ws): AxumPath<String>,
) -> Result<Response, ApiRejection> {
    let (_, revisions) = state
        .run_stateless(&ws, |engine| {
            Ok(engine.git_revisions(REVISION_REF_LIMIT, REVISION_COMMIT_LIMIT))
        })
        .await?;
    Ok(json_response(StatusCode::OK, revisions))
}

// ---------------------------------------------------------------------------
// Static SPA serving for `ael serve`
// ---------------------------------------------------------------------------

include!(concat!(env!("OUT_DIR"), "/embedded_ui.rs"));

pub(crate) fn has_embedded_ui() -> bool {
    embedded_asset("index.html").is_some()
}

async fn serve_static(State(state): State<Arc<DaemonState>>, uri: Uri) -> Response {
    state.touch();
    if state.api_only {
        return StatusCode::NOT_FOUND.into_response();
    }
    let req_path = uri.path().trim_start_matches('/');
    if Path::new(req_path)
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(ui_dir) = &state.ui_dir {
        return serve_ui_dir(ui_dir, req_path).await;
    }
    if let Some(bytes) = embedded_asset(req_path) {
        return static_response(
            Path::new(req_path),
            Body::from(bytes),
            is_hashed_asset(req_path),
        );
    }
    if !is_static_asset_request(req_path) {
        if let Some(index) = embedded_asset("index.html") {
            return static_response(Path::new("index.html"), Body::from(index), false);
        }
        if cfg!(feature = "embed-ui") {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "This binary was built without ui/dist. Build the Workbench and rebuild ael, or pass --ui-dir.\n",
            )
                .into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn serve_ui_dir(ui_dir: &Path, req_path: &str) -> Response {
    let candidate = ui_dir.join(req_path);
    let target = if candidate.is_file() {
        candidate
    } else if is_static_asset_request(req_path) {
        return StatusCode::NOT_FOUND.into_response();
    } else {
        ui_dir.join("index.html")
    };
    let Ok(canonical_target) = target.canonicalize() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canonical_target.starts_with(ui_dir) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match tokio::fs::read(&canonical_target).await {
        Ok(bytes) => static_response(&canonical_target, Body::from(bytes), false),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn static_response(path: &Path, body: Body, immutable: bool) -> Response {
    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type_for(path)),
    );
    if immutable {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    } else if path.extension().is_some_and(|ext| ext == "html") {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    response
}

fn is_hashed_asset(path: &str) -> bool {
    path.starts_with("assets/")
        && Path::new(path)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.get(stem.len().checked_sub(9)?..))
            .is_some_and(|suffix| {
                suffix.starts_with('-')
                    && suffix[1..]
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
}

fn is_static_asset_request(req_path: &str) -> bool {
    if req_path.starts_with("w/") {
        return false;
    }
    if req_path.starts_with("assets/") {
        return true;
    }
    matches!(
        Path::new(req_path).extension().and_then(|e| e.to_str()),
        Some(
            "js" | "mjs"
                | "cjs"
                | "css"
                | "map"
                | "json"
                | "svg"
                | "png"
                | "jpg"
                | "jpeg"
                | "webp"
                | "ico"
                | "woff"
                | "woff2"
                | "ttf"
                | "wasm"
                | "txt"
                | "xml"
        )
    )
}

fn content_type_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// Input validation, path relativization, and error mapping
// ---------------------------------------------------------------------------

fn validate_entity_key(value: &str) -> Result<(), ApiRejection> {
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    let ok = value.split_once('.').is_some_and(|(kind, rest)| {
        !kind.is_empty()
            && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && match rest.split_once("::") {
                Some((owner, slug)) => !slug.contains("::") && valid_seg(owner) && valid_seg(slug),
                None => valid_seg(rest),
            }
    });
    if !ok {
        return Err(ApiRejection::bad_request(
            "key must be `<kind>.<id>` or `<kind>.<component>::<id>`",
        ));
    }
    Ok(())
}

/// `format=markdown` asks for the rendered Markdown beside the JSON; `json` or absent does not.
fn parse_markdown_format(value: Option<&str>) -> Result<bool, ApiRejection> {
    match value {
        None | Some("json") => Ok(false),
        Some("markdown") => Ok(true),
        Some(_) => Err(ApiRejection::bad_request(
            "format must be `json` or `markdown`",
        )),
    }
}

fn parse_flag(value: Option<&str>, default: bool, name: &str) -> Result<bool, ApiRejection> {
    match value {
        None => Ok(default),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(_) => Err(ApiRejection::bad_request(format!(
            "{name} must be `true` or `false`"
        ))),
    }
}

fn parse_positive_line(value: Option<&str>) -> Result<usize, ApiRejection> {
    let invalid = || ApiRejection::bad_request("start and end must be 1-based line numbers");
    let raw = value.ok_or_else(invalid)?;
    if raw.len() > 7 || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    raw.parse().map_err(|_| invalid())
}

fn parse_revision(value: Option<&str>) -> Result<Option<GitRev>, ApiRejection> {
    let Some(raw) = value else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let ok = raw.len() <= 80
        && !raw.starts_with('-')
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~' | b'^' | b'/')
        });
    if !ok {
        return Err(ApiRejection::bad_request("invalid revision"));
    }
    GitRev::parse(raw)
        .map(Some)
        .map_err(|_| ApiRejection::bad_request("invalid revision"))
}

/// A workspace served beside `self`, given as `NAME=DIR` to `ael serve --workspace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedWorkspace {
    name: String,
    dir: PathBuf,
}

impl std::str::FromStr for NamedWorkspace {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (name, dir) = raw
            .split_once('=')
            .ok_or_else(|| format!("expected NAME=DIR, got `{raw}`"))?;
        let valid_name = name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !valid_name {
            return Err(format!(
                "workspace name `{name}` must be lowercase letters, digits, `-` or `_`"
            ));
        }
        if name == "self" {
            return Err("`self` always names the --root workspace".to_owned());
        }
        if dir.is_empty() {
            return Err(format!("workspace `{name}` has no directory"));
        }
        Ok(Self {
            name: name.to_owned(),
            dir: PathBuf::from(dir),
        })
    }
}

/// Resolve each named workspace to a canonical directory that holds `.ael/`.
///
/// # Errors
/// Returns an error when a name repeats, or a directory cannot be resolved or has no `.ael/`.
pub(crate) fn resolve_named_workspaces(
    named: &[NamedWorkspace],
) -> anyhow::Result<BTreeMap<String, PathBuf>> {
    let mut resolved = BTreeMap::new();
    for NamedWorkspace { name, dir } in named {
        let root = dir
            .canonicalize()
            .map_err(|err| anyhow::anyhow!("workspace `{name}`: {}: {err}", dir.display()))?;
        anyhow::ensure!(
            root.join(".ael").is_dir(),
            "workspace `{name}`: {} has no .ael/ directory",
            root.display()
        );
        anyhow::ensure!(
            resolved.insert(name.clone(), root).is_none(),
            "workspace `{name}` is given more than once"
        );
    }
    Ok(resolved)
}

fn relativized_json_response<T: Serialize>(value: &T, root: &Path) -> Response {
    match serde_json::to_value(value) {
        Ok(mut val) => {
            let root_str = root.to_string_lossy();
            let prefix = format!("{root_str}/");
            let tmp_dir = std::env::temp_dir()
                .canonicalize()
                .unwrap_or_else(|_| std::env::temp_dir());
            let tmp_prefix = format!("{}/", tmp_dir.to_string_lossy().trim_end_matches('/'));
            relativize_value(&mut val, &root_str, &prefix, &tmp_prefix);
            json_response(StatusCode::OK, val)
        }
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorEnvelope::new(
                super::protocol::ApiErrorCode::SerializationError,
                err.to_string(),
            ),
        ),
    }
}

fn relativize_value(val: &mut Value, root: &str, prefix: &str, tmp_prefix: &str) {
    match val {
        Value::String(s) => {
            let stripped = strip_revision_tempdirs(s, tmp_prefix);
            if stripped == root {
                *s = ".".to_string();
            } else if stripped.contains(prefix) {
                *s = stripped.replace(prefix, "");
            } else if stripped != *s {
                *s = stripped;
            }
        }
        Value::Array(items) => {
            for item in items {
                relativize_value(item, root, prefix, tmp_prefix);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                relativize_value(v, root, prefix, tmp_prefix);
            }
        }
        _ => {}
    }
}

/// Strip `<tmpdir>/.tmpXXXXXX/` prefixes emitted by Git revision exports (`TempDir::new()`).
fn strip_revision_tempdirs(input: &str, tmp_prefix: &str) -> String {
    let needle = format!("{tmp_prefix}.tmp");
    if !input.contains(&needle) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(&needle) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + needle.len()..];
        let bytes = after.as_bytes();
        if bytes.len() >= 7 && bytes[..6].iter().all(u8::is_ascii_alphanumeric) && bytes[6] == b'/'
        {
            rest = &after[7..];
        } else {
            out.push_str(&needle);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn json_response<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

struct ApiRejection {
    status: StatusCode,
    code: super::protocol::ApiErrorCode,
    message: String,
}

impl ApiRejection {
    fn new(
        status: StatusCode,
        code: impl Into<super::protocol::ApiErrorCode>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            super::protocol::ApiErrorCode::BadRequest,
            message,
        )
    }

    fn from_engine(err: EngineError, root: &Path) -> Self {
        let status = match &err {
            EngineError::InvalidInput(_) | EngineError::UnknownTopic(_) | EngineError::Git(_) => {
                StatusCode::BAD_REQUEST
            }
            EngineError::FileNotFound(_)
            | EngineError::EntityResolution(ResolveEntityError::NotFound(_)) => {
                StatusCode::NOT_FOUND
            }
            EngineError::EntityResolution(ResolveEntityError::Ambiguous { .. }) => {
                StatusCode::CONFLICT
            }
            EngineError::InvalidRepoRoot { .. }
            | EngineError::MissingSpec
            | EngineError::EmptySpec
            | EngineError::UninitializedSpecDir
            | EngineError::Compile(_)
            | EngineError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let code = err.code();
        let root_str = root.to_string_lossy();
        let prefix = format!("{root_str}/");
        let message = format!("{err:#}").replace(&prefix, "");
        Self::new(status, code, message)
    }
}

impl IntoResponse for ApiRejection {
    fn into_response(self) -> Response {
        json_response(self.status, ApiErrorEnvelope::new(self.code, self.message))
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::client::DaemonClient;
    use ael_testkit::TestRepo;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixListener};

    fn fixture_repo() -> TestRepo {
        let mut repo = TestRepo::new();
        repo.with_kcl_mod("fixture", &[])
            .spec(
                "system.k",
                "import ael\nimport ael.impl\nimport ael.ref\n\nael.Component(\"fixture\") { title = \"Fixture\", statement = \"Fixture.\" }\nael.Operation(ref.component(\"fixture\"), \"tick\") { title = \"Fixture\", statement = \"Tick.\" }\nimpl.Bind(ref.component(\"fixture\")) { code = [impl.glob(\"src/**\")] }\nimpl.Bind(ref.component(\"fixture\").operation(\"tick\")) { code = [impl.symbol(\"tick\", file = \"src/lib.rs\")] }\n",
            )
            .write("src/lib.rs", "pub fn tick() {}\n");
        repo.commit("init");
        repo
    }

    async fn http_get(addr: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        raw
    }

    /// Daemon state serving `repo` as `self`.
    fn test_state(
        repo: &TestRepo,
        socket: &Path,
        ui_dir: Option<PathBuf>,
        api_only: bool,
    ) -> DaemonState {
        DaemonState::new(
            repo.root().canonicalize().unwrap(),
            "test-bin".to_owned(),
            socket.to_path_buf(),
            None,
            // `ael serve` resolves `--ui-dir` before serving from it. API-only tests name a
            // directory that does not exist, which serving never reads.
            ui_dir.map(|dir| dir.canonicalize().unwrap_or(dir)),
            api_only,
            Arc::new(Notify::new()),
        )
    }

    /// Serve `state` over HTTP on a free local port until it is asked to shut down.
    async fn serve_http(state: &Arc<DaemonState>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_http_router(Arc::clone(state));
        let shutdown = Arc::clone(&state.shutdown);
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move { shutdown.notified().await })
                .await
                .unwrap();
        });
        (addr, server)
    }

    async fn workspace_api(repo: &TestRepo) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let ui_dir = Some(repo.path("ui"));
        serve_http(&Arc::new(test_state(
            repo,
            Path::new(UNUSED_SOCKET),
            ui_dir,
            false,
        )))
        .await
    }

    const UNUSED_SOCKET: &str = "/tmp/unused.sock";

    #[tokio::test]
    async fn http_responses_disable_content_sniffing() {
        let repo = fixture_repo();
        repo.write("ui/index.html", "<h1>Workbench</h1>");
        let (addr, server) = workspace_api(&repo).await;
        for (path, status) in [("/api/workspaces", 200), ("/", 200), ("/missing.js", 404)] {
            let response = http_get(addr, path).await;
            let (headers, _) = response.split_once("\r\n\r\n").unwrap();
            assert!(
                headers.starts_with(&format!("HTTP/1.1 {status}")),
                "{response}"
            );
            assert!(
                headers
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("x-content-type-options: nosniff")),
                "{response}"
            );
        }
        server.abort();
    }

    #[test]
    fn named_workspace_parses_name_and_directory() {
        let parsed: NamedWorkspace = "redis=/tmp/a=b".parse().unwrap();
        assert_eq!(
            (parsed.name.as_str(), parsed.dir),
            ("redis", PathBuf::from("/tmp/a=b"))
        );
        for rejected in [
            "self=/tmp",
            "Redis=/tmp",
            "-x=/tmp",
            "a/b=/tmp",
            "=/tmp",
            "redis",
            "redis=",
        ] {
            assert!(
                rejected.parse::<NamedWorkspace>().is_err(),
                "{rejected} should not parse"
            );
        }
    }

    #[test]
    fn named_workspaces_need_a_spec_and_a_unique_name() {
        let spec = TestRepo::non_git();
        spec.spec("system.k", "");
        let bare = TestRepo::non_git();
        let named = |entries: &[(&str, &Path)]| {
            entries
                .iter()
                .map(|(name, dir)| format!("{name}={}", dir.display()).parse().unwrap())
                .collect::<Vec<NamedWorkspace>>()
        };

        let resolved = resolve_named_workspaces(&named(&[("redis", spec.root())])).unwrap();
        assert_eq!(
            resolved,
            BTreeMap::from([("redis".to_owned(), spec.root().canonicalize().unwrap())])
        );
        let err = resolve_named_workspaces(&named(&[("bare", bare.root())])).unwrap_err();
        assert!(err.to_string().contains("has no .ael/"), "{err:#}");
        let err = resolve_named_workspaces(&named(&[("a", spec.root()), ("a", spec.root())]))
            .unwrap_err();
        assert!(err.to_string().contains("more than once"), "{err:#}");
    }

    #[tokio::test]
    async fn serves_self_and_named_workspaces_only() {
        let repo = fixture_repo();
        repo.write("examples/local/.ael/system.k", "");
        let other = TestRepo::non_git();
        other.spec("system.k", "");
        let state = Arc::new(
            test_state(&repo, Path::new(UNUSED_SOCKET), None, true).with_named_workspaces(
                BTreeMap::from([("other".to_owned(), other.root().canonicalize().unwrap())]),
            ),
        );
        let (addr, server) = serve_http(&state).await;

        let listed: Value = get_api_json(addr, "/api/workspaces", 200).await;
        assert_eq!(listed, json!({ "workspaces": ["self", "other"] }));
        server.abort();
    }

    async fn get_api_json<T: serde::de::DeserializeOwned>(
        addr: SocketAddr,
        path: &str,
        status: u16,
    ) -> T {
        let raw = http_get(addr, path).await;
        let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with(&format!("HTTP/1.1 {status} ")), "{raw}");
        assert!(headers.contains("content-type: application/json"), "{raw}");
        serde_json::from_str(body).unwrap()
    }

    #[tokio::test]
    async fn workspace_reads_complete_while_check_owns_its_engine() {
        let repo = fixture_repo();
        let state = Arc::new(test_state(&repo, Path::new(UNUSED_SOCKET), None, false));
        let (addr, server) = serve_http(&state).await;

        let (check_entered, check_working) = tokio::sync::oneshot::channel();
        let (check_resume, check_paused) = tokio::sync::oneshot::channel();
        let check_state = Arc::clone(&state);
        let check = tokio::spawn(async move {
            check_state
                .run_check("self", move |engine| {
                    check_entered.send(()).unwrap();
                    check_paused.blocking_recv().ok();
                    engine.check(&CheckOptions::default())
                })
                .await
                .unwrap_or_else(|err| panic!("check failed: {}", err.message))
        });

        let (general_entered, general_working) = tokio::sync::oneshot::channel();
        let (general_resume, general_paused) = tokio::sync::oneshot::channel();
        let general_state = Arc::clone(&state);
        let general = tokio::spawn(async move {
            general_state
                .run_engine("self", move |engine| {
                    general_entered.send(()).unwrap();
                    general_paused.blocking_recv().ok();
                    engine.scan()
                })
                .await
                .unwrap_or_else(|err| panic!("scan failed: {}", err.message))
        });

        check_working.await.unwrap();
        general_working.await.unwrap();
        let reads = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                http_get(addr, "/api/w/self/map"),
                http_get(addr, "/api/w/self/graph"),
                http_get(addr, "/api/w/self/context/component.fixture"),
                http_get(addr, "/api/w/self/contract?file=src/lib.rs"),
                http_get(addr, "/api/w/self/revisions"),
                http_get(addr, "/api/w/self/git"),
            )
        })
        .await;
        check_resume.send(()).unwrap();
        general_resume.send(()).unwrap();
        check.await.unwrap();
        general.await.unwrap();
        let (map, graph, context, contract, revisions, git) =
            reads.expect("workspace reads queued behind check or general");
        for response in [map, graph, context, contract, revisions, git] {
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn check_warms_shared_index_for_context_and_scan_without_relowering() {
        let repo = fixture_repo();
        let state = Arc::new(test_state(&repo, Path::new(UNUSED_SOCKET), None, false));
        let (addr, server) = serve_http(&state).await;

        let check = http_get(addr, "/api/w/self/check").await;
        assert!(check.starts_with("HTTP/1.1 200"), "{check}");
        let (_, lowerings_after_check) = state
            .run_check("self", |engine| Ok(engine.lowering_count()))
            .await
            .unwrap_or_else(|err| panic!("check slot failed: {}", err.message));
        assert!(lowerings_after_check >= 1);

        let (context, contract, scan) = tokio::join!(
            http_get(addr, "/api/w/self/context/component.fixture"),
            http_get(addr, "/api/w/self/contract?file=src/lib.rs"),
            http_get(addr, "/api/w/self/scan"),
        );
        for response in [context, contract, scan] {
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        let (_, lowerings_after_reads) = state
            .run_engine("self", |engine| Ok(engine.lowering_count()))
            .await
            .unwrap_or_else(|err| panic!("general slot failed: {}", err.message));
        assert_eq!(lowerings_after_reads, lowerings_after_check);
        server.abort();
    }

    #[tokio::test]
    async fn http_router_serves_the_model_reports_and_has_no_card_route() {
        let repo = fixture_repo();
        let (addr, server) = workspace_api(&repo).await;
        let map: ael_engine::MapReport = get_api_json(addr, "/api/w/self/map", 200).await;
        assert_eq!(map.components[0].id, "fixture");
        assert_eq!(map.components[0].owns, ["src/**"]);
        server.abort();

        let (addr, server) = workspace_api(&repo).await;
        let scan: ael_engine::RepoScan = get_api_json(addr, "/api/w/self/scan", 200).await;
        assert!(
            scan.groups.items.iter().any(|group| group.group == "src"),
            "{scan:?}"
        );
        let response = http_get(addr, "/api/w/self/card").await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        server.abort();
    }

    #[tokio::test]
    async fn http_router_serves_existing_and_prospective_edit_contracts() {
        let repo = fixture_repo();
        repo.write("crates/ael-model/src/lib.rs", "pub fn model() {}\n");
        let (addr, server) = workspace_api(&repo).await;
        for (file, exists) in [
            ("crates/ael-model/src/lib.rs", true),
            ("crates/ael-model/src/new_prospective.rs", false),
        ] {
            let batch: ael_engine::EditContractBatch =
                get_api_json(addr, &format!("/api/w/self/contract?file={file}"), 200).await;
            let [
                ael_engine::EditContractItem::Ok {
                    file: reported,
                    contract,
                },
            ] = batch.items.as_slice()
            else {
                panic!("expected one successful contract: {batch:?}");
            };
            assert_eq!(reported, file);
            assert_eq!(contract.exists, exists);
        }
        server.abort();
    }

    #[tokio::test]
    async fn http_router_rejects_contract_paths_outside_the_workspace() {
        let repo = fixture_repo();
        let outside = tempfile::TempDir::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), repo.root().join("outside")).unwrap();
        let (addr, server) = workspace_api(&repo).await;
        for file in ["../etc/passwd", "outside/prospective.rs"] {
            let body: Value =
                get_api_json(addr, &format!("/api/w/self/contract?file={file}"), 400).await;
            assert_eq!(body["error"]["code"], "bad_request");
        }
        server.abort();
    }

    /// Serve `repo` on an in-process UDS router; the returned guard shuts it down on drop.
    struct UdsServer {
        client: DaemonClient,
        shutdown: Arc<Notify>,
        task: tokio::task::JoinHandle<()>,
        _sock_dir: tempfile::TempDir,
    }

    impl Drop for UdsServer {
        fn drop(&mut self) {
            self.shutdown.notify_waiters();
        }
    }

    fn serve_uds(repo: &TestRepo) -> UdsServer {
        let sock_dir = tempfile::TempDir::new().unwrap();
        let sock_path = sock_dir.path().join("ael.sock");
        let state = Arc::new(test_state(repo, &sock_path, None, false));
        let shutdown = Arc::clone(&state.shutdown);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = Arc::clone(&shutdown);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_uds_router(state))
                .with_graceful_shutdown(async move { stop.notified().await })
                .await;
        });
        UdsServer {
            client: DaemonClient::new(sock_path),
            shutdown,
            task,
            _sock_dir: sock_dir,
        }
    }

    #[tokio::test]
    async fn api_context_by_key_serves_the_envelope_and_optional_markdown() {
        let repo = fixture_repo();
        let server = serve_uds(&repo);

        // Bare shape: the envelope only, full by default.
        let bare: Value = server
            .client
            .get_json("/api/w/self/context/component.fixture")
            .await
            .unwrap();
        assert!(bare.get("markdown").is_none());
        assert_eq!(bare["scope"], "full");
        assert_eq!(bare["roots"][0]["id"], "fixture");

        // `format=markdown` adds the rendered inspect output next to the same envelope.
        let rendered: Value = server
            .client
            .get_json("/api/w/self/context/component.fixture?scope=essential&format=markdown")
            .await
            .unwrap();
        assert_eq!(rendered["envelope"]["scope"], "essential");
        assert_eq!(rendered["envelope"]["roots"][0]["id"], "fixture");
        let markdown = rendered["markdown"].as_str().unwrap();
        assert!(
            markdown.starts_with("# Component `component.fixture`"),
            "{markdown}"
        );
    }

    #[tokio::test]
    async fn api_context_requires_entity_keys() {
        let repo = fixture_repo();
        let server = serve_uds(&repo);
        for query in [
            "context?path=src/lib.rs&format=markdown",
            "context?scope=full",
        ] {
            let err = server
                .client
                .get_json::<Value>(&format!("/api/w/self/{query}"))
                .await
                .unwrap_err();
            assert!(format!("{err:#}").contains("key required"), "{err:#}");
        }
    }

    #[tokio::test]
    async fn api_context_accepts_several_entity_keys() {
        let repo = fixture_repo();
        let server = serve_uds(&repo);
        let resp: Value = server
            .client
            .get_json(
                "/api/w/self/context?key=component.fixture&key=operation.fixture::tick&snippets=false",
            )
            .await
            .unwrap();
        assert_eq!(resp["roots"].as_array().map(Vec::len), Some(2));
        assert!(
            resp.get("snippets")
                .is_none_or(|s| s.as_array().is_some_and(Vec::is_empty))
        );
    }

    #[tokio::test]
    async fn api_diff_markdown_carries_the_gated_review() {
        let repo = fixture_repo();
        let server = serve_uds(&repo);
        let resp: Value = server
            .client
            .get_json("/api/w/self/diff?format=markdown")
            .await
            .unwrap();
        assert_eq!(resp["report"]["base"], "HEAD");
        let markdown = resp["markdown"].as_str().unwrap();
        assert!(markdown.starts_with("# AEL change review"), "{markdown}");
        assert!(markdown.contains("**Gate:** PASS"), "{markdown}");
    }

    #[tokio::test]
    async fn api_check_reports_strictness_without_a_role() {
        let repo = fixture_repo();
        let server = serve_uds(&repo);
        let resp: Value = server
            .client
            .get_json("/api/w/self/check?strict=true&base=HEAD")
            .await
            .unwrap();
        assert!(resp.get("role").is_none(), "{resp}");
        assert_eq!(resp["strict"], true);
        assert_eq!(resp["status"], "evaluated");
        let err = server
            .client
            .get_json::<Value>("/api/w/self/check?strict=maybe")
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("strict must be"), "{err:#}");
    }

    #[tokio::test]
    async fn api_revisions_lists_branches_and_head_commits() {
        let repo = fixture_repo();
        let server = serve_uds(&repo);
        let resp: Value = server
            .client
            .get_json("/api/w/self/revisions")
            .await
            .unwrap();
        assert_eq!(resp["branches"].as_array().map(Vec::len), Some(1));
        assert_eq!(resp["commits"][0]["subject"], "init");
        assert_eq!(resp["tags"], json!([]));
    }

    #[tokio::test]
    async fn in_process_uds_router_handles_concurrent_requests_on_shared_engine() {
        let repo = fixture_repo();
        let mut server = serve_uds(&repo);
        let client = server.client.clone();
        let mut handles = Vec::new();
        for i in 0..8 {
            let c = client.clone();
            handles.push(tokio::spawn(async move {
                match i % 4 {
                    0 => {
                        let resp: Value = c
                            .post_json_rpc("/_cli/check", &CheckOptions::default())
                            .await
                            .unwrap();
                        assert_eq!(resp["status"], "evaluated");
                    }
                    1 => {
                        let resp: Value = c
                            .post_json_rpc("/_cli/show", &CliShowRequest { kind: None })
                            .await
                            .unwrap();
                        assert_eq!(resp["matches"].as_array().map(Vec::len), Some(2));
                    }
                    2 => {
                        let resp: Value = c.get_json("/api/w/self/graph").await.unwrap();
                        assert_eq!(resp["matches"].as_array().map(Vec::len), Some(2));
                    }
                    _ => {
                        let info = c.health().await.unwrap();
                        assert_eq!(info.binary_id, "test-bin");
                    }
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        client.shutdown().await.unwrap();
        (&mut server.task).await.unwrap();
    }

    #[tokio::test]
    async fn in_process_http_router_blocks_symlink_escape_under_ui_dir() {
        let repo = fixture_repo();
        let ui_dir = tempfile::TempDir::new().unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(ui_dir.path().join("index.html"), "<html>SPA</html>").unwrap();
        std::fs::create_dir_all(ui_dir.path().join("assets")).unwrap();
        std::fs::write(ui_dir.path().join("assets/app.js"), "ok();\n").unwrap();
        let secret = outside.path().join("secret.js");
        std::fs::write(&secret, "TOP_SECRET_KEY\n").unwrap();
        std::os::unix::fs::symlink(&secret, ui_dir.path().join("assets/escape.js")).unwrap();

        let ui_dir = Some(ui_dir.path().to_path_buf());
        let state = Arc::new(test_state(&repo, Path::new(UNUSED_SOCKET), ui_dir, false));
        let (addr, server) = serve_http(&state).await;

        let ok_resp = http_get(addr, "/assets/app.js").await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"), "{ok_resp}");
        assert!(ok_resp.contains("ok();"));

        let escape_resp = http_get(addr, "/assets/escape.js").await;
        assert!(escape_resp.starts_with("HTTP/1.1 403"), "{escape_resp}");
        assert!(
            !escape_resp.contains("TOP_SECRET_KEY"),
            "symlink escape leaked secret: {escape_resp}"
        );

        state.request_shutdown();
        server.await.unwrap();
    }
}
