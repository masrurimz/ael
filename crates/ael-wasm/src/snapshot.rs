use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use ael_model::paths::{OwnerGlobSet, RepoRelPath};
use ael_model::views::context::{ContextNeighborhood, ForbiddenOrigins};
use ael_model::views::contract::{
    ContractEvidence, ContractObligations, EditContractFrame, FileBindings, FileObligationInputs,
    SymbolBindings,
};
use ael_model::views::one_line;
use ael_model::{
    AgentDiagnostic, BoundVerifierDto, Change, ChangeReport, CheckPhases, ContextEnvelope,
    ContextScope, ContractNoteCode, ContractNoteDto, CorpusStatus, CoverageSummary, Diagnostic,
    EditContractBatch, EditContractItem, Entity, EntityKey, EntityKind, FileKind, GitHistoryStatus,
    GitRevisions, GitState, Graph, HistoryGitProvenance, HistoryReport, MapPinStatus, MapReport,
    OwnershipOutcome, PhaseState, RenderedContext, ShowEntityDetail, SourceLoc, VerifierRef,
    Workspace,
};
use serde::Serialize;
use walkdir::WalkDir;

/// Git metadata supplied by the caller (for example, resolved GitHub branch and commit SHA).
#[derive(Debug, Clone, Default)]
pub struct GitMetadata {
    pub branch: Option<String>,
    pub head: Option<String>,
}

/// Complete schema-compliant Workbench bundle emitted by `ael-wasm`.
#[derive(Debug, Serialize)]
pub struct WorkbenchBundle {
    pub graph: GraphReport,
    pub map: MapReport,
    pub check: CheckReport,
    pub scan: RepoScan,
    pub revisions: GitRevisions,
    pub git: GitState,
    pub anchors: Vec<serde_json::Value>,
    pub index: SnapshotIndex,
    pub entities: Vec<EntitySnapshot>,
    pub files: Vec<FileSnapshot>,
    pub sources: BTreeMap<usize, Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct SnapshotIndex {
    pub entities: BTreeMap<String, usize>,
    pub files: BTreeMap<String, FileIndexEntry>,
}

#[derive(Debug, Serialize)]
pub struct FileIndexEntry {
    pub index: usize,
    #[serde(rename = "hasSource")]
    pub has_source: bool,
}

#[derive(Debug, Serialize)]
pub struct EntitySnapshot {
    pub context: RenderedContext,
    pub essential: Vec<String>,
    pub history: HistoryReport,
}

#[derive(Debug, Serialize)]
pub struct FileSnapshot {
    pub contract: EditContractBatch,
}

// ---------------------------------------------------------------------------
// Wire DTOs matching ael-engine::schema Draft 2020-12 strict JSON Schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct GraphReport {
    view: &'static str,
    query: String,
    matches: Vec<ShowEntityDetail>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    compile_errors: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CheckReport {
    phases: CheckPhases,
    strict: bool,
    status: &'static str,
    entities: usize,
    active_changes: Vec<Change>,
    #[serde(flatten)]
    change_report: ChangeReport,
    diagnostics: Vec<AgentDiagnostic>,
    coverage: CoverageSummary,
    #[serde(skip_serializing_if = "String::is_empty")]
    coverage_label: String,
    resolved_verifiers: usize,
    total_verifiers: usize,
}

#[derive(Debug, Default, Serialize)]
struct EmptyFindings {
    total: usize,
    items: Vec<serde_json::Value>,
}

#[derive(Debug, Default, Serialize)]
struct EmptyManifestFacts {}

#[derive(Debug, Serialize)]
pub struct RepoScan {
    group_by: &'static str,
    languages: Vec<String>,
    file_count: usize,
    total_lines: usize,
    public_type_count: usize,
    public_fn_count: usize,
    has_c_files: bool,
    git: GitHistoryStatus,
    manifests: EmptyManifestFacts,
    build_units: EmptyFindings,
    groups: EmptyFindings,
    one_way_edges: EmptyFindings,
    external_imports: EmptyFindings,
    hotspots: EmptyFindings,
    cochanges: EmptyFindings,
}

// ---------------------------------------------------------------------------
// Bundle builder
// ---------------------------------------------------------------------------

pub(crate) fn build_bundle(root: &Path, ws: &Workspace, git: GitMetadata) -> WorkbenchBundle {
    let mut map = MapReport::from_workspace(ws, MapPinStatus::Missing);
    let projection = SnapshotProjection {
        root,
        ws,
        compile_errors: ws
            .compile_error_messages()
            .into_iter()
            .map(|msg| SnapshotProjection::relative_text(&msg, root))
            .collect(),
        forbidden_origins: ws.graph.forbidden_component_origins(),
        globs: OwnerGlobSet::compile(&ws.graph),
        corpus_status: map.corpus_status,
    };
    if let Some(sys) = map.context.system.as_mut() {
        sys.loc = projection.relative_loc(sys.loc.as_ref());
    }
    for term in &mut map.context.terms {
        term.loc = projection.relative_loc(term.loc.as_ref());
    }

    let mut entity_index = BTreeMap::new();
    let mut entities = Vec::with_capacity(ws.graph.entities.len());
    let mut files = collect_spec_files(root);
    let mut bindings_by_file = BTreeMap::<&str, DeclaredBindings>::new();

    for (idx, entity) in ws.graph.entities.values().enumerate() {
        let key = entity.key.to_string();
        entity_index.insert(key, idx);

        let (context, essential) = projection.entity_context(entity);
        let history = projection.entity_history(entity);
        entities.push(EntitySnapshot {
            context,
            essential,
            history,
        });

        let Some(binding) = ws.graph.impl_bindings.get(&entity.key) else {
            continue;
        };
        if entity.key.kind.is_anchorable() {
            // Without a source index, only code anchors naming their file have a location.
            for file in binding.file_refs() {
                bindings_by_file.entry(&file.path).or_default().whole.bind(
                    &entity.key,
                    None,
                    file.purpose.as_deref(),
                );
            }
            for sym in binding.symbol_refs() {
                if let Some(file) = sym.file.as_deref() {
                    bindings_by_file
                        .entry(file)
                        .or_default()
                        .symbols
                        .entry(&sym.name)
                        .or_default()
                        .bind(&entity.key, sym.purpose.as_deref());
                }
            }
        }
        for verifier in &binding.verifiers {
            if let Some(file) = verifier.file_path() {
                bindings_by_file
                    .entry(file)
                    .or_default()
                    .verifiers
                    .push((&entity.key, verifier));
            }
        }
    }

    files.extend(bindings_by_file.keys().map(|file| (*file).to_owned()));
    let mut file_index = BTreeMap::new();
    let mut file_bundles = Vec::with_capacity(files.len());
    let mut sources = BTreeMap::new();

    for file in files {
        let idx = file_bundles.len();
        let source_lines = read_spec_source_lines(root, &file);
        let has_source = source_lines.is_some();
        if let Some(lines) = source_lines {
            sources.insert(idx, lines);
        }
        let contract = projection.file_contract(
            &file,
            bindings_by_file.remove(file.as_str()).unwrap_or_default(),
            has_source,
        );
        file_index.insert(
            file,
            FileIndexEntry {
                index: idx,
                has_source,
            },
        );
        file_bundles.push(FileSnapshot { contract });
    }

    WorkbenchBundle {
        graph: projection.graph_report(),
        map,
        check: projection.check_report(),
        scan: RepoScan {
            group_by: "dir",
            languages: Vec::new(),
            file_count: 0,
            total_lines: 0,
            public_type_count: 0,
            public_fn_count: 0,
            has_c_files: false,
            git: GitHistoryStatus::default(),
            manifests: EmptyManifestFacts::default(),
            build_units: EmptyFindings::default(),
            groups: EmptyFindings::default(),
            one_way_edges: EmptyFindings::default(),
            external_imports: EmptyFindings::default(),
            hotspots: EmptyFindings::default(),
            cochanges: EmptyFindings::default(),
        },
        revisions: GitRevisions::default(),
        git: GitState {
            branch: git.branch,
            head: git.head,
            dirty: false,
        },
        anchors: Vec::new(),
        index: SnapshotIndex {
            entities: entity_index,
            files: file_index,
        },
        entities,
        files: file_bundles,
        sources,
    }
}

struct SnapshotProjection<'a> {
    root: &'a Path,
    ws: &'a Workspace,
    compile_errors: Vec<String>,
    forbidden_origins: ForbiddenOrigins,
    globs: OwnerGlobSet<'a>,
    corpus_status: CorpusStatus,
}

impl SnapshotProjection<'_> {
    fn relative_loc(&self, loc: Option<&SourceLoc>) -> Option<SourceLoc> {
        loc.map(|loc| SourceLoc {
            file: loc
                .file
                .strip_prefix(self.root)
                .unwrap_or(&loc.file)
                .to_path_buf(),
            line: loc.line,
        })
    }

    fn relative_entity(&self, entity: &Entity) -> Entity {
        let mut cloned = entity.clone();
        cloned.loc = self.relative_loc(entity.loc.as_ref());
        cloned
    }

    fn relative_text(text: &str, root: &Path) -> String {
        let root = root.to_string_lossy();
        if root.is_empty() {
            return text.to_owned();
        }
        let root = root.trim_end_matches('/');
        let needle = if root.is_empty() { "/" } else { root };
        let mut out = String::new();
        let mut start = 0;
        // A diagnostic can contain several paths, or a sibling with the same prefix.
        for (i, _) in text.match_indices(needle) {
            if i != 0 && !text[..i].ends_with(|c: char| c.is_whitespace() || "`'\"(:=".contains(c))
            {
                continue;
            }
            let end = i + root.len();
            let rest = &text[end..];
            if rest.starts_with('/') {
                out.push_str(&text[start..i]);
                start = end + 1;
            } else if rest.is_empty()
                || rest.starts_with(|c: char| c.is_whitespace() || "`'\"),:".contains(c))
            {
                out.push_str(&text[start..i]);
                out.push('.');
                start = end;
            }
        }
        out.push_str(&text[start..]);
        out
    }

    fn graph_report(&self) -> GraphReport {
        let graph = &self.ws.graph;
        let matches = graph
            .entities
            .values()
            .map(|entity| {
                let mut detail = ShowEntityDetail::from_graph(graph, entity);
                detail.entity.loc = self.relative_loc(detail.entity.loc.as_ref());
                detail
            })
            .collect();

        GraphReport {
            view: "query",
            query: String::new(),
            matches,
            compile_errors: self.compile_errors.clone(),
        }
    }

    fn check_report(&self) -> CheckReport {
        let ws = self.ws;
        let mut raw: Vec<Diagnostic> = ws.graph.diagnostics.clone();
        raw.extend_from_slice(&self.globs.diagnostics);
        raw.extend(ws.validate_changes());
        raw.extend(ws.evaluate_challenged_assumptions());
        for diag in &mut raw {
            diag.loc = self.relative_loc(diag.loc.as_ref());
            diag.message = Self::relative_text(&diag.message, self.root);
        }
        let change_report = ws.apply_waivers(&mut raw);
        let diagnostics = ws.graph.enrich_diagnostics(&raw);
        let total_verifiers = ws
            .graph
            .impl_bindings
            .values()
            .map(|b| b.verifiers.len())
            .sum();

        CheckReport {
            phases: CheckPhases {
                spec_compile: PhaseState::Ran,
                static_graph: PhaseState::Ran,
                code_boundaries: PhaseState::Inapplicable,
                drift_and_pins: PhaseState::Inapplicable,
            },
            strict: false,
            status: "evaluated",
            entities: ws.graph.entities.len(),
            active_changes: ws.active_changes.clone(),
            change_report,
            diagnostics,
            coverage: CoverageSummary::default(),
            coverage_label: String::new(),
            resolved_verifiers: 0,
            total_verifiers,
        }
    }

    fn entity_context(&self, seed: &Entity) -> (RenderedContext, Vec<String>) {
        let graph = &self.ws.graph;
        let root_keys: BTreeSet<EntityKey> = BTreeSet::from([seed.key.clone()]);
        let mut neighborhood = ContextNeighborhood::new(graph, root_keys);
        let essential = neighborhood
            .keys(ContextScope::Essential)
            .map(ToString::to_string)
            .collect();
        let mut envelope = neighborhood.project(
            graph,
            &self.forbidden_origins,
            ContextScope::Full,
            |entity| self.relative_entity(entity),
        );
        envelope.compile_errors = self.compile_errors.clone();
        let markdown = render_context_markdown(seed, &envelope);

        (RenderedContext { envelope, markdown }, essential)
    }

    fn entity_history(&self, entity: &Entity) -> HistoryReport {
        HistoryReport::from_entity(
            self.ws,
            entity,
            self.relative_loc(entity.loc.as_ref()),
            HistoryGitProvenance::Unavailable(
                "Git provenance runs locally with the AEL CLI (`ael history`).".to_owned(),
            ),
            self.compile_errors.clone(),
        )
    }

    fn file_contract(
        &self,
        file: &str,
        bindings: DeclaredBindings<'_>,
        exists: bool,
    ) -> EditContractBatch {
        let graph = &self.ws.graph;
        let DeclaredBindings {
            symbols,
            whole,
            verifiers,
        } = bindings;
        let mut local = whole;
        local
            .entities
            .extend(symbols.values().flat_map(SymbolBindings::owners));
        let anchors = symbols
            .into_iter()
            .map(|(name, bindings)| bindings.anchor(name.to_owned()))
            .collect();
        let matches = self.globs.matches(file);
        let owner_keys = matches.keys().copied().collect();
        let primary_owners = self.globs.primary_matches(file);
        let verified_entities: Vec<_> = verifiers.iter().map(|&(key, _)| key).collect();
        let obligations = ContractObligations::derive(
            graph,
            FileObligationInputs {
                owners: &owner_keys,
                local,
                verified_entities: &verified_entities,
                forbid_owners: Some(&primary_owners),
                forbidden_origins: Some(&self.forbidden_origins),
                evidence: ContractEvidence::DeclaredOnly,
            },
        );
        let owners: Vec<_> = matches
            .into_iter()
            .filter_map(|(key, glob)| obligations.scope.owner(graph, key, Some(glob)))
            .collect();
        let kind = if file.starts_with(".ael/") {
            FileKind::Other
        } else if file
            .split('/')
            .any(|part| matches!(part, "test" | "tests" | "bench" | "benches"))
        {
            FileKind::Test
        } else {
            FileKind::Source
        };
        let verifiers = BoundVerifierDto::for_file(
            kind,
            || declared_verifiers(graph, obligations.direct_verifier_owners()),
            || {
                verifiers
                    .into_iter()
                    .map(|(key, verifier)| BoundVerifierDto::declared(key, verifier))
                    .collect()
            },
        );
        let component_verifiers =
            declared_verifiers(graph, obligations.component_verifier_owners());

        let mut notes = Vec::new();
        if !exists {
            notes.push(ContractNoteDto {
                code: ContractNoteCode::SourceUnavailable,
                message: "This snapshot has no source for the declared path.".to_owned(),
            });
        }

        let contract = obligations.into_edit_contract(EditContractFrame {
            canonical: file.to_owned(),
            resolution_note: None,
            requirements: Vec::new(),
            ownership: if exists {
                OwnershipOutcome::NonSource
            } else {
                OwnershipOutcome::SourceUnavailable
            },
            kind,
            exists,
            owners,
            symbol_owners: Vec::new(),
            // This compiler has the spec and its declared paths, but no production import index.
            boundaries_enforced: false,
            anchors,
            verifiers,
            component_verifiers,
            tests: Vec::new(),
            under_test: Vec::new(),
            notes,
        });
        EditContractBatch {
            corpus_status: self.corpus_status,
            items: vec![EditContractItem::Ok {
                file: file.to_owned(),
                contract: Box::new(contract),
            }],
        }
    }
}

fn render_context_markdown(seed: &Entity, envelope: &ContextEnvelope) -> String {
    let mut out = String::new();
    if !envelope.compile_errors.is_empty() {
        let _ = writeln!(
            out,
            "> Warning: {} compile error(s) in `.ael/`; context is partial.\n",
            envelope.compile_errors.len()
        );
    }
    let _ = writeln!(out, "# Context: `{}`\n", seed.key);
    let _ = writeln!(out, "**{}** — {}\n", seed.title, one_line(&seed.statement));

    if let Some(forbids) = envelope.effective_forbids.get(&seed.key)
        && !forbids.is_empty()
    {
        out.push_str("## Must not violate\n\n");
        for forbid in forbids {
            let _ = write!(out, "- Forbids `{}`", forbid.target);
            if let Some(reason) = &forbid.reason {
                let _ = write!(out, " — {reason}");
            }
            out.push('\n');
        }
        out.push('\n');
    }

    let rules: Vec<&Entity> = envelope
        .entities
        .iter()
        .filter(|e| matches!(e.key.kind, EntityKind::Invariant | EntityKind::Constraint))
        .collect();
    if !rules.is_empty() {
        out.push_str("## Rules in scope\n\n");
        for rule in rules {
            let _ = writeln!(
                out,
                "- `{}` ({}): {}",
                rule.key,
                rule.title,
                one_line(&rule.statement)
            );
        }
        out.push('\n');
    }

    let decisions: Vec<&Entity> = envelope
        .entities
        .iter()
        .filter(|e| e.key.kind == EntityKind::Decision)
        .collect();
    if !decisions.is_empty() {
        out.push_str("## Governing decisions\n\n");
        for dec in decisions {
            let _ = writeln!(
                out,
                "- `{}` ({}): {}",
                dec.key,
                dec.title,
                one_line(&dec.statement)
            );
        }
        out.push('\n');
    }

    out
}

// ---------------------------------------------------------------------------
// File discovery and glob-based spec-level edit contracts
// ---------------------------------------------------------------------------

fn collect_spec_files(root: &Path) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let ael_dir = root.join(".ael");
    if !ael_dir.is_dir() {
        return files;
    }
    for entry in WalkDir::new(&ael_dir)
        .follow_links(false)
        .follow_root_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with('.'))
        })
    {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.path().extension().and_then(|s| s.to_str()) != Some("k") {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(root)
            && let Some(file) = rel.to_str()
        {
            files.insert(file.replace(std::path::MAIN_SEPARATOR, "/"));
        }
    }
    files
}

fn read_spec_source_lines(root: &Path, file: &str) -> Option<Vec<String>> {
    let path = RepoRelPath::try_new(file).ok()?;
    let relative = path.as_ref().strip_prefix(".ael/")?;
    if relative.starts_with(".gen/") || relative == ".gen" {
        return None;
    }
    // A binding can name a file that was never encountered during discovery.
    let mut disk_path = root.to_owned();
    let (parent, name) = path.as_ref().rsplit_once('/')?;
    for part in parent.split('/') {
        disk_path.push(part);
        if !fs::symlink_metadata(&disk_path).ok()?.is_dir() {
            return None;
        }
    }
    disk_path.push(name);
    if !fs::symlink_metadata(&disk_path).ok()?.is_file() {
        return None;
    }
    let text = fs::read_to_string(disk_path).ok()?;
    Some(text.split('\n').map(ToOwned::to_owned).collect())
}

#[derive(Default)]
struct DeclaredBindings<'a> {
    symbols: BTreeMap<&'a str, SymbolBindings<'a>>,
    whole: FileBindings<'a>,
    verifiers: Vec<(&'a EntityKey, &'a VerifierRef)>,
}

fn declared_verifiers<'a>(
    graph: &Graph,
    owners: impl Iterator<Item = &'a EntityKey>,
) -> Vec<BoundVerifierDto> {
    owners
        .flat_map(|owner| {
            graph
                .verifier_refs(owner)
                .iter()
                .map(move |v| BoundVerifierDto::declared(owner, v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ael_engine::schema::schema_by_name;
    use ael_model::Effect;
    use ael_testkit::TestRepo;
    use ael_testkit::matches_schema;

    fn assert_matches_registered_schema(name: &str, value: impl Serialize) {
        let schema = schema_by_name(name).unwrap_or_else(|| panic!("missing schema {name}"));
        let wire = serde_json::to_value(value).expect("serialize wire");
        assert!(
            matches_schema(&schema, &schema, &wire),
            "{name} failed schema validation:\n{wire:#}"
        );
    }

    #[test]
    fn context_matches_native_inclusive_footprints_and_gates() {
        use ael_engine::{ContextOptions, Engine, EngineConfig};

        let repo = TestRepo::non_git();
        repo.with_kcl_mod("demo", &[]).spec(
            "system.k",
            r#"import ael
import ael.ref

core = ref.component("core")
ael.Component("core") { title = "Core", statement = "Reads data." }
ael.State(core, "index") { title = "Index", statement = "Lookup keys.", form = "model" }
ael.State(core, "data") { title = "Data", statement = "Records.", form = "model" }
ael.Config(core, "mode") { title = "Mode", statement = "Select storage." }
ael.Operation(core, "lookup") {
    title = "Lookup", statement = "Find a record."
    reads = [core.state("index")]
    calls = [core.operation("fetch")]
}
ael.Operation(core, "fetch") {
    title = "Fetch", statement = "Read storage."
    reads = [core.state("data")]
    when = [ael.ConfigGate { config = core.config("mode"), any_of = ["disk"] }]
}
ael.Operation(core, "idle") { title = "Idle", statement = "Wait." }
"#,
        );
        let bundle = crate::build_workbench_bundle(repo.root(), GitMetadata::default()).unwrap();
        let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
        for query in ["operation.core::lookup", "operation.core::idle"] {
            let native = engine
                .context(&[query.into()], &ContextOptions::default())
                .unwrap();
            let snapshot = &bundle.entities[bundle.index.entities[query]]
                .context
                .envelope;
            let root = &native.operation_footprints[0];
            if query == "operation.core::lookup" {
                assert_eq!(root.direct_reads.len(), 1);
                assert_eq!(root.transitive_reads.len(), 2);
                assert!(root.direct_reads.is_subset(&root.transitive_reads));
                assert_eq!(root.config_gates.len(), 1);
                assert_eq!(native.config_gates[0].entity, root.operation);
                assert_eq!(native.config_gates[0].gates, root.config_gates);
            }
            assert_eq!(snapshot.operation_footprints, native.operation_footprints);
            assert_eq!(snapshot.config_gates, native.config_gates);
        }
    }

    #[test]
    fn wasm_bundle_matches_every_registered_workbench_schema() {
        let repo = TestRepo::new();
        repo.with_kcl_mod("demo", &[]).spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("core") {
    title = "Core"
    statement = "Core domain logic."
    forbids = [ref.component("web")]
}

ael.Component("web") {
    title = "Web"
    statement = "HTTP surface."
    uses = [ref.component("core")]
}

ael.Invariant("no_cycles") {
    title = "No cycles"
    category = "safety"
    statement = "Core never depends on Web."
    scope = [ref.component("core")]
}

ael.Decision("dec_split") {
    title = "Split core and web"
    statement = "Keep core independent of HTTP."
    rationale = "Enables browser WASM compilation."
    affects = [ref.component("core")]
    rejected_alternatives = {"monolith": "Pulls HTTP into WASM."}
}

impl.Bind(ref.component("core")) {
    code = [impl.glob("src/core/**"), impl.file("src/core/lib.rs")]
}
"#,
        );

        let bundle = crate::build_workbench_bundle(
            repo.root(),
            GitMetadata {
                branch: Some("main".to_owned()),
                head: Some("a".repeat(40)),
            },
        )
        .expect("build bundle");

        assert_matches_registered_schema("ShowReport", &bundle.graph);
        assert_matches_registered_schema("MapReport", &bundle.map);
        assert_matches_registered_schema("CheckReport", &bundle.check);
        assert_matches_registered_schema("RepoScan", &bundle.scan);
        assert_matches_registered_schema("GitRevisions", &bundle.revisions);
        assert_matches_registered_schema("GitState", &bundle.git);
        assert_eq!(bundle.map.pin_status, MapPinStatus::Missing);
        assert_eq!(bundle.check.phases.drift_and_pins, PhaseState::Inapplicable);

        let core = &bundle.entities[bundle.index.entities["component.core"]];
        assert_eq!(core.essential[0], "component.core");
        assert!(
            core.essential
                .iter()
                .any(|key| key == "invariant.no_cycles")
        );
        assert!(core.essential.iter().any(|key| key == "decision.dec_split"));
        assert!(!core.essential.iter().any(|key| key == "component.web"));

        assert_eq!(bundle.entities.len(), 4);
        for entity in &bundle.entities {
            assert_matches_registered_schema("RenderedContext", &entity.context);
            assert_matches_registered_schema("HistoryReport", &entity.history);
            assert!(!entity.essential.is_empty());
        }

        assert!(bundle.index.files.contains_key(".ael/system.k"));
        assert!(bundle.index.files.contains_key("src/core/lib.rs"));
        assert!(bundle.index.files[".ael/system.k"].has_source);
        assert!(!bundle.index.files["src/core/lib.rs"].has_source);
        for file in &bundle.files {
            assert_matches_registered_schema("EditContractBatch", &file.contract);
        }
    }

    #[test]
    fn file_contract_keeps_explicit_symbol_bindings_without_claiming_source_resolution() {
        let repo = TestRepo::non_git();
        repo.with_kcl_mod("shared", &[]).spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("queue") { title = "Queue", statement = "Accepts jobs.", uses = [ref.component("store")] }
ael.Component("store") { title = "Store", statement = "Store jobs." }
ael.Operation(ref.component("store"), "put") {
    title = "Put", statement = "Save a job.", effects = ["io"]
}
ael.Requirement("receipt") { title = "Receipt", statement = "Every submission gets a ticket." }
impl.Bind(ref.requirement("receipt")) { gaps = [impl.Gap { reason = "Duplicate submissions" }] }
impl.Bind(ref.component("queue")) { code = [impl.glob("src/**")] }
ael.Config(ref.component("queue"), "mode") {
    title = "Mode", statement = "Select the confirmation policy."
}
ael.Assumption("storage") {
    title = "Barriers", statement = "Syncs survive a power loss."
    if_broken = "The queue can lose confirmed jobs."
}
ael.Invariant("durable") {
    title = "Durable", statement = "Wait for sync."
    scope = [ref.component("queue").operation("enqueue")]
    assumes = [ref.assumption("storage")]
    when = [ael.ConfigGate { config = ref.component("queue").config("mode"), any_of = ["stable"] }]
}
impl.Bind(ref.invariant("durable")) {
    verifiers = [impl.file("tests/sync.rs", purpose = "A receipt survives a restart.")]
}
ael.Decision("confirm_after_sync") {
    title = "Confirmation order", statement = "Sync before sending the receipt."
    rationale = "Clients rely on the receipt after a crash."
    affects = [ref.component("store")]
    motivated_by = [ref.invariant("durable")]
}
ael.Decision("memory_only") {
    title = "Counters", statement = "Read counters from memory."
    rationale = "Polling must work when the disk is unavailable."
    affects = [ref.component("queue").operation("unrelated")]
}
ael.Operation(ref.component("queue"), "enqueue") {
    title = "Enqueue", statement = "Queue a job."
    preserves = [ref.invariant("durable")]
    satisfies = [ref.requirement("receipt")]
    effects = ["blocking"]
    calls = [ref.component("store").operation("put")]
}
ael.Flow("submit") {
    title = "Submit", statement = "Submit a job.", mode = "pipeline"
    steps = [ref.component("queue").operation("enqueue")]
    effects = { forbids = ["unsafe"] }
}
ael.Operation(ref.component("queue"), "unrelated") {
    title = "Poll", statement = "Check an in-memory counter."
    effects = { forbids = ["io"] }
}
impl.Bind(ref.component("queue").operation("unrelated")) {
    code = [impl.file("src/poll.rs", purpose = "Reads job counters."), impl.label("counter")]
    verifiers = [impl.file("tests/poll.rs")]
}
ael.Operation(ref.component("queue"), "inspect") { title = "Inspect", statement = "Look up a job." }
impl.Bind(ref.component("queue").operation("enqueue")) {
    code = [impl.symbol("route", "src/queue.rs", purpose = "Read the job."), impl.symbol("store")]
}
impl.Bind(ref.component("queue").operation("inspect")) {
    code = [impl.symbol("route", "src/queue.rs", purpose = "Read the ticket.")]
}
"#,
        );
        let bundle = crate::build_workbench_bundle(repo.root(), GitMetadata::default()).unwrap();
        let poll = &bundle.files[bundle.index.files["src/poll.rs"].index].contract;
        assert_matches_registered_schema("EditContractBatch", poll);
        let [EditContractItem::Ok { contract, .. }] = poll.items.as_slice() else {
            panic!("expected the declared file binding");
        };
        assert!(contract.anchors.is_empty());
        assert_eq!(contract.operations.len(), 1);
        let poll_wire = serde_json::to_value(contract).unwrap();
        assert!(!contract.boundaries_enforced);
        assert!(
            poll_wire["notes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|note| { note["code"] == "source_unavailable" })
        );
        let sites = poll_wire["code_bindings"].as_array().unwrap();
        assert_eq!(sites.len(), 1, "a label needs an index");
        assert_eq!(sites[0]["purpose"], "Reads job counters.");
        assert_eq!(sites[0]["entity"], "operation.queue::unrelated");
        assert_eq!(contract.verifiers[0].target, "tests/poll.rs");
        let test = &bundle.files[bundle.index.files["tests/poll.rs"].index].contract;
        let [EditContractItem::Ok { contract, .. }] = test.items.as_slice() else {
            panic!("expected the verifier file");
        };
        assert!(contract.operations.is_empty());
        assert_eq!(contract.verifiers.len(), 1);
        assert_eq!(contract.verifiers[0].target, "tests/poll.rs");
        assert!(contract.component_verifiers.is_empty());
        let entry = &bundle.index.files["src/queue.rs"];
        assert!(!entry.has_source);
        assert!(bundle.anchors.is_empty());
        let batch = &bundle.files[entry.index].contract;
        assert_matches_registered_schema("EditContractBatch", batch);
        let [EditContractItem::Ok { contract, .. }] = batch.items.as_slice() else {
            panic!("expected a file contract");
        };
        let [anchor] = contract.anchors.as_slice() else {
            panic!("only the explicit file binding applies");
        };
        assert_eq!(contract.unverified_gaps.len(), 1);
        assert_eq!(contract.unverified_gaps[0].entity, "requirement.receipt");
        assert_eq!(anchor.symbol, "route");
        assert_eq!(anchor.lines, [0, 0]);
        assert!(anchor.signature.is_none());
        assert_eq!(anchor.pin_state, ael_model::PinState::Unavailable);
        assert_eq!(
            anchor.entities,
            ["operation.queue::enqueue", "operation.queue::inspect"]
        );
        let wire = serde_json::to_value(contract).unwrap();
        let [forbid] = contract.forbidden_effects.as_slice() else {
            panic!("only the calling flow restricts this file");
        };
        assert_eq!(forbid.entity, "flow.submit");
        assert_eq!(forbid.effects, [Effect::Unsafe]);
        let enqueue = &wire["operations"]["operation.queue::enqueue"];
        assert_eq!(enqueue["direct_effects"], serde_json::json!(["blocking"]));
        assert_eq!(enqueue["satisfies"][0], "requirement.receipt");
        let store = &wire["dependencies"][0];
        assert_eq!(store["to"], "component.store");
        assert_eq!(
            store["parts"]["operation.store::put"]["declared_callers"][0],
            "operation.queue::enqueue"
        );
        assert!(store.get("observed_import_lines").is_none());
        assert!(store.get("via").is_none());
        assert_eq!(wire["invariants"][0]["when"][0]["any_of"][0], "stable");
        assert_eq!(wire["invariants"][0]["scope"], "symbol");
        assert_eq!(wire["assumptions"][0]["key"]["id"], "storage");
        let [decision] = contract.decisions.as_slice() else {
            panic!("expected the choice motivated by the local rule");
        };
        assert_eq!(decision.entity, "decision.confirm_after_sync");
        assert_eq!(decision.via, "invariant.durable");
        let related = &contract.also_in_scope;
        assert_eq!(related.decisions, ["decision.memory_only"]);
        assert_eq!(related.operations, ["operation.queue::unrelated"]);
        assert!(related.invariants.is_empty());
        let [verifier] = contract.verifiers.as_slice() else {
            panic!("expected a declared verifier");
        };
        assert_eq!(verifier.entity, "invariant.durable");
        assert_eq!(verifier.target, "tests/sync.rs");
        assert_eq!(
            verifier.purpose.as_deref(),
            Some("A receipt survives a restart.")
        );
        assert!(verifier.line.is_none());
        assert_eq!(bundle.check.resolved_verifiers, 0);
        assert_eq!(
            wire["operations"]["operation.queue::enqueue"]["preserves"][0],
            "invariant.durable"
        );
        assert_eq!(
            wire["operations"]["operation.queue::inspect"]["title"],
            "Inspect"
        );
        assert_eq!(
            wire["anchors"][0]["purposes"]["operation.queue::enqueue"][0],
            "Read the job."
        );
    }

    #[test]
    fn wasm_bundle_compiles_repo_self_model_cleanly() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let bundle = crate::build_workbench_bundle(workspace, GitMetadata::default())
            .expect("compile AEL self-model");
        assert!(bundle.graph.matches.len() >= 40);
        assert_matches_registered_schema("ShowReport", &bundle.graph);
        assert_matches_registered_schema("MapReport", &bundle.map);
        assert_matches_registered_schema("CheckReport", &bundle.check);
    }

    #[test]
    fn snapshot_preserves_source_lines() {
        let repo = TestRepo::non_git();
        for (text, lines) in [
            ("", vec![""]),
            ("a\nb", vec!["a", "b"]),
            ("a\r\n", vec!["a\r", ""]),
            ("a\n", vec!["a", ""]),
        ] {
            repo.spec("empty.k", text);
            let bundle = build_bundle(repo.root(), &Workspace::default(), GitMetadata::default());
            assert_eq!(
                bundle.sources[&bundle.index.files[".ael/empty.k"].index],
                lines
            );
        }
    }

    #[test]
    fn snapshot_restricts_declared_source_paths() {
        let repo = TestRepo::non_git();
        repo.with_kcl_mod("demo", &[]).spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref
ael.Component("core") { title = "Core", statement = "Core." }
impl.Bind(ref.component("core")) {
    code = [impl.file(".ael/sub/../../secret"), impl.file(".ael/.gen/secret"),
            impl.file(".ael//system.k"), impl.file(".ael/link"), impl.file(".ael/dir/secret")]
}
"#,
        );
        let ws = ael_kcl::load_workspace(repo.root()).unwrap();
        repo.write("secret", "hidden")
            .write(".ael/sub/marker", "")
            .write(".ael/.gen/secret", "hidden");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../secret", repo.path(".ael/link")).unwrap();
            std::os::unix::fs::symlink("..", repo.path(".ael/dir")).unwrap();
        }
        let bundle = build_bundle(repo.root(), &ws, GitMetadata::default());
        for file in [
            ".ael/sub/../../secret",
            ".ael/.gen/secret",
            ".ael//system.k",
            ".ael/link",
            ".ael/dir/secret",
        ] {
            assert!(!bundle.index.files[file].has_source, "{file}");
        }
    }

    #[test]
    fn snapshot_relativizes_only_complete_root_paths() {
        assert_eq!(
            SnapshotProjection::relative_text("at /workspace", Path::new("/workspace")),
            "at ."
        );
        assert_eq!(
            SnapshotProjection::relative_text("/.ael/a.k:1", Path::new("/")),
            ".ael/a.k:1"
        );
        assert_eq!(
            SnapshotProjection::relative_text(
                "at /workspace/a/b, /workspace_extra/c",
                Path::new("/workspace")
            ),
            "at a/b, /workspace_extra/c"
        );
    }

    #[test]
    fn rejected_globs_leave_valid_owners_visible() {
        let repo = TestRepo::non_git();
        repo.with_kcl_mod("demo", &[]).spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref
ael.Component("core") { title = "Core", statement = "Core." }
impl.Bind(ref.component("core")) {
    code = [impl.glob("src/**"), impl.glob("src/["), impl.file("src/a.rs")]
}
"#,
        );
        let bundle = crate::build_workbench_bundle(repo.root(), GitMetadata::default()).unwrap();
        let [EditContractItem::Ok { contract, .. }] = bundle.files
            [bundle.index.files["src/a.rs"].index]
            .contract
            .items
            .as_slice()
        else {
            panic!("missing contract")
        };
        assert_eq!(contract.owners[0].glob, "src/**");
        assert!(
            bundle
                .check
                .diagnostics
                .iter()
                .any(|d| d.rule == ael_model::Rule::SpecInvalidBind && d.message.contains("src/["))
        );
    }

    #[test]
    fn wasm_bundle_includes_workspace_context_matching_map_schema() {
        let repo = TestRepo::non_git();
        repo.with_kcl_mod("ctx_wasm", &[]).spec(
            "context.k",
            r#"import ael

ael.System {
    title = "Gorilla Mux"
    statement = "HTTP request router and URL matcher."
    description = "Matches incoming requests and builds URLs in reverse."
}

ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route."
    avoid = ["URL formatting"]
}
"#,
        );
        let bundle = crate::build_workbench_bundle(repo.root(), GitMetadata::default()).unwrap();
        assert_eq!(bundle.map.system, "Gorilla Mux");
        assert_eq!(
            bundle
                .map
                .context
                .system
                .as_ref()
                .unwrap()
                .loc
                .as_ref()
                .unwrap()
                .file,
            Path::new(".ael/context.k")
        );
        assert_eq!(bundle.map.context.terms.len(), 1);
        assert_eq!(bundle.map.context.terms[0].title, "Reverse routing");
        assert_eq!(bundle.map.context.terms[0].avoid, ["URL formatting"]);

        assert_matches_registered_schema("MapReport", &bundle.map);
    }
}
