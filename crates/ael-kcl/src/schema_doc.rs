//! Live KCL schema documentation extractor over embedded `ONTOLOGY_FILES` and `PACK_FILES`.
//!
//! Parses every embedded `.k` file with `kcl-parser`, extracts KCL's native NumPy/reST schema
//! docstrings (`Attributes` and `Examples` sections) alongside type-alias comments, and renders
//! deterministic Markdown/JSON references that never drift from `schema/**/*.k`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::OnceLock;

use ael_model::views::one_line;
use itertools::Itertools as _;
use kcl_ast::ast::{
    Arguments, BasicType, Expr, LambdaExpr, LiteralType, Module, Node, SchemaStmt, Stmt, Type,
};
use kcl_parser::parse_file_force_errors;
use serde::{Deserialize, Serialize};

use crate::codegen::{ONTOLOGY_FILES, PACK_FILES};

/// Complete extracted schema reference across all embedded AEL ontology and pack modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyReference {
    pub modules: Vec<ModuleDoc>,
}

/// Documentation extracted from a single embedded KCL ontology or pack file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleDoc {
    pub module: String,
    pub source_path: String,
    pub doc: Option<String>,
    pub type_aliases: Vec<TypeAliasDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FunctionDoc>,
    pub schemas: Vec<SchemaDoc>,
}

/// Documentation for a named KCL `type` alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeAliasDoc {
    pub name: String,
    pub definition: String,
    pub doc: Option<String>,
}

/// Documentation for a top-level KCL helper or constructor lambda (e.g. `ref.component`,
/// `impl.symbol`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionDoc {
    pub name: String,
    pub signature: String,
    pub doc: Option<String>,
}

/// Documentation for a KCL `schema` declaration, including its constructor arguments, fields,
/// inherited ancestor fields, `check:` invariants, and optional `Examples` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDoc {
    pub name: String,
    pub module: String,
    pub parent: Option<String>,
    pub args: Vec<String>,
    pub doc: Option<String>,
    pub fields: Vec<FieldDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherited_fields: Vec<InheritedFieldDoc>,
    pub checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub examples: Option<String>,
}

/// Whether an author must supply a field when instantiating a KCL schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRequirement {
    /// Non-optional field with no default; the author must provide it.
    Required,
    /// Non-optional field with a concrete default; the author only sets it to override.
    Defaulted,
    /// Fixed discriminator, helper method, or constructor-derived field populated automatically.
    Auto,
    /// Optional field (`?`); may be omitted.
    Optional,
}

impl FieldRequirement {
    #[must_use]
    const fn as_markdown(self) -> &'static str {
        match self {
            Self::Required => "yes",
            Self::Defaulted => "default",
            Self::Auto => "auto",
            Self::Optional => "no",
        }
    }
}

/// Documentation for a single field declared or overridden inside a KCL schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDoc {
    pub name: String,
    pub ty: String,
    pub requirement: FieldRequirement,
    pub default: Option<String>,
    pub doc: Option<String>,
}

/// Documentation for a field inherited from an ancestor KCL schema (and not overridden here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InheritedFieldDoc {
    pub from: String,
    #[serde(flatten)]
    pub field: FieldDoc,
}

struct ParsedSourceFile {
    module_name: String,
    source_path: String,
    source: &'static str,
    ast: Module,
}

/// Parse all embedded `ONTOLOGY_FILES` and `PACK_FILES` live with `kcl-parser` and return their
/// structured documentation reference (cached once per process).
///
/// # Panics
/// Panics only if an embedded ontology or pack `.k` file fails to parse, which is guarded by
/// compile-time embedded sources and crate tests.
#[must_use]
pub fn load_ontology_reference() -> OntologyReference {
    static CACHE: OnceLock<OntologyReference> = OnceLock::new();
    CACHE.get_or_init(build_ontology_reference).clone()
}

/// Parse every embedded ontology and pack `.k` file.
fn parse_embedded_files() -> Vec<ParsedSourceFile> {
    let ontology = ONTOLOGY_FILES.iter().map(|(rel_path, content)| {
        (
            format!("schema/ael/{rel_path}"),
            ael_module_name(rel_path),
            *content,
        )
    });
    let packs = PACK_FILES.iter().map(|(pack_id, rel_path, content)| {
        (
            format!("schema/packs/{rel_path}"),
            format!("packs.{}", pack_id.as_ref()),
            *content,
        )
    });
    ontology
        .chain(packs)
        .filter(|(source_path, ..)| source_path.ends_with(".k"))
        .map(|(source_path, module_name, source)| {
            let ast = parse_file_force_errors(&source_path, Some(source.to_owned()))
                .unwrap_or_else(|err| panic!("failed to parse embedded {source_path}: {err:#}"));
            ParsedSourceFile {
                module_name,
                source_path,
                source,
                ast,
            }
        })
        .collect()
}

fn build_ontology_reference() -> OntologyReference {
    let parsed_files = parse_embedded_files();

    // Build an index of declared attribute types and schema parents so subclass field overrides
    // (`id = slug`, `kind = "component"`) inherit their parent attribute's exact type.
    let types = SchemaTypeIndex::build(&parsed_files);

    let mut modules: Vec<ModuleDoc> = parsed_files
        .iter()
        .map(|file| extract_module_doc(file, &types))
        .collect();

    populate_inherited_fields(&mut modules);

    OntologyReference { modules }
}

impl OntologyReference {
    /// Filter this reference by a case-insensitive query matching:
    /// - a schema name (e.g. `"Component"`, `"Bind"`, `"Waiver"`),
    /// - a qualified `module.Schema` or `module.TypeAlias` name (e.g. `"security.Label"`,
    ///   `"impl.Bind"`, `"packs.security.Label"`, `"ael.Component"`),
    /// - a type alias name (e.g. `"Privilege"`, `"Visibility"`), or
    /// - a module/pack name (e.g. `"security"`, `"packs.security"`, `"impl"`, `"change"`,
    ///   `"arch"`, `"ael.arch"`, `"ael"`).
    ///
    /// Returns `None` when `query` is empty or matches nothing.
    #[must_use]
    pub fn filter(&self, query: &str) -> Option<OntologyReference> {
        let query = query.trim();
        if query.is_empty() {
            return None;
        }

        let dotted = query.rsplit_once('.');

        // Tier 1: exact case-sensitive item matches (unqualified `Ref`/`Change`, or qualified
        // `ael.Ref`/`security.Label`/`ref.component`/`impl.symbol`) take precedence over
        // case-insensitive module collisions (e.g. `ael.Ref` vs module `ael.ref`).
        let mut exact_item_modules = Vec::new();
        for module in &self.modules {
            let (matched_aliases, matched_functions, matched_schemas) =
                if let Some((qualifier, target)) = dotted {
                    if !qualifier.is_empty()
                        && !target.is_empty()
                        && module_matches_qualifier(&module.module, qualifier)
                    {
                        (
                            module
                                .type_aliases
                                .iter()
                                .filter(|alias| alias.name == target)
                                .cloned()
                                .collect(),
                            module
                                .functions
                                .iter()
                                .filter(|func| func.name == target)
                                .cloned()
                                .collect(),
                            module
                                .schemas
                                .iter()
                                .filter(|schema| schema.name == target)
                                .cloned()
                                .collect(),
                        )
                    } else {
                        (Vec::new(), Vec::new(), Vec::new())
                    }
                } else {
                    (
                        module
                            .type_aliases
                            .iter()
                            .filter(|alias| alias.name == query)
                            .cloned()
                            .collect(),
                        Vec::new(),
                        module
                            .schemas
                            .iter()
                            .filter(|schema| schema.name == query)
                            .cloned()
                            .collect(),
                    )
                };

            if !matched_aliases.is_empty()
                || !matched_functions.is_empty()
                || !matched_schemas.is_empty()
            {
                exact_item_modules.push(ModuleDoc {
                    module: module.module.clone(),
                    source_path: module.source_path.clone(),
                    doc: module.doc.clone(),
                    type_aliases: matched_aliases,
                    functions: matched_functions,
                    schemas: matched_schemas,
                });
            }
        }
        if !exact_item_modules.is_empty() {
            return Some(OntologyReference {
                modules: exact_item_modules,
            });
        }

        // Tier 2: exact case-sensitive full module name match (e.g. `ael.ref`, `ael.change`,
        // `packs.security`) returns that module directly instead of case-insensitively matching
        // same-named schemas in core `ael.*` modules (`ael.base.Ref`).
        if dotted.is_some() {
            let exact_modules: Vec<ModuleDoc> = self
                .modules
                .iter()
                .filter(|m| m.module == query)
                .cloned()
                .collect();
            if !exact_modules.is_empty() {
                return Some(OntologyReference {
                    modules: exact_modules,
                });
            }
        }

        let mut filtered_modules = Vec::new();

        for module in &self.modules {
            if module_matches_query(&module.module, query) {
                filtered_modules.push(module.clone());
                continue;
            }

            let matched_aliases: Vec<TypeAliasDoc> = module
                .type_aliases
                .iter()
                .filter(|alias| item_matches_query(&module.module, &alias.name, query, dotted))
                .cloned()
                .collect();

            let matched_functions: Vec<FunctionDoc> = if dotted.is_some() {
                module
                    .functions
                    .iter()
                    .filter(|func| item_matches_query(&module.module, &func.name, query, dotted))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };

            let matched_schemas: Vec<SchemaDoc> = module
                .schemas
                .iter()
                .filter(|schema| item_matches_query(&module.module, &schema.name, query, dotted))
                .cloned()
                .collect();

            if !matched_aliases.is_empty()
                || !matched_functions.is_empty()
                || !matched_schemas.is_empty()
            {
                filtered_modules.push(ModuleDoc {
                    module: module.module.clone(),
                    source_path: module.source_path.clone(),
                    doc: module.doc.clone(),
                    type_aliases: matched_aliases,
                    functions: matched_functions,
                    schemas: matched_schemas,
                });
            }
        }

        // Fall back to unqualified function names only when no module, schema, or type alias matched.
        if filtered_modules.is_empty() && dotted.is_none() {
            for module in &self.modules {
                let matched_functions: Vec<FunctionDoc> = module
                    .functions
                    .iter()
                    .filter(|func| func.name.eq_ignore_ascii_case(query))
                    .cloned()
                    .collect();
                if !matched_functions.is_empty() {
                    filtered_modules.push(ModuleDoc {
                        module: module.module.clone(),
                        source_path: module.source_path.clone(),
                        doc: module.doc.clone(),
                        type_aliases: Vec::new(),
                        functions: matched_functions,
                        schemas: Vec::new(),
                    });
                }
            }
        }

        if filtered_modules.is_empty() {
            None
        } else {
            Some(OntologyReference {
                modules: filtered_modules,
            })
        }
    }

    /// Render a compact, deterministic Markdown index (< 8 KB) listing every module, its schemas
    /// (name, constructor args, and first sentence of doc), type aliases (name and first sentence),
    /// and helper functions (`ref.*`, `impl.*`).
    #[must_use]
    pub fn render_compact_index(&self) -> String {
        let mut out = String::new();
        out.push_str("# AEL ontology schema index\n");
        out.push_str(
            "\nUse `ael doc <Topic>` for compact KCL templates or `--full` for tables and examples. `System` and core entities inherit `Documented`.\n",
        );

        for module in &self.modules {
            let _ = writeln!(out, "\n## `{}`", module.module);

            if !module.schemas.is_empty() {
                out.push_str("\n**Schemas:**\n");
                let mut ref_subtypes = Vec::new();
                for schema in &module.schemas {
                    let fields: Vec<&str> = schema
                        .fields
                        .iter()
                        .filter(|f| f.requirement != FieldRequirement::Auto)
                        .map(|f| f.name.as_str())
                        .collect();
                    if schema.parent.as_deref() == Some("Ref")
                        && schema.args.is_empty()
                        && fields.is_empty()
                    {
                        ref_subtypes.push(inline_code(&schema.name));
                        continue;
                    }
                    let sig = schema.compact_signature();
                    let field_suffix = if fields.is_empty() {
                        String::new()
                    } else {
                        format!(" `{{{}}}`", fields.join(", "))
                    };
                    match schema.doc.as_deref().and_then(first_sentence) {
                        Some(summary) => {
                            let _ =
                                writeln!(out, "- {} — {summary}{field_suffix}", inline_code(&sig));
                        }
                        None => {
                            let _ = writeln!(out, "- {}{field_suffix}", inline_code(&sig));
                        }
                    }
                }
                if !ref_subtypes.is_empty() {
                    let _ = writeln!(
                        out,
                        "- {} — Typed `Ref` handles (use `ael.ref` builders).",
                        ref_subtypes.join(", ")
                    );
                }
            }

            if !module.type_aliases.is_empty() {
                out.push_str("\n**Type aliases:**\n");
                for alias in &module.type_aliases {
                    let _ = writeln!(
                        out,
                        "- {} = {}",
                        inline_code(&alias.name),
                        inline_code(&alias.definition)
                    );
                }
            }

            if !module.functions.is_empty() {
                let prefix = module_leaf(&module.module);
                out.push_str("\n**Functions:**\n");
                for func in &module.functions {
                    let qualified = format!("{prefix}.{}{}", func.name, func.signature);
                    let _ = writeln!(out, "- {}", inline_code(&qualified));
                }
                module.render_component_builders(&mut out);
            }
        }

        out
    }

    /// Render this reference as clean, deterministic GitHub-Flavored Markdown (including
    /// `**Examples:**` blocks).
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# AEL ontology schema reference\n");

        for module in &self.modules {
            let _ = writeln!(out, "\n## Module `{}`\n", module.module);
            let _ = writeln!(out, "Source: `{}`", module.source_path);
            if let Some(doc) = &module.doc {
                let _ = writeln!(out, "\n{doc}");
            }

            if !module.type_aliases.is_empty() {
                out.push_str("\n### Type aliases\n\n");
                out.push_str("| Name | Definition | Description |\n");
                out.push_str("| --- | --- | --- |\n");
                for alias in &module.type_aliases {
                    let name = md_code_cell(&alias.name);
                    let def = md_code_cell(&alias.definition);
                    let desc = md_text_cell(alias.doc.as_deref());
                    let _ = writeln!(out, "| {name} | {def} | {desc} |");
                }
            }

            if !module.functions.is_empty() {
                out.push_str("\n### Functions\n\n");
                out.push_str("| Name | Signature | Description |\n");
                out.push_str("| --- | --- | --- |\n");
                for func in &module.functions {
                    let name = md_code_cell(&func.name);
                    let sig = md_code_cell(&func.signature);
                    let desc = md_text_cell(func.doc.as_deref());
                    let _ = writeln!(out, "| {name} | {sig} | {desc} |");
                }
                module.render_component_builders(&mut out);
            }

            if !module.schemas.is_empty() {
                out.push_str("\n### Schemas\n");
                for schema in &module.schemas {
                    let signature = schema.signature();
                    let _ = writeln!(out, "\n#### `{signature}`");
                    if let Some(doc) = &schema.doc {
                        let _ = writeln!(out, "\n{doc}");
                    }

                    if !schema.fields.is_empty() {
                        out.push_str("\n| Field | Type | Required | Default | Description |\n");
                        out.push_str("| --- | --- | --- | --- | --- |\n");
                        for field in &schema.fields {
                            let name = md_code_cell(&field.name);
                            let ty = md_code_cell(&field.ty);
                            let req = field.requirement.as_markdown();
                            let default = field
                                .default
                                .as_deref()
                                .map_or_else(|| "—".to_owned(), md_code_cell);
                            let desc = md_text_cell(field.doc.as_deref());
                            let _ = writeln!(out, "| {name} | {ty} | {req} | {default} | {desc} |");
                        }
                    }

                    if !schema.inherited_fields.is_empty() {
                        out.push_str("\n**Inherited fields:**\n\n");
                        out.push_str(
                            "| Field | From | Type | Required | Default | Description |\n",
                        );
                        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
                        for inherited in &schema.inherited_fields {
                            let name = md_code_cell(&inherited.field.name);
                            let from = md_code_cell(&inherited.from);
                            let ty = md_code_cell(&inherited.field.ty);
                            let req = inherited.field.requirement.as_markdown();
                            let default = inherited
                                .field
                                .default
                                .as_deref()
                                .map_or_else(|| "—".to_owned(), md_code_cell);
                            let desc = md_text_cell(inherited.field.doc.as_deref());
                            let _ = writeln!(
                                out,
                                "| {name} | {from} | {ty} | {req} | {default} | {desc} |"
                            );
                        }
                    }

                    if !schema.checks.is_empty() {
                        out.push_str("\n**Checks:**\n");
                        for check in &schema.checks {
                            let _ = writeln!(out, "- {}", inline_code(check));
                        }
                    }

                    if let Some(examples) = &schema.examples {
                        let _ = writeln!(out, "\n**Examples:**\n\n{examples}");
                    }
                }
            }
        }

        out
    }

    /// Render this filtered reference as compact KCL-shaped templates, collapsing inherited
    /// ancestor fields and auto-set fields to single comment lines and inlining directly
    /// referenced helper schemas and type aliases once per call via `state`.
    #[must_use]
    pub fn render_compact_templates(
        &self,
        full_ref: &OntologyReference,
        state: &mut CompactTemplateState,
    ) -> String {
        let mut out = String::new();

        let mut helper_schemas: BTreeMap<&str, (&ModuleDoc, &SchemaDoc)> = BTreeMap::new();
        let mut type_aliases: BTreeMap<&str, &TypeAliasDoc> = BTreeMap::new();
        for module in &full_ref.modules {
            for alias in &module.type_aliases {
                type_aliases.entry(alias.name.as_str()).or_insert(alias);
            }
            for schema in &module.schemas {
                if schema.is_inlineable_helper() {
                    helper_schemas
                        .entry(schema.name.as_str())
                        .or_insert((module, schema));
                }
            }
        }

        for module in &self.modules {
            let prefix = module_import_prefix(&module.module);
            if state.last_module.as_deref() != Some(module.module.as_str()) {
                if !out.is_empty() {
                    out.push('\n');
                }
                let _ = writeln!(out, "## Module `{}`", module.module);
                state.last_module = Some(module.module.clone());
            }

            if !module.type_aliases.is_empty() {
                out.push_str("\n**Type aliases:**\n");
                for alias in &module.type_aliases {
                    match alias.doc.as_deref().and_then(first_sentence) {
                        Some(summary) => {
                            let _ = writeln!(
                                out,
                                "- `{}` = {} — {summary}",
                                alias.name,
                                inline_code(&alias.definition)
                            );
                        }
                        None => {
                            let _ = writeln!(
                                out,
                                "- `{}` = {}",
                                alias.name,
                                inline_code(&alias.definition)
                            );
                        }
                    }
                }
            }

            if !module.functions.is_empty() {
                out.push_str("\n**Functions:**\n");
                for func in &module.functions {
                    let qualified = format!("{prefix}.{}{}", func.name, func.signature);
                    match func.doc.as_deref().and_then(first_sentence) {
                        Some(summary) => {
                            let _ = writeln!(out, "- {} — {summary}", inline_code(&qualified));
                        }
                        None => {
                            let _ = writeln!(out, "- {}", inline_code(&qualified));
                        }
                    }
                }
            }

            for schema in &module.schemas {
                let compact_sig = schema.compact_signature();
                let _ = writeln!(
                    out,
                    "\n### `{compact_sig}` (`{prefix}.{}`, KCL template)",
                    schema.name
                );
                if let Some(summary) = schema.doc.as_deref().and_then(first_sentence) {
                    let _ = writeln!(out, "\n{summary}");
                }

                out.push_str("\n```kcl\n");
                out.push_str("# KCL template (types, defaults, and checks; `--full` for tables & examples)\n");
                if schema.args.is_empty() {
                    let _ = writeln!(out, "{prefix}.{} {{", schema.name);
                } else {
                    let _ = writeln!(
                        out,
                        "{prefix}.{}({}) {{",
                        schema.name,
                        schema.args.join(", ")
                    );
                }

                let auto_fields: Vec<String> = schema
                    .fields
                    .iter()
                    .filter(|f| f.requirement == FieldRequirement::Auto)
                    .map(FieldDoc::compact_auto_field)
                    .collect();
                if !auto_fields.is_empty() {
                    let _ = writeln!(out, "    # auto-set: {}", auto_fields.join(", "));
                }

                let inherited_items: Vec<String> = schema
                    .inherited_fields
                    .iter()
                    .filter(|inh| inh.field.requirement != FieldRequirement::Auto)
                    .map(|inh| inh.field.compact_inherited_name())
                    .collect();
                if !inherited_items.is_empty() {
                    let parent_label = schema
                        .parent
                        .as_deref()
                        .map(|p| p.rsplit('.').next().unwrap_or(p))
                        .unwrap_or("Entity");
                    let _ = writeln!(
                        out,
                        "    # inherits {parent_label}: {}",
                        inherited_items.join(", ")
                    );
                }
                if schema
                    .inherited_fields
                    .iter()
                    .any(|inh| inh.from == "Documented")
                {
                    out.push_str(concat!(
                        "    # title: 2-6 words in sentence case | statement: one active present-tense sentence (10-25 words)\n",
                        "    # State the outcome, property, choice, responsibility, or effect; put mechanism in description.\n",
                        "    # description: ordering, mechanism, failures or edge cases | rationale: why this design\n",
                    ));
                }

                for field in schema
                    .fields
                    .iter()
                    .filter(|f| f.requirement != FieldRequirement::Auto)
                {
                    let _ = writeln!(out, "    {}", field.compact_with_doc());
                }

                if let Some(summary) = schema.edge_check() {
                    let _ = writeln!(out, "    # check: {summary}");
                } else {
                    for check in &schema.checks {
                        let _ = writeln!(out, "    # check: {}", one_line(check));
                    }
                }

                out.push_str("}\n```\n");

                // Collect directly referenced helper schemas and type aliases (deduplicated
                // across the entire `ael doc` call).
                let mut referenced_ids = Vec::new();
                for arg in &schema.args {
                    collect_type_identifiers(arg, &mut referenced_ids);
                }
                for field in schema
                    .fields
                    .iter()
                    .filter(|f| f.requirement != FieldRequirement::Auto)
                {
                    collect_type_identifiers(&field.ty, &mut referenced_ids);
                }

                let mut helpers_to_show: Vec<(&ModuleDoc, &SchemaDoc)> = Vec::new();
                let mut aliases_to_show: Vec<&TypeAliasDoc> = Vec::new();

                for ident in referenced_ids {
                    if ident == schema.name {
                        continue;
                    }
                    if let Some(&(helper_mod, helper_schema)) = helper_schemas.get(ident.as_str()) {
                        if !state.rendered_schemas.contains(&helper_schema.name)
                            && state.inlined_helpers.insert(helper_schema.name.clone())
                        {
                            helpers_to_show.push((helper_mod, helper_schema));
                            // Also surface type aliases referenced directly by the inlined helper.
                            let mut helper_refs = Vec::new();
                            for hf in helper_schema
                                .fields
                                .iter()
                                .filter(|f| f.requirement != FieldRequirement::Auto)
                            {
                                collect_type_identifiers(&hf.ty, &mut helper_refs);
                            }
                            for h_ident in helper_refs {
                                if let Some(&alias) = type_aliases.get(h_ident.as_str())
                                    && state.inlined_aliases.insert(alias.name.clone())
                                {
                                    aliases_to_show.push(alias);
                                }
                            }
                        }
                    } else if let Some(&alias) = type_aliases.get(ident.as_str())
                        && state.inlined_aliases.insert(alias.name.clone())
                    {
                        aliases_to_show.push(alias);
                    }
                }

                if !helpers_to_show.is_empty() || !aliases_to_show.is_empty() {
                    out.push_str("\n**Helpers & types:**\n");
                    for (helper_mod, helper_schema) in helpers_to_show {
                        let _ = writeln!(
                            out,
                            "- {}",
                            format_inlined_helper_schema(helper_mod, helper_schema)
                        );
                    }
                    for alias in aliases_to_show {
                        let _ = writeln!(
                            out,
                            "- `{}` = {}",
                            alias.name,
                            inline_code(&alias.definition)
                        );
                    }
                }
            }
        }

        out
    }
}

impl ModuleDoc {
    fn render_component_builders(&self, out: &mut String) {
        if self.module == "ael.ref" && self.functions.iter().any(|f| f.name == "component") {
            out.push_str("\n**Component-scoped references:**\n");
            for kind in ["Operation", "State", "Config"] {
                let method = kind.to_ascii_lowercase();
                let _ = writeln!(
                    out,
                    "- `ref.component(slug).{method}(slug) -> ael.{kind}Ref`"
                );
            }
        }
    }
}

/// Deduplication state shared across variadic compact KCL template lookups.
#[derive(Debug, Default)]
pub struct CompactTemplateState {
    /// Last emitted module heading so consecutive lookups in the same module don't repeat it.
    pub last_module: Option<String>,
    /// Primary schema names rendered directly in this call (avoid inlining them as helpers).
    pub rendered_schemas: BTreeSet<String>,
    /// Helper schemas already inlined during this call.
    pub inlined_helpers: BTreeSet<String>,
    /// Type aliases already inlined during this call.
    pub inlined_aliases: BTreeSet<String>,
}

fn module_import_prefix(module: &str) -> &str {
    if is_core_ael_module(module) {
        "ael"
    } else {
        module_leaf(module)
    }
}

impl SchemaDoc {
    fn edge_check(&self) -> Option<&'static str> {
        match self.name.as_str() {
            "Use" => Some("requires a nonblank purpose, via, or parts. Omit purpose if blank"),
            "Forbid" => Some("requires nonempty per or reason. Omit reason if blank"),
            _ => None,
        }
    }

    fn is_inlineable_helper(&self) -> bool {
        if matches!(self.name.as_str(), "Ref" | "Entity" | "Documented")
            || self.name.ends_with("Ref")
        {
            return false;
        }
        if self
            .parent
            .as_deref()
            .is_some_and(|p| matches!(p.rsplit('.').next().unwrap_or(p), "Entity" | "Documented"))
        {
            return false;
        }
        true
    }

    fn compact_signature(&self) -> String {
        let mut sig = self.name.clone();
        if !self.args.is_empty() {
            let _ = write!(sig, "[{}]", self.args.join(", "));
        }
        sig
    }

    fn signature(&self) -> String {
        let mut sig = self.compact_signature();
        if let Some(parent) = &self.parent {
            let _ = write!(sig, "({parent})");
        }
        sig
    }
}

impl FieldDoc {
    fn compact_auto_field(&self) -> String {
        match self.default.as_deref() {
            Some(default) if default.len() <= 24 && !default.contains("if ") => {
                format!("{} = {}", self.name, one_line(default))
            }
            _ => self.name.clone(),
        }
    }

    fn compact_inherited_name(&self) -> String {
        match self.requirement {
            FieldRequirement::Required => format!("{}*", self.name),
            FieldRequirement::Optional => format!("{}?", self.name),
            FieldRequirement::Defaulted => match self.default.as_deref() {
                Some(def) if def.len() <= 16 => {
                    format!("{}={}", self.name, one_line(def))
                }
                _ => self.name.clone(),
            },
            FieldRequirement::Auto => self.name.clone(),
        }
    }

    fn compact_line(&self) -> String {
        let opt = if self.requirement == FieldRequirement::Optional {
            "?"
        } else {
            ""
        };
        match self.default.as_deref() {
            Some(default) => format!("{}{opt}: {} = {}", self.name, self.ty, one_line(default)),
            None => format!("{}{opt}: {}", self.name, self.ty),
        }
    }

    /// Compact template line for a schema's own field, followed by its doc comment.
    fn compact_with_doc(&self) -> String {
        let line = self.compact_line();
        match self.doc.as_deref().map(one_line) {
            Some(doc) if !doc.is_empty() => format!("{line} # {doc}"),
            _ => line,
        }
    }
}

fn collect_type_identifiers(ty: &str, out: &mut Vec<String>) {
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    for ch in ty.chars() {
        if let Some(q) = in_quote {
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if matches!(ch, '"' | '\'') {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            in_quote = Some(ch);
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch);
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
}

fn format_inlined_helper_schema(module: &ModuleDoc, schema: &SchemaDoc) -> String {
    let prefix = module_import_prefix(&module.module);
    // Prefer the matching helper constructor function when one exists (e.g. `impl.glob`,
    // `impl.symbol`, `impl.file`, `impl.label`).
    if let Some(func) = module
        .functions
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(&schema.name))
    {
        let qualified = format!("{prefix}.{}{}", func.name, func.signature);
        return match schema.doc.as_deref().and_then(first_sentence) {
            Some(summary) => format!("{} — {summary}", inline_code(&qualified)),
            None => inline_code(&qualified),
        };
    }

    let sig = schema.compact_signature();
    let fields: Vec<String> = schema
        .fields
        .iter()
        .filter(|f| f.requirement != FieldRequirement::Auto)
        .map(FieldDoc::compact_line)
        .map(|line| inline_code(&line))
        .collect();
    let mut rendered = format!("`{sig}`");
    if !fields.is_empty() {
        let _ = write!(rendered, " — {}", fields.join(", "));
    }
    if let Some(summary) = schema.edge_check() {
        let _ = write!(rendered, " ({summary})");
    } else if !schema.checks.is_empty() {
        let check_blocks = schema
            .checks
            .iter()
            .map(|c| inline_code(&one_line(c)))
            .join("; ");
        let _ = write!(rendered, " (check: {check_blocks})");
    }
    rendered
}

fn ael_module_name(rel_path: &str) -> String {
    let trimmed = rel_path.strip_suffix(".k").unwrap_or(rel_path);
    match trimmed.rsplit_once('/') {
        Some((dir, _file)) => format!("ael.{}", dir.replace('/', ".")),
        None => format!("ael.{trimmed}"),
    }
}

fn module_leaf(module: &str) -> &str {
    module.rsplit('.').next().unwrap_or(module)
}

fn is_core_ael_module(module: &str) -> bool {
    matches!(
        module,
        "ael.base" | "ael.context" | "ael.intent" | "ael.arch" | "ael.behavior" | "ael.reasoning"
    )
}

fn module_matches_query(module: &str, query: &str) -> bool {
    if module.eq_ignore_ascii_case(query) || module_leaf(module).eq_ignore_ascii_case(query) {
        return true;
    }
    // Top-level namespace queries such as `ael` or `packs`.
    module
        .split('.')
        .next()
        .is_some_and(|root| root.eq_ignore_ascii_case(query))
}

fn module_matches_qualifier(module: &str, qualifier: &str) -> bool {
    if module.eq_ignore_ascii_case(qualifier) || module_leaf(module).eq_ignore_ascii_case(qualifier)
    {
        return true;
    }
    // Core ontology files (`base.k`, `context.k`, `intent.k`, `arch.k`, `behavior.k`, `reasoning.k`)
    // are all imported via `import ael`, so `ael.Component` / `ael.System` should match them.
    is_core_ael_module(module) && qualifier.eq_ignore_ascii_case("ael")
}

fn item_matches_query(
    module: &str,
    item_name: &str,
    query: &str,
    dotted: Option<(&str, &str)>,
) -> bool {
    if let Some((qualifier, target)) = dotted {
        !qualifier.is_empty()
            && !target.is_empty()
            && module_matches_qualifier(module, qualifier)
            && item_name.eq_ignore_ascii_case(target)
    } else {
        item_name.eq_ignore_ascii_case(query)
    }
}

struct SchemaTypeIndex {
    attr_types: BTreeMap<String, BTreeMap<String, String>>,
    parents: BTreeMap<String, String>,
}

impl SchemaTypeIndex {
    fn build(files: &[ParsedSourceFile]) -> Self {
        let mut attr_types = BTreeMap::new();
        let mut parents = BTreeMap::new();

        for file in files {
            for stmt in &file.ast.body {
                let Stmt::Schema(schema) = &stmt.node else {
                    continue;
                };
                let schema_key = format!("{}.{}", file.module_name, schema.name.node);
                if let Some(parent) = &schema.parent_name {
                    parents.insert(schema_key.clone(), parent.node.get_name());
                    parents.insert(schema.name.node.clone(), parent.node.get_name());
                }

                let mut fields = BTreeMap::new();
                for body_stmt in &schema.body {
                    if let Stmt::SchemaAttr(attr) = &body_stmt.node {
                        fields.insert(attr.name.node.clone(), format_type(&attr.ty.node));
                    }
                }
                attr_types.insert(schema_key, fields.clone());
                attr_types.entry(schema.name.node.clone()).or_insert(fields);
            }
        }

        Self {
            attr_types,
            parents,
        }
    }

    fn inherited_field_type(
        &self,
        module: &str,
        schema_name: &str,
        field_name: &str,
    ) -> Option<String> {
        let qualified = format!("{module}.{schema_name}");
        let mut current = self
            .parents
            .get(&qualified)
            .or_else(|| self.parents.get(schema_name))
            .map(String::as_str);
        let mut depth = 0usize;

        while let Some(parent_raw) = current {
            if depth > 16 {
                break;
            }
            depth += 1;
            let parent_leaf = parent_raw.rsplit('.').next().unwrap_or(parent_raw);
            if let Some(ty) = self
                .attr_types
                .get(parent_raw)
                .or_else(|| self.attr_types.get(parent_leaf))
                .and_then(|fields| fields.get(field_name))
            {
                return Some(ty.clone());
            }
            current = self
                .parents
                .get(parent_raw)
                .or_else(|| self.parents.get(parent_leaf))
                .map(String::as_str);
        }

        None
    }
}

fn extract_module_doc(file: &ParsedSourceFile, types: &SchemaTypeIndex) -> ModuleDoc {
    let lines: Vec<&str> = file.source.lines().collect();
    let doc = file
        .ast
        .doc
        .as_ref()
        .and_then(|node| clean_docstring(&node.node));

    let mut type_aliases = Vec::new();
    let mut functions = Vec::new();
    let mut schemas = Vec::new();

    for stmt in &file.ast.body {
        match &stmt.node {
            Stmt::TypeAlias(alias) => {
                type_aliases.push(TypeAliasDoc {
                    name: alias.type_name.node.get_name(),
                    definition: format_type(&alias.ty.node),
                    doc: extract_item_comment(&lines, stmt.line),
                });
            }
            Stmt::Assign(assign) => {
                if let Expr::Lambda(lambda) = &assign.value.node {
                    let signature = format_lambda_signature(lambda, &lines);
                    let doc = extract_item_comment(&lines, stmt.line);
                    for target in &assign.targets {
                        functions.push(FunctionDoc {
                            name: target.node.get_name().to_owned(),
                            signature: signature.clone(),
                            doc: doc.clone(),
                        });
                    }
                }
            }
            Stmt::Schema(schema) => {
                schemas.push(extract_schema_doc(
                    &file.module_name,
                    schema,
                    stmt.line,
                    &lines,
                    types,
                ));
            }
            _ => {}
        }
    }

    ModuleDoc {
        module: file.module_name.clone(),
        source_path: file.source_path.clone(),
        doc,
        type_aliases,
        functions,
        schemas,
    }
}

fn populate_inherited_fields(modules: &mut [ModuleDoc]) {
    let mut by_key: BTreeMap<String, SchemaDoc> = BTreeMap::new();
    let mut by_name: BTreeMap<String, SchemaDoc> = BTreeMap::new();
    for module in modules.iter() {
        for schema in &module.schemas {
            let qualified = format!("{}.{}", module.module, schema.name);
            by_key.insert(qualified, schema.clone());
            by_name
                .entry(schema.name.clone())
                .or_insert_with(|| schema.clone());
        }
    }

    for module in modules.iter_mut() {
        for schema in &mut module.schemas {
            let mut chain: Vec<&SchemaDoc> = Vec::new();
            let mut current_parent = schema.parent.as_deref();
            let mut depth = 0usize;
            while let Some(parent_raw) = current_parent {
                if depth > 16 {
                    break;
                }
                depth += 1;
                let parent_leaf = parent_raw.rsplit('.').next().unwrap_or(parent_raw);
                let Some(parent_doc) = by_key.get(parent_raw).or_else(|| by_name.get(parent_leaf))
                else {
                    break;
                };
                chain.push(parent_doc);
                current_parent = parent_doc.parent.as_deref();
            }

            // Fill missing docs on auto-populated fields (`kind = "..."`, `id = slug`,
            // `component = comp`, `target = ...`) from parent docs or concise defaults so
            // rendered tables stay complete without repeating boilerplate in `.k` files.
            for field in &mut schema.fields {
                if field.requirement == FieldRequirement::Auto && field.doc.is_none() {
                    if field.name == "kind" {
                        field.doc = Some("Fixed discriminator.".to_owned());
                    } else if let Some(inherited_doc) = chain.iter().find_map(|ancestor| {
                        ancestor
                            .fields
                            .iter()
                            .find(|f| f.name == field.name)
                            .and_then(|f| f.doc.clone())
                    }) {
                        field.doc = Some(inherited_doc);
                    } else {
                        field.doc = Some("Auto-set from constructor.".to_owned());
                    }
                }
            }

            if chain.is_empty() {
                continue;
            }

            // Walk root-ancestor first (e.g. `Documented` -> `Entity`) while letting closer
            // ancestors or this schema win on overridden field names.
            let mut overridden: std::collections::BTreeSet<String> =
                schema.fields.iter().map(|f| f.name.clone()).collect();
            let mut chosen: BTreeMap<String, InheritedFieldDoc> = BTreeMap::new();
            for ancestor in &chain {
                for field in &ancestor.fields {
                    if overridden.insert(field.name.clone()) {
                        chosen.insert(
                            field.name.clone(),
                            InheritedFieldDoc {
                                from: ancestor.name.clone(),
                                field: field.clone(),
                            },
                        );
                    }
                }
            }

            let mut ordered = Vec::with_capacity(chosen.len());
            for ancestor in chain.iter().rev() {
                for field in &ancestor.fields {
                    if let Some(item) = chosen.remove(&field.name) {
                        ordered.push(item);
                    }
                }
            }
            schema.inherited_fields = ordered;
        }
    }
}

fn extract_schema_doc(
    module: &str,
    schema: &SchemaStmt,
    schema_line: u64,
    lines: &[&str],
    types: &SchemaTypeIndex,
) -> SchemaDoc {
    let name = schema.name.node.clone();
    let parent = schema.parent_name.as_ref().map(|p| p.node.get_name());
    let args = format_arguments(schema.args.as_deref(), lines);
    let arg_names = extract_schema_arg_names(schema);
    let raw_doc = schema
        .doc
        .as_ref()
        .and_then(|node| clean_docstring(&node.node))
        .or_else(|| extract_leading_comment(lines, schema_line));
    let parsed_doc = raw_doc
        .as_deref()
        .map(parse_schema_docstring)
        .unwrap_or_default();

    let mut fields = Vec::new();
    for body_stmt in &schema.body {
        match &body_stmt.node {
            Stmt::SchemaAttr(attr) => {
                let default = attr
                    .value
                    .as_ref()
                    .and_then(|expr| extract_expr_summary(expr, lines));
                let requirement = classify_schema_attr_requirement(
                    attr.is_optional,
                    &attr.ty.node,
                    attr.value.as_deref(),
                    default.as_deref(),
                    &arg_names,
                );
                let attr_doc = parsed_doc
                    .attributes
                    .get(&attr.name.node)
                    .cloned()
                    .or_else(|| (!attr.doc.trim().is_empty()).then(|| attr.doc.trim().to_owned()))
                    .or_else(|| extract_item_comment(lines, body_stmt.line));
                fields.push(FieldDoc {
                    name: attr.name.node.clone(),
                    ty: format_type(&attr.ty.node),
                    requirement,
                    default,
                    doc: attr_doc,
                });
            }
            Stmt::Assign(assign) => {
                let default = extract_expr_summary(&assign.value, lines);
                let fallback_doc = extract_item_comment(lines, body_stmt.line);
                for target in &assign.targets {
                    let field_name = target.node.get_name();
                    let ty = assign
                        .ty
                        .as_ref()
                        .map(|t| format_type(&t.node))
                        .or_else(|| types.inherited_field_type(module, &name, field_name))
                        .unwrap_or_else(|| "any".to_owned());
                    let field_doc = parsed_doc
                        .attributes
                        .get(field_name)
                        .cloned()
                        .or_else(|| fallback_doc.clone());
                    fields.push(FieldDoc {
                        name: field_name.to_owned(),
                        ty,
                        requirement: FieldRequirement::Auto,
                        default: default.clone(),
                        doc: field_doc,
                    });
                }
            }
            _ => {}
        }
    }

    let check_blocks = schema
        .checks
        .iter()
        .filter_map(|check| extract_node_source(check, lines))
        .collect();

    SchemaDoc {
        name,
        module: module.to_owned(),
        parent,
        args,
        doc: parsed_doc.summary,
        fields,
        inherited_fields: Vec::new(),
        checks: check_blocks,
        examples: parsed_doc.examples,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedSchemaDocstring {
    summary: Option<String>,
    attributes: BTreeMap<String, String>,
    examples: Option<String>,
}

/// Parse KCL's native NumPy/reST schema docstring into summary prose, per-field `Attributes`
/// descriptions, and an optional `Examples` section.
fn parse_schema_docstring(doc: &str) -> ParsedSchemaDocstring {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Summary,
        Attributes,
        Examples,
    }

    let lines: Vec<&str> = doc.lines().collect();
    let mut section = Section::Summary;
    let mut summary_lines: Vec<&str> = Vec::new();
    let mut attr_lines: Vec<&str> = Vec::new();
    let mut example_lines: Vec<&str> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let next_is_underline = lines
            .get(i + 1)
            .map(|l| l.trim())
            .is_some_and(|u| u.len() >= 3 && u.chars().all(|c| c == '-'));

        if next_is_underline && trimmed.eq_ignore_ascii_case("Attributes") {
            section = Section::Attributes;
            i += 2;
            continue;
        }
        if next_is_underline && trimmed.eq_ignore_ascii_case("Examples") {
            section = Section::Examples;
            i += 2;
            continue;
        }

        match section {
            Section::Summary => summary_lines.push(lines[i]),
            Section::Attributes => attr_lines.push(lines[i]),
            Section::Examples => example_lines.push(lines[i]),
        }
        i += 1;
    }

    let summary = {
        let text = summary_lines.join("\n").trim().to_owned();
        (!text.is_empty()).then_some(text)
    };
    let attributes = parse_attributes_section(&attr_lines);
    let examples = {
        let text = example_lines.join("\n").trim().to_owned();
        (!text.is_empty()).then_some(text)
    };

    ParsedSchemaDocstring {
        summary,
        attributes,
        examples,
    }
}

fn parse_attributes_section(lines: &[&str]) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut current_desc: Vec<String> = Vec::new();

    let flush = |attributes: &mut BTreeMap<String, String>,
                 name: &mut Option<String>,
                 desc: &mut Vec<String>| {
        if let Some(field_name) = name.take() {
            let joined = desc.join(" ").trim().to_owned();
            if !joined.is_empty() {
                attributes.insert(field_name, joined);
            }
        }
        desc.clear();
    };

    for &line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if !is_indented
            && let Some((raw_name, _meta)) = line.split_once(':')
            && is_valid_attr_name(raw_name.trim())
        {
            flush(&mut attributes, &mut current_name, &mut current_desc);
            current_name = Some(raw_name.trim().to_owned());
            continue;
        }
        if current_name.is_some() {
            current_desc.push(trimmed.to_owned());
        }
    }
    flush(&mut attributes, &mut current_name, &mut current_desc);
    attributes
}

fn is_valid_attr_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn extract_schema_arg_names(schema: &SchemaStmt) -> Vec<String> {
    let Some(args) = &schema.args else {
        return Vec::new();
    };
    args.node
        .args
        .iter()
        .map(|ident| ident.node.get_name())
        .collect()
}

fn classify_schema_attr_requirement(
    is_optional: bool,
    ty: &Type,
    value_expr: Option<&Node<Expr>>,
    default_src: Option<&str>,
    arg_names: &[String],
) -> FieldRequirement {
    if is_optional {
        return FieldRequirement::Optional;
    }
    let Some(expr) = value_expr else {
        return FieldRequirement::Required;
    };
    if matches!(ty, Type::Literal(_)) || matches!(expr.node, Expr::Lambda(_)) {
        return FieldRequirement::Auto;
    }
    let is_plain_literal = matches!(
        expr.node,
        Expr::StringLit(_) | Expr::NumberLit(_) | Expr::NameConstantLit(_)
    );
    if !is_plain_literal && default_src.is_some_and(|src| expr_uses_schema_arg(src, arg_names)) {
        return FieldRequirement::Auto;
    }
    FieldRequirement::Defaulted
}

fn expr_uses_schema_arg(expr_src: &str, arg_names: &[String]) -> bool {
    if arg_names.is_empty() {
        return false;
    }
    let mut token = String::new();
    for ch in expr_src.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            token.push(ch);
        } else {
            if !token.is_empty() && arg_names.iter().any(|arg| arg == &token) {
                return true;
            }
            token.clear();
        }
    }
    !token.is_empty() && arg_names.iter().any(|arg| arg == &token)
}

fn format_lambda_signature(lambda: &LambdaExpr, lines: &[&str]) -> String {
    let params = format_arguments(lambda.args.as_deref(), lines);
    let mut sig = format!("({})", params.join(", "));
    if let Some(ret) = &lambda.return_ty {
        let _ = write!(sig, " -> {}", format_type(&ret.node));
    }
    sig
}

/// Render each argument as `name: type = default`, omitting the parts that are absent.
fn format_arguments(args: Option<&Node<Arguments>>, lines: &[&str]) -> Vec<String> {
    let Some(args) = args else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(args.node.args.len());
    for (idx, ident) in args.node.args.iter().enumerate() {
        let mut rendered = ident.node.get_name();
        if let Some(ty) = args.node.get_arg_type_node(idx) {
            let _ = write!(rendered, ": {}", format_type(&ty.node));
        }
        if let Some(Some(default_expr)) = args.node.defaults.get(idx)
            && let Some(default_src) = extract_expr_summary(default_expr, lines)
        {
            let _ = write!(rendered, " = {default_src}");
        }
        out.push(rendered);
    }
    out
}

fn extract_expr_summary(expr: &Node<Expr>, lines: &[&str]) -> Option<String> {
    if let Expr::Lambda(lambda) = &expr.node
        && expr.end_line > expr.line
    {
        let mut sig = String::from("lambda");
        if let Some(args) = &lambda.args
            && !args.node.args.is_empty()
        {
            sig.push(' ');
            for (idx, ident) in args.node.args.iter().enumerate() {
                if idx > 0 {
                    sig.push_str(", ");
                }
                sig.push_str(&ident.node.get_name());
                if let Some(ty) = args.node.get_arg_type_node(idx) {
                    let _ = write!(sig, ": {}", format_type(&ty.node));
                }
            }
        }
        if let Some(ret) = &lambda.return_ty {
            let _ = write!(sig, " -> {}", format_type(&ret.node));
        }
        sig.push_str(" { ... }");
        return Some(sig);
    }
    extract_node_source(expr, lines)
}

fn extract_node_source<T>(node: &Node<T>, lines: &[&str]) -> Option<String> {
    let start_line = usize::try_from(node.line).ok()?.checked_sub(1)?;
    let end_line = usize::try_from(node.end_line)
        .ok()?
        .checked_sub(1)
        .unwrap_or(start_line);
    if start_line >= lines.len() || end_line >= lines.len() || end_line < start_line {
        return None;
    }

    let start_col = usize::try_from(node.column).unwrap_or(0);
    let end_col = usize::try_from(node.end_column).unwrap_or(usize::MAX);

    let mut parts = Vec::new();
    for (offset, raw_line) in lines[start_line..=end_line].iter().enumerate() {
        let line_idx = start_line + offset;
        let stripped = strip_inline_comment(raw_line);
        let segment = if line_idx == start_line && line_idx == end_line {
            slice_chars(stripped, start_col, Some(end_col))
        } else if line_idx == start_line {
            slice_chars(stripped, start_col, None)
        } else if line_idx == end_line {
            slice_chars(stripped, 0, Some(end_col))
        } else {
            stripped.to_owned()
        };
        let trimmed = segment.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn slice_chars(s: &str, start: usize, end: Option<usize>) -> String {
    match end {
        Some(end_col) if end_col >= start => s.chars().skip(start).take(end_col - start).collect(),
        Some(_) => String::new(),
        None => s.chars().skip(start).collect(),
    }
}

fn clean_docstring(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| {
            trimmed
                .strip_prefix("'''")
                .and_then(|s| s.strip_suffix("'''"))
        })
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed);

    let raw_lines: Vec<&str> = inner.lines().collect();
    if raw_lines.is_empty() {
        return None;
    }

    let min_indent = raw_lines
        .iter()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.chars().take_while(|c| c.is_whitespace()).count())
        .min()
        .unwrap_or(0);

    let mut normalized = Vec::with_capacity(raw_lines.len());
    for (idx, line) in raw_lines.iter().enumerate() {
        if idx == 0 {
            normalized.push(line.trim());
        } else if line.trim().is_empty() {
            normalized.push("");
        } else {
            let dedented: &str = line
                .char_indices()
                .nth(min_indent)
                .map_or("", |(byte_idx, _)| &line[byte_idx..]);
            normalized.push(dedented.trim_end());
        }
    }

    let joined = normalized.join("\n").trim().to_owned();
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

fn extract_item_comment(lines: &[&str], line_1based: u64) -> Option<String> {
    let leading = extract_leading_comment(lines, line_1based);
    let inline = extract_inline_comment(lines, line_1based);
    match (leading, inline) {
        (Some(lead), Some(tail)) => Some(format!("{lead} {tail}")),
        (Some(lead), None) => Some(lead),
        (None, Some(tail)) => Some(tail),
        (None, None) => None,
    }
}

fn extract_leading_comment(lines: &[&str], line_1based: u64) -> Option<String> {
    let idx = usize::try_from(line_1based).ok()?.checked_sub(1)?;
    let mut collected = Vec::new();
    let mut cursor = idx;
    while cursor > 0 {
        cursor -= 1;
        let trimmed = lines.get(cursor)?.trim();
        let Some(rest) = trimmed.strip_prefix('#') else {
            break;
        };
        let cleaned = rest.trim();
        if !cleaned.is_empty() {
            collected.push(cleaned);
        }
    }
    if collected.is_empty() {
        None
    } else {
        collected.reverse();
        Some(collected.join(" "))
    }
}

fn extract_inline_comment(lines: &[&str], line_1based: u64) -> Option<String> {
    let idx = usize::try_from(line_1based).ok()?.checked_sub(1)?;
    let line = lines.get(idx)?;
    let hash_pos = find_unquoted_hash(line)?;
    let comment = line[hash_pos + 1..].trim();
    if comment.is_empty() {
        None
    } else {
        Some(comment.to_owned())
    }
}

fn strip_inline_comment(line: &str) -> &str {
    match find_unquoted_hash(line) {
        Some(pos) => &line[..pos],
        None => line,
    }
}

fn find_unquoted_hash(line: &str) -> Option<usize> {
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => in_quote = Some(ch),
                '#' => return Some(byte_idx),
                _ => {}
            }
        }
    }
    None
}

fn format_type(ty: &Type) -> String {
    match ty {
        Type::Any => "any".to_owned(),
        Type::Named(ident) => ident.get_name(),
        Type::Basic(basic) => match basic {
            BasicType::Bool => "bool",
            BasicType::Int => "int",
            BasicType::Float => "float",
            BasicType::Str => "str",
        }
        .to_owned(),
        Type::List(list) => match &list.inner_type {
            Some(inner) => format!("[{}]", format_type(&inner.node)),
            None => "[]".to_owned(),
        },
        Type::Dict(dict) => {
            let key = dict
                .key_type
                .as_ref()
                .map_or_else(|| "any".to_owned(), |k| format_type(&k.node));
            let val = dict
                .value_type
                .as_ref()
                .map_or_else(|| "any".to_owned(), |v| format_type(&v.node));
            format!("{{{key}: {val}}}")
        }
        Type::Union(union) => {
            if union.type_elements.is_empty() {
                "any".to_owned()
            } else {
                union
                    .type_elements
                    .iter()
                    .map(|elem| format_type(&elem.node))
                    .join(" | ")
            }
        }
        Type::Literal(lit) => match lit {
            LiteralType::Bool(true) => "True".to_owned(),
            LiteralType::Bool(false) => "False".to_owned(),
            LiteralType::Int(i) => match &i.suffix {
                Some(suffix) => format!("{}{}", i.value, suffix.value()),
                None => i.value.to_string(),
            },
            LiteralType::Float(v) => {
                let mut rendered = v.to_string();
                if !rendered.contains('.') {
                    rendered.push_str(".0");
                }
                rendered
            }
            LiteralType::Str(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        },
        Type::Function(func) => {
            let params = func
                .params_ty
                .as_ref()
                .map(|list| list.iter().map(|p| format_type(&p.node)).join(", "))
                .unwrap_or_default();
            match &func.ret_ty {
                Some(ret) => format!("({params}) -> {}", format_type(&ret.node)),
                None => format!("({params})"),
            }
        }
    }
}

fn inline_code(text: &str) -> String {
    let collapsed = one_line(text);
    if collapsed.contains('`') {
        format!("`` {collapsed} ``")
    } else {
        format!("`{collapsed}`")
    }
}

fn md_code_cell(text: &str) -> String {
    inline_code(text).replace('|', "\\|")
}

fn md_text_cell(text: Option<&str>) -> String {
    match text {
        Some(raw) if !raw.trim().is_empty() => one_line(raw).replace('|', "\\|"),
        _ => "—".to_owned(),
    }
}

fn first_sentence(text: &str) -> Option<String> {
    let first_para = text.split("\n\n").next().unwrap_or(text);
    let collapsed = one_line(first_para);
    if collapsed.is_empty() {
        return None;
    }

    let bytes = collapsed.as_bytes();
    let mut in_code = false;
    for (idx, ch) in collapsed.char_indices() {
        if ch == '`' {
            in_code = !in_code;
            continue;
        }
        if in_code {
            continue;
        }
        if matches!(ch, '.' | '!' | '?') {
            let next_idx = idx + ch.len_utf8();
            let followed_by_boundary =
                next_idx == bytes.len() || bytes[next_idx].is_ascii_whitespace();
            if followed_by_boundary && !ends_with_abbreviation(&collapsed[..next_idx]) {
                return Some(collapsed[..next_idx].to_owned());
            }
        }
    }

    Some(collapsed)
}

fn ends_with_abbreviation(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    for abbr in ["e.g.", "i.e.", "etc.", "vs."] {
        if let Some(before) = lower.strip_suffix(abbr)
            && before
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_docstring_strips_triple_quotes_and_dedents() {
        let raw = "\"\"\"Summary line.\n\n    Detail line 1.\n    Detail line 2.\n    \"\"\"";
        assert_eq!(
            clean_docstring(raw).as_deref(),
            Some("Summary line.\n\nDetail line 1.\nDetail line 2.")
        );
    }

    #[test]
    fn find_unquoted_hash_ignores_hashes_inside_strings() {
        let line = r#"pattern: str = "foo#bar" # Real inline comment."#;
        let idx = find_unquoted_hash(line).expect("inline comment hash");
        assert_eq!(&line[idx..], "# Real inline comment.");
    }

    #[test]
    fn extract_item_comment_combines_leading_and_inline() {
        let lines = vec!["# Leading context.", "field: str # Inline detail."];
        assert_eq!(
            extract_item_comment(&lines, 2).as_deref(),
            Some("Leading context. Inline detail.")
        );
    }

    #[test]
    fn parse_schema_docstring_splits_summary_attributes_and_examples() {
        let doc = "Bounded subsystem.\n\nUse for crates.\n\nAttributes\n----------\nparent : ComponentRef, optional\n    Enclosing parent component.\n    Propagates internal visibility.\nexternal : bool, default is False, required\n    True for third-party deps.\n\nExamples\n--------\n```kcl\nael.Component(\"core\") { title = \"Fixture\", statement = \"Core.\" }\n```";
        let parsed = parse_schema_docstring(doc);
        assert_eq!(
            parsed.summary.as_deref(),
            Some("Bounded subsystem.\n\nUse for crates.")
        );
        assert_eq!(
            parsed.attributes.get("parent").map(String::as_str),
            Some("Enclosing parent component. Propagates internal visibility.")
        );
        assert_eq!(
            parsed.attributes.get("external").map(String::as_str),
            Some("True for third-party deps.")
        );
        assert!(
            parsed
                .examples
                .as_deref()
                .is_some_and(|ex| ex.contains("ael.Component(\"core\")"))
        );
    }

    #[test]
    fn raw_ontology_sources_document_every_declared_field_and_attributes() {
        // The rendered-doc presence of every module, schema, field, alias, and function is
        // covered by the pinned `schema_doc` integration test; this asserts the raw-source
        // invariants that need the private parsers.
        let parsed_files = parse_embedded_files();
        assert!(!parsed_files.is_empty());

        // Verify raw `.k` sources document every non-auto field explicitly, and validate
        // `Attributes` keys 1:1 whenever a schema includes an `Attributes` section.
        let types = SchemaTypeIndex::build(&parsed_files);
        for file in &parsed_files {
            let raw_module = extract_module_doc(file, &types);
            for schema in &raw_module.schemas {
                for field in &schema.fields {
                    if field.requirement != FieldRequirement::Auto {
                        assert!(
                            field.doc.as_deref().is_some_and(|d| !d.trim().is_empty()),
                            "non-auto field `{}.{}.{}` in `{}` must have an explicit doc comment",
                            file.module_name,
                            schema.name,
                            field.name,
                            file.source_path
                        );
                    }
                }
            }

            for stmt in &file.ast.body {
                let Stmt::Schema(schema) = &stmt.node else {
                    continue;
                };
                let raw_doc = schema
                    .doc
                    .as_ref()
                    .and_then(|d| clean_docstring(&d.node))
                    .unwrap_or_else(|| {
                        panic!(
                            "schema `{}` in `{}` is missing a docstring",
                            schema.name.node, file.source_path
                        )
                    });
                let parsed = parse_schema_docstring(&raw_doc);
                if parsed.attributes.is_empty() {
                    continue;
                }
                let mut declared = Vec::new();
                for body_stmt in &schema.body {
                    match &body_stmt.node {
                        Stmt::SchemaAttr(attr) => declared.push(attr.name.node.clone()),
                        Stmt::Assign(assign) => {
                            for target in &assign.targets {
                                declared.push(target.node.get_name().to_owned());
                            }
                        }
                        _ => {}
                    }
                }
                let documented: Vec<String> = parsed.attributes.keys().cloned().collect();
                declared.sort();
                assert_eq!(
                    documented, declared,
                    "Attributes docstring keys on `{}` in `{}` must match declared fields exactly",
                    schema.name.node, file.source_path
                );
            }
        }
    }
}
