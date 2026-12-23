//! Pass-1 KCL AST declaration scanner, extension schema hierarchy resolver,
//! and static `id` collision detection.

use std::collections::{BTreeMap, BTreeSet};

use ael_model::{Diagnostic, EntityId, EntityKey, EntityKind, Rule, SourceLoc};
use kcl_ast::ast::{ConfigExpr, Expr, SchemaExpr, Stmt};

use crate::layout::ParsedModule;

/// Inheritance index mapping repo-local extension schemas (from `.ael/ext/*.k` or local files)
/// to their parent schemas so every declaration resolves to its core [`EntityKind`].
#[derive(Debug, Clone, Default)]
pub struct SchemaHierarchy {
    parents: BTreeMap<String, String>,
}

impl SchemaHierarchy {
    /// Collect every `schema Child(Parent)` declaration across parsed KCL modules.
    #[must_use]
    pub fn from_modules(modules: &[ParsedModule]) -> Self {
        let mut parents = BTreeMap::new();
        for parsed in modules {
            for stmt in &parsed.module.body {
                if let Stmt::Schema(schema_stmt) = &stmt.node
                    && let Some(parent_ident) = &schema_stmt.parent_name
                {
                    let child = schema_stmt.name.node.clone();
                    let parent = parent_ident.node.get_name();
                    parents.insert(child, parent);
                }
            }
        }
        Self { parents }
    }

    /// Resolve a schema name (built-in core schema or repo-local extension subclass) to its core [`EntityKind`].
    #[must_use]
    pub fn resolve(&self, schema_name: &str) -> Option<EntityKind> {
        if let Some(kind) = EntityKind::from_schema_name(schema_name) {
            return Some(kind);
        }
        let leaf = schema_name.rsplit('.').next().unwrap_or(schema_name);
        let mut cur = leaf;
        let mut visited = BTreeSet::new();
        while visited.insert(cur) {
            let Some(parent) = self.parents.get(cur) else {
                break;
            };
            if let Some(kind) = EntityKind::from_schema_name(parent) {
                return Some(kind);
            }
            cur = parent.rsplit('.').next().unwrap_or(parent);
        }
        None
    }

    /// Resolve a schema name (built-in core schema or repo-local extension subclass) to its Context
    /// kind (`System` or `Term`), if any.
    #[must_use]
    pub fn resolve_context(&self, schema_name: &str) -> Option<ContextKind> {
        if let Some(kind) = ContextKind::from_schema_name(schema_name) {
            return Some(kind);
        }
        let leaf = schema_name.rsplit('.').next().unwrap_or(schema_name);
        let mut cur = leaf;
        let mut visited = BTreeSet::new();
        while visited.insert(cur) {
            let Some(parent) = self.parents.get(cur) else {
                break;
            };
            if let Some(kind) = ContextKind::from_schema_name(parent) {
                return Some(kind);
            }
            cur = parent.rsplit('.').next().unwrap_or(parent);
        }
        None
    }

    /// Scan parsed KCL modules for anonymous Context declarations (`ael.System`, `ael.Term`, or
    /// repo-local subclasses) to capture deterministic source locations prior to KCL evaluation.
    #[must_use]
    pub fn discover_context<'a>(
        &self,
        modules: impl IntoIterator<Item = &'a ParsedModule>,
    ) -> Vec<DiscoveredContext> {
        let mut out = Vec::new();
        for parsed in modules {
            for stmt in &parsed.module.body {
                let mut candidates: Vec<(&SchemaExpr, u64)> = Vec::new();
                match &stmt.node {
                    Stmt::Expr(expr_stmt) => {
                        for expr in &expr_stmt.exprs {
                            collect_schema_exprs(&expr.node, expr.line, &mut candidates);
                        }
                    }
                    Stmt::Assign(assign) => {
                        collect_schema_exprs(
                            &assign.value.node,
                            assign.value.line,
                            &mut candidates,
                        );
                    }
                    Stmt::Unification(unif) => {
                        candidates.push((&unif.value.node, unif.value.line));
                    }
                    _ => {}
                }

                for (schema_expr, line) in candidates {
                    let name = schema_expr.name.node.get_name();
                    let Some(kind) = self.resolve_context(&name) else {
                        continue;
                    };
                    let title = match find_config_value(&schema_expr.config.node, "title") {
                        Some(Expr::StringLit(lit)) => Some(lit.value.clone()),
                        _ => None,
                    };
                    out.push(DiscoveredContext {
                        kind,
                        title,
                        loc: SourceLoc {
                            file: parsed.path.clone(),
                            line,
                        },
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            a.loc
                .file
                .cmp(&b.loc.file)
                .then(a.loc.line.cmp(&b.loc.line))
        });
        out
    }

    /// Scan parsed KCL modules for entity declarations, resolving repo-local extension subclasses
    /// through `self` and emitting [`Rule::SpecDuplicateId`] diagnostics for duplicate
    /// `id` within an [`EntityKind`].
    #[must_use]
    pub fn discover_entities(
        &self,
        modules: &[ParsedModule],
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Vec<DiscoveredEntity> {
        let mut out = Vec::new();
        let mut seen_ids: BTreeSet<EntityKey> = BTreeSet::new();

        for parsed in modules {
            for stmt in &parsed.module.body {
                let schema_expr = match &stmt.node {
                    Stmt::Expr(expr_stmt) => expr_stmt.exprs.first().and_then(|e| match &e.node {
                        Expr::Schema(s) => Some((s, e.line)),
                        _ => None,
                    }),
                    Stmt::Assign(assign) => match &assign.value.node {
                        Expr::Schema(s) => Some((s, assign.value.line)),
                        _ => None,
                    },
                    Stmt::Unification(unif) => Some((&unif.value.node, unif.value.line)),
                    _ => None,
                };

                let Some((schema_expr, line)) = schema_expr else {
                    continue;
                };

                let name = schema_expr.name.node.get_name();
                let Some(kind) = self.resolve(&name) else {
                    continue;
                };
                let Some(raw_id) = extract_entity_id(kind, schema_expr) else {
                    continue;
                };
                let Ok(id) = EntityId::try_from(raw_id) else {
                    continue;
                };
                let loc = SourceLoc {
                    file: parsed.path.clone(),
                    line,
                };

                let key = EntityKey::from_id(kind, id);
                if !seen_ids.insert(key.clone()) {
                    diagnostics.push(
                        Diagnostic::new(
                            Rule::SpecDuplicateId,
                            format!("duplicate entity id `{}` for kind `{kind}`", key.id),
                        )
                        .with_entity(key.clone())
                        .with_loc(Some(loc.clone())),
                    );
                }

                out.push(DiscoveredEntity { key, loc });
            }
        }

        out.sort_by(|a, b| a.key.cmp(&b.key));

        out
    }
}

/// Statically discovered entity metadata prior to KCL evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredEntity {
    pub key: EntityKey,
    pub loc: SourceLoc,
}

/// Core Context declaration kind (`ael.System` or `ael.Term`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContextKind {
    System,
    Term,
}

impl ContextKind {
    /// Parse a KCL schema reference (e.g. `"System"`, `"ael.System"`, `"Term"`, `"ael.Term"`).
    #[must_use]
    pub fn from_schema_name(schema_name: &str) -> Option<Self> {
        match schema_name.rsplit('.').next().unwrap_or(schema_name) {
            "System" => Some(Self::System),
            "Term" => Some(Self::Term),
            _ => None,
        }
    }
}

/// Statically discovered Context declaration metadata prior to KCL evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredContext {
    pub kind: ContextKind,
    pub title: Option<String>,
    pub loc: SourceLoc,
}

fn collect_schema_exprs<'a>(expr: &'a Expr, line: u64, out: &mut Vec<(&'a SchemaExpr, u64)>) {
    match expr {
        Expr::Schema(schema) => out.push((schema, line)),
        Expr::List(list) => {
            for item in &list.elts {
                collect_schema_exprs(&item.node, item.line, out);
            }
        }
        _ => {}
    }
}

fn extract_entity_id(kind: EntityKind, schema_expr: &SchemaExpr) -> Option<String> {
    if matches!(
        kind,
        EntityKind::State | EntityKind::Operation | EntityKind::Config
    ) {
        let comp_expr = schema_expr.args.first().map(|a| &a.node).or_else(|| {
            schema_expr.kwargs.iter().find_map(|kw| {
                (kw.node.arg.node.get_name() == "comp")
                    .then(|| kw.node.value.as_ref().map(|v| &v.node))
                    .flatten()
            })
        })?;
        let slug_expr = schema_expr.args.get(1).map(|a| &a.node).or_else(|| {
            schema_expr.kwargs.iter().find_map(|kw| {
                (kw.node.arg.node.get_name() == "slug")
                    .then(|| kw.node.value.as_ref().map(|v| &v.node))
                    .flatten()
            })
        })?;
        let comp_id = extract_component_ref_id(comp_expr)?;
        let Expr::StringLit(slug_lit) = slug_expr else {
            return None;
        };
        if comp_id.is_empty() || slug_lit.value.is_empty() {
            return None;
        }
        return Some(format!("{comp_id}::{}", slug_lit.value));
    }

    if let Some(first_arg) = schema_expr.args.first()
        && let Expr::StringLit(lit) = &first_arg.node
    {
        return Some(lit.value.clone());
    }
    for kw in &schema_expr.kwargs {
        if kw.node.arg.node.get_name() == "slug"
            && let Some(val) = &kw.node.value
            && let Expr::StringLit(lit) = &val.node
        {
            return Some(lit.value.clone());
        }
    }
    None
}

fn extract_component_ref_id(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Call(call) => {
            if let Some(first_arg) = call.args.first()
                && let Expr::StringLit(lit) = &first_arg.node
            {
                return Some(lit.value.clone());
            }
            for kw in &call.keywords {
                if matches!(kw.node.arg.node.get_name().as_str(), "slug" | "id")
                    && let Some(val) = &kw.node.value
                    && let Expr::StringLit(lit) = &val.node
                {
                    return Some(lit.value.clone());
                }
            }
            None
        }
        Expr::Schema(s) => {
            if let Some(Expr::StringLit(lit)) = find_config_value(&s.config.node, "id") {
                return Some(lit.value.clone());
            }
            None
        }
        _ => None,
    }
}

fn find_config_value<'a>(expr: &'a Expr, key_name: &str) -> Option<&'a Expr> {
    let Expr::Config(ConfigExpr { items }) = expr else {
        return None;
    };
    for item in items {
        let Some(key) = &item.node.key else {
            continue;
        };
        let matches_key = match &key.node {
            Expr::Identifier(ident) => ident.get_name() == key_name,
            Expr::StringLit(lit) => lit.value == key_name,
            _ => false,
        };
        if matches_key {
            return Some(&item.node.value.node);
        }
    }
    None
}
