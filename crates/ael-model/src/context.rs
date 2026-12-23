//! Workspace context declarations: [`SystemContext`], [`Term`], and [`WorkspaceContext`].
//!
//! Context declarations (`ael.System` and `ael.Term`) are anonymous, optional, first-class core
//! declarations that precede the four specification facets (Intent, Architecture, Behavior,
//! Reasoning). They carry no entity IDs, references, bindings, or pins.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_with::{DefaultOnNull, serde_as};

use crate::diagnostics::{Diagnostic, SourceLoc};
use crate::rule::Rule;

/// Whole-workspace system framing (`ael.System`, at most one per workspace).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SystemContext {
    pub title: String,
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

/// Canonical domain concept (`ael.Term`, repeatable; `title` is canonical).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Term {
    pub title: String,
    pub statement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub avoid: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

/// Validated workspace-level Context declarations preceding the four facets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms: Vec<Term>,
}

impl WorkspaceContext {
    /// True when neither `ael.System` nor any `ael.Term` is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.system.is_none() && self.terms.is_empty()
    }

    /// Deterministically validate and assemble [`WorkspaceContext`] from raw evaluated
    /// `ael.System` and `ael.Term` declarations, pushing `spec/schema` diagnostics for:
    /// - empty/blank required or optional prose fields or `avoid` entries,
    /// - multiple `ael.System` declarations in one workspace,
    /// - duplicate `ael.Term` canonical titles (after case- and whitespace-folding),
    /// - a `Term` listing its own canonical title in `avoid`, or duplicate entries in one
    ///   `Term.avoid` list.
    ///
    /// Per RFC #129, `avoid` is per-concept guidance rather than a global ban: Term A avoiding
    /// Term B's canonical title (or two terms sharing an `avoid` synonym) is valid.
    #[must_use]
    pub fn build(
        mut systems: Vec<SystemContext>,
        mut terms: Vec<Term>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Self {
        // Stable deterministic ordering by `(loc, normalized_title, raw_title, statement)` so
        // first-wins duplicate resolution and rendering order never depend on evaluation order.
        systems.sort_by(|a, b| {
            loc_sort_key(a.loc.as_ref())
                .cmp(&loc_sort_key(b.loc.as_ref()))
                .then_with(|| normalize_context_key(&a.title).cmp(&normalize_context_key(&b.title)))
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.statement.cmp(&b.statement))
        });
        terms.sort_by(|a, b| {
            loc_sort_key(a.loc.as_ref())
                .cmp(&loc_sort_key(b.loc.as_ref()))
                .then_with(|| normalize_context_key(&a.title).cmp(&normalize_context_key(&b.title)))
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.statement.cmp(&b.statement))
        });

        let mut system: Option<SystemContext> = None;
        let mut first_system_origin: Option<String> = None;

        for sys in systems {
            let mut valid = true;
            if sys.title.trim().is_empty() {
                diagnostics.push(
                    Diagnostic::new(Rule::SpecSchema, "ael.System title must be non-blank")
                        .with_loc(sys.loc.clone()),
                );
                valid = false;
            }
            if sys.statement.trim().is_empty() {
                diagnostics.push(
                    Diagnostic::new(Rule::SpecSchema, "ael.System statement must be non-blank")
                        .with_loc(sys.loc.clone()),
                );
                valid = false;
            }
            if sys
                .description
                .as_deref()
                .is_some_and(|d| d.trim().is_empty())
            {
                diagnostics.push(
                    Diagnostic::new(
                        Rule::SpecSchema,
                        "ael.System description must be non-blank when set",
                    )
                    .with_loc(sys.loc.clone()),
                );
                valid = false;
            }
            if sys
                .rationale
                .as_deref()
                .is_some_and(|r| r.trim().is_empty())
            {
                diagnostics.push(
                    Diagnostic::new(
                        Rule::SpecSchema,
                        "ael.System rationale must be non-blank when set",
                    )
                    .with_loc(sys.loc.clone()),
                );
                valid = false;
            }

            if let Some(first) = &first_system_origin {
                diagnostics.push(
                    Diagnostic::new(
                        Rule::SpecSchema,
                        format!(
                            "duplicate ael.System declaration (at most one per workspace; first declared {first})"
                        ),
                    )
                    .with_loc(sys.loc.clone()),
                );
            } else {
                first_system_origin = Some(format_origin(sys.loc.as_ref(), &sys.title));
                if valid {
                    system = Some(sys);
                }
            }
        }

        let mut accepted_terms = Vec::with_capacity(terms.len());
        let mut seen_titles: BTreeMap<String, String> = BTreeMap::new();

        for term in terms {
            let mut valid = true;
            let title_key = normalize_context_key(&term.title);
            let display_title = if term.title.trim().is_empty() {
                "<unnamed>".to_owned()
            } else {
                term.title.trim().to_owned()
            };

            if title_key.is_empty() {
                diagnostics.push(
                    Diagnostic::new(Rule::SpecSchema, "ael.Term title must be non-blank")
                        .with_loc(term.loc.clone()),
                );
                valid = false;
            }
            if term.statement.trim().is_empty() {
                diagnostics.push(
                    Diagnostic::new(
                        Rule::SpecSchema,
                        format!("ael.Term `{display_title}` statement must be non-blank"),
                    )
                    .with_loc(term.loc.clone()),
                );
                valid = false;
            }
            if term
                .description
                .as_deref()
                .is_some_and(|d| d.trim().is_empty())
            {
                diagnostics.push(
                    Diagnostic::new(
                        Rule::SpecSchema,
                        format!(
                            "ael.Term `{display_title}` description must be non-blank when set"
                        ),
                    )
                    .with_loc(term.loc.clone()),
                );
                valid = false;
            }
            if term
                .rationale
                .as_deref()
                .is_some_and(|r| r.trim().is_empty())
            {
                diagnostics.push(
                    Diagnostic::new(
                        Rule::SpecSchema,
                        format!("ael.Term `{display_title}` rationale must be non-blank when set"),
                    )
                    .with_loc(term.loc.clone()),
                );
                valid = false;
            }

            let mut seen_avoid = BTreeSet::new();
            for entry in &term.avoid {
                let avoid_key = normalize_context_key(entry);
                if avoid_key.is_empty() {
                    diagnostics.push(
                        Diagnostic::new(
                            Rule::SpecSchema,
                            format!("ael.Term `{display_title}` avoid entries must be non-blank"),
                        )
                        .with_loc(term.loc.clone()),
                    );
                    valid = false;
                } else {
                    if !title_key.is_empty() && avoid_key == title_key {
                        diagnostics.push(
                            Diagnostic::new(
                                Rule::SpecSchema,
                                format!(
                                    "ael.Term `{display_title}` cannot list its own canonical title `{}` in avoid",
                                    entry.trim()
                                ),
                            )
                            .with_loc(term.loc.clone()),
                        );
                        valid = false;
                    }
                    if !seen_avoid.insert(avoid_key) {
                        diagnostics.push(
                            Diagnostic::new(
                                Rule::SpecSchema,
                                format!(
                                    "ael.Term `{display_title}` lists duplicate avoid entry `{}`",
                                    entry.trim()
                                ),
                            )
                            .with_loc(term.loc.clone()),
                        );
                        valid = false;
                    }
                }
            }

            if !title_key.is_empty() {
                if let Some(first) = seen_titles.get(&title_key) {
                    diagnostics.push(
                        Diagnostic::new(
                            Rule::SpecSchema,
                            format!(
                                "duplicate ael.Term `{display_title}` (canonical term titles must be unique per workspace; first declared {first})"
                            ),
                        )
                        .with_loc(term.loc.clone()),
                    );
                    continue;
                }
                seen_titles.insert(title_key, format_origin(term.loc.as_ref(), &display_title));
            }

            if valid {
                accepted_terms.push(term);
            }
        }

        Self {
            system,
            terms: accepted_terms,
        }
    }
}

/// Normalize a Context title or `avoid` entry for case- and whitespace-insensitive comparison.
#[must_use]
pub fn normalize_context_key(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn loc_sort_key(loc: Option<&SourceLoc>) -> (bool, Option<(&std::path::Path, u64)>) {
    match loc {
        Some(l) => (false, Some((l.file.as_path(), l.line))),
        None => (true, None),
    }
}

fn format_origin(loc: Option<&SourceLoc>, title: &str) -> String {
    match loc {
        Some(l) => format!("at {}:{}", l.file.display(), l.line),
        None if !title.trim().is_empty() => format!("as `{}`", title.trim()),
        None => "earlier in the workspace".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn loc(file: &str, line: u64) -> Option<SourceLoc> {
        Some(SourceLoc {
            file: PathBuf::from(file),
            line,
        })
    }

    #[test]
    fn build_accepts_system_terms_and_cross_term_avoid() {
        let mut diags = Vec::new();
        let ctx = WorkspaceContext::build(
            vec![SystemContext {
                title: "Gorilla Mux".into(),
                statement: "HTTP router and dispatcher for Go net/http services.".into(),
                description: Some("Matches requests against ordered routes.".into()),
                rationale: None,
                loc: loc(".ael/system.k", 3),
            }],
            vec![
                Term {
                    title: "Customer".into(),
                    statement: "External billing account owner.".into(),
                    description: None,
                    rationale: None,
                    avoid: vec!["client".into()],
                    loc: loc(".ael/terms.k", 3),
                },
                Term {
                    title: "Client".into(),
                    statement: "Outbound HTTP transport handle.".into(),
                    description: None,
                    rationale: None,
                    avoid: vec!["consumer".into()],
                    loc: loc(".ael/terms.k", 9),
                },
            ],
            &mut diags,
        );

        assert!(
            diags.is_empty(),
            "cross-term avoid must be allowed: {diags:?}"
        );
        assert_eq!(ctx.system.as_ref().unwrap().title, "Gorilla Mux");
        assert_eq!(ctx.terms.len(), 2);
        assert_eq!(ctx.terms[0].title, "Customer");
        assert_eq!(ctx.terms[1].title, "Client");
    }

    #[test]
    fn build_rejects_duplicate_system_and_duplicate_or_conflicting_terms() {
        let mut diags = Vec::new();
        let ctx = WorkspaceContext::build(
            vec![
                SystemContext {
                    title: "Second".into(),
                    statement: "Later file.".into(),
                    description: None,
                    rationale: None,
                    loc: loc(".ael/z.k", 3),
                },
                SystemContext {
                    title: "First".into(),
                    statement: "Earlier file.".into(),
                    description: None,
                    rationale: None,
                    loc: loc(".ael/a.k", 3),
                },
            ],
            vec![
                Term {
                    title: "Reverse routing".into(),
                    statement: "Build URL from route.".into(),
                    description: None,
                    rationale: None,
                    avoid: vec!["link gen".into()],
                    loc: loc(".ael/terms.k", 3),
                },
                Term {
                    title: "reverse   routing".into(),
                    statement: "Duplicate canonical title.".into(),
                    description: None,
                    rationale: None,
                    avoid: vec![],
                    loc: loc(".ael/terms.k", 10),
                },
                Term {
                    title: "Subrouter".into(),
                    statement: "Child route group.".into(),
                    description: None,
                    rationale: None,
                    avoid: vec![
                        "subrouter".into(),
                        "nested".into(),
                        "Nested".into(),
                        " ".into(),
                    ],
                    loc: loc(".ael/terms.k", 16),
                },
            ],
            &mut diags,
        );

        assert_eq!(ctx.system.as_ref().unwrap().title, "First");
        assert_eq!(ctx.terms.len(), 1);
        assert_eq!(ctx.terms[0].title, "Reverse routing");
        assert!(diags.iter().all(|d| d.rule == Rule::SpecSchema));
        assert!(diags.iter().any(
            |d| d.message.contains("duplicate ael.System") && d.message.contains(".ael/a.k:3")
        ));
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("duplicate ael.Term")
                    && d.message.contains(".ael/terms.k:3"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("own canonical title"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("duplicate avoid entry"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("avoid entries must be non-blank"))
        );
    }
}
