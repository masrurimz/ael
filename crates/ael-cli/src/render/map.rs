use crate::render::{code_list, md_cell};
use ael_model::Term;
use ael_model::views::{CorpusStatus, MapComponent, MapReport, MapRule};
use askama::Template;

/// Render the map as Markdown. Its last lines tell an agent what to run next.
#[must_use]
pub fn map(report: &MapReport) -> String {
    let invariants_heading = if report.query.is_some() {
        "Invariants"
    } else {
        "System invariants"
    };
    super::render_with_newline(MapTemplate {
        map: report,
        rule_sections: [
            ("Constraints", &report.constraints),
            (invariants_heading, &report.invariants),
        ],
    })
}

fn ownership(component: &MapComponent) -> String {
    code_list(component.owns.iter().map(|glob| md_cell(glob)))
}

fn avoid_list(term: &Term) -> String {
    term.avoid
        .iter()
        .map(|entry| md_cell(entry))
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Template)]
#[template(path = "map.md", escape = "none")]
struct MapTemplate<'a> {
    map: &'a MapReport,
    rule_sections: [(&'static str, &'a [MapRule]); 2],
}

#[cfg(test)]
mod tests {
    use ael_model::Workspace;
    use ael_model::views::MapPinStatus;
    use ael_model::{
        CodeRef, Diagnostic, Entity, GlobRef, Graph, ImplBinding, Rule, SourceLoc, SystemContext,
        Term, WorkspaceContext,
    };
    use serde_json::{Value, json};

    use super::*;

    fn entity(value: Value) -> Entity {
        let mut fields = value.as_object().unwrap().clone();
        fields.entry("title").or_insert_with(|| json!("Fixture"));
        Entity::from_raw_map(fields).unwrap()
    }

    fn component_ref(id: &str) -> Value {
        json!({"kind": "component", "id": id})
    }

    fn hono_workspace() -> Workspace {
        let catalog = [
            ("hono", None, "src/hono.ts"),
            ("adapters", Some("hono"), "src/adapter/**"),
            ("aws_lambda", Some("adapters"), "src/adapter/aws-lambda/**"),
            (
                "cloudflare",
                Some("adapters"),
                "src/adapter/cloudflare-workers/**",
            ),
            ("bun", Some("adapters"), "src/adapter/bun/**"),
            ("client", Some("hono"), "src/client/**"),
            ("context", Some("hono"), "src/context.ts"),
            ("helper", Some("hono"), "src/helper/**"),
            ("jsx", Some("hono"), "src/jsx/**"),
            ("jsx_dom", Some("jsx"), "src/jsx/dom/**"),
            ("middleware", Some("hono"), "src/middleware/**"),
            (
                "auth_middleware",
                Some("middleware"),
                "src/middleware/basic-auth/**",
            ),
            ("cors", Some("middleware"), "src/middleware/cors/**"),
            ("etag", Some("middleware"), "src/middleware/etag/**"),
            ("logger", Some("middleware"), "src/middleware/logger/**"),
            (
                "pretty_json",
                Some("middleware"),
                "src/middleware/pretty-json/**",
            ),
            ("request", Some("hono"), "src/request.ts"),
            ("router", Some("hono"), "src/router/**"),
            ("reg_exp", Some("router"), "src/router/reg-exp-router/**"),
            ("smart", Some("router"), "src/router/smart-router/**"),
            ("trie", Some("router"), "src/router/trie-router/**"),
            ("utils", Some("hono"), "src/utils/**"),
            ("validator", Some("hono"), "src/validator/**"),
        ];
        let mut entities = Vec::new();
        let mut bindings = Vec::new();
        for (id, parent, glob) in catalog {
            let forbids = if id == "auth_middleware" {
                json!([{
                    "target": component_ref("jsx"),
                    "per": [{"kind": "constraint", "id": "web_api"}],
                    "reason": "Authentication runs independently of rendering."
                }])
            } else if parent.is_some() && !["jsx", "jsx_dom"].contains(&id) {
                json!([{
                    "target": component_ref("jsx"),
                    "reason": format!("{id} is available to applications that render responses outside the framework. Depending on rendering internals would couple request processing to an optional output format and pull renderer code into applications that never use it.")
                }])
            } else {
                json!([])
            };
            let component = entity(json!({
                "kind": "component",
                "id": id,
                "parent": parent.map(component_ref),
                "forbids": forbids,
                "statement": if id == "auth_middleware" { "Authenticate requests." } else { "" }
            }));
            bindings.push(ImplBinding {
                target: component.key.clone(),
                code: vec![CodeRef::Glob(GlobRef::new(glob))],
                verifiers: Vec::new(),
                gaps: Vec::new(),
                loc: None,
            });
            entities.push(component);
        }
        entities.extend([
            entity(json!({"kind": "component", "id": "react", "external": true})),
            entity(json!({
                "kind": "constraint",
                "id": "web_api",
                "category": "platform",
                "statement": "Use standard Web APIs.",
                "scope": [component_ref("hono")]
            })),
            entity(json!({
                "kind": "invariant",
                "id": "request_isolation",
                "statement": "Isolate request state."
            })),
            entity(json!({
                "kind": "invariant",
                "id": "app_dispatch",
                "scope": [component_ref("hono")],
                "statement": "Dispatch each request once."
            })),
            entity(json!({
                "kind": "operation",
                "id": "match_route",
                "component": component_ref("router"),
                "effects": {"forbids": ["io"]}
            })),
            entity(json!({
                "kind": "flow",
                "id": "dispatch",
                "mode": "pipeline",
                "effects": {"forbids": ["blocking"]}
            })),
            entity(json!({"kind": "requirement", "id": "routing"})),
            entity(json!({"kind": "decision", "id": "trie"})),
        ]);
        for (id, _, _) in catalog.iter().filter(|(_, parent, _)| parent.is_some()) {
            entities.push(entity(json!({
                "kind": "invariant",
                "id": id,
                "scope": [component_ref(id)],
                "statement": "Maintain the local contract."
            })));
        }

        Workspace {
            graph: Graph::build_with_overlays(
                entities,
                bindings,
                vec![],
                Default::default(),
                vec![],
            ),
            ..Workspace::default()
        }
    }

    fn located_entity(value: Value, file: &str, line: u64) -> Entity {
        let mut entity = entity(value);
        entity.loc = Some(SourceLoc {
            file: file.into(),
            line,
        });
        entity
    }

    fn scheduler_workspace() -> Workspace {
        let entities = vec![
            located_entity(
                json!({
                    "kind": "component",
                    "id": "runtime",
                    "statement": "Async runtime."
                }),
                ".ael/arch.k",
                1,
            ),
            located_entity(
                json!({
                    "kind": "component",
                    "id": "scheduler",
                    "parent": component_ref("runtime"),
                    "statement": "Drives task polling."
                }),
                ".ael/arch.k",
                10,
            ),
            located_entity(
                json!({
                    "kind": "component",
                    "id": "io",
                    "parent": component_ref("runtime"),
                    "statement": "Handles reactor I/O."
                }),
                ".ael/arch.k",
                20,
            ),
            located_entity(
                json!({
                    "kind": "invariant",
                    "id": "scheduler_local",
                    "scope": [component_ref("scheduler")],
                    "statement": "Scheduler keeps its local contract."
                }),
                ".ael/intent.k",
                5,
            ),
            located_entity(
                json!({
                    "kind": "invariant",
                    "id": "runtime_global",
                    "statement": "Always valid."
                }),
                ".ael/intent.k",
                6,
            ),
            located_entity(
                json!({
                    "kind": "operation",
                    "id": "poll_tasks",
                    "component": component_ref("scheduler"),
                    "statement": "Poll scheduler tasks.",
                    "effects": {"forbids": ["io"]}
                }),
                ".ael/behavior.k",
                42,
            ),
            located_entity(
                json!({
                    "kind": "decision",
                    "id": "single_threaded",
                    "statement": "Keep scheduler single-threaded."
                }),
                ".ael/reasoning.k",
                17,
            ),
            located_entity(
                json!({
                    "kind": "requirement",
                    "id": "fairness",
                    "statement": "Scheduler fairness."
                }),
                ".ael/intent.k",
                9,
            ),
        ];
        Workspace {
            graph: Graph::build_with_overlays(entities, vec![], vec![], Default::default(), vec![]),
            ..Workspace::default()
        }
    }

    #[test]
    fn map_unfiltered_output_is_identical() {
        let ws = scheduler_workspace();
        let plain = MapReport::from_workspace(&ws, MapPinStatus::Present);
        let explicit = MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, None);
        let blank = MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("  \t "));
        assert_eq!(plain.query, None);
        assert!(plain.matched_entities.is_empty());
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            serde_json::to_value(&explicit).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            serde_json::to_value(&blank).unwrap()
        );
        let markdown = super::map(&plain);
        assert_eq!(markdown, super::map(&explicit));
        assert_eq!(markdown, super::map(&blank));
        assert!(
            markdown.starts_with("# System map: runtime\n"),
            "{markdown}"
        );
        assert!(markdown.contains("## System invariants"), "{markdown}");
        assert!(!markdown.contains("(filter:"), "{markdown}");
        assert!(!markdown.contains("## Matching entities"), "{markdown}");
        let wire = serde_json::to_value(&plain).unwrap();
        assert!(wire.get("query").is_none(), "{wire}");
        assert!(wire.get("matched_entities").is_none(), "{wire}");
    }

    #[test]
    fn map_filter_keeps_component_ancestor_local_invariant_and_entities() {
        let map = MapReport::from_workspace_filtered(
            &scheduler_workspace(),
            MapPinStatus::Present,
            Some("  scheduler  "),
        );
        assert_eq!(map.query.as_deref(), Some("scheduler"));
        let components: Vec<&str> = map.components.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(components, ["runtime", "scheduler"]);
        assert_eq!(
            map.invariants
                .iter()
                .map(|rule| rule.entity.as_str())
                .collect::<Vec<_>>(),
            ["invariant.scheduler_local"]
        );
        assert_eq!(map.local_invariants, 0);
        let matched: Vec<&str> = map
            .matched_entities
            .iter()
            .map(|m| m.entity.as_str())
            .collect();
        assert_eq!(
            matched,
            [
                "requirement.fairness",
                "operation.poll_tasks",
                "decision.single_threaded"
            ]
        );
        let operation = &map.matched_entities[1];
        assert_eq!(operation.kind.as_str(), "operation");
        assert_eq!(operation.owner.as_deref(), Some("scheduler"));
        assert_eq!(operation.loc.as_deref(), Some(".ael/behavior.k:42"));
        assert_eq!(
            map.matched_entities[0].loc.as_deref(),
            Some(".ael/intent.k:9")
        );
        assert_eq!(
            map.matched_entities[2].loc.as_deref(),
            Some(".ael/reasoning.k:17")
        );
        assert_eq!(
            serde_json::to_value(&map.forbidden_effects).unwrap(),
            json!([{"entity": "operation.poll_tasks", "effects": ["io"]}])
        );

        let markdown = super::map(&map);
        assert!(
            markdown.starts_with("# System map: runtime (filter: scheduler)\n"),
            "{markdown}"
        );
        assert!(markdown.contains("## Components"), "{markdown}");
        assert!(markdown.contains("## Invariants"), "{markdown}");
        assert!(!markdown.contains("## System invariants"), "{markdown}");
        assert!(markdown.contains("## Matching entities"), "{markdown}");
        assert!(
            markdown.contains(
                "- `operation.poll_tasks` (`.ael/behavior.k:42`) [scheduler] — Poll scheduler tasks."
            ),
            "{markdown}"
        );
        assert!(
            markdown.contains(
                "- `decision.single_threaded` (`.ael/reasoning.k:17`) — Keep scheduler single-threaded."
            ),
            "{markdown}"
        );
        assert!(
            markdown.contains("- `requirement.fairness` (`.ael/intent.k:9`) — Scheduler fairness."),
            "{markdown}"
        );
        assert!(
            markdown.contains("`invariant.scheduler_local`"),
            "{markdown}"
        );
        assert!(!markdown.contains("runtime_global"), "{markdown}");
        assert!(!markdown.contains("component.io"), "{markdown}");

        let wire = serde_json::to_value(&map).unwrap();
        assert_eq!(wire["query"], "scheduler");
        assert_eq!(
            wire["matched_entities"][1],
            json!({
                "entity": "operation.poll_tasks",
                "kind": "operation",
                "title": "Fixture",
                "statement": "Poll scheduler tasks.",
                "owner": "scheduler",
                "loc": ".ael/behavior.k:42"
            })
        );
        let decoded: MapReport = serde_json::from_value(wire).unwrap();
        assert_eq!(super::map(&decoded), markdown);
    }

    #[test]
    fn map_filter_requires_all_tokens_and_falls_back_when_and_is_empty() {
        let ws = scheduler_workspace();
        let all =
            MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("scheduler poll"));
        let matched: Vec<&str> = all
            .matched_entities
            .iter()
            .map(|m| m.entity.as_str())
            .collect();
        assert_eq!(matched, ["operation.poll_tasks"]);
        let components: Vec<&str> = all.components.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(components, ["runtime", "scheduler"]);

        let fallback =
            MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("poll fairness"));
        let matched: Vec<&str> = fallback
            .matched_entities
            .iter()
            .map(|m| m.entity.as_str())
            .collect();
        assert_eq!(matched, ["requirement.fairness", "operation.poll_tasks"]);
        let components: Vec<&str> = fallback.components.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(components, ["runtime", "scheduler"]);
    }

    #[test]
    fn map_filter_reports_zero_matches() {
        let map = MapReport::from_workspace_filtered(
            &scheduler_workspace(),
            MapPinStatus::Present,
            Some("nothingmatches"),
        );
        assert_eq!(map.query.as_deref(), Some("nothingmatches"));
        assert!(map.components.is_empty());
        assert!(map.constraints.is_empty());
        assert!(map.invariants.is_empty());
        assert!(map.matched_entities.is_empty());
        let markdown = super::map(&map);
        assert!(
            markdown.starts_with("# System map: runtime (filter: nothingmatches)\n"),
            "{markdown}"
        );
        assert!(
            markdown.contains("No modeled entities matched `nothingmatches`."),
            "{markdown}"
        );
        assert!(!markdown.contains("## Components"), "{markdown}");
        assert!(!markdown.contains("## Matching entities"), "{markdown}");
    }

    #[test]
    fn map_filter_searches_structured_fields_and_impl_bindings() {
        let ws = hono_workspace();
        let by_glob =
            MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("basic-auth"));
        let components: Vec<&str> = by_glob.components.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(components, ["hono", "middleware", "auth_middleware"]);

        let by_forbid_reason =
            MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("rendering"));
        assert!(
            by_forbid_reason
                .components
                .iter()
                .any(|c| c.id == "auth_middleware"),
            "{:?}",
            by_forbid_reason.components
        );
    }

    #[test]
    fn map_filter_filters_workspace_context_but_keeps_unfiltered_context() {
        let mut ws = scheduler_workspace();
        ws.context = WorkspaceContext {
            system: Some(SystemContext {
                title: "Scheduler Service".into(),
                statement: "Runs scheduler work.".into(),
                description: Some("Background scheduling service.".into()),
                rationale: None,
                loc: None,
            }),
            terms: vec![
                Term {
                    title: "Scheduler".into(),
                    statement: "Drives task polling.".into(),
                    avoid: vec![],
                    loc: None,
                },
                Term {
                    title: "Fairness".into(),
                    statement: "Balanced scheduling.".into(),
                    avoid: vec!["starvation".into()],
                    loc: None,
                },
            ],
        };

        let plain = MapReport::from_workspace(&ws, MapPinStatus::Present);
        assert_eq!(plain.context, ws.context);
        assert_eq!(plain.system, "Scheduler Service");

        let by_term =
            MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("drives"));
        assert_eq!(by_term.system, "Scheduler Service");
        assert!(by_term.context.system.is_none());
        assert_eq!(by_term.context.terms.len(), 1);
        assert_eq!(by_term.context.terms[0].title, "Scheduler");
        let markdown = super::map(&by_term);
        assert!(markdown.contains("### Terms"), "{markdown}");
        assert!(markdown.contains("**Scheduler**"), "{markdown}");
        assert!(!markdown.contains("**Fairness**"), "{markdown}");
        assert!(
            !markdown.contains("No modeled entities matched"),
            "{markdown}"
        );

        let by_system = MapReport::from_workspace_filtered(
            &ws,
            MapPinStatus::Present,
            Some("background scheduling"),
        );
        assert!(by_system.context.system.is_some());
        assert!(by_system.context.terms.is_empty());
        let markdown = super::map(&by_system);
        assert!(markdown.contains("## Context"), "{markdown}");
        assert!(
            markdown.contains("Background scheduling service."),
            "{markdown}"
        );
        assert!(!markdown.contains("### Terms"), "{markdown}");

        let no_match =
            MapReport::from_workspace_filtered(&ws, MapPinStatus::Present, Some("nothingmatches"));
        assert!(no_match.context.is_empty());
        let markdown = super::map(&no_match);
        assert!(
            markdown.contains("No modeled entities matched `nothingmatches`."),
            "{markdown}"
        );
    }

    #[test]
    fn map_keeps_child_forbids_and_constraints_in_both_formats() {
        let map = MapReport::from_workspace(&hono_workspace(), MapPinStatus::Present);
        let markdown = super::map(&map);
        assert!(markdown.starts_with("# System map: hono\n"), "{markdown}");
        assert!(
            markdown.contains("!jsx — Authenticate requests."),
            "{markdown}"
        );
        assert!(!markdown.contains("Authentication runs independently of rendering."));

        let wire = serde_json::to_value(&map).unwrap();
        let auth = wire["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["id"] == "auth_middleware")
            .unwrap();
        assert_eq!(
            auth,
            &json!({
                "id": "auth_middleware",
                "parent": "middleware",
                "owns": ["src/middleware/basic-auth/**"],
                "forbids": ["jsx"],
                "statement": "Authenticate requests."
            })
        );
        assert_eq!(
            wire["constraints"][0],
            json!({"entity": "constraint.web_api", "category": "platform", "statement": "Use standard Web APIs."})
        );
        assert!(wire.get("role").is_none(), "{wire}");
        let decoded: MapReport = serde_json::from_value(wire).unwrap();
        assert_eq!(super::map(&decoded), markdown);
    }

    #[test]
    fn map_component_statement_is_one_line() {
        let mut ws = hono_workspace();
        let component = entity(json!({
            "kind": "component",
            "id": "multi",
            "parent": component_ref("hono"),
            "statement": "First line.\n  Second | line."
        }));
        ws.graph.entities.insert(component.key.clone(), component);
        let map = MapReport::from_workspace(&ws, MapPinStatus::Missing);
        let multi = map.components.iter().find(|c| c.id == "multi").unwrap();
        assert_eq!(multi.statement, "First line. Second | line.");
        assert!(super::map(&map).contains("First line. Second \\| line."));
    }

    #[test]
    fn map_wire_omits_redundant_system_scope_and_empty_fields() {
        let mut ws = hono_workspace();
        let component =
            entity(json!({"kind": "component", "id": "unbound", "parent": component_ref("hono")}));
        ws.graph.entities.insert(component.key.clone(), component);
        let map = MapReport::from_workspace(&ws, MapPinStatus::Missing);
        let wire = serde_json::to_value(map).unwrap();
        let unbound = wire["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["id"] == "unbound")
            .unwrap();
        assert_eq!(
            unbound,
            &json!({"id": "unbound", "parent": "hono", "statement": ""})
        );
        let invariants = wire["invariants"].as_array().unwrap();
        assert_eq!(invariants.len(), 2);
        assert!(invariants.iter().all(|rule| rule.get("scope").is_none()));
    }

    #[test]
    fn map_reports_pin_presence() {
        let map = MapReport::from_workspace(&Workspace::default(), MapPinStatus::Present);
        assert!(super::map(&map).contains("pins: present |"));
        assert_eq!(serde_json::to_value(&map).unwrap()["pin_status"], "present");
    }

    #[test]
    fn map_partial_compile_warns_and_keeps_available_facts() {
        let mut ws = hono_workspace();
        ws.graph
            .diagnostics
            .push(Diagnostic::new(Rule::SpecSchema, "failed to compile"));
        let map = MapReport::from_workspace(&ws, MapPinStatus::Missing);
        assert_eq!(map.corpus_status, CorpusStatus::Partial);
        let markdown = super::map(&map);
        assert!(markdown.contains("> **Warning:**"), "{markdown}");
        assert!(markdown.contains("auth_middleware"), "{markdown}");
    }

    #[test]
    fn map_ends_with_what_an_agent_runs_next() {
        let markdown = super::map(&MapReport::from_workspace(
            &hono_workspace(),
            MapPinStatus::Present,
        ));
        let tail = markdown.trim_end().lines().last().unwrap();
        for command in ["`ael contract <file>`", "`ael inspect <id>`", "`ael check`"] {
            assert!(tail.contains(command), "missing {command} in: {tail}");
        }
        for retired in ["--path", "--per-path", "Architecture Card", "brief"] {
            assert!(!markdown.contains(retired), "{retired} in:\n{markdown}");
        }
    }

    #[test]
    fn map_is_compact_at_hono_scale() {
        let ws = hono_workspace();
        let map = MapReport::from_workspace(&ws, MapPinStatus::Present);
        assert_eq!(map.total_entities, ws.graph.entities.len());
        assert_eq!(map.components.len(), 23);
        assert_eq!(map.external_components, ["react"]);
        let ids: Vec<_> = map.components.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            &ids[..6],
            [
                "hono",
                "adapters",
                "aws_lambda",
                "bun",
                "cloudflare",
                "client"
            ]
        );
        assert!(
            ids.windows(2)
                .any(|pair| pair == ["middleware", "auth_middleware"])
        );
        assert_eq!(
            map.invariants
                .iter()
                .map(|r| r.entity.as_str())
                .collect::<Vec<_>>(),
            ["invariant.app_dispatch", "invariant.request_isolation"]
        );
        assert_eq!(map.local_invariants, 22);
        assert_eq!(
            serde_json::to_value(&map.forbidden_effects).unwrap(),
            json!([
                {"entity": "operation.match_route", "effects": ["io"]},
                {"entity": "flow.dispatch", "effects": ["blocking"]}
            ])
        );
        let json_bytes = serde_json::to_vec(&map).unwrap().len();
        let markdown = super::map(&map);
        assert!(
            markdown.contains("+22 component-local invariants"),
            "{markdown}"
        );
        assert!(!markdown.contains("scope:"));
        assert!(markdown.contains("Flows: dispatch"));
        assert!(markdown.contains("Forbidden effects on 2"));
        assert!(markdown.len() < 5_000, "{} Markdown bytes", markdown.len());
        assert!(json_bytes < 5_000, "{json_bytes} JSON bytes");
    }

    #[test]
    fn multi_root_component_local_invariants_stay_out_of_map() {
        let entities = vec![
            entity(json!({
                "kind": "component",
                "id": "server",
                "statement": "Main server"
            })),
            entity(json!({
                "kind": "component",
                "id": "worker",
                "statement": "Background work"
            })),
            entity(json!({
                "kind": "component",
                "id": "acl",
                "statement": "Access control"
            })),
            entity(json!({
                "kind": "invariant",
                "id": "global_rule",
                "category": "safety",
                "statement": "Applies everywhere."
            })),
            entity(json!({
                "kind": "invariant",
                "id": "cross_cutting_rule",
                "category": "security",
                "scope": [component_ref("server"), component_ref("acl")],
                "statement": "Applies across server and ACL."
            })),
            entity(json!({
                "kind": "invariant",
                "id": "acl_only_rule",
                "category": "security",
                "scope": [component_ref("acl")],
                "statement": "Applies only to ACL."
            })),
        ];
        let ws = Workspace {
            graph: Graph::build_with_overlays(entities, vec![], vec![], Default::default(), vec![]),
            ..Workspace::default()
        };
        let map = MapReport::from_workspace(&ws, MapPinStatus::Present);
        let ids: Vec<&str> = map.invariants.iter().map(|r| r.entity.as_str()).collect();
        assert_eq!(
            ids,
            ["invariant.cross_cutting_rule", "invariant.global_rule"]
        );
        assert_eq!(map.local_invariants, 1);
        let md = super::map(&map);
        assert!(md.contains("scope server,acl"), "{md}");
        assert!(md.contains("+1 component-local invariants"));
        assert!(!md.contains("acl_only_rule"));
    }
}
