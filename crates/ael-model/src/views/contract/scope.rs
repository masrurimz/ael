//! Select the same obligations in workspaces with and without a source index.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AlsoInScopeDto, CodeBindingDto, DecisionRefDto, EditContract, OwnerClaim, OwnerRef, ScopeLevel,
    ScopedRuleDto, UnverifiedGap, reference_ids,
};
use crate::entity::{EntityBody, EntityKey, EntityKind};
use crate::graph::{EdgeRel, Graph};
use crate::views::history::HistoryAssumption;

fn applicable_rules<'a>(graph: &'a Graph, via: &EntityKey) -> impl Iterator<Item = &'a EntityKey> {
    let scoped = graph
        .incoming(via)
        .iter()
        .filter(|edge| edge.rel == EdgeRel::Scope)
        .map(|edge| &edge.src);
    let preserved = graph
        .outgoing(via)
        .iter()
        .filter(|edge| edge.rel == EdgeRel::Preserves)
        .map(|edge| &edge.dst);
    scoped
        .chain(preserved)
        .filter(|key| matches!(key.kind, EntityKind::Invariant | EntityKind::Constraint))
}

/// Leaf owners govern file obligations. Every parent contributes inherited rules,
/// including parents whose own globs do not match the path.
pub struct OwnerScope<'a> {
    pub primary: BTreeSet<&'a EntityKey>,
    pub ancestors: BTreeSet<EntityKey>,
}

impl<'a> OwnerScope<'a> {
    #[must_use]
    pub fn for_file(graph: &Graph, owners: &BTreeSet<&'a EntityKey>) -> Self {
        let ancestors: BTreeSet<_> = owners
            .iter()
            .flat_map(|key| graph.component_ancestors(key).into_iter().skip(1))
            .collect();
        let primary = owners
            .iter()
            .copied()
            .filter(|key| !ancestors.contains(*key))
            .collect();
        Self { primary, ancestors }
    }

    /// Describe a matching component, including anchor-only owners without a glob.
    #[must_use]
    pub fn owner(&self, graph: &Graph, key: &EntityKey, glob: Option<&str>) -> Option<OwnerRef> {
        let entity = graph.entities.get(key)?;
        let component = entity.as_component()?;
        Some(OwnerRef {
            entity: key.to_string(),
            glob: glob.unwrap_or_default().to_owned(),
            claim: OwnerClaim::Glob,
            file: None,
            symbols: Vec::new(),
            purpose: glob
                .and_then(|pattern| graph.owned_glob_purpose(key, pattern))
                .map(str::to_owned),
            primary: self.primary.contains(key),
            parent: component
                .parent
                .as_ref()
                .map(|parent| parent.key().to_string()),
            extra: entity.extra.clone(),
        })
    }
}

/// Rule keys stay available for selecting verifiers and governing decisions before serialization.
pub struct ScopedRules<'a> {
    pub invariants: BTreeMap<&'a EntityKey, ScopedRuleDto>,
    pub constraints: BTreeMap<&'a EntityKey, ScopedRuleDto>,
    pub assumptions: Vec<HistoryAssumption>,
}

impl<'a> ScopedRules<'a> {
    /// Prefer the most local path to each rule. Scope and enforcement are distinct edges.
    #[must_use]
    pub fn for_file(
        graph: &'a Graph,
        local: &BTreeSet<&EntityKey>,
        code_bindings: &[CodeBindingDto],
        primary: &BTreeSet<&EntityKey>,
        ancestors: &BTreeSet<EntityKey>,
    ) -> Self {
        let mut invariants = BTreeMap::new();
        let mut constraints = BTreeMap::new();
        let mut assumptions = BTreeSet::new();
        let scopes = local
            .iter()
            .filter(|key| key.kind != EntityKind::Component)
            .map(|&key| (key, ScopeLevel::Symbol))
            .chain(primary.iter().map(|&key| (key, ScopeLevel::Component)))
            .chain(ancestors.iter().map(|key| (key, ScopeLevel::Ancestor)));
        for (via, scope) in scopes {
            for key in applicable_rules(graph, via) {
                let Some(entity) = graph.entities.get(key) else {
                    continue;
                };
                let (rules, category, premises) = match &entity.body {
                    EntityBody::Invariant(inv) => (
                        &mut invariants,
                        inv.category.as_ref(),
                        inv.assumes.as_slice(),
                    ),
                    EntityBody::Constraint(c) => (&mut constraints, c.category.as_ref(), &[][..]),
                    _ => continue,
                };
                rules.entry(&entity.key).or_insert_with(|| {
                    assumptions.extend(premises.iter().map(crate::entity::TypedRef::key));
                    let via = via.to_string();
                    let scope = if scope == ScopeLevel::Symbol
                        && code_bindings.iter().any(|site| site.entity == via)
                    {
                        ScopeLevel::Binding
                    } else {
                        scope
                    };
                    ScopedRuleDto {
                        entity: entity.key.to_string(),
                        title: entity.title.clone(),
                        category: category.to_owned(),
                        statement: entity.statement.clone(),
                        description: entity.description.clone(),
                        rationale: entity.rationale.clone(),
                        scope,
                        via,
                        when: entity.config_gates().to_vec(),
                        assumes: reference_ids(premises),
                        bounds: graph.bounds_for_entity(&entity.key),
                    }
                });
            }
        }
        Self {
            invariants,
            constraints,
            assumptions: assumptions
                .into_iter()
                .filter_map(|key| HistoryAssumption::from_entity(graph.entities.get(&key)?))
                .collect(),
        }
    }

    /// Show each governing decision once. Prefer its direct owner over a motivating invariant.
    #[must_use]
    pub fn decisions(&self, graph: &Graph, primary: &BTreeSet<&EntityKey>) -> Vec<DecisionRefDto> {
        let affects = primary
            .iter()
            .flat_map(|key| graph.incoming(key))
            .filter(|edge| edge.rel == EdgeRel::Affects);
        let motivated = self
            .invariants
            .keys()
            .flat_map(|key| graph.incoming(key))
            .filter(|edge| edge.rel == EdgeRel::MotivatedBy);
        let mut decisions = BTreeMap::new();
        for edge in affects
            .chain(motivated)
            .filter(|edge| edge.src.kind == EntityKind::Decision)
        {
            decisions.entry(&edge.src).or_insert(&edge.dst);
        }
        decisions
            .into_iter()
            .map(|(decision, via)| {
                let entity = graph.entities.get(decision);
                DecisionRefDto {
                    entity: decision.to_string(),
                    via: via.to_string(),
                    title: entity.map(|e| e.title.clone()),
                    statement: entity.map(|e| e.statement.clone()),
                }
            })
            .collect()
    }

    /// Gaps apply through every scope, independently of the direct verifier fallback.
    #[must_use]
    pub fn unverified_gaps<'s>(
        &'s self,
        graph: &'s Graph,
        local: &BTreeSet<&'s EntityKey>,
        primary: &BTreeSet<&'s EntityKey>,
        verified: impl Iterator<Item = &'s EntityKey>,
    ) -> Vec<UnverifiedGap> {
        let subjects = local
            .iter()
            .chain(primary)
            .chain(self.invariants.keys())
            .chain(self.constraints.keys())
            .copied()
            .chain(verified);
        UnverifiedGap::collect(graph, graph.applicable_subjects(subjects))
    }

    /// A rule can apply through scope or a multi-file flow without this file enforcing it.
    /// Direct verifiers cover locally bound code and the invariants its operations preserve.
    pub fn direct_verifier_owners<'s>(
        &'s self,
        graph: &'s Graph,
        local: &'s BTreeSet<&'s EntityKey>,
    ) -> impl Iterator<Item = &'s EntityKey> {
        let bindings = local
            .iter()
            .copied()
            .filter(|key| key.kind != EntityKind::Component);
        let preserved = self.invariants.keys().copied().filter(|key| {
            graph.incoming(key).iter().any(|edge| {
                edge.rel == EdgeRel::Preserves
                    && edge.src.kind == EntityKind::Operation
                    && local.contains(&edge.src)
            })
        });
        bindings.chain(preserved)
    }

    /// Include the owning components and inherited rules independently of direct evidence.
    pub fn component_verifier_owners<'s>(
        &'s self,
        graph: &'s Graph,
        primary: &'s BTreeSet<&'s EntityKey>,
    ) -> impl Iterator<Item = &'s EntityKey> {
        // A more specific path may have won the display slot for the same rule.
        let rules = self
            .invariants
            .iter()
            .chain(&self.constraints)
            .filter(|(key, rule)| {
                rule.scope == ScopeLevel::Ancestor
                    || graph
                        .outgoing(key)
                        .iter()
                        .any(|edge| edge.rel == EdgeRel::Scope && primary.contains(&edge.dst))
            })
            .map(|(&key, _)| key);
        primary.iter().copied().chain(rules)
    }
}

impl EditContract {
    /// Every entity a section of this contract already names.
    #[must_use]
    pub fn listed_entities(&self) -> BTreeSet<&str> {
        let mut listed: BTreeSet<&str> = BTreeSet::new();
        listed.extend(self.owners.iter().map(|owner| owner.entity.as_str()));
        listed.extend(self.code_bindings.iter().map(|site| site.entity.as_str()));
        listed.extend(
            self.anchors
                .iter()
                .flat_map(|anchor| &anchor.entities)
                .map(String::as_str),
        );
        listed.extend(self.invariants.iter().map(|rule| rule.entity.as_str()));
        listed.extend(self.unverified_gaps.iter().map(|gap| gap.entity.as_str()));
        listed.extend(self.constraints.iter().map(|rule| rule.entity.as_str()));
        listed.extend(
            self.dependencies
                .iter()
                .flat_map(|dep| dep.usage.parts.keys())
                .map(String::as_str),
        );
        listed.extend(
            self.decisions
                .iter()
                .map(|decision| decision.entity.as_str()),
        );
        listed.extend(
            self.forbidden_effects
                .iter()
                .map(|rule| rule.entity.as_str()),
        );
        listed.extend(
            self.verifiers
                .iter()
                .chain(&self.component_verifiers)
                .map(|verifier| verifier.entity.as_str()),
        );
        listed
    }

    /// Operations, rules and decisions reachable from the file's owners and anchors that no other
    /// section lists.
    #[must_use]
    pub fn related_entities(
        &self,
        graph: &Graph,
        primary: &BTreeSet<&EntityKey>,
        ancestors: &BTreeSet<EntityKey>,
        local: &BTreeSet<&EntityKey>,
    ) -> AlsoInScopeDto {
        let mut operations: BTreeSet<&EntityKey> = primary
            .iter()
            .flat_map(|owner| graph.incoming(owner))
            .filter(|edge| edge.rel == EdgeRel::Component && edge.src.kind == EntityKind::Operation)
            .map(|edge| &edge.src)
            .collect();
        let mut pending: Vec<&EntityKey> = local
            .iter()
            .copied()
            .filter(|key| key.kind == EntityKind::Operation)
            .collect();
        let mut visited = BTreeSet::new();
        while let Some(operation) = pending.pop() {
            if !visited.insert(operation) {
                continue;
            }
            for edge in graph.outgoing(operation) {
                if edge.rel == EdgeRel::Calls && edge.dst.kind == EntityKind::Operation {
                    operations.insert(&edge.dst);
                    pending.push(&edge.dst);
                }
            }
        }

        let in_scope: BTreeSet<&EntityKey> = primary
            .iter()
            .copied()
            .chain(ancestors)
            .chain(local.iter().copied())
            .chain(operations.iter().copied())
            .collect();
        let rules: BTreeSet<_> = in_scope
            .iter()
            .flat_map(|key| applicable_rules(graph, key))
            .collect();
        let decisions: BTreeSet<&EntityKey> = in_scope
            .iter()
            .chain(&rules)
            .flat_map(|key| graph.incoming(key))
            .filter(|edge| {
                matches!(edge.rel, EdgeRel::Affects | EdgeRel::MotivatedBy)
                    && edge.src.kind == EntityKind::Decision
            })
            .map(|edge| &edge.src)
            .collect();

        let listed = self.listed_entities();
        let ids = |keys: &BTreeSet<&EntityKey>, kind: EntityKind| -> Vec<String> {
            keys.iter()
                .copied()
                .filter(|key| key.kind == kind && graph.entities.contains_key(*key))
                .map(ToString::to_string)
                .filter(|key| !listed.contains(key.as_str()))
                .collect()
        };
        AlsoInScopeDto {
            operations: ids(&operations, EntityKind::Operation),
            invariants: ids(&rules, EntityKind::Invariant),
            constraints: ids(&rules, EntityKind::Constraint),
            decisions: ids(&decisions, EntityKind::Decision),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::make_entity;
    use serde_json::json;

    #[test]
    fn owner_scope_selects_leaves_and_all_proper_ancestors() {
        let component = EntityKind::Component;
        let child = |id, parent: &str| {
            make_entity(
                component,
                id,
                json!({"parent": {"kind": "component", "id": parent}}),
            )
        };
        let graph = Graph::build(
            vec![
                make_entity(component, "root", json!({})),
                child("left", "root"),
                child("right", "root"),
                child("leaf", "left"),
            ],
            vec![],
        );
        let [root, left, right, leaf] =
            ["root", "left", "right", "leaf"].map(|id| EntityKey::new(component, id));
        let check = |matched: &[&EntityKey], primary: &[&EntityKey], ancestors: &[&EntityKey]| {
            let scope = OwnerScope::for_file(&graph, &matched.iter().copied().collect());
            assert_eq!(scope.primary, primary.iter().copied().collect());
            assert_eq!(
                scope.ancestors,
                ancestors.iter().copied().cloned().collect()
            );
        };
        check(&[&root, &left], &[&left], &[&root]);
        check(&[&root, &left, &leaf], &[&leaf], &[&root, &left]);
        check(&[&leaf], &[&leaf], &[&root, &left]);
        check(&[&left, &right], &[&left, &right], &[&root]);
        check(&[], &[], &[]);
    }
}
