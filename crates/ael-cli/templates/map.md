{% macro ids(label, list) -%}
{%- if !list.ids.is_empty() %}
{{ label }}: {{ list.ids.join(", ") }}{% if list.omitted > 0 %} (+{{ list.omitted }} more){% endif %}
{%- endif %}
{%- endmacro -%}
{% import "rules.md" as facts -%}
# System map: {{ map.system }}{% if let Some(q) = map.query.as_deref() %} (filter: {{ q }}){% endif %}
{%- if !map.context.is_empty() %}

## Context
{%- if let Some(sys) = map.context.system %}

{{ sys.statement }}
{%- if let Some(desc) = sys.description %}

{{ desc }}
{%- endif %}
{%- if let Some(rat) = sys.rationale %}

*Rationale:* {{ rat }}
{%- endif %}
{%- endif %}
{%- if !map.context.terms.is_empty() %}

### Terms
{%- for term in map.context.terms %}
- **{{ self::md_cell(term.title) }}**: {{ self::md_cell(term.statement) }}{% if !term.avoid.is_empty() %} (avoid: {{ self::avoid_list(term) }}){% endif %}
{%- endfor %}
{%- endif %}
{%- endif %}

{{ map.total_entities }} entities | pins: {{ map.pin_status.label() }} | unverified gaps: {{ map.unverified_gaps }}
intent: {{ map.facets.intent }} | architecture: {{ map.facets.architecture }} | behavior: {{ map.facets.behavior }} | reasoning: {{ map.facets.reasoning }}
{%- if map.query.is_none() %}
{{- ids("Requirements", map.facets.requirements) }}
{{- ids("Decisions", map.facets.decisions) }}
{{- ids("Flows", map.facets.flows) }}
{%- endif %}
{%- if map.corpus_status == CorpusStatus::Partial %}

> **Warning:** The spec compiled partially. This map shows the entities that compiled. Run `ael check` for details.
{%- endif %}

{%- if let Some(q) = map.query.as_deref() %}
{%- if map.components.is_empty() && map.external_components.is_empty() && map.constraints.is_empty() && map.invariants.is_empty() && map.matched_entities.is_empty() && map.context.is_empty() %}

No modeled entities matched `{{ q }}`.
{%- endif %}
{%- endif %}
{%- if !map.components.is_empty() %}

## Components

! marks forbidden imports across both subtrees.
{%- for c in map.components %}
- {{ c.id }}
  {%- if let Some(parent) = c.parent %} (in {{ parent }}){% endif %}
  {%- if !c.owns.is_empty() %} [{{ self::ownership(c) }}]{% endif %}
  {%- if !c.forbids.is_empty() %} !{{ c.forbids|join(", ") }}{% endif %}
  {%- if !c.statement.is_empty() %} — {{ self::md_cell(c.statement) }}{% endif %}
{%- endfor %}
{%- endif %}
{%- if !map.external_components.is_empty() %}

External components: {{ map.external_components.join(", ") }}
{%- endif %}
{%- for (heading, rules) in rule_sections %}
{%- if !rules.is_empty() %}

## {{ heading }}
{%- for rule in rules.iter() %}
- `{{ rule.entity }}`{% if !rule.category.is_empty() %} ({{ rule.category }}){% endif %}: {{ rule.statement }}
  {%- if !rule.scope.is_empty() %} scope {{ rule.scope|join(",") }}{% endif %}
  {{- facts::qualifications(rule) }}
{%- endfor %}
{%- endif %}
{%- endfor %}
{%- if !map.matched_entities.is_empty() %}

## Matching entities
{%- for m in map.matched_entities.iter() %}
- `{{ m.entity }}`{% if let Some(loc) = m.loc %} (`{{ loc }}`){% endif %}{% if let Some(owner) = m.owner %} [{{ owner }}]{% endif %} — {{ self::md_cell(m.statement) }}
{%- endfor %}
{%- endif %}
{%- if map.local_invariants > 0 %}

+{{ map.local_invariants }} component-local invariants
{%- endif %}
{%- if !map.forbidden_effects.is_empty() %}

Forbidden effects on {{ map.forbidden_effects.len() }} operations or flows. See `ael inspect --kind operation`.
{%- endif %}

Before you edit a file, run `ael contract <file>`. List a kind with `ael inspect --kind <kind>`. Expand an ID with `ael inspect <id>`. Before you finish, run `ael check`.
