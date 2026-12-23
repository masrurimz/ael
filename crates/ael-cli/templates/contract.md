{% macro obligations(section, show_gap_reason) -%}
{%- if !section.operations.is_empty() %}

**Operations**
{%- for (id, operation) in section.operations.iter() %}
- `{{ id }}`{{ self.cue(id) }} — {% if full %}{{ operation.title }} — {% endif %}{{ operation.statement }}
    {%- for gate in operation.when %}
  - when {{ gate.config }}={{ gate.any_of.join("|") }}
    {%- endfor %}
    {%- if !operation.direct_effects.is_empty() %}
  - effects {{ operation.direct_effects|join(", ") }}
    {%- endif %}
    {{- facts::references("satisfies", operation.satisfies) }}
    {{- facts::references("preserves", operation.preserves) }}
    {%- if let Some(description) = operation.description %}
  - {{ description }}
    {%- endif %}
    {%- if full && let Some(rationale) = operation.rationale %}
  - Why — {{ rationale }}
    {%- endif %}
    {%- for pre in operation.pre %}
  - pre {{ pre }}
    {%- endfor %}
    {%- for post in operation.post %}
  - post {{ post }}
    {%- endfor %}
    {%- for (name, description) in operation.errors %}
  - err `{{ name }}`: {{ description }}
    {%- endfor %}
    {%- for (name, value) in operation.extra %}
  - `{{ name }}` = `{{ value }}`
    {%- endfor %}
{%- endfor %}
{%- endif %}
{%- if !section.rules.is_empty() %}

**Obligations**
{%- endif %}
{%- for (rule, via) in section.rules.values() %}
- `{{ rule.entity }}` ({{ rule.category }}{% if full %}, via {{ crate::render::code_list(via.iter()) }}{% endif %}){{ self.cue(rule.entity) }} — {% if full %}{{ rule.title }} — {% endif %}{{ rule.statement }}
  {{- facts::qualifications(rule) }}
  {%- if full && let Some(rationale) = rule.rationale %}
  - Why — {{ rationale }}
  {%- endif %}
{%- endfor %}
{%- if !section.tests.is_empty() %}

**Bound tests**
{%- for (claims, targets) in section.tests.iter() %}
- {{ targets.join(", ") }} — {{ claims }}
{%- endfor %}
{%- endif %}
{%- for entry in section.gaps.values() %}
- `{{ entry.gap.entity }}` {% if show_gap_reason || entry.direct %}[gap: {{ entry.gap.reason }}]{% else %}[gap]{% endif %}{% if entry.gap.partial %} (partial){% endif %}
{%- endfor %}
{%- if !section.decisions.is_empty() %}

**Decisions**
{%- for (decision, via) in section.decisions.values() %}
- `{{ decision.entity }}`{% if let Some(title) = decision.title %} — {{ title }}{% endif %}{% if let Some(statement) = decision.statement %} — {{ statement }}{% endif %}{% if full %} (via {{ crate::render::code_list(via.iter()) }}){% endif %}
{%- endfor %}
{%- endif %}
{%- endmacro -%}
{% import "rules.md" as facts -%}
{% let multiple_owners = contract.owners.len() > 1 -%}
{% if let Some(summary) = shared -%}
# Governing entities and evidence
{{- obligations(summary, full) }}

{% endif -%}
# Edit contract: {{ file }}{% if !contract.exists %} (does not exist yet){% endif %}
{% if let Some(note) = header_note %}
> {{ note }}
{% endif %}{% if let Some(banner) = test_protection_banner %}
{{ banner }}
{% endif %}
{% for owner in owners -%}
  {% if !loop.first %} | {% endif -%}
  owner `{{ owner.entity }}` ({{ owner.claim_label() }})
  {%- if let Some(parent) = owner.parent %}, child of `{{ parent }}`{% endif %}
{%- else -%}
  {{ self.owner_label() }}
{%- endfor %}{% if contract.ownership != OwnershipOutcome::Ignored %} | {{ contract.kind }}{% endif %} | boundaries {% if !contract.boundaries_enforced %}not {% endif %}enforced
{%- for owner in owners %}
  {%- if let Some(purpose) = owner.purpose %}
- {% if multiple_owners %}`{{ owner.entity }}`: {% endif %}{{ purpose }}
  {%- endif %}
  {%- for (name, value) in owner.extra %}
- `{{ owner.entity }}` ext `{{ name }}` = `{{ value }}`
  {%- endfor %}
{%- endfor %}
{%- if !references.is_empty() %}
- Governing IDs {{ crate::render::code_list(references.iter()) }}
{%- endif %}
{%- for note in contract.notes %}
> {{ note.message }}
{%- endfor %}
{%- if let Some(target) = contract.target_symbol %}

## Target symbol: `{{ target.symbol }}`
{%- if let Some(note) = contract.resolution_note %}
{{ note }}
{%- endif %}
- File: `{{ target.file }}` ({{ target.kind }}, L{{ target.lines[0] }}-{{ target.lines[1] }}{% if target.is_test_entry %}, test entry{% endif %})
- Owners: {% if target.owners.is_empty() %}none resolved{% else %}{% for owner in target.owners %}{% if !loop.first %}, {% endif %}`{{ owner }}`{% endfor %}{% endif %}
- Direct entities: {% if target.direct_entities.is_empty() %}none{% else %}{% for entity in target.direct_entities %}{% if !loop.first %}, {% endif %}`{{ entity }}`{% endfor %}{% endif %}
- Observed importers: {{ target.observed_importers.production_count }} production, {{ target.observed_importers.test_count }} test{% if full %} — {{ target.observed_importers.note }}{% else %} (import-level only){% endif %}
{%- if !target.observed_importers.samples.is_empty() %}
  - Samples: {{ target.observed_importers.samples|join(", ") }}
{%- endif %}
{%- endif %}

## This file
{%- if contract.anchors.is_empty() && contract.code_bindings.is_empty() && contract.symbol_owners.is_empty() && contract.operations.is_empty() && contract.verifiers.is_empty() && contract.requirements.is_empty() && local.rules.is_empty() && local.tests.is_empty() %}
No file-local bindings.
{%- endif %}
{%- if !contract.symbol_owners.is_empty() %}

**Symbol ownership**
{%- for entry in contract.symbol_owners %}
- `{{ entry.symbol }}` ({{ self::anchor_range(entry.lines) }}) | {% if entry.owners.is_empty() %}unbound (`bind/unbound-symbol`){% else %}{% for owner in entry.owners %}{% if !loop.first %}, {% endif %}`{{ owner }}`{% endfor %}{% endif %}{% if let Some(purpose) = entry.purpose %} — {{ purpose }}{% endif %}
{%- endfor %}
{%- endif %}
{%- if !contract.anchors.is_empty() %}

**Signatures**
{%- for anchor in contract.anchors %}
- `{{ anchor.symbol }}` ({{ self::anchor_range(anchor.lines) }}) | {{ anchor.entities|join(", ") }} | {{ anchor.pin_state.label() }}
  {%- for (entity, purposes) in anchor.purposes %}
  - `{{ entity }}` purpose: {{ purposes|join(" ") }}
  {%- endfor %}
  {%- if let Some(signature) = anchor.signature %}
  - sig: `{{ signature }}`
  {%- endif %}
{%- endfor %}
{%- endif %}
{%- if !contract.code_bindings.is_empty() %}

**Code bindings**
{%- for binding in contract.code_bindings %}
- `{{ binding.entity }}`{% if let Some(label) = binding.label %} at `@ael-label {{ label.tag }}` (line {{ label.line }}){% endif %}
  {%- if let Some(purpose) = binding.purpose %}: {{ purpose }}{% endif %}
{%- endfor %}
{%- endif %}
{%- for rule in contract.forbidden_effects %}
- `{{ rule.entity }}` forbids effects {{ rule.effects|join(", ") }}
{%- endfor %}
{{- obligations(local, true) }}
{%- if let Some(colocated) = self.colocated_tests() %}
- co-located, not bound: {{ colocated }}
{%- endif %}
{%- if !contract.under_test.is_empty() %}

Under test: {{ contract.under_test|join(", ") }}
{%- endif %}

## Its component
{%- if owners.is_empty() %}
No matching component.
{%- endif %}
{%- for (decisions, targets) in forbids %}
- Must not import {{ targets.join(", ") }}{% if !decisions.is_empty() %} (per {{ decisions }}){% endif %}
{%- endfor %}
{%- if !plain_dependencies.is_empty() %}
- May use {{ plain_dependencies|join(", ") }}
{%- endif %}
{%- for dep in dependencies %}
- May use {% if full || multiple_owners %}{{ dep.from }} → {% endif %}{{ dep.to }}
  {%- if !dep.usage.via.is_empty() %} via {{ dep.usage.via|join(", ") }}{% endif %}
  {%- if full && let Some(purpose) = dep.purpose %} — {{ purpose }}{% endif %}
  {%- for (part, origin) in dep.usage.parts %}
    {%- if origin.declared %}
  - Use.parts {{ part }}
    {%- endif %}
    {%- for source in origin.declared_callers %}
  - Operation.calls {{ source }} → {{ part }}
    {%- endfor %}
  {%- endfor %}
  {%- if let Some(lines) = dep.observed_import_lines && !lines.is_empty() %}
  - observed import lines {{ lines|join(", ") }}
  {%- endif %}
{%- endfor %}
{{- obligations(component, full) }}
{%- if full && !contract.assumptions.is_empty() %}

**Assumptions**
{%- for assumption in contract.assumptions %}
- `{{ assumption.key }}` ({{ assumption.status }}): {{ assumption.statement }} If broken: {{ assumption.if_broken }}
{%- endfor %}
{%- endif %}
{%- if (full || contract.target_symbol.is_none()) && !contract.also_in_scope.is_empty() %}

**Also in scope**
{%- for (label, ids) in contract.also_in_scope.groups() %}
{%- if !ids.is_empty() %}
- {{ label }}: {{ crate::render::code_list(ids.iter()) }}
{%- endif %}
{%- endfor %}
{%- endif %}
