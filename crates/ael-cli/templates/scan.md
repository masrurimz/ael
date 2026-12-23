{% import "pagination.md" as pages -%}
# AEL scan ({{ report.file_count }} files, {{ report.total_lines }} LOC, grouped by `{{ report.group_by }}`{% if let Some(p) = report.path_prefix %}, path `{{ p }}`{% endif %})
{% if let Some(fidelity) = report.fidelity %}{% if let Some(banner) = fidelity.warning_banner() %}
{{ banner }}
{% endif %}{% endif %}
**Languages:** {% if report.languages.is_empty() %}none{% else %}{{ report.languages.join(", ") }}{% endif %} | **Public:** {{ report.public_type_count }} types, {{ report.public_fn_count }} fns | **Git:** {{ super::git_status(report.git) }}
{% if let Some(summary) = report.ignore_summary %}
**Ignores:** {{ summary }}
{% endif %}

{%- if self.show_manifests() %}
## Build units & ownership
{%- let omitted = self.omitted_units() %}
{%- if omitted > 0 %} ({{ omitted }} unit{% if omitted != 1 %}s{% endif %} omitted outside path){% endif %}
{% if !report.build_units.items.is_empty() %}
| Unit | Kind | Root | Exports |
| --- | --- | --- | --- |
{%- for u in report.build_units.items %}
| `{{ u.name }}` | {{ u.kind }} | `{{ u.root }}` | {% if u.exports.is_empty() %}—{% else %}{{ u.exports.join(", ") }}{% endif %} |
{%- endfor %}
{{- pages::continuation(report.build_units, spaced = true) }}
{% endif %}
{%- if let Some(co_file) = report.manifests.codeowners_file %}
**CODEOWNERS** (`{{ co_file }}`, {{ report.manifests.codeowners.len() }} rules):{{ self::codeowners(report.manifests.codeowners) }}
{% endif %}
{%- endif %}

{%- if self.show("groups") %}
## Groups ({{ report.groups.total }}, file-level{% if report.has_c_files %}, direct-include on C{% endif %})
{% if report.groups.items.is_empty() %}
None.
{% else %}
| Group | Files | LOC | Pub types/fns | Fan-in | Fan-out | Instability | Cycle | Commits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
{%- for row in report.groups.items %}
| `{{ row.group }}` | {{ row.files }} | {{ row.loc }} | {{ row.public_types }}/{{ row.public_fns }} | {{ row.fan_in }} | {{ row.fan_out }} | {{ row.instability }} | {{ super::cycle_marker(*row.in_cycle) }} | {{ row.commits }} |
{%- endfor %}
{{- pages::continuation(report.groups, spaced = true) }}
{% endif %}
{%- endif %}
{%- if report.selected_section.is_none() && !report.cycles.is_empty() %}
## Import cycles ({{ report.cycles.len() }})
{% for cycle in report.cycles %}
- {{ cycle.groups.join(" ↔ ") }} ({{ cycle.crossing_edges }} crossing edges)
{%- endfor %}
{% endif %}

{%- if self.show("one-way") && !report.one_way_edges.items.is_empty() %}
## Neutral one-way edges ({{ report.one_way_edges.total }})

| From | To | Files | Samples |
| --- | --- | ---: | --- |
{%- for row in report.one_way_edges.items %}
| `{{ row.from }}` | `{{ row.to }}` | {{ row.importing_files }} | {{ row.samples.join(", ") }} |
{%- endfor %}
{{- pages::continuation(report.one_way_edges, spaced = true) }}
{% endif %}

{%- if self.show("external") && !report.external_imports.items.is_empty() %}
## External imports ({{ report.external_imports.total }} group{% if report.external_imports.total != 1 %}s{% endif %})

| Group | External targets |
| --- | --- |
{%- for row in report.external_imports.items %}
| `{{ row.group }}` | {{ row.imports.join(", ") }}{% if row.total_imports > row.imports.len() %} (+{{ row.total_imports - row.imports.len() }} more){% endif %} |
{%- endfor %}
{{- pages::continuation(report.external_imports, spaced = true) }}
{% endif %}

{%- if self.show("hotspots") && !report.hotspots.items.is_empty() %}
## Git hotspots ({{ report.hotspots.total }})

| File | LOC | Commits | Score |
| --- | ---: | ---: | ---: |
{%- for row in report.hotspots.items %}
| `{{ row.file }}` | {{ row.loc }} | {{ row.commits }} | {{ row.score }} |
{%- endfor %}
{{- pages::continuation(report.hotspots, spaced = true) }}
{% endif %}

{%- if self.show("cochange") && !report.cochanges.items.is_empty() %}
## Git co-change ({{ report.cochanges.total }}, hidden coupling first)

| File A | File B | Shared | Jaccard | Direct import |
| --- | --- | ---: | ---: | --- |
{%- for row in report.cochanges.items %}
| `{{ row.file_a }}` | `{{ row.file_b }}` | {{ row.shared_commits }} | {{ row.jaccard }} | {{ row.has_import }} |
{%- endfor %}
{{- pages::continuation(report.cochanges, spaced = true) }}
{% endif %}

{%- if self.show("symbols") && let Some(syms) = report.symbols %}
## Public declarations ({{ syms.total }})
{% if syms.items.is_empty() %}
None.
{% else %}
| File | Symbol | Kind | Line | Importers | Precision |
| --- | --- | --- | ---: | ---: | --- |
{%- for row in syms.items %}
| `{{ row.file }}` | `{{ row.symbol }}`{% if row.internal %} *(internal)*{% endif %} | {{ row.kind }} | {{ row.line }} | {{ row.importer_count }} | {{ row.precision }} |
{%- endfor %}
{{- pages::continuation(syms, spaced = true) }}
{% endif %}
{%- endif %}

{%- if self.show("tests") && let Some(ts) = report.tests %}
## Detected tests ({{ ts.total }})
{% if ts.items.is_empty() %}
None.
{% else %}
| Test file | Tests | Samples | Imports production |
| --- | ---: | --- | --- |
{%- for row in ts.items %}
| `{{ row.test_file }}` | {{ row.test_symbols }} | {{ row.sample_symbols.join(", ") }} | {% if row.imports_prod.is_empty() %}—{% else %}{{ row.imports_prod.join(", ") }}{% endif %} |
{%- endfor %}
{{- pages::continuation(ts, spaced = true) }}
{% endif %}
{%- endif %}

{%- if report.selected_section.as_deref() == Some("fidelity") && let Some(fidelity) = report.fidelity %}
## Index fidelity (`{{ fidelity.scope }}`, partial: `{{ fidelity.partial }}`)

- **Files:** {{ fidelity.indexed_production_files }} indexed prod | {{ fidelity.indexed_test_files }} indexed test | {{ fidelity.ignored_files }} ignored | {{ fidelity.unparsed_files }} unparsed ({{ fidelity.parse_failed_files }} failed parse, {{ fidelity.syntax_recovered_files }} syntax recovered, {{ fidelity.lowering_issue_files }} lowering issue)
- **Import resolution:** {{ fidelity.import_resolution.resolved_symbol }} symbol, {{ fidelity.import_resolution.resolved_file }} file | {{ fidelity.import_resolution.unresolved_internal }} unresolved internal | {{ fidelity.import_resolution.ambiguous }} ambiguous | {{ fidelity.import_resolution.truncated }} truncated | {{ fidelity.import_resolution.unsupported }} unsupported
- **Coverage note:** {{ fidelity.coverage_denominator_note }}
{%- if !fidelity.disabled_languages.is_empty() %}

### Disabled compiled languages
{%- for d in fidelity.disabled_languages %}
- `{{ d.feature_gate }}` ({{ d.language }}): {{ d.file_count }} file(s)
{%- endfor %}
{%- endif %}
{%- if !fidelity.parse_failed_samples.is_empty() %}

### Failed parses
{%- for s in fidelity.parse_failed_samples %}
- `{{ s.file }}` — {{ s.detail }}
{%- endfor %}
{%- endif %}
{%- if !fidelity.syntax_recovered_samples.is_empty() %}

### Syntax-recovered files
{%- for s in fidelity.syntax_recovered_samples %}
- `{{ s.file }}:{{ s.first_error_line }}` ({{ s.error_nodes }} error node(s), {{ s.retained_declarations }} declarations retained{% if s.missing_nodes > 0 %}, {{ s.missing_nodes }} missing node(s){% endif %}{% if s.intersects_declaration_header %}, intersects declaration header{% endif %})
{%- endfor %}
{%- endif %}
{%- if !fidelity.lowering_issue_samples.is_empty() %}

### Lowering issue samples
{%- for s in fidelity.lowering_issue_samples %}
- `{{ s.file }}` — {{ s.detail }}
{%- endfor %}
{%- endif %}
{%- if !fidelity.issue_samples.is_empty() %}

### Import resolution issue samples
{%- for s in fidelity.issue_samples %}
- `{{ s.file }}`{% if let Some(l) = s.line %}:{{ l }}{% endif %} — {{ s.detail }}
{%- endfor %}
{%- endif %}
{%- if !fidelity.language_limits.is_empty() %}

### Active language limits
{%- for l in fidelity.language_limits %}
- `{{ l.language }}` (`{{ l.import_precision }}`): {{ l.known_limits.join("; ") }}
{%- endfor %}
{%- endif %}
{%- endif %}
