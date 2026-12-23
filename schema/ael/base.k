"""Core primitives include `Entity`, `Documented`, the `Ref` hierarchy, `ConfigGate`, and `Bound`.

Every core entity inherits `Documented` and `Entity`. Use `import ael.ref` to build typed
references. KCL checks their types and AEL checks that their targets exist.

Write `.ael/` as the system is today. Git keeps the history, so edit or delete an entity once it stops being true.
"""
import math

# Canonical entity kind discriminator across the 13 core AEL kinds.
type EntityKind = "requirement" | "constraint" | "invariant" | "measure" | "component" | "interface" | "state" | "operation" | "flow" | "config" | "decision" | "tradeoff" | "assumption"

schema Ref:
    """Typed handle referencing an AEL entity by `(kind, id)`. Construct via `import ael.ref`."""
    kind: EntityKind # Canonical entity kind of the referenced target.
    id: str # Canonical entity ID (`"slug"` or `"<component>::<slug>"`).

    check:
        len(id) > 0, "reference id must be non-empty"

schema RequirementRef(Ref):
    """Ref to `Requirement` (`ref.requirement`)."""
    kind = "requirement"

schema ConstraintRef(Ref):
    """Ref to `Constraint` (`ref.constraint`)."""
    kind = "constraint"

schema InvariantRef(Ref):
    """Ref to `Invariant` (`ref.invariant`)."""
    kind = "invariant"

schema MeasureRef(Ref):
    """Ref to `Measure` (`ref.measure`)."""
    kind = "measure"

schema InterfaceRef(Ref):
    """Ref to `Interface` (`ref.interface`)."""
    kind = "interface"

schema StateRef(Ref):
    """Ref to `State` (`ref.component(...).state(...)`)."""
    kind = "state"

schema OperationRef(Ref):
    """Ref to `Operation` (`ref.component(...).operation(...)`)."""
    kind = "operation"

schema FlowRef(Ref):
    """Ref to `Flow` (`ref.flow`)."""
    kind = "flow"

schema ConfigRef(Ref):
    """Ref to `Config` (`ref.component(...).config(...)`)."""
    kind = "config"

schema DecisionRef(Ref):
    """Ref to `Decision` (`ref.decision`)."""
    kind = "decision"

schema TradeoffRef(Ref):
    """Ref to `Tradeoff` (`ref.tradeoff`)."""
    kind = "tradeoff"

schema AssumptionRef(Ref):
    """Ref to `Assumption` (`ref.assumption`)."""
    kind = "assumption"

schema ComponentRef(Ref):
    """Ref to `Component` (`ref.component`) with `.operation()`, `.state()`, and `.config()` builders."""
    kind = "component"

    # Build an `OperationRef` with `id = "<component>::<slug>"`.
    operation: (str) -> OperationRef = lambda slug: str -> OperationRef {
        assert len(slug) > 0, "operation slug must be non-empty"
        OperationRef { id = "${id}::${slug}" }
    }

    # Build a `StateRef` with `id = "<component>::<slug>"`.
    state: (str) -> StateRef = lambda slug: str -> StateRef {
        assert len(slug) > 0, "state slug must be non-empty"
        StateRef { id = "${id}::${slug}" }
    }

    # Build a `ConfigRef` with `id = "<component>::<slug>"`.
    config: (str) -> ConfigRef = lambda slug: str -> ConfigRef {
        assert len(slug) > 0, "config slug must be non-empty"
        ConfigRef { id = "${id}::${slug}" }
    }

schema ConfigGate:
    """Conditional activation gate tying an entity to specific `Config` values."""
    config: ConfigRef # Controlling `Config` entity (`ref.component("<comp>").config("<slug>")`).
    any_of: [str] # List exact values from `Config.values` when declared. A string like "2-128" is a literal value, never a numeric interval.

    check:
        len(any_of) > 0, "ConfigGate must specify at least one active value"

# Relational comparison operator for `Bound` (`observed <op> limit`).
type BoundOp = "<=" | "<" | ">=" | ">" | "=="

schema Bound:
    """Quantitative threshold linking a `Requirement`, `Constraint`, or `Invariant` to a `Measure`."""
    measure: MeasureRef # Target `Measure` defining the unit (`ref.measure("<slug>")`).
    op: BoundOp # Comparison operator (`observed <op> limit`).
    limit: float | int # Finite numeric threshold in `Measure.unit`.
    workload?: str # Benchmark profile, dataset size, or traffic mix qualifying this limit.

    check:
        math.isfinite(limit), "Bound limit must be finite"

schema Documented:
    """Shared prose fields for `System`, `Entity`, and `Change`."""
    title: str # Display name of two to six words in sentence case. Keep acronyms and proper nouns as spelled, such as WAL, SQLite or B-Tree.
    statement: str # One present-tense, active-voice sentence of 10 to 25 words. A `Requirement` names the outcome callers depend on, an `Invariant` the property upheld, a `Decision` the architectural choice, a `Component` its responsibility, and an `Operation` its effect and failure behavior. Mechanism belongs in `description`. Read the supporting code or source first.
    description?: str # Ordering, enforcement points, edge cases, or mechanism that `statement` leaves out; never restate `statement`. Explain a single file or symbol in its anchor `purpose` instead.
    rationale?: str # Why this design exists (required on `Decision`, `Tradeoff`, and `Change`).

    check:
        len(title) > 0, "title must be non-empty"
        len(statement) > 0, "statement must be non-empty"

schema Entity(Documented):
    """Base schema inherited by all 13 core AEL entity kinds (do not instantiate directly)."""
    id: str # Stable canonical `snake_case` identifier, unique within its `kind`.
    kind: EntityKind # Fixed discriminator set automatically by each concrete entity schema.
    subtype?: str # Optional specialization tag set by repo-local `.ael/ext/*.k` subclasses.

    check:
        len(id) > 0, "Entity id must be non-empty"
