# Authoring

Help a reader answer four questions. What outcome do callers depend on (intent)? Which boundaries protect it (architecture)? How does a request succeed or fail (behavior)? Why did the team choose this design (reasoning)?

**The four facets set breadth. Risk sets depth.**

At every tier, write a `Requirement` for each outcome callers rely on. Link the component, operation or flow that delivers it with `satisfies`. Record a consequential choice as a `Decision`. Name what it `affects` and use `rejected_alternatives` for options the team considered and the cost that ruled each one out.

- **The contract test.** Run `ael contract <file>` where a mistake would be costly. Can a newcomer identify the owner, forbidden dependencies, guarantees and their conditions, failure behavior and the test that guards each claim?
- **The deletion test.** Delete an entity that changes no check result, answers none of the reader's questions, states no purpose or reason a reader needs, and anchors no symbol.

## Context (`ael.System` and `ael.Term`)

Before modeling components or code, you can frame the workspace with optional, anonymous Context declarations. Context precedes the four facets, appears at the top of `ael map` and the Workbench, and carries no slugs, references, bindings, or pins.

- Declare at most one `ael.System` per workspace to name the system (its `title` replaces inferred root component names in `ael map`) and summarize its purpose, central design, and scope.
- Declare repeatable `ael.Term` blocks for canonical domain concepts. Each `title` is unique across the workspace (case- and whitespace-folded). Use optional `avoid` for confused synonyms of that specific concept, not as a global word ban.

Save workspace framing in `.ael/context.k` (or alongside cross-subsystem claims in `.ael/system.k`):

```kcl
import ael

ael.System {
    title = "Ledger"
    statement = "Double-entry accounting service and offline posting library."
    description = """
    Validates zero-sum postings, appends them to an immutable journal, and serves
    read-after-commit account balances independently of transport layers.
    """
}

ael.Term {
    title = "Posting"
    statement = "An immutable balanced set of debit and credit legs appended to the journal."
    avoid = ["transaction", "record"]
}
```

## Depth by risk

Choose the depth of each component by the cost of a wrong edit. A small storage engine can warrant deeper contracts than a much larger web service.

| Risk | Examples | What to specify |
| --- | --- | --- |
| **R0** Thin utility | Stateless helpers | Ownership and a stable entry point. |
| **R1** Pure library | Data structures, codecs | Dependencies and effects that would break purity. |
| **R2** Stateful subsystem | Cache, scheduler | State ownership and an operation for each distinct caller contract. |
| **R3** Concurrency, durability or security | Replication, locks, authentication | Transitions, conditional invariants, assumptions, forbidden effects and recovery paths. |
| **R4** Lasting compatibility commitment | Disk format, wire protocol, plugin ABI | A named interface, compatibility rules and behavior on corruption or abort. |

## Choose entities and fields

Give a `Component` a distinct responsibility or dependency boundary. A logical parent can leave ownership to its children. They inherit its `forbids` and can use `visibility = "internal"` to stay private to that parent. A broad glob like `src/plugins/**` suits a subsystem that grows by adding siblings. A catch-all owner for leftover files hides missing boundaries.

Group operations that share preconditions, effects, failure behavior and ordering. Split them when a difference changes a caller's response or the test you would write. Describe `State` when its ownership, lifecycle, derivation or consistency affects a correct edit.

Use optional fields where they change a check or explain a consequence. Omit parameter types the signature already gives you.

- Name the interface a dependency crosses in `Use.via` and the target's operations, state or settings it relies on in `Use.parts`. An import alone establishes neither.
- Link a prohibition to its governing constraint, invariant or decision with `Forbid.per`. Use `reason` for a local explanation. Check whether pure foundation or primitive components intentionally forbid upward imports into application or runtime layers, especially where an umbrella header or flat package could otherwise pull higher layers in silently.
- Declare `effects = { forbids = ["blocking", "io"] }` alongside positive `effects` when an event-loop, async or real-time hot-path operation must stay free of synchronous I/O or blocking calls.
- Trace a `Flow` when ordering across operations matters. Point `Step.on_error` to the operation or flow that handles failure.

## Conditions and failure

Trace a request from acceptance through scheduling, visibility, persistence and acknowledgment. At each step ask what the caller can observe if the process stops here.

- Put `when` on the narrowest guarantee that changes with configuration. Each `ConfigGate.any_of` matches exact strings. For example, `2-128` matches only that literal value. Keep runtime exceptions such as recovery in the description beside the claim.
- Use `assumes` for external premises. A device honoring a completed sync is a premise. The writer waiting for that sync is an obligation. Record the consequence of a false premise in `if_broken`.
- Give each distinct caller response an entry in `errors`. A validation failure can leave storage unchanged. A sync failure can leave a complete append on disk. Explain how to check for that append before retrying.
- Separate claims that can fail independently. Link an operation to each invariant it protects with `preserves`. A conditional invariant repeated as an unconditional `post` would promise too much.

## Checked, pinned or reviewed

- **Checked.** `ael doc rules` lists everything the engine compares with the code. Schema `check:` blocks, including those in `.ael/ext/`, validate declarations without reading source code.
- **Pinned.** AEL knows that an anchored signature, a verifier or a labeled section exists and has not changed. It does not know that a test passes. When you report on a change, say whether the verifiers ran.
- **Reviewed.** Ordering, partial failure, retries, idempotency, and every `pre`, `post` and `statement` are prose. Confirm them against the source.

## Binding claims to code and tests

- Anchor each guard, state mutation or synchronization point that an entity names. There is no quota.
- In `verifiers`, bind the smallest existing test that would fail if the claim broke. Do not bind a whole test directory when one test or one `@ael-label` section does the work.
- Read the assertion before writing `purpose`. “Tests settlement” says little. “Submits unequal totals and asserts that the journal length stays unchanged” names a regression the test catches. Even a passing restart test can miss acknowledgment before sync. That needs a test that holds sync pending and checks that no confirmation escapes.
- For a requirement, constraint, invariant or operation, put an `impl.Gap` in `impl.Bind.gaps` to name an untested regression. Keep any `verifiers` entries that cover other parts of the claim.

## A worked slice

The slice below adds a `ledger` component to a spec that already declares `accounts` and `api` and owns their files. See the scratch project in `ael doc onboarding` for those declarations. The code defines `posting::Ledger` and `balance::read_balance`, and the tests define `settlement::rejects_unbalanced_entry`. Save this slice in `.ael/ledger/ledger.k`.

```kcl
import ael
import ael.impl
import ael.ref

ael.Requirement("offline_posting") {
    title = "Offline posting"
    statement = "Importers can post balanced entries without linking or running the HTTP server."
}

ael.Interface("posting_api") {
    mechanism = "api"
    compatibility = "backward-compatible within v1"
    title = "Posting API"
    statement = "Accepts balanced double-entry posting batches and exposes read-only balance queries."
}

ael.Config(ref.component("ledger"), "sync_mode") {
    set_at = "boot"
    values = ["off", "full"]
    default = "full"
    title = "Sync mode"
    statement = "Sync mode controls whether the ledger waits for fsync before confirming a posting."
}

ael.Assumption("fsync_persists_to_media") {
    title = "fsync persists to media"
    statement = "The filesystem preserves data across power loss after fsync returns successfully."
    if_broken = "Acknowledged ledger entries can vanish after an unexpected reboot."
}

ael.Invariant("balanced_double_entry") {
    category = "safety"
    title = "Balanced double entry"
    statement = "Debits and credits balance in every entry the ledger accepts."
    scope = [ref.component("ledger"), ref.component("accounts")]
}

ael.Invariant("durable_before_ack") {
    category = "consistency"
    title = "Durable before ack"
    statement = "In full sync mode, the ledger waits for fsync to succeed before acknowledging a posting."
    scope = [ref.component("ledger")]
    when = [ael.ConfigGate { config = ref.component("ledger").config("sync_mode"), any_of = ["full"] }]
    assumes = [ref.assumption("fsync_persists_to_media")]
}

ael.Component("ledger") {
    runtime = "single_writer_service"
    title = "Ledger"
    statement = "Validates and appends immutable double-entry postings before updating account views."
    implements = [ref.interface("posting_api")]
    satisfies = [ref.requirement("offline_posting")]
    uses = [ael.Use(ref.component("accounts")) { parts = [ref.component("accounts").operation("apply_posting")] }]
    forbids = [ael.Forbid(ref.component("api")) { per = [ref.decision("transport_independence")] }]
    preserves = [ref.invariant("balanced_double_entry"), ref.invariant("durable_before_ack")]
}

ael.State(ref.component("ledger"), "journal") {
    form = "log"
    persistence = "disk"
    access = "owner_only"
    concurrency = "append_only"
    phases = ["open", "flushing"]
    transitions = [
        ael.Transition {
            from = "open"
            to = "flushing"
            via = [ref.component("ledger").operation("post_entry")]
            condition = "batch debits equal credits"
        }
        ael.Transition {
            from = "flushing"
            to = "open"
            via = [ref.component("ledger").operation("post_entry")]
            condition = "append and optional fsync complete"
        }
    ]
    title = "Journal"
    statement = "The journal retains every committed posting in the order the ledger accepts it."
    preserves = [ref.invariant("balanced_double_entry")]
}

ael.State(ref.component("accounts"), "balance_cache") {
    form = "cache"
    persistence = "memory"
    access = "owner_only"
    derived_from = ref.component("ledger").state("journal")
    consistency = "read-after-commit"
    invalidation = "The cache updates synchronously after append and rebuilds from the journal on boot."
    title = "Balance cache"
    statement = "The cache holds account balances derived from committed journal entries."
}

ael.Operation(ref.component("accounts"), "apply_posting") {
    title = "Apply posting"
    statement = "Applies a committed zero-sum ledger entry's leg deltas to the in-memory balance cache."
    writes = [ref.component("accounts").state("balance_cache")]
    pre = ["Entry has already been appended to ledger::journal."]
    post = ["Cached balances reflect every leg of the committed entry."]
    preserves = [ref.invariant("balanced_double_entry")]
}

ael.Operation(ref.component("ledger"), "post_entry") {
    interface = ref.interface("posting_api")
    title = "Post entry"
    statement = "The ledger posts balanced entries and rejects unequal totals before writing."
    calls = [ref.component("accounts").operation("apply_posting")]
    reads = [ref.component("ledger").state("journal")]
    writes = [ref.component("ledger").state("journal")]
    effects = ["io"]
    pre = ["Entry contains at least two legs."]
    post = ["Successful confirmation follows publication of the updated balances."]
    errors = {
        UnbalancedEntry = "Unequal totals fail before I/O and leave state unchanged."
        JournalIoError = "Append or fsync failed. The entry may already exist on disk. Look up its ID before retrying."
    }
    preserves = [ref.invariant("balanced_double_entry"), ref.invariant("durable_before_ack")]
}

ael.Operation(ref.component("accounts"), "read_balance") {
    interface = ref.interface("posting_api")
    title = "Read balance"
    statement = "Serves point-in-time account balances from memory without blocking or disk I/O."
    reads = [ref.component("accounts").state("balance_cache")]
    effects = { forbids = ["blocking", "io"] }
}

ael.Decision("transport_independence") {
    title = "Transport independence"
    statement = "The ledger validates every posting independently of the transport that submits it."
    rationale = "Offline imports need the same checks as HTTP requests."
    motivated_by = [ref.requirement("offline_posting")]
    affects = [ref.component("ledger")]
    rejected_alternatives = { http_validation = "Offline callers would have to duplicate the checks or link the server." }
}

ael.Decision("append_only_ledger") {
    title = "Append-only ledger"
    statement = "The ledger records corrections as reversing entries and preserves the original rows."
    rationale = "Immutable postings keep audit trails and balance replay deterministic."
    affects = [ref.component("ledger")]
    rejected_alternatives = { in_place_updates = "Overwriting historical rows breaks audit reconciliation." }
}

impl.Bind(ref.component("ledger")) {
    code = [impl.glob("src/ledger/**"), impl.symbol("posting::Ledger")]
}

impl.Bind(ref.component("accounts").operation("read_balance")) {
    code = [impl.symbol("balance::read_balance")]
}

impl.Bind(ref.invariant("balanced_double_entry")) {
    verifiers = [impl.symbol("settlement::rejects_unbalanced_entry", purpose = "Submits unequal totals and asserts that the journal length stays unchanged.")]
}

impl.Bind(ref.invariant("durable_before_ack")) {
    gaps = [impl.Gap { reason = "No test holds fsync pending to catch an early acknowledgment." }]
}
```

Compare `ael contract src/ledger/posting.rs` with `ael inspect operation.ledger::post_entry` to see which claims are bound to code.

## Repo-local extensions

Use `.ael/ext/*.k` for rules specific to your repository. Subclass a core kind, add typed fields and constrain them with a `check:` block. For example, an idempotent endpoint must name its retry header.

A top-level kind takes `[slug: str]` and sets `id = slug`. A kind owned by a component (`State`, `Operation`, `Config`) takes `[comp: ael.ComponentRef, slug: str]` and sets both `id` and `component`. Save this schema in `.ael/ext/endpoint.k`.

```kcl
import ael

schema Endpoint[comp: ael.ComponentRef, slug: str](ael.Operation):
    id = "${comp.id}::${slug}" if (comp and len(slug) > 0) else ""
    component: ael.ComponentRef = comp
    subtype = "endpoint"
    idempotent: bool = False
    idempotency_header?: str
    check:
        (idempotency_header and len(idempotency_header) > 0) if idempotent, "idempotent endpoints must declare idempotency_header"
```

In a `check:` block, `expr if cond` tests `expr` only when `cond` holds. Do not add `else`.

Use the new kind in `.ael/api/endpoints.k` alongside the existing `component.api` declaration.

```kcl
import ael.ref
import ext

ext.Endpoint(ref.component("api"), "put") {
    title = "Put"
    statement = "Accepts a client write and identifies retries by their key."
    idempotent = True
    idempotency_header = "Idempotency-Key"
}
```

Remove `idempotency_header` and run `ael check`. The schema should reject the endpoint. Restore the header and check again. This rule protects declarations of `ext.Endpoint` only. Inspect the handler and its tests to confirm that repeated keys actually suppress duplicate writes. Bind the operation to the handler so `ael contract` shows the extension fields.

## Several authors

One person owns `[ael] ignore`, `.ael/system.k` and the final review. Each other author writes one subsystem directory. A subsystem file cannot import another subsystem's files, so the directories do not conflict. Any author can run `ael check` at any time.

## When to stop

Stop when all of these hold.

1. `ael check --strict` passes, and you have addressed actionable advisories from `ael vet`.
2. The contracts for risky edits pass the contract test.
3. For each risky operation, a reader can trace failure and recovery and identify any gaps in verification.
4. One more entity would change no check result, contract or recorded reason.
5. `ael inspect --kind requirement` and `ael inspect --kind decision` tell a newcomer what the system is for and why its main boundaries exist.
