//! Canonical AEL rule registry, categories, default severities, waivability, and guidance.

use std::fmt;
use std::str::FromStr;

use crate::diagnostics::Severity;
use crate::entity::ModelParseError;
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

/// Top-level consolidation category for every AEL diagnostic rule.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
    AsRefStr,
    Display,
    EnumString,
    IntoStaticStr,
    VariantArray,
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RuleCategory {
    /// Structural, referential, and read-only integrity of the `.ael/` spec (non-waivable errors).
    Spec,
    /// Architectural boundary, dependency, state-access, effect, invariant, and deprecation rules.
    Arch,
    /// Opt-in Security Pack trust-boundary, taint, and secret-isolation rules.
    Security,
    /// Static code-to-spec binding rules (`code`, `verifiers`, `gaps`; errors, with `bind/unbound-file` and `bind/unbound-symbol` non-waivable).
    Bind,
    /// Blocking differences against the pins or base revision.
    Drift,
    /// Non-waivable reminders to refresh the pins.
    Pin,
    /// Reminders to rerun affected verifiers.
    Verify,
    /// Lint warnings (waivable warnings; fail `--strict`).
    Lint,
    /// Source indexing and import resolution warnings.
    Index,
    /// Repository configuration warnings.
    Config,
}

impl RuleCategory {
    /// True if rules in this category may be waived via scoped `Change.waivers`
    /// (individual non-waivable rules such as `arch/deprecated-caller`, `bind/unbound-file`, and `bind/unbound-symbol` remain non-waivable).
    #[must_use]
    pub const fn is_waivable(self) -> bool {
        match self {
            Self::Spec | Self::Pin => false,
            Self::Arch
            | Self::Security
            | Self::Bind
            | Self::Drift
            | Self::Verify
            | Self::Lint
            | Self::Index
            | Self::Config => true,
        }
    }
}

macro_rules! define_rules {
    (
        $(
            $variant:ident => {
                slug: $slug:literal,
                category: $cat:ident,
                statement: $statement:literal,
                fix: $fix:literal,
                escalate: $escalate:literal,
            }
        ),+ $(,)?
    ) => {
        /// Typed identifier for every AEL diagnostic rule.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum Rule {
            $(
                #[serde(rename = $slug)]
                $variant,
            )+
        }

        impl Rule {
            /// All canonical AEL rules in category order.
            pub const ALL: [Self; 34] = [$(Self::$variant),+];

            /// Canonical human-readable rule slug (e.g. `"arch/visibility"`).
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $slug,)+
                }
            }

            /// Top-level category owning this rule.
            #[must_use]
            pub const fn category(self) -> RuleCategory {
                match self {
                    $(Self::$variant => RuleCategory::$cat,)+
                }
            }

            /// One sentence saying what this rule checks and when it fires.
            #[must_use]
            pub const fn statement(self) -> &'static str {
                match self {
                    $(Self::$variant => $statement,)+
                }
            }

            /// Actionable `(fix_in_code, escalate_hint)` guidance pair for agent diagnostics.
            #[must_use]
            pub const fn guidance(self) -> (&'static str, &'static str) {
                match self {
                    $(Self::$variant => ($fix, $escalate),)+
                }
            }
        }

        impl fmt::Display for Rule {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for Rule {
            type Err = ModelParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($slug => Ok(Self::$variant),)+
                    _ => Err(ModelParseError::UnknownEnumValue {
                        ty: "Rule",
                        value: s.to_string(),
                    }),
                }
            }
        }
    };
}

define_rules! {
    SpecImportIsolation => {
        slug: "spec/import-isolation",
        category: Spec,
        statement: "Fires when a `.ael/` file imports a sibling subsystem, a root file imports a subsystem, a live file imports `changes/`, or a relative import leaves `.ael/`; `ext`, `kcl.mod` dependencies and the KCL packages `base64`, `math`, `net`, `regex` and `units` may always be imported.",
        fix: "Remove sibling subsystem or `changes/*` imports from live `.ael/` files and reference targets via `import ael.ref` (or `import ext`) instead.",
        escalate: "Escalate only if two subsystems must be merged or refactored into a shared parent subsystem.",
    },
    SpecUnresolvedRef => {
        slug: "spec/unresolved-ref",
        category: Spec,
        statement: "Fires when a reference names an entity that does not exist: an entity field, the target of an `impl.Bind` or `security.Label`, a `sanitizes` entry, or a `Change`'s `motivated_by`, `deprecates` or waiver `scope`.",
        fix: "Fix the misspelled or missing entity reference so every target resolves to an existing entity.",
        escalate: "Escalate if an entity was intentionally removed and downstream specs need redesign.",
    },
    SpecDuplicateId => {
        slug: "spec/duplicate-id",
        category: Spec,
        statement: "Fires when two entities of one kind share an `id`, or when two active `Change`s share an `id`.",
        fix: "Rename the duplicate entity ID or Change ID so every identifier is unique within its kind.",
        escalate: "Escalate if two definitions represent the same concept and should be merged.",
    },
    SpecInvalidBind => {
        slug: "spec/invalid-bind",
        category: Spec,
        statement: "Fires when a binding does not fit its target: `code` entries incompatible with the target kind or external status, `sanitizes` on an invariant that is not `security` or `safety`, or two `security.Label`s giving one entity different `privilege`, `integrity` or `confidentiality`.",
        fix: "Use `impl.glob`/`impl.file`/`impl.symbol` in `impl.Bind.code` for internal components, `impl.package` for external components, and `impl.symbol`/`impl.file`/`impl.label` for behavior targets. Use `sanitizes` with security or safety invariants and resolve conflicting scalar security bindings.",
        escalate: "Escalate if the target entity's external status, invariant category, or security privilege/classification needs a design decision.",
    },
    SpecInvalidWaiver => {
        slug: "spec/invalid-waiver",
        category: Spec,
        statement: "Fires when a `Change` waiver does not name exactly one waivable rule slug, or its `scope` is empty.",
        fix: "Name one waivable rule slug per waiver (`ael doc rules` lists them). Not waivable: `spec/*`, `arch/deprecated-caller`, `bind/unbound-file`, `bind/unbound-symbol`, `drift/verifier-modified`, `drift/label-modified`, `pin/needs-update`.",
        escalate: "Ask a maintainer to fix the underlying violation in the design instead of waiving it.",
    },
    SpecConfigGate => {
        slug: "spec/config-gate",
        category: Spec,
        statement: "Fires when a `when` gate's `any_of` lists a value missing from the target `Config`'s `values`; a `Config` with no `values` accepts any value.",
        fix: "Update the `when` ConfigGate `any_of` to reference only values declared in the target `Config.values`.",
        escalate: "Escalate if a new configuration mode needs to be added to `Config.values`.",
    },
    SpecSchema => {
        slug: "spec/schema",
        category: Spec,
        statement: "Fires when a `.ael/` file fails to parse, fails KCL type checking, breaks a schema's `check:` block, or violates Context uniqueness or field constraints.",
        fix: "Fix the KCL syntax, type, schema `check:`, or Context declaration error at the reported `.ael/` file and line.",
        escalate: "Escalate if an ontology schema constraint or repo-local extension definition needs a design change.",
    },
    SpecInvalidDependency => {
        slug: "spec/invalid-dependency",
        category: Spec,
        statement: "Fires when a component names one target twice in `uses` or `forbids`, uses a target `via` an interface that the target's subtree does not implement, or lists `parts` that the target's subtree does not own.",
        fix: "Remove duplicate targets in `Component.uses` or `Component.forbids`, ensure every `Use.via` interface is implemented by the target component's subtree, and ensure every `Use.parts` entity is owned by the target component's subtree.",
        escalate: "Ask the owner for review if the target component's `implements` interfaces or ownership boundaries need to change.",
    },
    SpecReadonly => {
        slug: "spec/readonly",
        category: Spec,
        statement: "Fires when a file under `.ael/` outside `.ael/.gen/` differs from a protected base without human acceptance.",
        fix: "Review the listed paths against the base. Undo only your own unintended changes. Leave other edits intact.",
        escalate: "Ask the user to review intentional changes.",
    },
    ArchVisibility => {
        slug: "arch/visibility",
        category: Arch,
        statement: "Fires when an entity outside an `internal` component's parent subtree reaches that component or its descendants through `uses`, `uses` parts, `calls`, `reads`, `writes` or `derived_from`.",
        fix: "Route the cross-boundary dependency through a `public` component API or move the caller inside the target's parent subtree.",
        escalate: "Ask the owner for review if the target component's `visibility` should be promoted or boundaries redrawn.",
    },
    ArchForbiddenDep => {
        slug: "arch/forbidden-dep",
        category: Arch,
        statement: "Fires when a component, one of its operations, or a source file it owns depends on a component that it or an ancestor `forbids`, or on a descendant of one, through `uses`, `calls`, `reads`, `writes` or an import.",
        fix: "Eliminate the direct `uses`, `calls`, `reads`, `writes`, or source import into the forbidden component, routing through an allowed intermediary if needed.",
        escalate: "Escalate if the dependency is structurally required and a `forbids` edge or `Change` waiver must be revised.",
    },
    ArchUndeclaredCall => {
        slug: "arch/undeclared-call",
        category: Arch,
        statement: "Fires when an operation calls an operation of another component that its own component does not list in `uses`; an import added since the base revision that reaches such a component is a warning when `uses` is not empty.",
        fix: "Route the call through an already-declared dependency or refactor the operation into the owning component.",
        escalate: "Escalate to add the missing `uses` edge on the calling component if the cross-component dependency is intentional.",
    },
    ArchStateAccess => {
        slug: "arch/state-access",
        category: Arch,
        statement: "Fires when an operation of another component reads `owner_only` state or writes state that is not `shared_write`, or when a component lists another component's `owner_only` state in `uses` parts.",
        fix: "Replace direct foreign state access with an operation call exposed by the owning component.",
        escalate: "Escalate if `State.access` should legitimately be widened to `shared_read` or `shared_write`.",
    },
    SecurityTaint => {
        slug: "security/taint",
        category: Security,
        statement: "Fires when `[ael] packs` enables `security` and untrusted input reaches a privileged operation or is written to `validated` or `trusted` state, or an untrusted component reaches `secret` state or interfaces, without passing an operation that `sanitizes` an in-scope `security` or `safety` invariant.",
        fix: "Insert or route through a sanitizer operation declaring `security.Label(ref.component(\"<comp>\").operation(\"<op>\")) { sanitizes = [ref.invariant(\"<id>\")] }` on an in-scope `security` or `safety` invariant before privileged execution or trusted state writes, and keep secrets out of untrusted components.",
        escalate: "Ask for a security review if `security.Label` privilege, integrity, confidentiality, or sanitizer assignments are wrong.",
    },
    ArchForbiddenEffect => {
        slug: "arch/forbidden-effect",
        category: Arch,
        statement: "Fires when an operation or flow lists an effect in `effects.forbids` and something it runs has that effect, through `calls`, flow `steps`, nested flows or `on_error` handlers.",
        fix: "Remove operations or nested flows with effects listed in `effects = { forbids = [...] }` from the operation's call graph or the flow's execution/`on_error` recovery path, or replace them with compliant operations.",
        escalate: "Escalate if the `effects.forbids` list should be relaxed or a `Change` waiver is needed during migration.",
    },
    ArchInvariantCoverage => {
        slug: "arch/invariant-coverage",
        category: Arch,
        statement: "Fires when an invariant declares a `scope` but no in-scope component, interface, state, operation or flow lists it in `preserves`, and no in-scope operation `sanitizes` it.",
        fix: "Check where the invariant is enforced. There is no code-only fix for a missing relationship.",
        escalate: "On an uncommitted first spec, update `.ael/` directly. On a protected spec, ask the user to review the scope and the enforcing entity’s `preserves` or sanitizing operation’s `sanitizes` list.",
    },
    ArchDeprecatedCaller => {
        slug: "arch/deprecated-caller",
        category: Arch,
        statement: "Fires when the spec adds a reference to an entity that an active `Change` lists in `deprecates`, compared with that `Change`'s `base`, or when that `base` fails to compile.",
        fix: "Remove the newly introduced inbound reference to the deprecated entity while the active `Change.deprecates` ratchet is in effect.",
        escalate: "Escalate if the deprecated entity must be undeprecated or the active `Change` revised.",
    },
    BindUnboundFile => {
        slug: "bind/unbound-file",
        category: Bind,
        statement: "Fires when a source file that `[ael] ignore` does not exclude has no bound declaration and matches no component's `impl.Bind.code` glob or file, or when every production declaration in it is unclaimed.",
        fix: "Bind the file or its declarations to the appropriate component via `impl.Bind.code`.",
        escalate: "On an uncommitted first spec, update `.ael/` directly. On a protected spec, ask the user to review the component’s `impl.Bind.code` globs or file bindings, a new component, or an ignore pattern for generated files.",
    },
    BindUnboundSymbol => {
        slug: "bind/unbound-symbol",
        category: Bind,
        statement: "Fires for a production declaration in a file that already has a bound declaration when no component's `impl.Bind.code` glob, file, or symbol claim owns it.",
        fix: "Claim the declaration by binding its symbol, file, or directory to the appropriate component via `impl.Bind.code`.",
        escalate: "On an uncommitted first spec, update `.ael/` directly. On a protected spec, ask the user to review the owning component’s `impl.Bind.code` symbol, file, or glob bindings.",
    },
    BindBrokenAnchor => {
        slug: "bind/broken-anchor",
        category: Bind,
        statement: "Fires when a `code` glob matches no source file, or a `code` anchor (`impl.symbol`, `impl.file` or `impl.label`) matches nothing in the owning component's files or, for a symbol, more than one declaration.",
        fix: "Restore the expected file, symbol or label and make its name unambiguous.",
        escalate: "On an uncommitted first spec, update `.ael/` directly. On a protected spec, ask the user to review the `code = [...]` binding if the target intentionally moved.",
    },
    BindMissingVerifier => {
        slug: "bind/missing-verifier",
        category: Bind,
        statement: "Fires when a `verifiers` entry (`impl.symbol`, `impl.label` or `impl.file`) matches no test, label or file, or a symbol matches more than one declaration.",
        fix: "Restore the missing test, label or proof file. Give duplicate tests distinct names.",
        escalate: "On an uncommitted first spec, update `.ael/` directly. On a protected spec, ask the user to review the `verifiers` binding if the verification strategy changed.",
    },
    DriftSignatureChanged => {
        slug: "drift/signature-changed",
        category: Drift,
        statement: "Fires when the signature of a symbol anchored in `code` differs from `.ael/ael.pins`, or, for an unpinned symbol, from the base revision; it is an error until a maintainer runs `ael pin`.",
        fix: "Restore the expected signature in code.",
        escalate: "For an intentional signature change, ask the user to review the API and run `ael pin`.",
    },
    DriftLabelModified => {
        slug: "drift/label-modified",
        category: Drift,
        statement: "Fires when code inside a bound `@ael-label` section differs from `.ael/ael.pins` or the base revision, loses its scope, or has fewer occurrences; it is an error and cannot be waived.",
        fix: "Restore the code inside the `@ael-label` section. Keep its scope and location intact.",
        escalate: "If the labeled section must change, ask the user to review it and update the pins. This rule cannot be waived.",
    },
    DriftVerifierModified => {
        slug: "drift/verifier-modified",
        category: Drift,
        statement: "Fires when a verifier (a test or file bound in `verifiers`) was edited, moved or removed since `.ael/ael.pins` or the base revision without a matching `ael pin`; it is an error and cannot be waived.",
        fix: "Restore the bound test or proof file. To test new behavior, add a new test instead.",
        escalate: "If the verifier must change, ask the user to review it and update the pins. This rule cannot be waived.",
    },
    PinInvalid => {
        slug: "pin/invalid",
        category: Pin,
        statement: "Fires when `.ael/ael.pins` cannot be read or parsed, or when a legacy `.ael/ael.lock` file exists without `.ael/ael.pins`; it is an error and cannot be waived.",
        fix: "If `.ael/ael.lock` exists, rename it with `git mv .ael/ael.lock .ael/ael.pins` instead of running `ael pin`. Otherwise restore a valid `.ael/ael.pins`.",
        escalate: "Ask the user to migrate `.ael/ael.lock` or review and restore `.ael/ael.pins`. This rule cannot be waived.",
    },
    PinNeedsUpdate => {
        slug: "pin/needs-update",
        category: Pin,
        statement: "Fires when `.ael/ael.pins` is missing, when a bound code signature, verifier, or label is not pinned, when a pinned code symbol moved to another file, or when the pin file records a binding the spec no longer has; it is a warning and cannot be waived.",
        fix: "No code change is needed. The pins do not match the current bindings.",
        escalate: "For a first spec, review the bindings and run `ael pin`. For an existing spec, ask the user to review the bindings and update the pins. This rule cannot be waived.",
    },
    VerifyRerunRequired => {
        slug: "verify/rerun-required",
        category: Verify,
        statement: "Fires when lines changed since the base revision fall inside code anchored to an entity that `preserves` or `sanitizes` an invariant, so that invariant's verifiers should be rerun.",
        fix: "Check that the changed code still upholds this invariant, and run its verifiers.",
        escalate: "If the invariant contract itself changed, update `.ael/` and refresh `.ael/ael.pins` after owner review.",
    },
    LintOrphanRequirement => {
        slug: "lint/orphan-requirement",
        category: Lint,
        statement: "Fires when no component, operation or flow lists a `Requirement` in `satisfies`.",
        fix: "Link the `Requirement` to at least one `Component`, `Operation`, or `Flow` via `satisfies`.",
        escalate: "Escalate if the requirement is obsolete and should be removed from `.ael/`.",
    },
    LintUnverifiedInvariant => {
        slug: "lint/unverified-invariant",
        category: Lint,
        statement: "Fires when a `safety` or `security` invariant has neither `verifiers` nor `gaps` in any `impl.Bind`.",
        fix: "Attach at least one verifier via `impl.Bind(ref.invariant(\"<id>\")) { verifiers = [impl.symbol(\"...\")] }` (or `impl.label`/`impl.file`) to the safety/security `Invariant`, or document the missing coverage with `gaps = [impl.Gap { reason = \"...\" }]`.",
        escalate: "Escalate if the invariant category or verification strategy should be reconsidered.",
    },
    LintUnverifiedMeasure => {
        slug: "lint/unverified-measure",
        category: Lint,
        statement: "Fires when a `Measure` that a quantitative bound refers to has no `verifiers` entry in any `impl.Bind`.",
        fix: "Attach at least one benchmark or other verifier via `impl.Bind(ref.measure(\"<id>\")) { verifiers = [impl.symbol(\"...\")] }` (or `impl.label`/`impl.file`) to the bounded `Measure`.",
        escalate: "Escalate if the quantitative bound or measurement strategy should be reconsidered.",
    },
    LintChallengedAssumption => {
        slug: "lint/challenged-assumption",
        category: Lint,
        statement: "Fires when an `Assumption` has status `challenged` and no active `Change` lists it in `motivated_by`.",
        fix: "Create or link an active `Change` motivated by the challenged `Assumption`, or resolve the assumption challenge.",
        escalate: "Ask the owner to decide whether to accept the broken assumption or migrate away from it.",
    },
    IndexManifestRejected => {
        slug: "index/manifest-rejected",
        category: Index,
        statement: "Fires when a project manifest cannot be used for import resolution.",
        fix: "Check the reported manifest path, permissions and syntax.",
        escalate: "Ask the project owner if the manifest uses an unsupported format.",
    },
    IndexSourceDecoded => {
        slug: "index/source-decoded",
        category: Index,
        statement: "Fires when source analysis cannot decode or parse a file cleanly.",
        fix: "Check the reported file for encoding and parsing errors.",
        escalate: "Ask the source owner if a different encoding is required.",
    },
    ConfigSourceRootMissing => {
        slug: "config/source-root-missing",
        category: Config,
        statement: "Fires when a configured source root does not exist as a directory in this revision.",
        fix: "Correct the path in `[ael.source_roots]` or restore the directory.",
        escalate: "Ask the build owner whether the directory must be generated.",
    },
}

impl Rule {
    /// True iff diagnostics for this rule may be exempted by a scoped `Change.waivers` entry.
    #[must_use]
    pub const fn is_waivable(self) -> bool {
        match self {
            Self::ArchDeprecatedCaller
            | Self::BindUnboundFile
            | Self::BindUnboundSymbol
            | Self::DriftVerifierModified
            | Self::DriftLabelModified => false,
            _ => self.category().is_waivable(),
        }
    }

    /// Default diagnostic [`Severity`] for this rule.
    #[must_use]
    pub const fn default_severity(self) -> Severity {
        if matches!(self, Self::PinInvalid) {
            return Severity::Error;
        }
        match self.category() {
            RuleCategory::Spec
            | RuleCategory::Arch
            | RuleCategory::Security
            | RuleCategory::Bind
            | RuleCategory::Drift => Severity::Error,
            RuleCategory::Pin
            | RuleCategory::Verify
            | RuleCategory::Lint
            | RuleCategory::Index
            | RuleCategory::Config => Severity::Warning,
        }
    }
}
