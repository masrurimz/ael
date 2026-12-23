//! Strongly typed AEL core domain entities, overlay bindings, kind-constrained references,
//! ontology enums, and raw JSON map conversion.

mod anchors;
mod vocab;

pub use anchors::*;
pub use vocab::*;

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::str::FromStr;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use serde_with::{DefaultOnNull, DeserializeFromStr, serde_as};
use smol_str::SmolStr;

use crate::diagnostics::SourceLoc;

/// Typed error returned when parsing or decoding AEL domain primitives and entities.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelParseError {
    #[error("unknown {ty} value '{value}'")]
    UnknownEnumValue { ty: &'static str, value: String },
    #[error("entity id must be non-empty")]
    EmptyEntityId,
    #[error("invalid entity key '{input}': {reason}")]
    InvalidEntityKey { input: String, reason: &'static str },
    #[error("bound limit must be finite, got `{0}`")]
    NonFiniteFloat(String),
    #[error("failed to decode {entity}: {detail}")]
    DecodeSpec { entity: String, detail: String },
}

/// Wire shape for union fields accepting either a typed reference or a string.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum RefOrStr {
    Ref(EntityKey),
    Str(String),
}

/// Validated non-empty canonical entity slug (`Entity.id`).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    DeserializeFromStr,
    derive_more::Deref,
    derive_more::AsRef,
    derive_more::Display,
)]
#[serde(transparent)]
#[deref(forward)]
#[as_ref(str)]
#[display("{_0}")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub struct EntityId(SmolStr);

impl EntityId {
    /// Construct a validated non-empty [`EntityId`].
    ///
    /// # Errors
    /// Returns [`ModelParseError::EmptyEntityId`] if `id` is empty.
    pub fn new(id: impl AsRef<str>) -> Result<Self, ModelParseError> {
        let id = id.as_ref();
        if id.is_empty() {
            return Err(ModelParseError::EmptyEntityId);
        }
        Ok(Self(SmolStr::new(id)))
    }

    /// Borrow the underlying slug string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Borrow<str> for EntityId {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl FromStr for EntityId {
    type Err = ModelParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for EntityId {
    type Error = ModelParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for EntityId {
    type Error = ModelParseError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl PartialEq<str> for EntityId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for EntityId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for EntityId {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Finite 64-bit floating-point value (rejects `NaN` and `±inf`, enabling total `Eq`/`Ord`/`Hash`).
#[derive(Debug, Clone, Copy, Serialize, derive_more::Display)]
#[serde(transparent)]
#[display("{_0}")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Construct a finite float, normalizing `-0.0` to `0.0`.
    ///
    /// # Errors
    /// Returns [`ModelParseError::NonFiniteFloat`] if `value` is `NaN` or infinite.
    pub fn new(value: f64) -> Result<Self, ModelParseError> {
        if !value.is_finite() {
            return Err(ModelParseError::NonFiniteFloat(value.to_string()));
        }
        Ok(Self(if value == 0.0 { 0.0 } else { value }))
    }

    /// Return the underlying finite `f64`.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for FiniteF64 {}

impl PartialOrd for FiniteF64 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FiniteF64 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl Hash for FiniteF64 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl TryFrom<f64> for FiniteF64 {
    type Error = ModelParseError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for FiniteF64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Top-level ontology layer owning an [`EntityKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum EntityLayer {
    Intent,
    Architecture,
    Behavior,
    Reasoning,
}

macro_rules! define_entities {
    (
        $(
            $variant:ident {
                name: $name:tt,
                schema: $schema:tt,
                ref_alias: $ref_alias:ident,
                tag: $tag:ident,
                spec: $spec:ident,
                accessor: $accessor:ident,
                layer: $layer:ident,
                fields: [$($field:literal),* $(,)?],
            }
        ),+ $(,)?
    ) => {
        /// The 13 canonical entity kinds in AEL.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum EntityKind {
            $(
                #[serde(rename = $name)]
                $variant,
            )+
        }

        impl EntityKind {
            /// All 13 canonical entity kinds in display order.
            pub const ALL: [Self; 13] = [$(Self::$variant),+];

            /// Obligations whose last verifier is protected by the semantic diff gate.
            pub const OBLIGATIONS: &'static [Self] = &[
                Self::Requirement, Self::Invariant, Self::Constraint, Self::Operation, Self::Measure,
            ];

            /// Canonical lowercase entity kind name (e.g. `"requirement"`, `"component"`).
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// Resolve a core KCL schema name (e.g. `"Component"`) to an [`EntityKind`].
            #[must_use]
            pub fn from_schema_name(name: &str) -> Option<Self> {
                let leaf = name.rsplit('.').next().unwrap_or(name);
                match leaf {
                    $($schema => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// Canonical field names defined on this entity kind (excluding base `Entity` fields).
            #[must_use]
            pub const fn known_fields(self) -> &'static [&'static str] {
                match self {
                    $(Self::$variant => &[$($field),*],)+
                }
            }

            /// Ontology layer owning this entity kind.
            #[must_use]
            pub(crate) const fn layer(self) -> EntityLayer {
                match self {
                    $(Self::$variant => EntityLayer::$layer,)+
                }
            }

            /// True iff entities of this kind can declare code file/symbol grounding via `impl.Bind`.
            #[must_use]
            pub const fn is_anchorable(self) -> bool {
                self.is_structural()
            }

            /// True iff this kind belongs to the structural architecture/behavior layers.
            #[must_use]
            pub const fn is_structural(self) -> bool {
                matches!(self.layer(), EntityLayer::Architecture | EntityLayer::Behavior)
            }

            /// True iff this kind belongs to the intent or active-reasoning layers.
            #[must_use]
            pub const fn is_intent_or_reasoning(self) -> bool {
                matches!(self.layer(), EntityLayer::Intent | EntityLayer::Reasoning)
            }
        }

        /// Discriminated union of all 13 strongly typed core entity specifications.
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum EntityBody {
            $($variant($spec),)+
        }

        impl EntityBody {
            /// Return the [`EntityKind`] corresponding to this body variant.
            #[must_use]
            pub const fn kind(&self) -> EntityKind {
                match self {
                    $(Self::$variant(_) => EntityKind::$variant,)+
                }
            }

            fn from_spec_value(kind: EntityKind, val: Value) -> Result<Self, serde_json::Error> {
                match kind {
                    $(EntityKind::$variant => Ok(Self::$variant(serde_json::from_value(val)?)),)+
                }
            }

            fn to_spec_value(&self) -> Result<Value, serde_json::Error> {
                match self {
                    $(Self::$variant(s) => serde_json::to_value(s),)+
                }
            }
        }

        impl Entity {
            $(
                #[must_use]
                pub const fn $accessor(&self) -> Option<&$spec> {
                    match &self.body {
                        EntityBody::$variant(s) => Some(s),
                        _ => None,
                    }
                }
            )+
        }

        $(
            #[doc(hidden)]
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
            #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
            #[cfg_attr(feature = "schema", schemars(with = "<Self as RefKindSchema>::WireKind"))]
            pub struct $tag;

            impl RefKind for $tag {
                const KIND: EntityKind = EntityKind::$variant;
            }

            #[cfg(feature = "schema")]
            const _: () = {
                #[derive(schemars::JsonSchema)]
                #[schemars(rename = $schema, inline)]
                enum WireKind {
                    #[expect(dead_code, reason = "variant describes the serialized reference kind")]
                    #[schemars(rename = $name)]
                    Kind,
                }

                impl RefKindSchema for $tag {
                    type WireKind = WireKind;
                }
            };

            /// Kind-constrained reference to an entity of kind [`EntityKind::$variant`].
            pub type $ref_alias = TypedRef<$tag>;
        )+
    };
}

define_entities! {
    Requirement {
        name: "requirement",
        schema: "Requirement",
        ref_alias: RequirementRef,
        tag: RequirementTag,
        spec: RequirementSpec,
        accessor: as_requirement,
        layer: Intent,
        fields: ["bounds"],
    },
    Constraint {
        name: "constraint",
        schema: "Constraint",
        ref_alias: ConstraintRef,
        tag: ConstraintTag,
        spec: ConstraintSpec,
        accessor: as_constraint,
        layer: Intent,
        fields: ["category", "scope", "when", "bounds"],
    },
    Invariant {
        name: "invariant",
        schema: "Invariant",
        ref_alias: InvariantRef,
        tag: InvariantTag,
        spec: InvariantSpec,
        accessor: as_invariant,
        layer: Intent,
        fields: ["category", "scope", "when", "bounds", "assumes"],
    },
    Measure {
        name: "measure",
        schema: "Measure",
        ref_alias: MeasureRef,
        tag: MeasureTag,
        spec: MeasureSpec,
        accessor: as_measure,
        layer: Intent,
        fields: ["scope", "unit"],
    },
    Component {
        name: "component",
        schema: "Component",
        ref_alias: ComponentRef,
        tag: ComponentTag,
        spec: ComponentSpec,
        accessor: as_component,
        layer: Architecture,
        fields: [
            "parent", "external", "visibility", "runtime",
            "uses", "forbids", "implements", "consumes", "satisfies", "preserves",
        ],
    },
    Interface {
        name: "interface",
        schema: "Interface",
        ref_alias: InterfaceRef,
        tag: InterfaceTag,
        spec: InterfaceSpec,
        accessor: as_interface,
        layer: Architecture,
        fields: ["mechanism", "compatibility", "delivery", "preserves"],
    },
    State {
        name: "state",
        schema: "State",
        ref_alias: StateRef,
        tag: StateTag,
        spec: StateSpec,
        accessor: as_state,
        layer: Architecture,
        fields: [
            "component", "form", "persistence", "access", "concurrency",
            "derived_from", "invalidation", "consistency", "phases",
            "transitions", "preserves",
        ],
    },
    Operation {
        name: "operation",
        schema: "Operation",
        ref_alias: OperationRef,
        tag: OperationTag,
        spec: OperationSpec,
        accessor: as_operation,
        layer: Behavior,
        fields: [
            "component", "interface", "calls", "effects",
            "reads", "writes", "pre", "post", "errors",
            "when", "satisfies", "preserves",
        ],
    },
    Flow {
        name: "flow",
        schema: "Flow",
        ref_alias: FlowRef,
        tag: FlowTag,
        spec: FlowSpec,
        accessor: as_flow,
        layer: Behavior,
        fields: [
            "mode", "trigger", "watches", "recovers", "steps",
            "effects", "when", "satisfies", "preserves",
        ],
    },
    Config {
        name: "config",
        schema: "Config",
        ref_alias: ConfigRef,
        tag: ConfigTag,
        spec: ConfigSpec,
        accessor: as_config,
        layer: Behavior,
        fields: ["component", "set_at", "values", "default"],
    },
    Decision {
        name: "decision",
        schema: "Decision",
        ref_alias: DecisionRef,
        tag: DecisionTag,
        spec: DecisionSpec,
        accessor: as_decision,
        layer: Reasoning,
        fields: ["rejected_alternatives", "motivated_by", "affects", "assumes"],
    },
    Tradeoff {
        name: "tradeoff",
        schema: "Tradeoff",
        ref_alias: TradeoffRef,
        tag: TradeoffTag,
        spec: TradeoffSpec,
        accessor: as_tradeoff,
        layer: Reasoning,
        fields: ["via", "sides", "assumes"],
    },
    Assumption {
        name: "assumption",
        schema: "Assumption",
        ref_alias: AssumptionRef,
        tag: AssumptionTag,
        spec: AssumptionSpec,
        accessor: as_assumption,
        layer: Reasoning,
        fields: ["if_broken", "status"],
    },
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntityKind {
    type Err = ModelParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for kind in Self::ALL {
            if s.eq_ignore_ascii_case(kind.as_str()) {
                return Ok(kind);
            }
        }
        Err(ModelParseError::UnknownEnumValue {
            ty: "EntityKind",
            value: s.to_string(),
        })
    }
}

/// Stable canonical identifier for an entity across renames and file moves.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, derive_more::Display,
)]
#[display("{kind}.{id}")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EntityKey {
    pub kind: EntityKind,
    pub id: EntityId,
}

impl EntityKey {
    /// Construct a new entity key (panics if `id` is empty; prefer [`Self::try_new`] on untrusted input).
    #[must_use]
    pub fn new(kind: EntityKind, id: impl AsRef<str>) -> Self {
        Self::try_new(kind, id).expect("EntityKey id must be non-empty")
    }

    /// Fallibly construct an entity key, rejecting empty IDs.
    ///
    /// # Errors
    /// Returns [`ModelParseError::EmptyEntityId`] if `id` is empty.
    pub fn try_new(kind: EntityKind, id: impl AsRef<str>) -> Result<Self, ModelParseError> {
        Ok(Self {
            kind,
            id: EntityId::new(id)?,
        })
    }

    /// Construct from a validated [`EntityId`].
    #[must_use]
    pub const fn from_id(kind: EntityKind, id: EntityId) -> Self {
        Self { kind, id }
    }
}

impl FromStr for EntityKey {
    type Err = ModelParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let dot_pos = s.find('.');
        let single_colon_pos = s.find(':').filter(|&i| !s[i + 1..].starts_with(':'));
        let split_idx = match (dot_pos, single_colon_pos) {
            (Some(d), Some(c)) => Some(d.min(c)),
            (Some(d), None) => Some(d),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        };
        let Some(idx) = split_idx else {
            return Err(ModelParseError::InvalidEntityKey {
                input: s.to_string(),
                reason: "expected `<kind>.<id>`",
            });
        };
        let (prefix, id) = (&s[..idx], &s[idx + 1..]);
        let kind = EntityKind::from_str(prefix)?;
        Self::try_new(kind, id).map_err(|_| ModelParseError::InvalidEntityKey {
            input: s.to_string(),
            reason: "empty id",
        })
    }
}

/// Serde helper for `BTreeMap<EntityKey, V>` using canonical `"<kind>.<id>"` JSON object keys.
pub mod entity_key_map {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_with::{As, DisplayFromStr, Same};

    use super::EntityKey;

    pub fn serialize<S, V>(map: &BTreeMap<EntityKey, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        V: Serialize,
    {
        As::<BTreeMap<DisplayFromStr, Same>>::serialize(map, serializer)
    }

    pub fn deserialize<'de, D, V>(deserializer: D) -> Result<BTreeMap<EntityKey, V>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        As::<BTreeMap<DisplayFromStr, Same>>::deserialize(deserializer)
    }
}

/// Marker trait binding a [`TypedRef`] phantom tag to its compile-time [`EntityKind`].
pub trait RefKind: Copy + Eq + Ord + Hash + fmt::Debug {
    const KIND: EntityKind;
}

#[cfg(feature = "schema")]
trait RefKindSchema {
    type WireKind: schemars::JsonSchema;
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[expect(dead_code, reason = "fields describe the serialized entity reference")]
struct TypedRefWire<K> {
    kind: K,
    id: EntityId,
}

/// Kind-constrained reference to an entity whose [`EntityKind`] is enforced at compile time and
/// validated on deserialization.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(into = "EntityKey")]
#[cfg_attr(
    feature = "schema",
    schemars(rename = "{K}Ref", with = "TypedRefWire<K>")
)]
pub struct TypedRef<K: RefKind> {
    id: EntityId,
    _kind: PhantomData<fn() -> K>,
}

impl<K: RefKind> TypedRef<K> {
    /// Construct a validated typed reference.
    ///
    /// # Errors
    /// Returns [`ModelParseError::EmptyEntityId`] if `id` is empty.
    pub fn new(id: impl AsRef<str>) -> Result<Self, ModelParseError> {
        Ok(Self::from_id(EntityId::new(id)?))
    }

    /// Construct from an already-validated [`EntityId`].
    #[must_use]
    pub const fn from_id(id: EntityId) -> Self {
        Self {
            id,
            _kind: PhantomData,
        }
    }

    /// Convert to a dynamic [`EntityKey`] preserving `K::KIND`.
    #[must_use]
    pub fn key(&self) -> EntityKey {
        EntityKey::from_id(K::KIND, self.id.clone())
    }
}

impl<K: RefKind> Clone for TypedRef<K> {
    fn clone(&self) -> Self {
        Self::from_id(self.id.clone())
    }
}

impl<K: RefKind> PartialEq for TypedRef<K> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl<K: RefKind> Eq for TypedRef<K> {}

impl<K: RefKind> PartialEq<EntityKey> for TypedRef<K> {
    fn eq(&self, other: &EntityKey) -> bool {
        other.kind == K::KIND && other.id == self.id
    }
}

impl<K: RefKind> PartialOrd for TypedRef<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: RefKind> Ord for TypedRef<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.id.cmp(&other.id)
    }
}

impl<K: RefKind> Hash for TypedRef<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        K::KIND.hash(state);
        self.id.hash(state);
    }
}

impl<K: RefKind> fmt::Debug for TypedRef<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", K::KIND.as_str(), self.id)
    }
}

impl<K: RefKind> fmt::Display for TypedRef<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", K::KIND.as_str(), self.id)
    }
}

impl<K: RefKind> From<TypedRef<K>> for EntityKey {
    fn from(r: TypedRef<K>) -> Self {
        EntityKey::from_id(K::KIND, r.id)
    }
}

impl<K: RefKind> From<&TypedRef<K>> for EntityKey {
    fn from(r: &TypedRef<K>) -> Self {
        r.key()
    }
}

impl<'de, K: RefKind> Deserialize<'de> for TypedRef<K> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = EntityKey::deserialize(deserializer)?;
        if key.kind != K::KIND {
            return Err(de::Error::custom(format!(
                "expected `{}` Ref, got `{}`",
                K::KIND.as_str(),
                key.kind.as_str()
            )));
        }
        Ok(Self::from_id(key.id))
    }
}

/// Conditional activation gate referencing one `Config` knob and its active values.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConfigGate {
    pub config: ConfigRef,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub any_of: Vec<String>,
}

/// Quantitative threshold bound to a canonical `Measure`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Bound {
    pub measure: MeasureRef,
    pub op: BoundOp,
    pub limit: FiniteF64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub workload: Option<String>,
}

impl Bound {
    /// True iff `self` guarantees at least as tight a constraint as `before` on the same measure.
    #[must_use]
    pub fn is_at_least_as_tight_as(&self, before: &Self) -> bool {
        if self.measure != before.measure {
            return false;
        }
        // Narrowing workload scope (from global `None` to a specific workload) or switching workloads
        // loosens the guarantee; widening from a specific workload to global `None` is stricter.
        let workload_ok = match (&before.workload, &self.workload) {
            (None, None) | (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(prev_w), Some(next_w)) => prev_w == next_w,
        };
        if !workload_ok {
            return false;
        }

        let next_lim = self.limit.get();
        let prev_lim = before.limit.get();
        match (before.op, self.op) {
            (BoundOp::Le, BoundOp::Le | BoundOp::Lt | BoundOp::Eq) | (BoundOp::Lt, BoundOp::Lt) => {
                next_lim <= prev_lim
            }
            (BoundOp::Lt, BoundOp::Le | BoundOp::Eq) => next_lim < prev_lim,
            (BoundOp::Ge, BoundOp::Ge | BoundOp::Gt | BoundOp::Eq) | (BoundOp::Gt, BoundOp::Gt) => {
                next_lim >= prev_lim
            }
            (BoundOp::Gt, BoundOp::Ge | BoundOp::Eq) => next_lim > prev_lim,
            (BoundOp::Eq, BoundOp::Eq) => self.limit == before.limit,
            _ => false,
        }
    }
}

/// Typed state-machine transition triggered by one or more `Operation`s.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Transition {
    pub from: String,
    pub to: String,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub via: Vec<OperationRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub condition: Option<String>,
}

/// Target executed by a [`Step`] (`OperationRef | FlowRef | ComponentRef | str`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum StepTarget {
    Operation(OperationRef),
    Flow(FlowRef),
    Component(ComponentRef),
    Prose(String),
}

impl StepTarget {
    pub(crate) fn flow_key(&self) -> Option<EntityKey> {
        match self {
            Self::Flow(f) => Some(f.key()),
            _ => None,
        }
    }

    /// Return the referenced [`EntityKey`] if this step is a typed reference (not prose).
    #[must_use]
    pub fn entity_key(&self) -> Option<EntityKey> {
        match self {
            Self::Operation(r) => Some(r.key()),
            Self::Flow(r) => Some(r.key()),
            Self::Component(r) => Some(r.key()),
            Self::Prose(_) => None,
        }
    }
}

impl<'de> Deserialize<'de> for StepTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match RefOrStr::deserialize(deserializer)? {
            RefOrStr::Str(s) => Ok(Self::Prose(s)),
            RefOrStr::Ref(key) => match key.kind {
                EntityKind::Operation => Ok(Self::Operation(OperationRef::from_id(key.id))),
                EntityKind::Flow => Ok(Self::Flow(FlowRef::from_id(key.id))),
                EntityKind::Component => Ok(Self::Component(ComponentRef::from_id(key.id))),
                kind => Err(de::Error::custom(format!(
                    "Step.target must be operation, flow, component, or prose string; got `{kind}`"
                ))),
            },
        }
    }
}

/// Typed `on_error` recovery target (`OperationRef | FlowRef`, matching `schema/ael/behavior.k`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum OnErrorTarget {
    Operation(OperationRef),
    Flow(FlowRef),
}

impl OnErrorTarget {
    /// Convert to a dynamic [`EntityKey`].
    #[must_use]
    pub fn entity_key(&self) -> EntityKey {
        self.clone().into()
    }

    /// Convert to the corresponding [`StepTarget`].
    #[must_use]
    pub fn to_step_target(&self) -> StepTarget {
        match self {
            Self::Operation(r) => StepTarget::Operation(r.clone()),
            Self::Flow(r) => StepTarget::Flow(r.clone()),
        }
    }
}

impl From<OnErrorTarget> for EntityKey {
    fn from(reference: OnErrorTarget) -> Self {
        match reference {
            OnErrorTarget::Operation(r) => r.into(),
            OnErrorTarget::Flow(r) => r.into(),
        }
    }
}

impl<'de> Deserialize<'de> for OnErrorTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = EntityKey::deserialize(deserializer)?;
        match key.kind {
            EntityKind::Operation => Ok(Self::Operation(OperationRef::from_id(key.id))),
            EntityKind::Flow => Ok(Self::Flow(FlowRef::from_id(key.id))),
            kind => Err(de::Error::custom(format!(
                "Step.on_error must be operation or flow; got `{kind}`"
            ))),
        }
    }
}

/// Optional trigger for a `Flow` (`OperationRef | str`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum FlowTrigger {
    Operation(OperationRef),
    Prose(String),
}

impl<'de> Deserialize<'de> for FlowTrigger {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match RefOrStr::deserialize(deserializer)? {
            RefOrStr::Str(s) => Ok(Self::Prose(s)),
            RefOrStr::Ref(key) => {
                if key.kind != EntityKind::Operation {
                    return Err(de::Error::custom(format!(
                        "Flow.trigger Ref must have kind `operation`; got `{}`",
                        key.kind
                    )));
                }
                Ok(Self::Operation(OperationRef::from_id(key.id)))
            }
        }
    }
}

/// Single step in a `Flow`, accepting either a bare [`StepTarget`] or a structured `ael.Step`
/// object carrying a typed `target`, optional present-tense `action`, and/or `on_error`.
///
/// Serializes as a bare [`StepTarget`] when neither `action` nor `on_error` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(into = "StepWire")]
#[cfg_attr(feature = "schema", schemars(with = "StepWire"))]
pub struct Step {
    pub target: StepTarget,
    pub action: Option<String>,
    pub on_error: Option<OnErrorTarget>,
}

impl Step {
    /// Construct an unannotated step targeting `target`.
    #[must_use]
    pub const fn bare(target: StepTarget) -> Self {
        Self {
            target,
            action: None,
            on_error: None,
        }
    }

    /// True if this step carries neither `action` nor `on_error`.
    #[must_use]
    pub const fn is_bare(&self) -> bool {
        self.action.is_none() && self.on_error.is_none()
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
enum StepWire {
    Bare(StepTarget),
    Annotated {
        target: StepTarget,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(required, default))]
        action: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(required, default))]
        on_error: Option<OnErrorTarget>,
    },
}

impl From<Step> for StepWire {
    fn from(entry: Step) -> Self {
        if entry.is_bare() {
            return Self::Bare(entry.target);
        }
        Self::Annotated {
            target: entry.target,
            action: entry.action,
            on_error: entry.on_error,
        }
    }
}

impl<'de> Deserialize<'de> for Step {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawStep {
            target: StepTarget,
            #[serde(default)]
            action: Option<String>,
            #[serde(default)]
            on_error: Option<OnErrorTarget>,
        }

        let raw = Value::deserialize(deserializer)?;
        if raw.as_object().is_some_and(|m| m.contains_key("target")) {
            let parsed: RawStep = serde_json::from_value(raw).map_err(de::Error::custom)?;
            if matches!(parsed.target, StepTarget::Prose(_)) {
                return Err(de::Error::custom(
                    "Step target must be operation, flow, or component (use bare prose string otherwise)",
                ));
            }
            if let Some(ref text) = parsed.action
                && text.trim().is_empty()
            {
                return Err(de::Error::custom("Step action must be non-empty when set"));
            }
            if parsed.action.is_none() && parsed.on_error.is_none() {
                return Err(de::Error::custom(
                    "Step must declare at least one of action or on_error",
                ));
            }
            Ok(Self {
                target: parsed.target,
                action: parsed.action,
                on_error: parsed.on_error,
            })
        } else {
            let target: StepTarget = serde_json::from_value(raw).map_err(de::Error::custom)?;
            Ok(Self::bare(target))
        }
    }
}

/// Commitment referenced by a [`TradeoffSide`] (`RequirementRef | ConstraintRef | InvariantRef`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum TradeoffItem {
    Requirement(RequirementRef),
    Constraint(ConstraintRef),
    Invariant(InvariantRef),
}

impl TradeoffItem {
    /// Convert to a dynamic [`EntityKey`].
    #[must_use]
    pub fn key(&self) -> EntityKey {
        self.clone().into()
    }
}

impl PartialEq<EntityKey> for TradeoffItem {
    fn eq(&self, other: &EntityKey) -> bool {
        match self {
            Self::Requirement(r) => r == other,
            Self::Constraint(r) => r == other,
            Self::Invariant(r) => r == other,
        }
    }
}

impl From<TradeoffItem> for EntityKey {
    fn from(reference: TradeoffItem) -> Self {
        match reference {
            TradeoffItem::Requirement(r) => r.into(),
            TradeoffItem::Constraint(r) => r.into(),
            TradeoffItem::Invariant(r) => r.into(),
        }
    }
}

impl<'de> Deserialize<'de> for TradeoffItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = EntityKey::deserialize(deserializer)?;
        match key.kind {
            EntityKind::Requirement => Ok(Self::Requirement(RequirementRef::from_id(key.id))),
            EntityKind::Constraint => Ok(Self::Constraint(ConstraintRef::from_id(key.id))),
            EntityKind::Invariant => Ok(Self::Invariant(InvariantRef::from_id(key.id))),
            kind => Err(de::Error::custom(format!(
                "TradeoffSide.item must be requirement, constraint, or invariant; got `{kind}`"
            ))),
        }
    }
}

/// One commitment affected along a `Tradeoff`.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TradeoffSide {
    pub item: TradeoffItem,
    pub direction: TradeoffDirection,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub measures: Vec<MeasureRef>,
}

/// Typed body of a `Requirement` entity (`schema/ael/intent.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RequirementSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub bounds: Vec<Bound>,
}

/// Typed body of a `Constraint` entity (`schema/ael/intent.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConstraintSpec {
    pub category: ConstraintCategory,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub scope: Vec<EntityKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub when: Vec<ConfigGate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub bounds: Vec<Bound>,
}

/// Typed body of an `Invariant` entity (`schema/ael/intent.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InvariantSpec {
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub category: InvariantCategory,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub scope: Vec<EntityKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub when: Vec<ConfigGate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub bounds: Vec<Bound>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub assumes: Vec<AssumptionRef>,
}

/// Typed body of a `Measure` entity (`schema/ael/intent.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MeasureSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub scope: Vec<EntityKey>,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub unit: String,
}

/// Concrete target-owned entity referenced by [`ComponentUse::parts`]
/// (`OperationRef | StateRef | ConfigRef`, matching `schema/ael/arch.k`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum UsePart {
    Operation(OperationRef),
    State(StateRef),
    Config(ConfigRef),
}

impl UsePart {
    /// Convert to a dynamic [`EntityKey`].
    #[must_use]
    pub fn key(&self) -> EntityKey {
        self.clone().into()
    }
}

impl PartialEq<EntityKey> for UsePart {
    fn eq(&self, other: &EntityKey) -> bool {
        match self {
            Self::Operation(r) => r == other,
            Self::State(r) => r == other,
            Self::Config(r) => r == other,
        }
    }
}

impl From<UsePart> for EntityKey {
    fn from(reference: UsePart) -> Self {
        match reference {
            UsePart::Operation(r) => r.into(),
            UsePart::State(r) => r.into(),
            UsePart::Config(r) => r.into(),
        }
    }
}

impl<'de> Deserialize<'de> for UsePart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = EntityKey::deserialize(deserializer)?;
        match key.kind {
            EntityKind::Operation => Ok(Self::Operation(OperationRef::from_id(key.id))),
            EntityKind::State => Ok(Self::State(StateRef::from_id(key.id))),
            EntityKind::Config => Ok(Self::Config(ConfigRef::from_id(key.id))),
            kind => Err(de::Error::custom(format!(
                "Use.parts must be operation, state, or config; got `{kind}`"
            ))),
        }
    }
}

/// Normalized `Component.uses` entry matching `ComponentRef | Use` in `schema/ael/arch.k`.
///
/// Deserializes from either a bare `ComponentRef` or a structured `ael.Use` object carrying
/// `purpose`, `via`, and/or `parts`. Serializes as a bare `ComponentRef` when unannotated so
/// existing unannotated corpora produce identical JSON representations.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(into = "ComponentUseWire")]
#[cfg_attr(feature = "schema", schemars(with = "ComponentUseWire"))]
pub struct ComponentUse {
    pub target: ComponentRef,
    pub purpose: Option<String>,
    pub via: Vec<InterfaceRef>,
    pub parts: Vec<UsePart>,
}

impl ComponentUse {
    /// Construct an unannotated `Component.uses` entry targeting `target`.
    #[must_use]
    pub const fn bare(target: ComponentRef) -> Self {
        Self {
            target,
            purpose: None,
            via: Vec::new(),
            parts: Vec::new(),
        }
    }

    /// Canonical [`EntityKey`] of the target component.
    #[must_use]
    pub fn key(&self) -> EntityKey {
        self.target.key()
    }

    /// True if this entry carries no `purpose`, `via`, or `parts` context.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        self.purpose.is_none() && self.via.is_empty() && self.parts.is_empty()
    }

    /// True if this entry carries `purpose`, `via`, or `parts` context.
    #[must_use]
    pub fn has_context(&self) -> bool {
        !self.is_bare()
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
enum ComponentUseWire {
    Bare(ComponentRef),
    Annotated {
        target: ComponentRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(required, default))]
        purpose: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        via: Vec<InterfaceRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        parts: Vec<UsePart>,
    },
}

impl From<ComponentUse> for ComponentUseWire {
    fn from(entry: ComponentUse) -> Self {
        if entry.is_bare() {
            return Self::Bare(entry.target);
        }
        Self::Annotated {
            target: entry.target,
            purpose: entry.purpose,
            via: entry.via,
            parts: entry.parts,
        }
    }
}

impl<'de> Deserialize<'de> for ComponentUse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[serde_as]
        #[derive(Deserialize)]
        struct RawStructuredUse {
            target: ComponentRef,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            #[serde_as(deserialize_as = "DefaultOnNull")]
            via: Vec<InterfaceRef>,
            #[serde(default)]
            #[serde_as(deserialize_as = "DefaultOnNull")]
            parts: Vec<UsePart>,
        }

        let raw = Value::deserialize(deserializer)?;
        if raw.as_object().is_some_and(|m| m.contains_key("target")) {
            let parsed: RawStructuredUse =
                serde_json::from_value(raw).map_err(de::Error::custom)?;
            if let Some(ref text) = parsed.purpose
                && text.trim().is_empty()
            {
                return Err(de::Error::custom("Use purpose must be non-empty when set"));
            }
            if parsed.purpose.is_none() && parsed.via.is_empty() && parsed.parts.is_empty() {
                return Err(de::Error::custom(
                    "Use must declare at least one of purpose, via, or parts",
                ));
            }
            Ok(Self {
                target: parsed.target,
                purpose: parsed.purpose,
                via: parsed.via,
                parts: parsed.parts,
            })
        } else {
            let target: ComponentRef = serde_json::from_value(raw).map_err(de::Error::custom)?;
            Ok(Self::bare(target))
        }
    }
}

/// Governing rule entity referenced by [`ComponentForbid::per`]
/// (`ConstraintRef | InvariantRef | DecisionRef`, matching `schema/ael/arch.k`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum ForbidRule {
    Constraint(ConstraintRef),
    Invariant(InvariantRef),
    Decision(DecisionRef),
}

impl ForbidRule {
    /// Convert to a dynamic [`EntityKey`].
    #[must_use]
    pub fn key(&self) -> EntityKey {
        self.clone().into()
    }
}

impl PartialEq<EntityKey> for ForbidRule {
    fn eq(&self, other: &EntityKey) -> bool {
        match self {
            Self::Constraint(r) => r == other,
            Self::Invariant(r) => r == other,
            Self::Decision(r) => r == other,
        }
    }
}

impl From<ForbidRule> for EntityKey {
    fn from(reference: ForbidRule) -> Self {
        match reference {
            ForbidRule::Constraint(r) => r.into(),
            ForbidRule::Invariant(r) => r.into(),
            ForbidRule::Decision(r) => r.into(),
        }
    }
}

impl<'de> Deserialize<'de> for ForbidRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = EntityKey::deserialize(deserializer)?;
        match key.kind {
            EntityKind::Constraint => Ok(Self::Constraint(ConstraintRef::from_id(key.id))),
            EntityKind::Invariant => Ok(Self::Invariant(InvariantRef::from_id(key.id))),
            EntityKind::Decision => Ok(Self::Decision(DecisionRef::from_id(key.id))),
            kind => Err(de::Error::custom(format!(
                "Forbid.per must be constraint, invariant, or decision; got `{kind}`"
            ))),
        }
    }
}

/// Normalized `Component.forbids` entry matching `ComponentRef | Forbid` in `schema/ael/arch.k`.
///
/// Deserializes from either a bare `ComponentRef` or a structured `ael.Forbid` object carrying
/// `per` and/or `reason`. Serializes as a bare `ComponentRef` when unannotated so existing
/// unannotated corpora produce identical JSON representations.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(into = "ComponentForbidWire")]
#[cfg_attr(feature = "schema", schemars(with = "ComponentForbidWire"))]
pub struct ComponentForbid {
    pub target: ComponentRef,
    pub per: Vec<ForbidRule>,
    pub reason: Option<String>,
}

impl ComponentForbid {
    /// Construct an unannotated `Component.forbids` entry targeting `target`.
    #[must_use]
    pub const fn bare(target: ComponentRef) -> Self {
        Self {
            target,
            per: Vec::new(),
            reason: None,
        }
    }

    /// Canonical [`EntityKey`] of the forbidden target component.
    #[must_use]
    pub fn key(&self) -> EntityKey {
        self.target.key()
    }

    /// True if this entry carries no `per` or `reason` context.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        self.per.is_empty() && self.reason.is_none()
    }

    /// True if this entry carries `per` or `reason` context.
    #[must_use]
    pub fn has_context(&self) -> bool {
        !self.is_bare()
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
enum ComponentForbidWire {
    Bare(ComponentRef),
    Annotated {
        target: ComponentRef,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        per: Vec<ForbidRule>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(required, default))]
        reason: Option<String>,
    },
}

impl From<ComponentForbid> for ComponentForbidWire {
    fn from(entry: ComponentForbid) -> Self {
        if entry.is_bare() {
            return Self::Bare(entry.target);
        }
        Self::Annotated {
            target: entry.target,
            per: entry.per,
            reason: entry.reason,
        }
    }
}

impl<'de> Deserialize<'de> for ComponentForbid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[serde_as]
        #[derive(Deserialize)]
        struct RawStructuredForbid {
            target: ComponentRef,
            #[serde(default)]
            #[serde_as(deserialize_as = "DefaultOnNull")]
            per: Vec<ForbidRule>,
            #[serde(default)]
            reason: Option<String>,
        }

        let raw = Value::deserialize(deserializer)?;
        if raw.as_object().is_some_and(|m| m.contains_key("target")) {
            let parsed: RawStructuredForbid =
                serde_json::from_value(raw).map_err(de::Error::custom)?;
            if let Some(ref text) = parsed.reason
                && text.trim().is_empty()
            {
                return Err(de::Error::custom(
                    "Forbid reason must be non-empty when set",
                ));
            }
            if parsed.reason.is_none() && parsed.per.is_empty() {
                return Err(de::Error::custom(
                    "Forbid must declare at least one of per or reason",
                ));
            }
            Ok(Self {
                target: parsed.target,
                per: parsed.per,
                reason: parsed.reason,
            })
        } else {
            let target: ComponentRef = serde_json::from_value(raw).map_err(de::Error::custom)?;
            Ok(Self::bare(target))
        }
    }
}

/// Typed body of a `Component` entity (`schema/ael/arch.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ComponentSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub parent: Option<ComponentRef>,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub external: bool,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub visibility: Visibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub uses: Vec<ComponentUse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub forbids: Vec<ComponentForbid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub implements: Vec<InterfaceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub consumes: Vec<InterfaceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub satisfies: Vec<RequirementRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub preserves: Vec<InvariantRef>,
}

impl ComponentSpec {
    /// True if this component is an external dependency (`external = true`).
    #[must_use]
    pub const fn is_external(&self) -> bool {
        self.external
    }
}

/// Typed body of an `Interface` entity (`schema/ael/arch.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InterfaceSpec {
    pub mechanism: Mechanism,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub compatibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub delivery: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub preserves: Vec<InvariantRef>,
}

/// Typed body of a `State` entity (`schema/ael/arch.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StateSpec {
    pub component: ComponentRef,
    pub form: StateForm,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub persistence: Persistence,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub access: StateAccess,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub concurrency: Option<ConcurrencyModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub derived_from: Option<StateRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub invalidation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub consistency: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub phases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub transitions: Vec<Transition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub preserves: Vec<InvariantRef>,
}

/// Typed body of an `Operation` entity (`schema/ael/behavior.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OperationSpec {
    pub component: ComponentRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub interface: Option<InterfaceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub calls: Vec<OperationRef>,
    #[serde(default, skip_serializing_if = "EffectSpec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub effects: EffectSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub reads: Vec<StateRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub writes: Vec<StateRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub pre: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub post: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub errors: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub when: Vec<ConfigGate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub satisfies: Vec<RequirementRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub preserves: Vec<InvariantRef>,
}

/// Typed body of a `Flow` entity (`schema/ael/behavior.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowSpec {
    pub mode: FlowMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub trigger: Option<FlowTrigger>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub watches: Vec<StateRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub recovers: Vec<EntityKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub steps: Vec<Step>,
    #[serde(default, skip_serializing_if = "EffectSpec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub effects: EffectSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub when: Vec<ConfigGate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub satisfies: Vec<RequirementRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub preserves: Vec<InvariantRef>,
}

/// Typed body of a `Config` entity (`schema/ael/behavior.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConfigSpec {
    pub component: ComponentRef,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub set_at: ConfigTiming,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub default: Option<String>,
}

/// Typed body of a `Decision` entity (`schema/ael/reasoning.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DecisionSpec {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub rejected_alternatives: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub motivated_by: Vec<EntityKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub affects: Vec<EntityKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub assumes: Vec<AssumptionRef>,
}

/// Typed body of a `Tradeoff` entity (`schema/ael/reasoning.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TradeoffSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub via: Vec<EntityKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub sides: Vec<TradeoffSide>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub assumes: Vec<AssumptionRef>,
}

/// Typed body of an `Assumption` entity (`schema/ael/reasoning.k`).
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssumptionSpec {
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub if_broken: String,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub status: AssumptionStatus,
}

/// A declared limit of the evidence for an obligation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Gap {
    pub reason: String,
}

/// Raw `impl.Bind(ref)` overlay record collected from KCL evaluation (`schema/ael/impl/bind.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImplBinding {
    pub target: EntityKey,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub code: Vec<CodeRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub verifiers: Vec<VerifierRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub gaps: Vec<Gap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

/// Deterministic merged implementation binding attached to an entity in [`crate::Graph`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MergedImplBinding {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code: Vec<CodeRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifiers: Vec<VerifierRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<Gap>,
    /// Declaration source locations (`file:line`) of `impl.Bind` blocks merged into this binding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locs: Vec<SourceLoc>,
}

impl MergedImplBinding {
    /// True if at least one verifier (local or external) is attached via `impl.Bind.verifiers`.
    #[must_use]
    pub fn has_verifiers(&self) -> bool {
        !self.verifiers.is_empty()
    }

    /// All territory glob references inside `impl.Bind.code`.
    pub fn glob_refs(&self) -> impl Iterator<Item = &GlobRef> {
        self.code.iter().filter_map(|item| match item {
            CodeRef::Glob(glob) => Some(glob),
            _ => None,
        })
    }

    /// All external package references inside `impl.Bind.code`.
    pub fn package_refs(&self) -> impl Iterator<Item = &PackageRef> {
        self.code.iter().filter_map(|item| match item {
            CodeRef::Package(package) => Some(package),
            _ => None,
        })
    }

    /// All symbol references inside `impl.Bind.code`.
    pub fn symbol_refs(&self) -> impl Iterator<Item = &SymbolRef> {
        self.code.iter().filter_map(|item| match item {
            CodeRef::Symbol(sym) => Some(sym),
            _ => None,
        })
    }

    /// All file references inside `impl.Bind.code`.
    pub fn file_refs(&self) -> impl Iterator<Item = &FileRef> {
        self.code.iter().filter_map(|item| match item {
            CodeRef::File(file) => Some(file),
            _ => None,
        })
    }

    /// All `@ael-label` references inside `impl.Bind.code`.
    pub fn code_label_refs(&self) -> impl Iterator<Item = &LabelRef> {
        self.code.iter().filter_map(|item| match item {
            CodeRef::Label(label) => Some(label),
            _ => None,
        })
    }

    /// All `@ael-label` references across both `impl.Bind.code` and `impl.Bind.verifiers` (deduplicated).
    #[must_use]
    pub fn all_label_refs(&self) -> Vec<&LabelRef> {
        let mut labels: Vec<&LabelRef> = self
            .code_label_refs()
            .chain(self.verifiers.iter().filter_map(|item| match item {
                VerifierRef::Label(label) => Some(label),
                VerifierRef::Symbol(_) | VerifierRef::File(_) => None,
            }))
            .collect();
        labels.sort();
        labels.dedup();
        labels
    }

    /// Flatten `impl.Bind.verifiers` into normalized [`VerifierAnchor`] descriptors for reporting,
    /// rendering, and verifier listings.
    #[must_use]
    pub fn verifier_anchors(&self) -> Vec<VerifierAnchor> {
        self.verifiers
            .iter()
            .map(VerifierRef::to_verifier_anchor)
            .collect()
    }
}

/// Raw `security.Label(ref)` overlay record collected from KCL evaluation (`schema/packs/security/label.k`).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SecurityBinding {
    pub target: EntityKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<Privilege>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<DataIntegrity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidentiality: Option<Confidentiality>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub sanitizes: Vec<InvariantRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

/// Deterministic merged security binding attached to an entity in [`crate::Graph`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MergedSecurityBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub privilege: Option<Privilege>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub integrity: Option<DataIntegrity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub confidentiality: Option<Confidentiality>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanitizes: Vec<InvariantRef>,
}

const BASE_ENTITY_FIELDS: &[&str] = &[
    "id",
    "kind",
    "subtype",
    "title",
    "statement",
    "description",
    "rationale",
];

#[serde_as]
#[derive(Deserialize)]
struct BaseEntityFields {
    kind: EntityKind,
    id: EntityId,
    #[serde(default)]
    subtype: Option<String>,
    title: String,
    #[serde(default)]
    #[serde_as(deserialize_as = "DefaultOnNull")]
    statement: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    rationale: Option<String>,
}

/// Materialized AEL entity preserving both strongly typed core fields and repo-local
/// `.ael/ext/*.k` extension fields.
///
/// `key.kind` is guaranteed to equal `body.kind()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Entity {
    pub key: EntityKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required, default))]
    pub subtype: Option<String>,
    pub title: String,
    pub statement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required, default))]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required, default))]
    pub rationale: Option<String>,
    pub body: EntityBody,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(required, default))]
    pub loc: Option<SourceLoc>,
}

impl<'de> Deserialize<'de> for Entity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[serde_as]
        #[derive(Deserialize)]
        struct RawEntity {
            key: EntityKey,
            #[serde(default)]
            subtype: Option<String>,
            title: String,
            #[serde(default)]
            #[serde_as(deserialize_as = "DefaultOnNull")]
            statement: String,
            #[serde(default)]
            description: Option<String>,
            #[serde(default)]
            rationale: Option<String>,
            body: EntityBody,
            #[serde(default)]
            #[serde_as(deserialize_as = "DefaultOnNull")]
            extra: BTreeMap<String, Value>,
            #[serde(default)]
            loc: Option<SourceLoc>,
        }

        let raw = RawEntity::deserialize(deserializer)?;
        if raw.key.kind != raw.body.kind() {
            return Err(de::Error::custom(format!(
                "entity key kind `{}` does not match body kind `{}`",
                raw.key.kind,
                raw.body.kind()
            )));
        }
        Ok(Self {
            key: raw.key,
            subtype: raw.subtype,
            title: raw.title,
            statement: raw.statement,
            description: raw.description,
            rationale: raw.rationale,
            body: raw.body,
            extra: raw.extra,
            loc: raw.loc,
        })
    }
}

impl Entity {
    /// Deserialize a strongly typed [`Entity`] from a raw evaluated JSON object map, capturing
    /// unknown repo-local extension fields into [`Entity::extra`].
    ///
    /// # Errors
    /// Returns [`ModelParseError`] if `kind` or `id` is missing/invalid or if any typed core
    /// field fails to deserialize into its schema type.
    pub fn from_raw_map(raw: Map<String, Value>) -> Result<Self, ModelParseError> {
        let mut base_map = Map::new();
        let mut rest = Map::new();
        for (k, v) in raw {
            if BASE_ENTITY_FIELDS.contains(&k.as_str()) {
                base_map.insert(k, v);
            } else {
                rest.insert(k, v);
            }
        }

        let base: BaseEntityFields =
            serde_json::from_value(Value::Object(base_map)).map_err(|e| {
                ModelParseError::DecodeSpec {
                    entity: "entity base fields".to_string(),
                    detail: e.to_string(),
                }
            })?;

        let known_fields = base.kind.known_fields();
        let mut spec_map = Map::new();
        let mut extra = BTreeMap::new();

        for (k, v) in rest {
            if known_fields.contains(&k.as_str()) {
                if !v.is_null() {
                    spec_map.insert(k, v);
                }
            } else {
                extra.insert(k, v);
            }
        }

        let key = EntityKey::from_id(base.kind, base.id);
        let body =
            EntityBody::from_spec_value(base.kind, Value::Object(spec_map)).map_err(|e| {
                ModelParseError::DecodeSpec {
                    entity: key.to_string(),
                    detail: e.to_string(),
                }
            })?;

        Ok(Self {
            key,
            subtype: base.subtype,
            title: base.title,
            statement: base.statement,
            description: base.description,
            rationale: base.rationale,
            body,
            extra,
            loc: None,
        })
    }

    /// Reconstruct a flat JSON object map combining base metadata, typed core fields, and
    /// [`Entity::extra`] extension fields (useful for structural diffing and JSON compatibility).
    #[must_use]
    pub fn to_raw_map(&self) -> Map<String, Value> {
        let mut out = Map::new();

        // Insert extension fields first so canonical core fields always take precedence.
        for (k, v) in &self.extra {
            out.insert(k.clone(), v.clone());
        }

        if let Ok(Value::Object(spec_map)) = self.body.to_spec_value() {
            for (k, v) in spec_map {
                out.insert(k, v);
            }
        }

        out.insert("id".to_string(), Value::String(self.key.id.to_string()));
        out.insert(
            "kind".to_string(),
            Value::String(self.key.kind.as_str().to_string()),
        );
        if let Some(subtype) = &self.subtype {
            out.insert("subtype".to_string(), Value::String(subtype.clone()));
        }
        out.insert("title".to_string(), Value::String(self.title.clone()));
        if !self.statement.is_empty() {
            out.insert(
                "statement".to_string(),
                Value::String(self.statement.clone()),
            );
        }
        if let Some(description) = &self.description {
            out.insert(
                "description".to_string(),
                Value::String(description.clone()),
            );
        }
        if let Some(rationale) = &self.rationale {
            out.insert("rationale".to_string(), Value::String(rationale.clone()));
        }

        out
    }

    /// Human-readable one-line statement for summaries, diffs, and compact context listings.
    #[must_use]
    pub fn headline(&self) -> Option<&str> {
        (!self.statement.is_empty()).then_some(self.statement.as_str())
    }

    /// Conditional `when` configuration gates declared on a `Constraint`, `Invariant`, `Operation`, or `Flow`.
    #[must_use]
    pub fn config_gates(&self) -> &[ConfigGate] {
        match &self.body {
            EntityBody::Constraint(c) => &c.when,
            EntityBody::Invariant(i) => &i.when,
            EntityBody::Operation(o) => &o.when,
            EntityBody::Flow(f) => &f.when,
            _ => &[],
        }
    }

    /// Quantitative threshold bounds declared on a `Requirement`, `Constraint`, or `Invariant`.
    #[must_use]
    pub fn bounds(&self) -> &[Bound] {
        match &self.body {
            EntityBody::Requirement(r) => &r.bounds,
            EntityBody::Constraint(c) => &c.bounds,
            EntityBody::Invariant(i) => &i.bounds,
            _ => &[],
        }
    }

    /// Collect all outgoing `(relation, target_key)` references from both typed core
    /// fields and repo-local [`Entity::extra`] extension fields.
    #[must_use]
    pub fn outgoing_refs(&self) -> Vec<(crate::graph::EdgeRel, EntityKey)> {
        use crate::graph::EdgeRel;

        let mut refs = Vec::new();
        let push_keys = |refs: &mut Vec<(EdgeRel, EntityKey)>, rel: EdgeRel, keys: &[EntityKey]| {
            for k in keys {
                refs.push((rel.clone(), k.clone()));
            }
        };
        fn push_typed<K: RefKind>(
            refs: &mut Vec<(EdgeRel, EntityKey)>,
            rel: EdgeRel,
            items: &[TypedRef<K>],
        ) {
            for r in items {
                refs.push((rel.clone(), r.key()));
            }
        }
        let push_gates = |refs: &mut Vec<(EdgeRel, EntityKey)>, gates: &[ConfigGate]| {
            for g in gates {
                refs.push((EdgeRel::When, g.config.key()));
            }
        };
        let push_bounds = |refs: &mut Vec<(EdgeRel, EntityKey)>, bounds: &[Bound]| {
            for b in bounds {
                refs.push((EdgeRel::Bounds, b.measure.key()));
            }
        };

        match &self.body {
            EntityBody::Requirement(r) => {
                push_bounds(&mut refs, &r.bounds);
            }
            EntityBody::Constraint(c) => {
                push_keys(&mut refs, EdgeRel::Scope, &c.scope);
                push_gates(&mut refs, &c.when);
                push_bounds(&mut refs, &c.bounds);
            }
            EntityBody::Invariant(i) => {
                push_keys(&mut refs, EdgeRel::Scope, &i.scope);
                push_gates(&mut refs, &i.when);
                push_bounds(&mut refs, &i.bounds);
                push_typed(&mut refs, EdgeRel::Assumes, &i.assumes);
            }
            EntityBody::Measure(m) => {
                push_keys(&mut refs, EdgeRel::Scope, &m.scope);
            }
            EntityBody::Component(c) => {
                if let Some(parent) = &c.parent {
                    refs.push((EdgeRel::Parent, parent.key()));
                }
                for u in &c.uses {
                    refs.push((EdgeRel::Uses, u.target.key()));
                    push_typed(&mut refs, EdgeRel::Consumes, &u.via);
                    for part in &u.parts {
                        refs.push((EdgeRel::UsesPart, part.key()));
                    }
                }
                for f in &c.forbids {
                    refs.push((EdgeRel::Forbids, f.target.key()));
                    for rule in &f.per {
                        refs.push((EdgeRel::ForbidsPer, rule.key()));
                    }
                }
                push_typed(&mut refs, EdgeRel::Implements, &c.implements);
                push_typed(&mut refs, EdgeRel::Consumes, &c.consumes);
                push_typed(&mut refs, EdgeRel::Satisfies, &c.satisfies);
                push_typed(&mut refs, EdgeRel::Preserves, &c.preserves);
            }
            EntityBody::Interface(i) => {
                push_typed(&mut refs, EdgeRel::Preserves, &i.preserves);
            }
            EntityBody::State(s) => {
                refs.push((EdgeRel::Component, s.component.key()));
                if let Some(derived) = &s.derived_from {
                    refs.push((EdgeRel::DerivedFrom, derived.key()));
                }
                for t in &s.transitions {
                    push_typed(&mut refs, EdgeRel::Transitions, &t.via);
                }
                push_typed(&mut refs, EdgeRel::Preserves, &s.preserves);
            }
            EntityBody::Operation(o) => {
                refs.push((EdgeRel::Component, o.component.key()));
                if let Some(iface) = &o.interface {
                    refs.push((EdgeRel::Interface, iface.key()));
                }
                push_typed(&mut refs, EdgeRel::Calls, &o.calls);
                push_typed(&mut refs, EdgeRel::Reads, &o.reads);
                push_typed(&mut refs, EdgeRel::Writes, &o.writes);
                push_gates(&mut refs, &o.when);
                push_typed(&mut refs, EdgeRel::Satisfies, &o.satisfies);
                push_typed(&mut refs, EdgeRel::Preserves, &o.preserves);
            }
            EntityBody::Flow(f) => {
                if let Some(FlowTrigger::Operation(op)) = &f.trigger {
                    refs.push((EdgeRel::Trigger, op.key()));
                }
                push_typed(&mut refs, EdgeRel::Watches, &f.watches);
                push_keys(&mut refs, EdgeRel::Recovers, &f.recovers);
                for step in &f.steps {
                    if let Some(target) = step.target.entity_key() {
                        refs.push((EdgeRel::Steps, target));
                    }
                    if let Some(err_target) = &step.on_error {
                        refs.push((EdgeRel::Steps, err_target.entity_key()));
                    }
                }
                push_gates(&mut refs, &f.when);
                push_typed(&mut refs, EdgeRel::Satisfies, &f.satisfies);
                push_typed(&mut refs, EdgeRel::Preserves, &f.preserves);
            }
            EntityBody::Config(c) => {
                refs.push((EdgeRel::Component, c.component.key()));
            }
            EntityBody::Decision(d) => {
                push_keys(&mut refs, EdgeRel::MotivatedBy, &d.motivated_by);
                push_keys(&mut refs, EdgeRel::Affects, &d.affects);
                push_typed(&mut refs, EdgeRel::Assumes, &d.assumes);
            }
            EntityBody::Tradeoff(t) => {
                push_keys(&mut refs, EdgeRel::Via, &t.via);
                for side in &t.sides {
                    refs.push((EdgeRel::Sides, side.item.key()));
                    push_typed(&mut refs, EdgeRel::Sides, &side.measures);
                }
                push_typed(&mut refs, EdgeRel::Assumes, &t.assumes);
            }
            EntityBody::Assumption(_) => {}
        }

        for (field, value) in &self.extra {
            let mut extra_refs = Vec::new();
            collect_refs(value, &mut extra_refs);
            for target in extra_refs {
                refs.push((EdgeRel::Extra(field.clone()), target));
            }
        }

        refs
    }
}

fn parse_ref(value: &Value) -> Option<EntityKey> {
    let map = value.as_object()?;
    if !map.keys().all(|k| matches!(k.as_str(), "kind" | "id")) {
        return None;
    }
    serde_json::from_value(value.clone()).ok()
}

pub(crate) fn collect_refs(value: &Value, out: &mut Vec<EntityKey>) {
    match value {
        Value::Object(map) => {
            if let Some(key) = parse_ref(value) {
                out.push(key);
                return;
            }
            for v in map.values() {
                collect_refs(v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_refs(item, out);
            }
        }
        _ => {}
    }
}
