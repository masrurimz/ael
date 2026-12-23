//! Code-to-spec verification, coverage summaries, anchor checks, drift detection, and read-only `.ael/` enforcement.

mod anchors;
mod frozen;
mod git_drift;
pub(crate) mod pin;
mod pipeline;
mod workspace;

pub use self::git_drift::{PinnedChange, PinnedChangeKind, PinnedChangeStatus};
pub(crate) use self::pin::signature_hash;
pub(crate) use self::workspace::PrecedentCache;
pub use self::workspace::{CodeDriftComparer, DriftBase};

pub use ael_model::CoverageSummary;
