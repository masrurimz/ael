pub use crate::core::Impact;
use crate::model::*;
/// Classification of a source path or symbol within the repository.
///
/// `Production` code participates in ownership, dependency boundaries, drift, labels,
/// and public-symbol coverage. `Test` code (including benchmarks) is indexed for
/// verifier anchors but exempt from production obligations. `Irrelevant` files are
/// language-recognized non-production, non-test files whose classification is metadata
/// only: they are neither owned production code nor test/verifier candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Production,
    Test,
    Irrelevant,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileFlags(u8);
impl FileFlags {
    pub const EMPTY: Self = Self(0);
    pub const GENERATED: Self = Self(1);
    pub const TEST: Self = Self(2);
    pub const DECLARATION: Self = Self(4);
    pub const RECOVERED_SYNTAX_ERROR: Self = Self(8);
    pub const PARSE_FAILED: Self = Self(16);
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LookupMode {
    #[default]
    Value,
    Type,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChange {
    Added,
    Removed,
    Modified,
    Reclassified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStatus {
    Enumerated,
    ProbeOnly,
    Absent,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionIssue {
    Truncated,
    Ambiguous { candidates: Vec<String> },
    ClaimedLocalMiss { mapping: Option<MappingProvenance> },
    Unresolved { hint: Option<SourceRootHint> },
    Unsupported,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResolutionOutcome {
    pub resolution: ImportResolution,
    pub issues: Vec<ResolutionIssue>,
}

impl ResolutionOutcome {
    pub fn unresolved() -> Self {
        Self {
            resolution: ImportResolution::default(),
            issues: vec![ResolutionIssue::Unresolved { hint: None }],
        }
    }

    pub fn ambiguous(candidates: Vec<String>) -> Self {
        Self {
            resolution: ImportResolution::default(),
            issues: vec![ResolutionIssue::Ambiguous { candidates }],
        }
    }
}

impl From<ImportResolution> for ResolutionOutcome {
    fn from(resolution: ImportResolution) -> Self {
        Self {
            resolution,
            issues: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerIssue {
    pub file: RepoPath,
    pub message: String,
}

/// Syntax-tree recovery evidence collected only when a parsed file reported `has_error()`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParseRecoverySummary {
    pub first_error_line: usize,
    pub error_nodes: usize,
    pub missing_nodes: usize,
    pub retained_declarations: usize,
    pub intersects_declaration_header: bool,
}
