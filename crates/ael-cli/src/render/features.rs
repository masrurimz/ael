use super::md_cell;
use ael_model::FeatureSpec;
use std::fmt::Write as _;

pub fn features(features: &[FeatureSpec]) -> String {
    let mut table = String::from(
        "| Feature | Kind | Maturity | Default | Enabled | Import precision | Known limits |\n| --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for feature in features {
        let (precision, limits) = feature.capabilities.as_ref().map_or_else(
            || ("—".to_owned(), "—".to_owned()),
            |caps| {
                (
                    caps.import_precision.to_string(),
                    if caps.known_limits.is_empty() {
                        "—".to_owned()
                    } else {
                        caps.known_limits.join("; ")
                    },
                )
            },
        );
        writeln!(
            table,
            "| {} | {} | {} | {} | {} | {} | {} |",
            md_cell(&feature.id),
            feature.kind,
            feature.maturity,
            feature.default_enabled,
            feature.enabled,
            md_cell(&precision),
            md_cell(&limits),
        )
        .unwrap();
    }
    table
}
