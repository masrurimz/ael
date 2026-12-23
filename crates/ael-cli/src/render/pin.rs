use ael_engine::PinReport;
use askama::Template;

#[derive(Template)]
#[template(path = "pin.txt", escape = "none")]
struct PinTemplate<'a> {
    report: &'a PinReport,
    preview: bool,
}

/// Render a concise human-readable summary of the refreshed pinfile.
#[must_use]
pub fn pin(report: &PinReport) -> String {
    super::render_with_newline(PinTemplate {
        report,
        preview: false,
    })
}

/// Render a concise human-readable preview of the pin changes without writing the pinfile.
#[must_use]
pub fn pin_preview(report: &PinReport) -> String {
    super::render_with_newline(PinTemplate {
        report,
        preview: true,
    })
}
