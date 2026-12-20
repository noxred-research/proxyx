//! Version 1 of the offline, counts-only audit exchange. A report is not an audit log:
//! validating its fields does not establish who produced it or whether the log was complete.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;

const MAX_REPORT_BYTES: usize = 4096;
const INVALID: &str = "invalid portable audit report";
const UNVERIFIED: &str = "cannot verify local audit log";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Report<'a> {
    schema_version: u8,
    product: &'a str,
    records: u64,
    bytes: u64,
    ok: u64,
    error: u64,
    refused: u64,
    other: u64,
}

impl Report<'_> {
    fn validate(&self) -> Result<(), &'static str> {
        let total = [self.ok, self.error, self.refused, self.other]
            .into_iter()
            .try_fold(0_u64, u64::checked_add);
        if self.schema_version != 1
            || !matches!(self.product, "crawler" | "browser" | "proxy")
            || self.bytes > 1 << 30
            || self.records > self.bytes
            || total != Some(self.records)
        {
            return Err(INVALID);
        }
        Ok(())
    }

    fn note(&self) -> &'static str {
        if self.records == 0 {
            "No records. This does not establish workload success."
        } else {
            "Other includes every record outside the three named outcomes. Records are not unique calls."
        }
    }

    fn explain(&self) -> String {
        let note = self.note();
        format!(
            "Product: {}\nRecords: {}\nBytes: {}\nOK: {}\nError: {}\nRefused: {}\nOther: {}\n{note}\nOrigin and completeness: unknown.",
            self.product, self.records, self.bytes, self.ok, self.error, self.refused, self.other
        )
    }

    /// Fixed document: only the validated product label and integers vary.
    fn markdown(&self, basis: &str) -> String {
        format!(
            "# Audit review\n\nProduct: {}\n\nInput: {basis}\n\n| Measure | Count |\n| --- | ---: |\n| Records | {} |\n| Bytes | {} |\n| OK | {} |\n| Error | {} |\n| Refused | {} |\n| Other | {} |\n\n{}\n\nOrigin and completeness: unknown.",
            self.product,
            self.records,
            self.bytes,
            self.ok,
            self.error,
            self.refused,
            self.other,
            self.note()
        )
    }
}

fn native(path: &Path) -> Result<Report<'static>, &'static str> {
    let summary = super::audit::summarize(path).map_err(|_| UNVERIFIED)?;
    if !summary.integrity.verified {
        return Err(UNVERIFIED);
    }
    let (records, bytes) = (summary.records, summary.bytes.file);
    let outcomes = summary.outcomes;
    let (ok, error, refused) = (outcomes.ok, outcomes.error, outcomes.refused);
    // Native counters are disjoint subsets of the verified rows. Include intents and
    // product-specific outcomes in the remainder rather than silently dropping them.
    let other = records - ok - error - refused;
    Ok(Report {
        schema_version: 1,
        product: "proxy",
        records,
        bytes,
        ok,
        error,
        refused,
        other,
    })
}

fn decode(input: &[u8]) -> Result<Report<'_>, &'static str> {
    // Serde also accepts positional sequences for structs. Only named objects are portable.
    if input.len() > MAX_REPORT_BYTES || input.trim_ascii_start().first() != Some(&b'{') {
        return Err(INVALID);
    }
    let report: Report<'_> = serde_json::from_slice(input).map_err(|_| INVALID)?;
    report.validate()?;
    Ok(report)
}

fn read_report<'a>(path: &Path, buffer: &'a mut [u8]) -> std::io::Result<&'a [u8]> {
    use std::io::ErrorKind::InvalidInput;

    let (mut file, metadata) = super::offline_file::open_regular(path)?;
    let length = usize::try_from(metadata.len()).map_err(|_| InvalidInput)?;
    let bytes = buffer.get_mut(..length).ok_or(InvalidInput)?;
    file.read_exact(bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(InvalidInput.into());
    }
    Ok(bytes)
}

/// How a review is printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
    Markdown,
}

pub(super) fn render(path: &Path, report: bool, format: Format) -> Result<String, &'static str> {
    let mut buffer;
    let counts = if report {
        buffer = [0; MAX_REPORT_BYTES];
        let input =
            read_report(path, &mut buffer).map_err(|_| "cannot read portable audit report")?;
        decode(input)?
    } else {
        native(path)?
    };
    match format {
        Format::Text => Ok(counts.explain()),
        Format::Json => {
            serde_json::to_string(&counts).map_err(|_| "cannot encode portable audit report")
        }
        Format::Markdown => Ok(counts.markdown(if report {
            "Validated portable report. Source chain not checked."
        } else {
            "Verified local audit chain."
        })),
    }
}

#[cfg(test)]
mod tests;
