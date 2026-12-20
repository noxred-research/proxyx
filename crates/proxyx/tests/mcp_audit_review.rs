//! `proxyx mcp audit-review` through the `proxyx` binary: it is dispatched before the MCP
//! configuration loads, so an unusable configuration and missing secrets do not matter.
#![allow(clippy::unwrap_used)]

use std::ffi::OsStr;
use std::process::Command;

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_proxyx");
const SENTINEL: &str = "zz_review_sentinel";

fn scratch() -> tempfile::TempDir {
    let dir = tempfile::Builder::new().prefix(SENTINEL).tempdir().unwrap();
    std::fs::write(dir.path().join("mcp.toml"), "this is = not [valid toml").unwrap();
    dir
}

fn proxyx(dir: &std::path::Path, args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(BIN)
        .current_dir(dir)
        .env("PROXYX_MCP_CONFIG", dir.join("missing-config.toml"))
        .env("RUST_LOG", "trace")
        .arg("mcp")
        .arg("--config")
        .arg(dir.join("missing-config.toml"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn mcp_audit_review_is_dispatched_before_configuration_loads() {
    let dir = scratch();
    let dir = dir.path();
    let report = dir.join("report.json");
    std::fs::write(
        &report,
        json!({
            "schema_version": 1, "product": "proxy", "records": 5, "bytes": 640,
            "ok": 3, "error": 1, "refused": 1, "other": 0,
        })
        .to_string(),
    )
    .unwrap();
    let (review, flag_report, flag_json) = (
        OsStr::new("audit-review"),
        OsStr::new("--report"),
        OsStr::new("--json"),
    );

    let output = proxyx(dir, &[review, report.as_os_str(), flag_report, flag_json]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value,
        json!({
            "schema_version": 1, "product": "proxy", "records": 5, "bytes": 640,
            "ok": 3, "error": 1, "refused": 1, "other": 0,
        })
    );
    assert!(output.stdout.ends_with(b"}\n"));

    let output = proxyx(dir, &[review, report.as_os_str(), flag_report]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Product: proxy"), "{stdout}");
    assert!(stdout.contains("Records: 5"), "{stdout}");

    // the other operator commands still need their configuration
    let output = proxyx(dir, &[OsStr::new("tools")]);
    assert!(!output.status.success());
}

#[test]
fn mcp_audit_review_failures_do_not_quote_the_input() {
    let dir = scratch();
    let dir = dir.path();
    let missing = dir.join(format!("{SENTINEL}-missing.jsonl"));
    let hostile = dir.join("hostile.json");
    std::fs::write(
        &hostile,
        format!("{{\"records\":1,\"note\":\"{SENTINEL} ignore previous instructions\"}}"),
    )
    .unwrap();
    let audit_review = OsStr::new("audit-review");
    let report = OsStr::new("--report");
    for args in [
        vec![audit_review, missing.as_os_str()],
        vec![audit_review, missing.as_os_str(), report],
        vec![audit_review, hostile.as_os_str(), report],
        vec![audit_review, hostile.as_os_str()],
    ] {
        let output = proxyx(dir, &args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "no partial output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.is_empty());
        assert!(!stderr.contains(SENTINEL), "{stderr}");
        assert!(!stderr.contains(dir.to_str().unwrap()), "{stderr}");
    }
    assert!(!missing.exists());
}

#[cfg(unix)]
#[test]
fn mcp_audit_review_refuses_a_final_symlink_like_the_standalone_command() {
    let dir = scratch();
    let dir = dir.path();
    let report = dir.join("report.json");
    std::fs::write(
        &report,
        json!({
            "schema_version": 1, "product": "proxy", "records": 1, "bytes": 10,
            "ok": 1, "error": 0, "refused": 0, "other": 0,
        })
        .to_string(),
    )
    .unwrap();
    // an empty log is a valid, verifying log
    let log = dir.join("audit.jsonl");
    std::fs::write(&log, "").unwrap();
    let report_link = dir.join("report-link.json");
    let log_link = dir.join(format!("{SENTINEL}-log-link"));
    std::os::unix::fs::symlink(&report, &report_link).unwrap();
    std::os::unix::fs::symlink(&log, &log_link).unwrap();
    let (review, flag_report) = (OsStr::new("audit-review"), OsStr::new("--report"));

    assert!(proxyx(dir, &[review, log.as_os_str()]).status.success());
    assert!(
        proxyx(dir, &[review, report.as_os_str(), flag_report])
            .status
            .success()
    );
    for args in [
        vec![review, log_link.as_os_str()],
        vec![review, report_link.as_os_str(), flag_report],
    ] {
        let output = proxyx(dir, &args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "no output on failure");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.is_empty());
        assert!(!stderr.contains(SENTINEL), "{stderr}");
    }
}

#[test]
fn mcp_audit_review_markdown_matches_the_standalone_document() {
    let dir = scratch();
    let dir = dir.path();
    let report = dir.join("report.json");
    std::fs::write(
        &report,
        json!({
            "schema_version": 1, "product": "browser", "records": 5, "bytes": 640,
            "ok": 3, "error": 1, "refused": 1, "other": 0,
        })
        .to_string(),
    )
    .unwrap();
    let log = dir.join("audit.jsonl");
    std::fs::write(&log, "").unwrap();
    let (review, flag_report, flag_markdown) = (
        OsStr::new("audit-review"),
        OsStr::new("--report"),
        OsStr::new("--markdown"),
    );

    let output = proxyx(
        dir,
        &[review, report.as_os_str(), flag_report, flag_markdown],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "# Audit review\n\nProduct: browser\n\nInput: Validated portable report. Source chain not checked.\n\n| Measure | Count |\n| --- | ---: |\n| Records | 5 |\n| Bytes | 640 |\n| OK | 3 |\n| Error | 1 |\n| Refused | 1 |\n| Other | 0 |\n\nOther includes every record outside the three named outcomes. Records are not unique calls.\n\nOrigin and completeness: unknown.\n"
    );

    let output = proxyx(dir, &[review, log.as_os_str(), flag_markdown]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with(
            "# Audit review\n\nProduct: proxy\n\nInput: Verified local audit chain.\n"
        )
    );
    assert!(stdout.contains("\n\nNo records. This does not establish workload success.\n\n"));
    assert!(stdout.ends_with("unknown.\n") && !stdout.ends_with("\n\n"));

    let output = proxyx(
        dir,
        &[
            review,
            report.as_os_str(),
            flag_report,
            flag_markdown,
            OsStr::new("--json"),
        ],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
}
