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
            "schema_version": 1, "product": "proxyx", "records": 5, "bytes": 640,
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
            "schema_version": 1, "product": "proxyx", "records": 5, "bytes": 640,
            "ok": 3, "error": 1, "refused": 1, "other": 0,
        })
    );
    assert!(output.stdout.ends_with(b"}\n"));

    let output = proxyx(dir, &[review, report.as_os_str(), flag_report]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Product: proxyx"), "{stdout}");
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
