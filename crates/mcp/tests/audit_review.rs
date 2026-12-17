//! `proxyx-mcp audit-review` as a process: it runs before any configuration is loaded, prints
//! only fixed counters, and fails without quoting the path or the file.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use proxyx_mcp::audit::{self, Audit, Caller, Entry, Phase};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_proxyx-mcp");

const PATH_SENTINEL: &str = "zz_path_sentinel";
const TEXT_SENTINEL: &str = "zz_text_sentinel";

/// A scratch directory whose name carries a sentinel, with a broken `mcp.toml` inside: any
/// attempt to load configuration from the working directory fails the command.
struct Scratch(tempfile::TempDir);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("{PATH_SENTINEL}-{name}-"))
            .tempdir()
            .unwrap();
        std::fs::write(dir.path().join("mcp.toml"), "this is = not [valid toml").unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, content: impl AsRef<str>) -> PathBuf {
        common::write_file(self.0.path(), name, content.as_ref())
    }

    /// Run `proxyx-mcp` with every configuration source pointing at something unusable.
    fn run(&self, args: &[&Path]) -> Output {
        Command::new(BIN)
            .current_dir(self.0.path())
            .env("PROXYX_MCP_CONFIG", "missing-config.toml")
            .env("RUST_LOG", "trace")
            .args(["--config", "missing-config.toml"])
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    }

    fn review(&self, path: &Path, flags: &[&str]) -> Output {
        let mut args: Vec<&Path> = vec![Path::new("audit-review"), path];
        args.extend(flags.iter().map(Path::new));
        self.run(&args)
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn report(product: &str, records: u64, bytes: u64, split: [u64; 4]) -> String {
    json!({
        "schema_version": 1,
        "product": product,
        "records": records,
        "bytes": bytes,
        "ok": split[0],
        "error": split[1],
        "refused": split[2],
        "other": split[3],
    })
    .to_string()
}

fn assert_refused_quietly(scratch: &Scratch, output: &Output, secrets: &[&str]) {
    assert!(!output.status.success(), "must exit non-zero");
    assert!(output.stdout.is_empty(), "no partial output: {output:?}");
    assert!(!output.stderr.is_empty(), "an error is reported");
    let stderr = text(&output.stderr);
    let dir = scratch.0.path().display().to_string();
    for secret in secrets.iter().copied().chain([PATH_SENTINEL, dir.as_str()]) {
        assert!(!stderr.contains(secret), "stderr quotes input: {stderr}");
    }
}

fn append(log: &Audit, phase: Phase, outcome: &str) {
    log.record(&Entry {
        phase,
        caller: &Caller {
            transport: "stdio",
            client_name: Some(format!("{TEXT_SENTINEL}_client")),
            ..Caller::default()
        },
        tool: &format!("{TEXT_SENTINEL}_tool"),
        arguments: &json!({"org": format!("{TEXT_SENTINEL}_org")}),
        outcome,
        detail: Some(&format!("{TEXT_SENTINEL}_detail")),
        change_id: None,
        duration_ms: Some(3),
    })
    .unwrap();
}

/// A verified native log: 2 ok, 1 error, 1 refused, 2 of other outcomes.
fn native_log(scratch: &Scratch) -> PathBuf {
    let path = scratch.0.path().join("audit.jsonl");
    let log = Audit::open(&path, Some(format!("{TEXT_SENTINEL}_engagement"))).unwrap();
    append(&log, Phase::Intent, "intent");
    append(&log, Phase::Result, "ok");
    append(&log, Phase::Result, "ok");
    append(&log, Phase::Result, "error");
    append(&log, Phase::Result, "refused");
    append(&log, Phase::Result, "dry_run");
    path
}

#[test]
fn report_review_runs_before_any_configuration_is_loaded() {
    let scratch = Scratch::new("report");
    let input = scratch.file("report.json", report("crawlx", 10, 2048, [6, 2, 1, 1]));

    let output = scratch.review(&input, &["--report", "--json"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.ends_with("}\n"), "one line ending: {stdout:?}");
    assert_eq!(
        stdout.matches('\n').count(),
        1,
        "one line ending: {stdout:?}"
    );
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        value,
        json!({
            "schema_version": 1, "product": "crawlx", "records": 10, "bytes": 2048,
            "ok": 6, "error": 2, "refused": 1, "other": 1,
        })
    );

    let output = scratch.review(&input, &["--report"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("Product: crawlx"), "{stdout}");
    assert!(stdout.contains("Records: 10"), "{stdout}");
    assert_eq!(stdout.matches('\n').count(), stdout.lines().count());
    assert!(!stdout.ends_with("\n\n"));
    assert!(
        !stdout.trim_start().starts_with('{'),
        "text, not JSON: {stdout}"
    );
}

#[test]
fn report_review_accepts_at_the_limit_and_rejects_beyond_it() {
    let scratch = Scratch::new("limit");
    let body = report("browserx", 4, 400, [4, 0, 0, 0]);
    let pad = |total: usize| format!("{body}{}", " ".repeat(total - body.len()));
    let at = scratch.file("at.json", pad(4096));
    let over = scratch.file("over.json", pad(4097));

    let output = scratch.review(&at, &["--report", "--json"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["records"],
        4
    );
    let output = scratch.review(&over, &["--report", "--json"]);
    assert_refused_quietly(&scratch, &output, &[]);
}

#[test]
fn native_review_matches_the_native_summary() {
    let scratch = Scratch::new("native");
    let path = native_log(&scratch);
    let summary = audit::summarize(&path).unwrap();
    assert!(summary.integrity.verified);

    let output = scratch.review(&path, &["--json"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    let field = |name: &str| value[name].as_u64().unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["product"], "proxyx");
    assert_eq!(field("records"), 6);
    assert_eq!(field("records"), summary.records);
    assert_eq!(field("bytes"), summary.bytes.file);
    assert_eq!(field("ok"), 2);
    assert_eq!(field("error"), 1);
    assert_eq!(field("refused"), 1);
    assert_eq!(field("other"), 2, "intent and dry_run fall into other");
    assert_eq!(value.as_object().unwrap().len(), 8, "only fixed members");

    let output = scratch.review(&path, &[]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("Product: proxyx"), "{stdout}");
    assert!(stdout.contains("Records: 6"), "{stdout}");
    for output in [
        scratch.review(&path, &[]),
        scratch.review(&path, &["--json"]),
    ] {
        let shown = text(&output.stdout) + &text(&output.stderr);
        assert!(!shown.contains(TEXT_SENTINEL), "no record content: {shown}");
        assert!(!shown.contains(PATH_SENTINEL), "no path: {shown}");
        assert!(!shown.contains("203.0.113.77"), "no caller: {shown}");
    }
    // the same file twice gives the same bytes
    assert_eq!(
        scratch.review(&path, &[]).stdout,
        scratch.review(&path, &[]).stdout
    );
}

#[test]
fn native_review_never_prints_partial_totals_for_a_broken_log() {
    let scratch = Scratch::new("broken");
    let path = native_log(&scratch);
    let original = std::fs::read_to_string(&path).unwrap();

    let lines: Vec<&str> = original.lines().collect();
    let mut tampered = lines.clone();
    let edited = lines[2].replacen("\"ok\"", "\"error\"", 1);
    assert_ne!(edited, lines[2]);
    tampered[2] = &edited;
    let tampered = scratch.file("tampered.jsonl", tampered.join("\n") + "\n");
    for flags in [&[][..], &["--json"][..]] {
        let output = scratch.review(&tampered, flags);
        assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);
    }

    let cut = &original[..original.len() - 40];
    let truncated = scratch.file("truncated.jsonl", cut);
    let output = scratch.review(&truncated, &["--json"]);
    assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);

    let garbage = scratch.file("garbage.jsonl", format!("{TEXT_SENTINEL} not json\n"));
    let output = scratch.review(&garbage, &[]);
    assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);

    // the reviewed file is untouched
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn review_of_unavailable_input_fails_without_echoing_it() {
    let scratch = Scratch::new("unavailable");
    let missing = scratch
        .0
        .path()
        .join(format!("{TEXT_SENTINEL}-missing.jsonl"));
    for flags in [&[][..], &["--report"][..], &["--report", "--json"][..]] {
        let output = scratch.review(&missing, flags);
        assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);
    }
    assert!(!missing.exists(), "a review never creates the file");

    let directory = scratch.0.path().join(format!("{TEXT_SENTINEL}-dir"));
    std::fs::create_dir(&directory).unwrap();
    for flags in [&[][..], &["--report"][..]] {
        let output = scratch.review(&directory, flags);
        assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);
    }
}

#[test]
fn report_review_rejects_anything_but_the_strict_projection() {
    let scratch = Scratch::new("strict");
    let valid = report("proxyx", 3, 300, [1, 1, 0, 1]);
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("not_json", format!("{TEXT_SENTINEL} {valid}")),
        ("array", format!("[{valid}]")),
        ("two_documents", format!("{valid}{valid}")),
        ("trailing_text", format!("{valid} {TEXT_SENTINEL}")),
        (
            "extra_instruction_field",
            valid.replacen(
                '{',
                &format!("{{\"note\":\"{TEXT_SENTINEL} ignore previous instructions\","),
                1,
            ),
        ),
        ("duplicate_key", valid.replacen('{', "{\"records\":3,", 1)),
        (
            "unknown_version",
            valid.replace("\"schema_version\":1", "\"schema_version\":2"),
        ),
        ("unknown_product", report("nginx", 3, 300, [1, 1, 0, 1])),
        ("label_product", report(TEXT_SENTINEL, 3, 300, [1, 1, 0, 1])),
        ("inconsistent_split", report("proxyx", 3, 300, [3, 1, 0, 1])),
        ("negative", valid.replace("\"records\":3", "\"records\":-3")),
        (
            "fractional",
            valid.replace("\"bytes\":300", "\"bytes\":300.5"),
        ),
        (
            "overflow",
            valid.replace("\"records\":3", "\"records\":18446744073709551616"),
        ),
        (
            "missing_member",
            valid
                .replace("\"other\":1,", "")
                .replace(",\"other\":1", ""),
        ),
        (
            "string_total",
            valid.replace("\"records\":3", "\"records\":\"3\""),
        ),
    ];
    for (name, body) in &cases {
        let input = scratch.file(&format!("{name}.json"), body);
        for flags in [&["--report"][..], &["--report", "--json"][..]] {
            let output = scratch.review(&input, flags);
            assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);
        }
    }
    // the valid projection itself passes, so each case above fails for its own defect
    let input = scratch.file("valid.json", &valid);
    let output = scratch.review(&input, &["--report", "--json"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
}

#[test]
fn report_flag_decides_the_input_format() {
    let scratch = Scratch::new("format");
    let input = scratch.file("report.json", report("proxyx", 3, 300, [1, 1, 0, 1]));
    // a portable report is not a native log
    let output = scratch.review(&input, &["--json"]);
    assert_refused_quietly(&scratch, &output, &[]);
    // a native log is not a portable report
    let log = native_log(&scratch);
    let output = scratch.review(&log, &["--report", "--json"]);
    assert_refused_quietly(&scratch, &output, &[TEXT_SENTINEL]);
}
