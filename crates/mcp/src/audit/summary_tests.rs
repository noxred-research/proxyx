use super::tests::{caller, temp};
use super::*;

fn write_entry(
    audit: &Audit,
    caller: &Caller,
    phase: Phase,
    outcome: &str,
    duration_ms: Option<u64>,
) {
    audit
        .record(&Entry {
            phase,
            caller,
            tool: "zz_tool_sentinel",
            arguments: &json!({"org": "zz_org_sentinel"}),
            outcome,
            detail: Some("zz_detail_sentinel"),
            change_id: Some("chg_zzchangesentinel00000"),
            duration_ms,
        })
        .expect("record");
}

#[test]
fn summary_counts_without_any_recorded_content() {
    let path = temp("summary");
    let caller = Caller {
        client_name: Some("zz_client_sentinel".into()),
        remote: Some("203.0.113.77:4000".into()),
        ..caller()
    };
    let audit = Audit::open(&path, Some("zz_engagement_sentinel".into())).expect("open");
    write_entry(&audit, &caller, Phase::Intent, "intent", None);
    write_entry(&audit, &caller, Phase::Result, "ok", Some(5));
    write_entry(&audit, &caller, Phase::Result, "refused", Some(7));
    audit
        .record(&Entry {
            phase: Phase::Model,
            caller: &caller,
            tool: "zz_tool_sentinel",
            arguments: &json!({
                "model": "zz_model_sentinel",
                "input_bytes": 1200,
                "output_bytes": 300,
                "evidence_ids": ["zz_evidence_sentinel"],
            }),
            outcome: "error",
            detail: None,
            change_id: None,
            duration_ms: None,
        })
        .expect("model record");
    // a model record without numeric sizes counts as a record only
    audit
        .record(&Entry {
            phase: Phase::Model,
            caller: &caller,
            tool: "zz_tool_sentinel",
            arguments: &json!({"input_bytes": "many", "output_bytes": 5}),
            outcome: "ok",
            detail: None,
            change_id: None,
            duration_ms: None,
        })
        .expect("odd model record");
    write_entry(&audit, &caller, Phase::Evidence, "ok", None);
    write_entry(
        &audit,
        &caller,
        Phase::Result,
        "not_a_known_outcome_zz",
        Some(1),
    );
    let text = std::fs::read_to_string(&path).expect("read log");
    let record_bytes: u64 = text.lines().map(|line| line.len() as u64).sum();
    let largest = text
        .lines()
        .map(|line| line.len() as u64)
        .max()
        .expect("lines");

    let summary = summarize(&path).expect("summary");
    assert_eq!(summary.records, 7);
    assert_eq!(
        summary.bytes,
        SummaryBytes {
            file: text.len() as u64,
            records: record_bytes,
            largest_record: largest,
        }
    );
    assert_eq!(
        summary.phases,
        PhaseCounts {
            intent: 1,
            result: 3,
            model: 2,
            evidence: 1,
            other: 0,
        }
    );
    assert_eq!(
        summary.model,
        SummaryModel {
            records: 1,
            input_bytes: 1200,
            output_bytes: 300,
        }
    );
    assert_eq!(
        summary.outcomes,
        OutcomeCounts {
            ok: 3,
            error: 1,
            refused: 1,
            dry_run: 0,
            pending_approval: 0,
            intent: 1,
            other: 1,
        }
    );
    assert_eq!(
        summary.duration_ms,
        SummaryDuration {
            records: 3,
            total: 13,
        }
    );
    assert_eq!(
        summary.integrity,
        SummaryIntegrity {
            verified: true,
            ..SummaryIntegrity::default()
        }
    );
    let shown = serde_json::to_string(&summary).expect("json");
    for leaked in [
        "sentinel",
        "zz_",
        "203.0.113",
        "chg_",
        "not_a_known_outcome",
        "stdio",
        "tester",
    ] {
        assert!(
            !shown.contains(leaked),
            "{leaked} reached the summary: {shown}"
        );
    }
    // every member is a fixed name: the key set does not depend on the log
    let keys: Vec<String> = serde_json::to_value(&summary.outcomes)
        .expect("value")
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(keys.len(), 7);
}

#[test]
fn summary_of_an_empty_or_missing_log() {
    let path = temp("summary-empty");
    std::fs::write(&path, "").expect("empty log");
    let summary = summarize(&path).expect("summary");
    assert_eq!(summary.records, 0);
    assert_eq!(summary.bytes, SummaryBytes::default());
    assert!(summary.integrity.verified);
    // blank lines are not records, but their bytes belong to the file
    std::fs::write(&path, "\n  \n").expect("blank log");
    let summary = summarize(&path).expect("blank summary");
    assert_eq!(
        (summary.records, summary.bytes.file, summary.bytes.records),
        (0, 4, 0)
    );
    assert!(summary.integrity.verified);
    let missing = path.with_file_name("absent.jsonl");
    assert!(summarize(&missing).is_err());
    assert!(!missing.exists(), "summarizing must not create the log");
}

#[test]
fn summary_stops_at_the_first_record_that_does_not_verify() {
    let path = temp("summary-broken");
    let caller = caller();
    let audit = Audit::open(&path, None).expect("open");
    for _ in 0..3 {
        write_entry(&audit, &caller, Phase::Result, "ok", Some(2));
    }
    let text = std::fs::read_to_string(&path).expect("read log");
    let lines: Vec<&str> = text.lines().collect();

    // edited content: the first record still counts, the second is the break
    let edited = text.replacen("\"outcome\":\"ok\"", "\"outcome\":\"error\"", 3);
    let edited_lines: Vec<&str> = edited.lines().collect();
    std::fs::write(&path, format!("{}\n{}\n", lines[0], edited_lines[1])).expect("edit");
    let summary = summarize(&path).expect("summary");
    assert_eq!(summary.records, 1);
    assert_eq!(summary.outcomes.ok, 1);
    assert_eq!(summary.outcomes.error, 0);
    assert_eq!(summary.integrity.broken_line, Some(2));
    assert!(!summary.integrity.verified);
    assert_eq!(summary.bytes.records, lines[0].len() as u64);

    // a deleted record
    std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).expect("delete");
    let summary = summarize(&path).expect("summary");
    assert_eq!(
        (summary.records, summary.integrity.broken_line),
        (1, Some(2))
    );

    // not JSON, invalid UTF-8 and a record that is not an object
    for (garbage, line) in [
        (b"garbage\n".as_slice(), 2),
        (b"\xff\xfe\n".as_slice(), 2),
        (b"[1,2]\n".as_slice(), 2),
    ] {
        let mut bytes = format!("{}\n", lines[0]).into_bytes();
        bytes.extend_from_slice(garbage);
        bytes.extend_from_slice(format!("{}\n", lines[1]).as_bytes());
        std::fs::write(&path, bytes).expect("garbage");
        let summary = summarize(&path).expect("summary");
        assert_eq!(
            (summary.records, summary.integrity.broken_line),
            (1, Some(line))
        );
        assert!(summary.integrity.reason.is_some());
    }

    // a log cut inside its last record
    let cut = &text[..text.len() - 20];
    std::fs::write(&path, cut).expect("cut");
    let summary = summarize(&path).expect("summary");
    assert_eq!(
        (summary.records, summary.integrity.broken_line),
        (2, Some(3))
    );

    // agrees with verify on every case above
    let verified = verify(&path).expect("verify");
    assert_eq!(verified.entries, summary.records);
    assert_eq!(
        verified.broken.map(|(line, _)| line),
        summary.integrity.broken_line
    );
}

#[test]
fn summary_refuses_oversized_input_and_non_files() {
    let path = temp("summary-limits");
    let caller = caller();
    let audit = Audit::open(&path, None).expect("open");
    for _ in 0..2 {
        write_entry(&audit, &caller, Phase::Result, "ok", Some(1));
    }
    let size = std::fs::metadata(&path).expect("stat").len();
    // timestamps trim trailing zeros, so record lengths differ by a few bytes
    let lengths: Vec<u64> = std::fs::read_to_string(&path)
        .expect("read")
        .lines()
        .map(|line| line.len() as u64)
        .collect();
    let (first, longest) = (lengths[0], *lengths.iter().max().expect("lines"));

    // a log over the file limit is refused whole, not read
    let error = summarize_with(
        &path,
        SummaryLimits {
            max_file_bytes: size - 1,
            ..SummaryLimits::default()
        },
    )
    .expect_err("oversized log");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        summarize_with(
            &path,
            SummaryLimits {
                max_file_bytes: size,
                ..SummaryLimits::default()
            }
        )
        .is_ok()
    );

    // a record one byte over the limit is a stop, exactly at the limit it passes
    let summary = summarize_with(
        &path,
        SummaryLimits {
            max_record_bytes: first - 1,
            ..SummaryLimits::default()
        },
    )
    .expect("summary");
    assert_eq!(
        (summary.records, summary.integrity.broken_line),
        (0, Some(1))
    );
    assert_eq!(
        summary.integrity.reason,
        Some("record is larger than the summary limit")
    );
    let summary = summarize_with(
        &path,
        SummaryLimits {
            max_record_bytes: longest,
            ..SummaryLimits::default()
        },
    )
    .expect("summary");
    assert_eq!(summary.records, 2);
    assert!(summary.integrity.verified);

    // a huge line without a terminator is bounded by the limit, not read into memory
    let huge = temp("summary-huge");
    std::fs::write(&huge, vec![b'a'; 3 * 1024 * 1024]).expect("huge");
    let summary = summarize(&huge).expect("summary");
    assert_eq!(
        (summary.records, summary.integrity.broken_line),
        (0, Some(1))
    );
    assert_eq!(summary.bytes.largest_record, 0);

    // a directory is not a log
    let dir = path.parent().expect("dir");
    assert_eq!(
        summarize(dir).expect_err("directory").kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn summary_reads_only_the_size_it_started_with() {
    let path = temp("summary-snapshot");
    let caller = caller();
    let audit = Audit::open(&path, None).expect("open");
    write_entry(&audit, &caller, Phase::Result, "ok", Some(1));
    let before = summarize(&path).expect("summary");
    write_entry(&audit, &caller, Phase::Result, "ok", Some(1));
    let after = summarize(&path).expect("summary");
    assert_eq!((before.records, after.records), (1, 2));
    assert!(after.bytes.file > before.bytes.file);
    assert!(after.integrity.verified);
}
