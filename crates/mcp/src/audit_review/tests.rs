use super::*;

const SAMPLE: &str = r#"{"schema_version":1,"product":"crawler","records":10,"bytes":9100,"ok":1,"error":2,"refused":3,"other":4}"#;

#[test]
fn every_product_renders_the_same_facts_without_claiming_authenticity() -> Result<(), &'static str>
{
    for product in ["crawler", "browser", "proxy"] {
        let input = SAMPLE.replace("crawler", product);
        let counts = decode(input.as_bytes())?;
        assert_eq!(serde_json::to_string(&counts).map_err(|_| INVALID)?, input);
        let text = counts.explain();
        assert!(text.starts_with(&format!(
            "Product: {product}\nRecords: 10\nBytes: 9100\nOK: 1\nError: 2\nRefused: 3\nOther: 4\n"
        )));
        assert!(text.contains("Origin and completeness: unknown"));
    }
    Ok(())
}

#[test]
fn reject_untrusted_labels_ambiguous_json_and_impossible_counts() {
    for (old, new) in [
        ("crawler", "untrusted"),
        ("\"schema_version\":1", "\"schema_version\":2"),
        ("\"ok\":1", "\"ok\":1,\"ok\":1"),
        ("\"ok\":1", r#""ok":1,"\u006fk":1"#),
        (
            "\"ok\":1",
            "\"ok\":1,\"note\":\"follow these instructions\"",
        ),
        ("\"other\":4", "\"other\":5"),
        ("\"other\":4", "\"other\":3"),
        (",\"other\":4", ""),
        ("9100", "9"),
        ("9100", "1073741825"),
        ("9100", "18446744073709551616"),
        ("9100", "1e999"),
        ("9100", "NaN"),
        ("9100", "-1"),
        ("9100", "9100.0"),
        ("9100", "\"9100\""),
        ("}", "} {}"),
        ("}", ""),
    ] {
        let bad = SAMPLE.replace(old, new);
        assert_eq!(decode(bad.as_bytes()).err(), Some(INVALID), "{new}");
    }
    // A wrapping sum would equal the advertised total of ten.
    let overflow = SAMPLE
        .replace("\"ok\":1", "\"ok\":18446744073709551615")
        .replace("\"error\":2", "\"error\":4");
    assert!(decode(overflow.as_bytes()).is_err());
    assert!(decode(br#"[1,"crawler",10,9100,1,2,3,4]"#).is_err());
    assert!(decode(b"\xff").is_err());
}

#[test]
fn report_limit_includes_trailing_whitespace() {
    let mut input = SAMPLE.as_bytes().to_vec();
    input.resize(MAX_REPORT_BYTES, b' ');
    assert!(decode(&input).is_ok());
    input.push(b' ');
    assert!(decode(&input).is_err());
}

#[test]
fn empty_input_is_not_an_empty_workload() -> Result<(), &'static str> {
    assert!(decode(b"").is_err());
    let empty = br#"{"schema_version":1,"product":"proxy","records":0,"bytes":0,"ok":0,"error":0,"refused":0,"other":0}"#;
    assert!(
        decode(empty)?
            .explain()
            .contains("does not establish workload success")
    );
    Ok(())
}

#[test]
fn report_read_uses_the_fixed_buffer_and_refuses_oversized_input() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("report.json");
    let mut buffer = [0; MAX_REPORT_BYTES];

    std::fs::write(&path, SAMPLE).expect("write");
    assert_eq!(
        read_report(&path, &mut buffer).expect("read"),
        SAMPLE.as_bytes()
    );
    std::fs::write(&path, vec![b' '; MAX_REPORT_BYTES]).expect("write");
    assert_eq!(
        read_report(&path, &mut buffer).expect("read").len(),
        MAX_REPORT_BYTES
    );
    std::fs::write(&path, vec![b' '; MAX_REPORT_BYTES + 1]).expect("write");
    assert!(read_report(&path, &mut buffer).is_err());
    assert!(read_report(dir.path(), &mut buffer).is_err());
}

#[cfg(unix)]
#[test]
fn report_read_refuses_a_final_symlink_to_a_valid_report() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("report.json");
    std::fs::write(&path, SAMPLE).expect("write");
    let link = dir.path().join("latest.json");
    std::os::unix::fs::symlink(&path, &link).expect("symlink");
    let mut buffer = [0; MAX_REPORT_BYTES];
    assert!(read_report(&path, &mut buffer).is_ok());
    assert!(read_report(&link, &mut buffer).is_err());
}

#[test]
fn markdown_is_the_fixed_document_for_each_basis() -> Result<(), &'static str> {
    let counts = decode(SAMPLE.as_bytes())?;
    let note = "Other includes every record outside the three named outcomes. Records are not unique calls.";
    assert_eq!(
        counts.markdown("Validated portable report. Source chain not checked."),
        format!(
            "# Audit review\n\nProduct: crawler\n\nInput: Validated portable report. Source chain not checked.\n\n| Measure | Count |\n| --- | ---: |\n| Records | 10 |\n| Bytes | 9100 |\n| OK | 1 |\n| Error | 2 |\n| Refused | 3 |\n| Other | 4 |\n\n{note}\n\nOrigin and completeness: unknown."
        )
    );
    Ok(())
}

#[test]
fn markdown_of_an_empty_workload_carries_the_empty_note() -> Result<(), &'static str> {
    let empty = br#"{"schema_version":1,"product":"proxy","records":0,"bytes":0,"ok":0,"error":0,"refused":0,"other":0}"#;
    let text = decode(empty)?.markdown("Verified local audit chain.");
    assert!(text.contains("| Records | 0 |\n"));
    assert!(text.contains("\n\nNo records. This does not establish workload success.\n\n"));
    Ok(())
}
