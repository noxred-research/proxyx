use super::*;
use serde_json::json;

#[test]
fn labeled_headers_follow_prompt_and_output_policy() {
    let input = json!({"headers": [
        {"name":" X-JWT ", "value":"sample"},
        {"name":"SeT-Cookie", "value":["sample"]},
        {"name":"Content-Type", "value":"text/plain"},
        {"name":7, "value":2}, {"value":3}
    ]});
    let out = redacted(&input);
    assert_eq!(out["headers"][0]["value"], REDACTED);
    assert_eq!(out["headers"][1]["value"], REDACTED);
    for index in 2..5 {
        assert_eq!(out["headers"][index], input["headers"][index]);
    }
    assert_eq!(redacted(&out), out);
    assert_eq!(redact_body(&input.to_string()), out.to_string());
    let mut prompt = json!({"revealed_once": input});
    assert_eq!(redacted(&prompt), prompt);
    redact_prompt_value(&mut prompt);
    assert_eq!(prompt[REVEALED], out);
}
