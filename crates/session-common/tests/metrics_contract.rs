//! Isolate the process-wide registry from other tests that emit synthetic labels.
use std::collections::{BTreeMap, BTreeSet};

use proxyx_session_common::metrics::*;

type Labels = BTreeMap<String, Option<BTreeSet<String>>>;

/// Families of `docs/metrics/session-proxy.md`: name -> label name ->
/// documented closed value set. A label without a plain enumeration (the
/// `route` template, or a set given by reference) maps to `None`.
fn documented() -> BTreeMap<String, Labels> {
    let closed = |token: &str| {
        !token.is_empty()
            && token
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    let mut docs = BTreeMap::new();
    let mut current = None;
    for line in include_str!("../../../docs/metrics/session-proxy.md").lines() {
        if let Some(name) = line
            .strip_prefix("### `")
            .and_then(|rest| rest.strip_suffix('`'))
        {
            current = Some(name.to_owned());
            docs.insert(name.to_owned(), Labels::new());
        } else if let (Some(text), Some(name)) =
            (line.strip_prefix("- **Labels:**"), current.as_ref())
        {
            // Items split at top-level commas; a parenthesis holds the values.
            let (mut items, mut depth, mut start) = (Vec::new(), 0_u32, 0);
            for (i, c) in text.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        items.push(&text[start..i]);
                        start = i + 1;
                    }
                    _ => {}
                }
            }
            items.push(&text[start..]);
            let labels = docs.get_mut(name).unwrap();
            for item in items {
                let Some(rest) = item.trim().strip_prefix('`') else {
                    continue;
                };
                let (label, rest) = rest.split_once('`').unwrap();
                let values = rest
                    .trim()
                    .strip_prefix('(')
                    .and_then(|r| r.strip_suffix(')'))
                    .map(|r| r.split(';').next().unwrap_or_default())
                    .map(|r| r.split(',').map(str::trim).collect::<Vec<_>>())
                    .filter(|tokens| tokens.iter().all(|t| closed(t)))
                    .map(|tokens| tokens.into_iter().map(str::to_owned).collect());
                labels.insert(label.to_owned(), values);
            }
        }
    }
    docs
}

/// Touches every family once with a documented label value.
fn populate() {
    PROXY_CONNECTIONS_TOTAL
        .with_label_values(&["ok", "connect"])
        .inc();
    PROXY_REQUESTS_TOTAL
        .with_label_values(&["https", "2xx"])
        .inc();
    PROXY_UPSTREAM_DURATION_SECONDS
        .with_label_values(&["https"])
        .observe(0.1);
    PROXY_SCHEDULER_LAG_SECONDS.observe(0.001);
    PROXY_CAPTURE_BUFFER_DEPTH.set(1);
    PROXY_OVERHEAD_SECONDS
        .with_label_values(&["http", "lock_wait"])
        .observe(0.001);
    PROXY_TLS_HANDSHAKE_SECONDS
        .with_label_values(&["client"])
        .observe(0.01);
    PROXY_CAPTURES_PUBLISHED_TOTAL.inc();
    PROXY_CAPTURES_DROPPED_TOTAL.inc();
    PROXY_UPSTREAM_BREAKER_STATE
        .with_label_values(&["origin"])
        .set(0);
    PROXY_UPSTREAM_BREAKER_TRANSITIONS_TOTAL
        .with_label_values(&["origin", "open"])
        .inc();
    PROXY_UPSTREAM_BREAKER_REJECTED_TOTAL
        .with_label_values(&["origin"])
        .inc();
    PROXY_READY.set(1);
    PROXY_READINESS_CHECK.with_label_values(&["redis"]).set(1);
    PROXY_DRAINING.set(0);
    PROXY_CONNECTIONS_ACTIVE.set(1);
    PROXY_CONNECTION_LIMIT_REFUSALS_TOTAL.inc();
    PROXY_RATELIMIT_BACKEND_ERRORS_TOTAL
        .with_label_values(&["redis"])
        .inc();
    PROXY_RATELIMIT_FAILOPEN_TOTAL
        .with_label_values(&["limiter"])
        .inc();
    INGESTER_MESSAGES_TOTAL.with_label_values(&["ok"]).inc();
    INGESTER_FLUSH_DURATION_SECONDS
        .with_label_values(&["ws_messages", "ok"])
        .observe(0.1);
    INGESTER_ROWS_DROPPED_TOTAL
        .with_label_values(&["http_captures"])
        .inc();
    INGESTER_STORE_RETRIES_TOTAL
        .with_label_values(&["http_captures"])
        .inc();
    INGESTER_CIRCUIT_OPEN
        .with_label_values(&["ws_messages"])
        .set(0);
    BROKER_PUBLISH_RECORDS_TOTAL
        .with_label_values(&["kafka", "published"])
        .inc();
    BROKER_PUBLISH_DURATION_SECONDS
        .with_label_values(&["kafka"])
        .observe(0.01);
    BROKER_CONSUMED_TOTAL.with_label_values(&["kafka"]).inc();
    BROKER_ACKS_TOTAL.with_label_values(&["kafka", "ok"]).inc();
    BROKER_RECONNECTS_TOTAL
        .with_label_values(&["kafka", "producer"])
        .inc();
    BROKER_CONNECTED
        .with_label_values(&["kafka", "producer"])
        .set(1);
    CAPTURE_COMMIT_LAG_SECONDS
        .with_label_values(&["http_captures"])
        .observe(1.0);
    API_REQUESTS_TOTAL
        .with_label_values(&["/rpc/sessions/{session_id}", "2xx"])
        .inc();
    API_REFUSALS_TOTAL
        .with_label_values(&["rate_limited"])
        .inc();
    API_REQUEST_DURATION_SECONDS
        .with_label_values(&["unmatched"])
        .observe(0.01);
}

/// Identity-bearing label names that would make a series per org, host,
/// address, session or user. Exact names: `target_kind` is a closed set.
const FORBIDDEN_LABELS: [&str; 10] = [
    "org", "user", "host", "ip", "address", "target", "session", "url", "client", "id",
];

#[test]
fn metrics_md_matches_the_registry_and_bounds_label_cardinality() {
    populate();
    // Register the same zero-valued families as the first production scrape.
    let _ = render();
    let documented = documented();
    let mut registered = BTreeMap::new();
    for family in REGISTRY.gather() {
        let mut labels: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut series = 0;
        for metric in family.get_metric() {
            series += 1;
            for pair in metric.get_label() {
                if pair.name() != "service" {
                    labels
                        .entry(pair.name().to_owned())
                        .or_default()
                        .insert(pair.value().to_owned());
                }
            }
        }
        registered.insert(family.name().to_owned(), (labels, series));
    }

    let registered_names: BTreeSet<_> = registered.keys().collect();
    let documented_names: BTreeSet<_> = documented.keys().collect();
    assert_eq!(
        registered_names, documented_names,
        "docs/metrics/session-proxy.md and the registry list different families"
    );
    for (name, (labels, series)) in &registered {
        let docs = &documented[name];
        let label_names: BTreeSet<_> = labels.keys().collect();
        assert_eq!(
            label_names,
            docs.keys().collect::<BTreeSet<_>>(),
            "{name}: documented labels differ from the registry"
        );
        let mut bound = Some(1_usize);
        for (label, seen) in labels {
            assert!(
                !FORBIDDEN_LABELS.contains(&label.as_str()),
                "{name} has label {label}"
            );
            match &docs[label] {
                Some(allowed) => {
                    assert!(
                        seen.is_subset(allowed),
                        "{name}: {label} {seen:?} is outside the documented set {allowed:?}"
                    );
                    bound = bound.map(|b| b * allowed.len());
                }
                None => bound = None,
            }
        }
        if let Some(bound) = bound {
            assert!(*series <= bound, "{name}: {series} series, bound {bound}");
        }
    }
}
