# 015: Ingester stalled or skipping records

## Symptom and impact

- **ProxyXIngesterDown** (critical): `up{job="proxyx-ingester"}` is zero for two minutes. The scrape failed; this alone does not establish a process failure.
- **ProxyXCaptureCommitLagHigh** (warning): the five-minute p95 of `proxyx_capture_commit_lag_seconds` exceeds 120 seconds for ten minutes. Only successful writes produce observations. Silence during a complete stall is not recovery.
- **ProxyXIngesterDecodeErrors** (warning): the five-minute rate of `proxyx_ingester_messages_total{outcome="error"}` remains positive for ten minutes. Undecodable messages are acknowledged and skipped.
- **ProxyXIngesterRowsDropped** (critical): any increase in `proxyx_ingester_rows_dropped_total` over 15 minutes. These rows have already been acknowledged. Restarting cannot restore them.

## Diagnosis and mitigation

1. Compare the affected replica with its peers. Check scrape routing, process exits and the ingester's local `GET :9001/health`. A 503 can mean the broker is unavailable or a write circuit is open. Record the UTC interval, version, table and counters, not message contents.
2. Check consumer lag and retention headroom with the broker operator. If the producer is blocked, follow [017](017-session-backlog.md). If the write circuit is open, restore [store health](016-store-unavailable.md) first. Reduce new work before retention overtakes the oldest pending item.
3. For decode errors, compare producer and consumer releases and topic assignments. Stop the incompatible producer and restore the last compatible pair, subject to [migration constraints](014-deploy-and-rollback.md). Do not skip offsets, purge a queue or log bodies to clear an alert.
4. If the consumer exited, restore it under its supervisor. For a planned restart use graceful termination, allowing the documented 30-second drain budget. Unacknowledged messages can return; do not count redelivery as additional activity.

## Verification

During known input, confirm successful flushes, falling broker backlog and a p95 below threshold for ten minutes. Check each table. Confirm error and drop counters stop growing. Report known loss separately from delayed data; a drained queue is not proof of completeness. See [delivery semantics](../capture-pipeline.md).
