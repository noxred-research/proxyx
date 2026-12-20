# 016: ClickHouse or OpenSearch unavailable

## Symptom and impact

**ProxyXIngesterCircuitOpen** (critical) fires after two minutes with `proxyx_ingester_circuit_open` set for any replica of a table. **ProxyXIngesterFlushFailing** (warning) fires when over 20% of batch writes fail for ten minutes, using the five-minute error fraction from `proxyx_ingester_flush_duration_seconds_count`. Search and export can fail while session management remains available.

## Diagnosis and mitigation

1. Check the control API's `GET /health/store` separately from `GET /health/ready`. The latter checks the relational database and Redis, not the capture store. A 503 on the store probe means timeout or unreachability. A 200 proves a small read, not write permissions or schema compatibility.
2. Compare table and replica failures. For ClickHouse check disk headroom, read-only replicas and the deployed database. Run `proxyx migrate control --target clickhouse --check` with the deployment configuration. Escalate missing migrations to the release owner; do not recreate tables. For OpenSearch check cluster health, write blocks and index mappings. Do not run ClickHouse migrations there.
3. Restore reachability and capacity or roll back the last incompatible configuration. Avoid repeated restarts: failed batches normally stay buffered without acknowledgement. At the configured byte cap, pressure propagates to the broker. Check retention headroom and pause admissions if necessary.
4. Allow the breaker reset interval (default 60 seconds) and a subsequent flush. Do not force a closed breaker or delete queued records. Escalate non-retryable row failures via [015](015-ingester-stalled.md).

## Verification

Require a successful store probe, actual successful writes to every affected table, a closed circuit and falling lag under load. Check for drops before declaring recovery. See [store probes](../capture-stores.md) and [delivery semantics](../capture-pipeline.md).
