# 017: Session publication backlog

## Symptom and impact

**ProxyXCaptureBufferHigh** (warning) means `proxyx_intercept_capture_buffer_depth` exceeds 192 for ten minutes. Adjust the threshold if the configured channel differs from the default 256. **ProxyXCaptureBufferStalled** (critical) means nonzero depth and zero five-minute publication rate for five minutes. **ProxyXCapturesDropped** (critical) means an increase in `proxyx_intercept_captures_dropped_total` within 15 minutes. A full channel can stall clients while health checks still succeed.

## Diagnosis and mitigation

1. Identify affected instances. Compare depth with `rate(proxyx_intercept_captures_published_total[5m])`. If publication continues and only committed data is delayed, follow [015](015-ingester-stalled.md).
2. Pause new work and preserve running processes with queued records. Check broker availability, storage limits and producer errors. For Redis Streams check memory and trimming; for Kafka check partition availability; for RabbitMQ check disk and memory alarms. Do not flush shared storage or expand the buffer to hide an outage.
3. Restore the broker first. Let pending writes drain before rolling restarts. Escalate irreversible drops with counts and UTC intervals, without attaching payloads or session identifiers. Do not replay client traffic.

## Verification

Watch depth fall below threshold and return to baseline. Confirm publication resumes while input exists, committed rows catch up, and drop counters stay flat for 15 minutes. Resume gradually. Document lost intervals separately; [broker delivery](../capture-pipeline.md) cannot reconstruct records dropped before publication.
