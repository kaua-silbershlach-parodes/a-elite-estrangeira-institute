# Metrics

- Time to validate = validated_at - detected_at.
- Time to notify = notified_at - detected_at.
- Time to revoke = revoked_at - detected_at.
- Counter metrics: false positives, reopened alerts, recurrence within window.
- Every metric carries equation, timestamps, sample size and window.
- Maturity is a long term goal; short term metrics never stand alone without a quality counter metric.

Transition timestamps are recorded per lifecycle step on the detection
row, with owner and acknowledgement time, so each equation above reads
recorded times instead of estimates.
