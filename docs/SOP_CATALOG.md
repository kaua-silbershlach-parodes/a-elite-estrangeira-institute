# SOP Catalog

| Procedure | Level | Exists |
|---|---|---|
| Intake and quarantine | general | yes |
| Hash, dedupe and custody | general | yes |
| Parser failure | general | yes |
| Unknown file type triage | general | yes |
| Fingerprint and convergence | general | yes |
| New source cataloguing | general | yes |
| Notification | general | yes |
| Revocation | general | yes |
| Sibling sweep | general | yes |
| Recurrence check | general | yes |
| Retention and legal hold | general | yes |
| Metric review | general | yes |

## Parser failure

The scan never fails on one file. Unreadable files are skipped, files over
the size cap and files past the scan deadline are counted as skipped, and
the scan log records files, lines, skipped large and skipped deadline.
The operator sees counts only; raw values stay redacted by design.

## Notification

Notification is the redacted dispatch payload: hash, category, severity,
state, derived status, SLA, pre-decided action, owner, acknowledgement and
transition timestamps. Without a configured destination the dispatch
returns not configured instead of pretending delivery. Severity response
times: critical 15 minutes, high 1 hour, medium 4 hours, low 24 hours.

## Revocation

The lifecycle is observed, validated, correlated, notified, revocation
requested, revoked, swept, eradicated, monitored for recurrence. The
pre-decided action comes from severity: revoke session, force reset,
notify owner or record. Critical revocation is pre-authorized; incident
declaration, external notification and legal hold require the owner.
Confirmation comes from the provider response, never from testing a
captured session.

## Sibling sweep

Detections are grouped by type over the scanned folder, and correlation
pivots run by account, domain, source, matrix or infrastructure on hash
and redacted metadata. A confirmed case sweeps its siblings in the same
group before the case closes.

## Recurrence check

Eradicated cases move to monitored for recurrence. Every new taxonomy
name, family rule or fingerprint triggers a retrohunt over the permitted
catalog and registry, and retroactive findings carry the rule version.

## Retention and legal hold

Raw matrix copies stay outside the repository. The repository holds
names, types, counts, hashes and redacted results. Legal hold suspends
deletion until released by the owner; deletion requires owner instruction.

## Metric review

Time to validate, notify and revoke are computed from the recorded
transition timestamps against detected_at, always with sample size,
window and a quality counter metric: false positives, reopened alerts
and recurrence within window.
