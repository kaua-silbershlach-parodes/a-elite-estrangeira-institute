# Playbooks

## Single session
Observed, validated, correlated, notified, revocation requested, revoked, swept, eradicated, monitored for recurrence. Owner and SLA from severity.

## Mass campaign
Group by fingerprint and domain, one concerted revocation batch, sibling sweep, recurrence window.

## Privileged account
Immediate pre-authorized revocation, step-up authentication, refresh token invalidation, email first.

## Federated identity
Revoke at the identity provider, confirm by provider response, never by testing the captured session.

## Pipeline compromise
Freeze changes, preserve custody, rotate connectors, independent verification.

Severity, SLA, pre-decided action and lifecycle state come from one
server definition consumed by the monitoring screen, the dispatch payload
and the session alert API. State is the canonical lifecycle value;
status is derived from state for external consumers.
