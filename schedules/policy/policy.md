# Policy

Owner: Kauã Silbershlach Parodes. Operator: Illuminati Mission
Control, as userscripts/control.js, until the executable is finished.
Version is always 6.6.6; updates change only the code.
Review triggers: model change, threat change, compliance change,
external standard change, KPI outside thresholds, open incident,
or 30 days since the last review, whichever comes first.

## Authority

| Decision | AI | Owner |
|---|---|---|
| Count, validate intake, send next event | yes, detonated | detonate |
| Advance on allow verdict + independent verification | yes | — |
| Safe-option reply, classified allow, bounded | pre-authorized only | authorize |
| Unknown or denied block, approval, denied approval | stop | decide |
| Post userscript or use case | no | explicit order |
| Target outside a book | matrix only | name the target |
| Lockdown, exercise, kill switch, close incident | enforce | set |

Privileges expire after 12 hours: detonation, safe option, block
reply, post userscript, post use case and auto-detonation.
Expiry never advances a step; the resume point is kept.

## Target by domain

| Domain | Target | Evidence |
|---|---|---|
| Asset | MIL3 | inventory below, owner, review triggers |
| Threat | MIL3 | threat states normal, elevated, lockdown |
| Risk | MIL3 | risk register, tolerance, KPI thresholds |
| Access | MIL3 | expiring privileges, one leader tab, host/route gate |
| Situation | MIL3 | KPI, hold reasons, incidents, evidence export |
| Response | MIL3 | verdict, hold, kill switch, incident closure |
| Supply chain | MIL3 | dependency inventory, fallback-first audio |
| Workforce | MIL3 | authority table, lessons, re-measurement |
| Architecture | MIL3 | baseline, drift is a hold, fail-closed sends |
| Program | MIL3 | this policy, targets, review triggers |

MIL is cumulative and per domain. A target is met only with
evidence from a real run; parser tests alone do not prove it.

## KPI and thresholds

Parse rate at least 95 percent. Hold rate at most 20 percent of
verdicts. Send failure rate at most 5 percent. Block rate, average
minutes per event, independent verification pass count and open
incidents are tracked every run and archived on new run.
Outside thresholds in elevated state holds the run. Three holds
with the same cause open an incident; closure requires review,
corrective action and re-measurement on the next run.

## Inventory and baseline

Assets: control.js, panel, composer and send selectors, adopted
chat route, attachment gate, runbook, census and budget paths,
state, backup and archive keys, cash sound with synthesized
fallback first and external audio second.
Baseline: encoded host gate first, strict chat route, one panel,
textarea composer, 20 pages per event, session cap 60, elevated
cap 20. Drift in host, route, panel, composer or pages per event
is a hold, never an advance. The userscript match stays broad so
no host name is written in the code; the first gate enforces it.

## Risk register

| Risk | Tolerance | Control |
|---|---|---|
| Advance without verdict | zero | recovered completion uses full verdict |
| Reply trusted without proof | zero | independent commit, runbook, census check |
| Duplicate send or event | zero | idempotency, one-use authorization, leader |
| Privilege left on | 12 hours | expiry, kill switch latch |
| DOM drift | hold | baseline check, laser point, fail-closed |
| Third-party audio | fallback first | synthesized tone, sound never gates |
| Log tampering or loss | detect | sequence, hash chain, truncation counter |

## Log and evidence

Every log entry carries sequence, severity, previous hash and
hash. Export evidence is redacted, carries KPI, history, hold
reasons, incidents, lessons, risk register, baseline and chain
result. Retention: state, backup, archive and evidence exports
are kept by the operator; truncation is counted, never silent.

## Exercise and lessons

Exercise mode never sends; it simulates authorization and records
the blocked send. Elevated state caps the session at 20 events.
Lockdown denies every send. Lessons are recorded with the change
they require and close only after the change is re-measured.

## Acceptance before a long run

Leader tab only, adopted route, panel integrity, attachment
present for intake, baseline without drift, privileges inside
their 12 hours, threat state set, KPI inside thresholds or the
deviation accepted by the owner, no open incident without a
recorded decision.

## Modes

| Mode | Session cap | Interval | Behavior |
|---|---:|---:|---|
| Training | disabled | disabled | Illuminati Mission Control executable only |
| Power Training | disabled | disabled | Illuminati Mission Control executable only |
| Farming | 60 | 1200ms | verified value and Budget exactness |
| Boss Raid | disabled | disabled | Illuminati Mission Control executable only |
| Arena | disabled | disabled | Illuminati Mission Control executable only |
| Guild | disabled | disabled | Illuminati Mission Control executable only |
| Party | disabled | disabled | Illuminati Mission Control executable only |
| Defense | 20 | 5000ms | hardening first, strict KPI |
| Recovery | 10 | 3000ms | repair and resume only, no new scope |
| Mission | 60 | 1200ms | balanced default |

Training, Power Training, Boss Raid, Arena, Guild and Party are disabled in this extension; Illuminati Mission Control executable only, when the A Elite Estrangeira Institute executable is ready. Farming, Defense, Recovery and Mission are the enabled modes. A stored or requested disabled mode falls back to Mission. The owner sets an enabled mode in the panel; a reply may request the next enabled mode with [MODE: <mode>]. No mode raises privilege, extends expiry, or bypasses verdict, independent verification, exercise, lockdown or kill switch.
