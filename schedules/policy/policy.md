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
| Safe-option reply, classified allow, bounded | Concept only enabled | enable Concept only |
| Unknown or denied block, approval, denied approval | stop | decide |
| Post userscript or use case | no | explicit order |
| Target outside a book | matrix only | name the target |
| Lockdown, self-validation, kill switch | enforce | set detonation; threat is backend-calculated |

Privileges expire after 12 hours: detonation and Concept only.
Standard behavior has no panel toggle: intake discovery, cash
sound, backend self-validation and the bounded safe-option text;
posting userscript or use case stays off without explicit order.
The panel keeps two tabs, Mission and Book. Mission keeps the
mission box, Skipped box with Get structure, Fresh read,
Windows, Chat only, Dual and GitHub scope;
Book keeps fields, backend threat, one executive status
line and concise discovery. Concept only, the Detonation button
beside New run, last event and the backend console are shared.
KPI detail stays in the backend. Sends are uniformly paced at
least 10 seconds apart from the start; no burst builds a long
wait and six sends per minute is never crossed.
Skipped paths are never read: a folder blocks everything
inside it, a file blocks only itself. Get structure loads
the expanded repository in parts and unchecks itself only
at the total. GitHub checked publishes with matrix record
and Windows sync; unchecked stays local by hash.

New run archives the current state and clears the book, total
pages and next step inputs; the backend keeps the next book and
Step 1 for intake until discovery fills the fields.
Expiry never advances a step; the resume point is kept.

## Skipped paths

Paths written in the Skipped box are the read blacklist for
the mission: they are never read and never opened. A folder
path blocks everything inside it, at every depth; a file path
blocks only that file, and the rest of its folder is still
read. Get structure loads the expanded repository in parts so
the operator can see the real folders and files before naming
what is skipped, and it unchecks itself only when the loaded
total is complete.

| Skipped path | Kind | Effect | Proof |
|---|---|---|---|
| `assets/css/` | folder | everything inside is skipped | never read or opened |
| `schedules/policy/` | folder | everything inside is skipped | never read or opened |
| `schedules/userscripts/control.js` | file | only this file is skipped | rest of the folder still read |

Copy the block below and paste it into the Skipped box in
control.js before detonation:

```text
assets/css/
schedules/policy/
schedules/userscripts/control.js
```

## Inventory and baseline

Assets: control.js, panel, composer and send selectors, adopted
chat route, attachment gate, runbook, census and budget paths,
state, backup and archive keys, cash sound with synthesized
fallback first and external audio second.
Baseline: encoded host gate first, strict chat route, one panel,
textarea composer, 20 pages per event, dynamic session cap equal
to the book total events once intake is known (Mission cap
only before intake; Mission is the only mode enabled in the
extension). Threat is backend-calculated, never selected. Drift
in host, route, panel, composer or pages per event is a hold, never an advance. The userscript match stays broad so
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
| Log tampering or loss | detect | sequence, SHA-256 chain, truncation counter |
| State tampering or orphan lineage | lockdown | SHA-256 state seal, run lineage, authoritative check |
| Run without self-validation | hold | backend exercise simulation, current within 7 days |
| Exercise accepted for another run | hold | acceptance bound to run context |
| Invariant drift during run | hold | heartbeat revalidation, broken chain lockdown |
| Cumulative drift | record | session holds decay on completion, three same-cause holds open an incident |
| Verifier blind or drifted | hold | known-good/known-bad canary self-test before authorization |
| Clock skew extends authorization | hold | wall/monotonic cross-check, re-anchor never extends |
| Near-miss unrecorded | record | nonconformity lifecycle, absolute counts beside KPI |
| Intake attachment | one only | MD/PDF gate, executable blocked, names never published |
| KPI outside thresholds | record | backend telemetry only; never blocks detonation activation by itself |
| Burst send builds long wait | pace | uniform 10-second spacing from the first send |
| Delivery not confirmed | resend bounded | same event resent, never advanced |
| Empty mission reply | reject | file mission requires file, size and lines evidence |

## Log and evidence

Every log entry carries sequence, severity, previous hash and
hash. Evidence stays in the backend state: KPI, history, hold
reasons, incidents, lessons, risk register, baseline and chain
result. Retention: state, backup and archive are kept by the
operator; truncation is counted, never silent.

## Acceptance before a long run

Leader tab only, adopted route, panel integrity, attachment
present for intake, baseline without drift, privileges inside
their 12 hours, backend threat not in lockdown, KPI recorded
in the backend, no open incident without a
recorded decision, backend self-validation current within 7 days, state seal intact.
