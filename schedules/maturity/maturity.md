# Maturity

## Target by domain

| Domain | Target | Evidence |
|---|---|---|
| Asset | MIL3 | policy inventory, owner, review triggers |
| Threat | MIL3 | threat states normal, elevated, lockdown |
| Risk | MIL3 | policy risk register, tolerance, KPI thresholds |
| Access | MIL3 | expiring privileges, one leader tab, host/route gate |
| Situation | MIL3 | KPI, hold reasons, incidents, evidence export |
| Response | MIL3 | verdict, hold, kill switch, incident closure |
| Supply chain | MIL3 | dependency inventory, fallback-first audio |
| Workforce | MIL3 | authority table, lessons, re-measurement |
| Architecture | MIL3 | baseline, drift is a hold, fail-closed sends |
| Program | MIL3 | policy, targets, review triggers |

MIL is cumulative and per domain. A target is met only with
evidence from a real run; parser tests alone do not prove it.

## KPI and thresholds

Parse rate at least 95 percent. Hold rate at most 20 percent of
verdicts. Send failure rate at most 5 percent. Block rate, average
minutes per event, independent verification pass count and open
incidents are tracked every run and archived on new run.
KPI is backend telemetry and never blocks detonation activation
by itself; the panel shows one executive status line. Three holds
with the same cause open an incident; closure requires review,
corrective action and re-measurement on the next run.

## Exercise and lessons

Detonation self-validation never sends; the backend exercise
simulation authorizes in simulation only and records the blocked
send before the real send continues. The session cap is dynamic:
the book total events once intake is known. Threat is calculated
in the backend (elevated on accumulated session holds, lockdown
only on a broken seal or log chain; no panel selector).
Lockdown denies every send. Send pacing is uniform, at least
10 seconds between sends from the start, so no burst creates a
long wait; mission markers advance plain flows, while file
missions also require collected evidence. Skipped paths are
never read, and Get structure evidence is the accumulated
file count reaching the declared total. Lessons are recorded with the change
they require and close only after the change is re-measured.
