# Budget

The value registry of the Institute schedules. Every event carries
its value in the Budget column of its day; this file records how
that value is calculated and what it totals. The day rows are the
source, the census sums them, and this registry explains them.

## Formula

Budget is the value of each event, never a fixed price:

```text
V = (K + T) x I x Q, capped by the loss avoided

K = knowledge applied in the event
T = equivalent specialist work, including reading, crossing the
    whole repository, applying, validating and recording
I = impact: 0.5 low | 1 normal | 1.5 high | 2.5 critical
Q = proof: 0.7 survey only | 1 code, test and commit |
    1.2 measured result
```

The floor is the total cost, the ceiling is the loss avoided, and
the price follows priority: impact, probability, urgency and the
scarcity of the knowledge applied. Uncertainty is declared as a
range, never as a false exact number.

## Factors

- Engineering events are priced by severity, response window,
  seniority and coverage hours, not by account count or storage.
- Availability, continuity, backup and recovery, identity and
  access, and monitoring and incident response carry
  service-guarantee weight.
- Emergency response, senior specialist work and out-of-hours
  coverage are supplemental and cumulative.
- Survey without action is worth less; delivery with code, test
  and metric is worth full.
- A closed budget, when one exists, is a ceiling shared by event
  weight, never an equal split.

## Totals

| Date | Events | Budget |
|---|---|---|
| [2026-12-07](../runs/2026/12/07.md) | 24 | $1,174.39 |
| [2026-12-09](../runs/2026/12/09.md) | 28 | $3,511.30 |
| [2026-12-16](../runs/2026/12/16.md) | 56 | $29,216.99 |
| [2026-12-17](../runs/2026/12/17.md) | 21 | $9,392.53 |
| **Total** | **129** | **$43,295.21** |

Each checkpoint updates its day row, the census and this registry
together: the day total and the general total move by exactly the
value of the event.
