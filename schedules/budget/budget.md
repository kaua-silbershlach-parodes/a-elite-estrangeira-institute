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

| Date | Events | Cumulative events | Budget | Cumulative | Average/event | Share | Total time |
|---|---:|---:|---:|---:|---:|---:|---:|
| [2026-12-07](../runs/2026/12/07.md) | 24 | 24 | $1,174.39 | $1,174.39 | $48.93 | 2.7% | 1h20min49s |
| [2026-12-09](../runs/2026/12/09.md) | 28 | 52 | $3,511.30 | $4,685.69 | $125.40 | 8.1% | 2h49min47s |
| [2026-12-16](../runs/2026/12/16.md) | 56 | 108 | $29,216.99 | $33,902.68 | $521.73 | 67.5% | 5h13min00s |
| [2026-12-17](../runs/2026/12/17.md) | 21 | 129 | $9,392.53 | **$43,295.21** | $447.26 | 21.7% | 1h45min00s |
| **Total** | **129** | | **$43,295.21** | | **$335.62** | **100%** | **11h08min36s** |

```mermaid
xychart-beta
    title "Budget by day and cumulative"
    x-axis ["2026-12-07", "2026-12-09", "2026-12-16", "2026-12-17"]
    y-axis "Budget ($)" 0 --> 45000
    bar [1174.39, 3511.30, 29216.99, 9392.53]
    line [1174.39, 4685.69, 33902.68, 43295.21]
```

Average/event is the day budget divided by its events, Share is
the day budget over the general total, and Total time is copied
from the census, which remains its source. Each event updates
its day row, the census and this registry
together: the day total, the cumulative total and the general
total move by exactly the value of the event, and the chart
below the table carries the same day and cumulative numbers.
