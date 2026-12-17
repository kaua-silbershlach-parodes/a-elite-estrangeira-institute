# Schema

Every block is a checkpoint, every 20 pages. Times are Brasilia time.

| Field | Order | Vocabulary |
|---|---|---|
| Time | 1 | h:mm AM/PM, at completion |
| Checkpoint | 2 | uppercase name of what the cycle did |
| Location | 3 | A Elite Estrangeira Institute |
| Project Officer | 4 | Kauã Silbershlach Parodes |
| Press | 5 | Closed, Open only on the final checkpoint |
| Budget | 6 | $0.00 |
| Note | 7 | code commit subject, commit hyperlink in parentheses at the end |

The code commit posts first and is verified on main. The schedule row
posts after, in its own commit, and never links the commit containing it.
Census increments exactly +1 per checkpoint.
Rows are inserted immediately after the last table row, with no blank
lines inside the table and exactly one blank line before the closing.

RON: A Elite Estrangeira Institute
