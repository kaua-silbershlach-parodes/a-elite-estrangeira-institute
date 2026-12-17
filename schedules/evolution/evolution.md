# Evolution

New event types enter as recognized, never invented.
Subdivision comes later, by form.
Regression: every event counted, none collapsed.
Census sums days, events, blocks and total time.
Four readers count the book first, 20 pages per event.
The whole repository is read before applying, nothing left behind.
Read blacklist: named folders and files are skipped, never read.
Skipped: the Mission tab carries a Skipped box below the mission box,
one path per line; a folder path blocks everything inside it and a
file path blocks only that file. The repository root prefix is
stripped, duplicates are removed, and traversal is rejected. Skipped
paths enter the mission prompt as the read blacklist and are never
read or opened. Get structure, on the Skipped title line, sends the
structure request by itself and loads the expanded repository in
parts of 150 files, accumulating and validating each part; a counted
folder summary is rejected, and the checkbox clears itself only when
the accumulated total is complete. GitHub sits beside Dual on the
scope line: checked publishes to GitHub with the matrix record and
Windows sync; unchecked stays local, workspace and Windows by hash.

Current operation: Illuminati Mission Control on the web, as
userscripts/control.js, until the executable is finished.
The script version is always 6.6.6; updates change only the code. The operator names the target of each event; when the target is control.js only, no Institute code changes.
Any book: fill the intake, attach the converted MD or PDF, and detonate.
Detonation sends the intake; the reply returns the four-reader count as
structured JSON, the panel validates pages, events, last block
and census, fills itself, and advances from Step 1.
Markers count only as the exact last line of a reply: intake ready,
continue, block, or approval required, and only in the phase that expects them. A continue reply advances only on an allow verdict: new reply, step, page range and census matching, commit URL present; divergence is a hold, never an advance. Turning detonation off latches the kill switch for the run: no auto-detonation until a manual detonation. One tab leads, the adopted chat route is strict, intake auto-detonates only from validated JSON with its attachment present, and a block auto-replies only when classified allow; unknown or denied blocks hold for a manual decision.
State persists across reloads and closed tabs. Detonation resumes at the
correct step, never Step 1. Reset only by a new run, with archive.
A block reply, when Concept only is enabled below detonation, sends
one short safe-option authorization from the backend for the same
step, bounded per step: concept only, no watermark, no source named
or revealed. With detonation only, a block is identified and stops
for the owner's decision. Approval required stops.
Each event is idempotent by book, step and page range: an
existing row is never duplicated, and divergence stops the run.
Modes: direct is the default so the script can advance; dryrun when ordered.
The userscript and use cases post only on explicit order.

Posting order, every event: the code commit posts first and is
verified on main. The schedule row posts after, in its own commit,
and never links the commit containing it; every Note ends with
its code commit hyperlink in parentheses.
Census increments exactly +1 per event.
The row columns are Time, Event, Location, Project Officer, Press,
Budget and Note. Rows are inserted immediately after the last table row,
with no blank lines inside the table and exactly one blank line before
the closing. This holds for every schedule table, runbook and matrix
alike: before any schedule commit, validate table continuity (header,
separator and rows with zero blank lines between them); a blank line
inside a table splits it, so remove only the blank line, never content.
The runbook file follows the Brasilia date at completion and is indexed
in the schedules index.
Days are the only book schedule files; no book file is written. Runbooks record book events only; external actions outside a book are recorded in matrix/matrix.md without budget or value, never in a runbook, census or budget registry.
Windows syncs after the schedule commit: 0 commits missing, home 200.
Budget is the value of each event, calculated and totaled in
budget/budget.md; the census sums the budget of every day.
Cash sound: standard, no panel toggle; it plays a cash-register sound only when an event completes with verdict allow; if the sound URL, autoplay or page policy blocks it, a synthesized fallback tone plays instead, and sound never gates the advance.

Governance lives in policy/policy.md: owner, authority, risk
register, inventory, baseline and acceptance. Maturity lives in
maturity/maturity.md: target by domain, KPI thresholds, exercise
and lessons. Modes live in use-cases/README.md. No advance outside
the verdict: recovered
completion passes the same verdict and independent verification
against the published commit, runbook and census. Privileges
expire after 12 hours, one leader tab fails closed, drift is a
hold, three holds with one cause open an incident, and the log
carries sequence and hash chain with counted truncation.

Mission is the only mode enabled in the extension. Training, Power Training, Boss Raid, Arena, Guild, Party: Illuminati Mission Control executable only. Farming, Defense, and Recovery are disabled in the extension; any saved or requested mode falls back to Mission. No mode bypasses verdict, lockdown, exercise or kill switch.

State integrity: every run carries a lineage id; authoritative fields
(step, pages per event, census projection, completed lineage) are
checked apart from reference values before any send, with declared
tolerances and no silent correction. The persisted state and the log
chain carry SHA-256 seals; a broken seal or unknown schema locks
down. DOM inventory cardinality is exact (one panel, one composer,
one send target, one attachment), selectors live behind one adapter,
and a silent mutation sensor holds the run. Detonation self-validates
before a real send: exercise acceptance is simulated in the backend,
never sends, is bound to the run context, and must be current within
7 days; a failed self-validation holds.

Structural gates: the state seal also covers phase, pending step,
threat state, kill-switch latch, privilege expiry, exercise context
and hold history, with the previous seal accepted once on load and
resealed on save; the panel shows the seal witness fingerprint.
Exercise acceptance is bound to the run context (lineage, book,
pages, events, mode) and does not transfer to another run. A
heartbeat revalidates lineage invariants while detonating and the
log chain periodically; drift holds, a broken chain locks down.
Cumulative session holds decay on verified completion; three holds
with one cause open an incident. Every log entry attests script
version and schema.

Final panel: two simple tabs, Mission and Book, so a flow mission never mixes with a book run. Mission tab: mission box with Fresh read at its right, the Skipped box below it with Get structure on its title line, Windows, Chat only, Dual and GitHub scope (Chat only by default; Dual marks both), and mission event progress. Book tab: book, total pages and next step fields, mode with dynamic cap, backend-calculated threat state (read-only, no selector), one executive status line and concise discovery. Shared below both tabs: Concept only, a Detonation button beside New run, last event and the backend console showing why a send did or did not happen. KPI, seal hash and log detail stay in backend telemetry, never as panel text. New run archives the current state and clears the book, total pages and next step inputs; the backend keeps the next book and Step 1 for intake until discovery fills the fields. Copy, fill, download, export, close-incident, add-lesson, recover, Windows-folder and final-step controls are removed; their gates and records stay in the backend. Detonation stays on while waiting for the one MD/PDF attachment and sends intake automatically when it appears, after backend self-validation. KPI is backend telemetry only and never blocks detonation activation by itself; historical parse or hold rates cannot deadlock a run. Threat is calculated in the backend: lockdown only on a broken seal or log chain, elevated on accumulated session holds decaying on verified completion, normal otherwise. The session cap is dynamic: once intake knows the book, the cap is the book total events; the mode cap is only the pre-intake fallback. Mission flow: detonation sends the mission text and the reply marker, identified by a universal marker pattern in the growing output, advances to the next event by itself; the total comes from the mission text. A file mission requires evidence collected in that event (file, size and lines) before the marker, otherwise the same event is resent; a plain flow advances on the marker alone. Fresh read forces collection at the source instead of reusing chat or workspace context. A delivery-not-confirmed alert on the sent message resends the same event, bounded, without advancing. Uniform pacing: sends are spaced at least 10 seconds apart from the start, so waits stay short (at most about 10 seconds, less when the reply took time) and six sends per minute is never crossed; detection itself stays immediate, with stable time and mode interval at zero. The one-use authorization is still consumed at the click, and hash identity plus the sending flag still block duplicates; verdict, independent verification, lockdown, kill switch and Concept only are unchanged.

Verifier self-test and near-miss containment: the verifier proves
itself with known-good and known-bad canaries (intake, marker,
SHA-256, verdict) before any send authorization; a failed canary
holds. Wall and monotonic clocks are cross-checked, and skew
re-anchors authorization, never extends it. A contained near-miss
(target ambiguity, authorization rejected at click, clock skew)
is recorded as a nonconformity with lifecycle open, contained,
corrected, reverified, closed, counted in absolute values beside
the KPI percentages. Evidence export carries a planned-versus-real
debrief and a protection inventory read back from the page, so
intended state is never confused with real state.
