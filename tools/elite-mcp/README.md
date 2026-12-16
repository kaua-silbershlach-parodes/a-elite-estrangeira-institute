# Elite Windows MCP prototype

External prototype only, outside the platform, controlling the whole Institute from the outside. MCP stdio server exposing the 25
muse-agent-v2 tools through Tailscale Serve, so an AI can interact
with the real interface inside the application window on Windows:
screenshot, ui_elements, click, type_text, press_key, find_template,
plus file, process and audit tools. The CDP client adds in-page
interaction: query, humanized mouse, wait and screenshot.

This connection is built for every Illuminati product, not for one
screen. The same MCP layer accelerates the work across all seven
products: testing each interface from inside, operating flows in the
background and verifying results without manual repetition.

It is also the working model for the virtual employee described in
docs/SIZING.md: owner plus virtual employee for training and
coverage. The virtual SOC employee uses this connection to operate
the products, follow severity coverage and keep training and
operation moving, with specialists on demand.

Illuminati AI Mission Control drives this connection through its
monitor checkpoints. Each checkpoint records the mission step, so a
long operation resumes from a known point instead of starting over.
The monitor modes already in the code set the working rhythm:
Training Mode, Power Training Mode and Farming Mode for building and
repeating capability, with Boss Raid, Arena, Guild, Party, Defense,
Recovery and Mission modes for the operation itself. The virtual
employee trains, farms and operates under the same checkpoint
discipline across every product.

Illuminati WhatsApp Leads participates through the SIEM dispatcher.
Leads stay redacted by design, with contact hash, status and message
count, and the dispatcher sends redacted alerts for SIEM, SOAR and
MISP integration. The virtual employee follows lead status and alert
dispatch over the same MCP connection, without raw contact values
leaving the Institute.

Illuminati Dark Web Monitoring is the core the virtual SOC operates
first: matrix catalog, detection and alert lifecycle, redacted by
design, with severity, SLA and a pre-decided action on every alert.
Detections flow to the SIEM dispatcher, the same dispatch path
Illuminati WhatsApp Leads uses, so one alert discipline covers both.

Illuminati Writing Engine closes the loop on paper: documents with
title hash, status and word count, produced under Mission Control
checkpoints. A detection in Dark Web Monitoring becomes a written
report through the Writing Engine, a lead in WhatsApp Leads becomes
a dispatched alert, and every step is recorded at a checkpoint the
virtual employee can resume from. All products stay interlinked
through this one connection.

Illuminati Invicti Scanner and Illuminati Invicti Browser complete
the validation side. The scanner holds targets and scans with
findings count, checkpointing each scan so a resumed mission never
rescans a finished target. The browser is the controlled session
surface where the CDP client and the humanized mouse work inside the
real window, checkpointing each validated navigation step.

Illuminati Career Control runs on its own track, for the owner
account only. Example flow: send applications to a set number of
openings with the current resume PDF, checkpointing every send with
opening hash, resume version, status and running count. When the
count is reached, the module swaps the PDF by itself, records the
swap checkpoint and continues with the next openings under the new
version, never repeating an opening already sent. If the flow stops
midway, it resumes from the last checkpoint knowing how many were
sent and with which PDF.

The same track reads received resumes for analysis. Each received
resume is checkpointed on intake with document hash, status and
count, analyzed under the same checkpoint discipline, and resumed
from the last analysis step if the flow stops, without rereading
what was already analyzed and without raw personal values leaving
the Institute.

Every product can alert on WhatsApp through Illuminati WhatsApp
Leads: a critical detection with severity and SLA, a finished scan
with findings count, a checkpoint blocked or waiting approval, or a
career round completed with the PDF swapped. Alerts stay redacted
by design, hash, status and count only.

Credentials stay outside the repository, in the operator vault or
environment. The application debugging port is opt-in through
ELITE_CDP_PORT and bound to loopback only.
