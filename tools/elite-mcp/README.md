# Elite Windows MCP prototype

External prototype only. MCP stdio server exposing the 25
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

Credentials stay outside the repository, in the operator vault or
environment. The application debugging port is opt-in through
ELITE_CDP_PORT and bound to loopback only.
