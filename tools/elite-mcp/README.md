# Elite Windows MCP prototype

External prototype only. MCP stdio server exposing the 25
muse-agent-v2 tools through Tailscale Serve, so Muse can interact
with the real interface inside the application window on Windows:
screenshot, ui_elements, click, type_text, press_key, find_template,
plus file, process and audit tools.

##  Your AI Inside the Institute
https://github.com/user-attachments/assets/88b961db-4d8e-4ad5-9f74-26a45a8fb9b8

Run: python3 server.py
Protocol: JSON-RPC 2.0, initialize, tools/list, tools/call.
