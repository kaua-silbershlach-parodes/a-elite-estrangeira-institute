#!/usr/bin/env python3
"""Prototype MCP server exposing the 25 Elite Windows Agent tools.

External prototype only: forwards each MCP tool call over Tailscale
Serve to muse-agent-v2 on the Windows PC, so Muse can interact with
the real interface inside the application window: screenshot,
ui_elements, click, type_text, press_key and find_template for UI
testing, plus the file/process/audit tools.
"""
import json
import os
import subprocess
import sys

HELPER = os.environ.get("ELITE_AGENT_HELPER", "agent.py")
CDP_HELPER = os.environ.get("ILLUMINATI_CDP_HELPER", "cdp.py")
TOOLS = [
    "read_file", "write_file", "edit_file", "list_directory",
    "create_directory", "move_file", "delete_path", "search_files",
    "get_file_info", "execute_command", "list_processes", "kill_process",
    "clean_temp", "index_files", "search_index", "verify_audit",
    "capture_baseline", "check_baseline", "sniff_log", "screenshot",
    "ui_elements", "click", "type_text", "press_key", "find_template",
    "cdp_targets", "cdp_eval", "cdp_click", "cdp_text", "cdp_screenshot",
    "cdp_query", "cdp_mouse_click", "cdp_wait_for",
]

def call_agent(tool, arguments):
    proc = subprocess.run(
        [sys.executable, HELPER, "POST", "/" + tool],
        input=json.dumps(arguments or {}),
        capture_output=True, text=True, timeout=150,
    )
    return proc.stdout.strip() or proc.stderr.strip()

def handle(message):
    method = message.get("method")
    mid = message.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "elite-windows-agent", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": name, "description": "Elite Windows Agent tool " + name,
             "inputSchema": {"type": "object", "additionalProperties": True}}
            for name in TOOLS]}}
    if method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "unknown tool " + str(name)}}
        arguments = params.get("arguments") or {}
        if name.startswith("cdp_"):
            sub = name[4:]
            arg = arguments.get("expression") or arguments.get("selector") or arguments.get("path") or ""
            import base64 as _b64
            if sub == "eval":
                command = "python " + CDP_HELPER + " eval64 " + _b64.b64encode(arg.encode()).decode()
            else:
                command = "python " + CDP_HELPER + " " + sub
                if arg:
                    command += " " + json.dumps(arg)
            text = call_agent("execute_command", {"command": command})
        else:
            text = call_agent(name, arguments)
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}], "isError": False}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": "method not found"}}
    return None

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        response = handle(json.loads(line))
        if response is not None:
            print(json.dumps(response), flush=True)

if __name__ == "__main__":
    main()
