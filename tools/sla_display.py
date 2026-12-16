#!/usr/bin/env python3
"""Read display SLA markers from a page through CDP on loopback only.

Connects to a Chrome/Chromium DevTools endpoint (default 127.0.0.1:9222),
finds a page target, and reads two markers the page is expected to set:

    window.__sla_first_frame
    window.__sla_first_heartbeat

Values are treated as millisecond numbers (e.g. performance.now() stamps).
Each run reloads the page (unless --no-reload), clears the markers first so
a stale value from the previous load cannot be mistaken for a fresh one,
then polls until both markers appear or the per-run timeout expires.
Results are aggregated over N runs (count/min/mean/p50/p95/max, nearest-rank
percentiles), including the heartbeat-minus-first-frame delta.

Transport: target discovery always uses urllib against /json/list with a
/json fallback. The CDP websocket uses the `websocket-client` package when
it is installed; otherwise a small stdlib RFC 6455 client is used, so the
tool works with no third-party packages. No credentials are sent anywhere,
and non-loopback hosts are refused.

Usage:
    python3 tools/sla_display.py [--runs 5] [--port 9222] [--json]
    python3 tools/sla_display.py --no-reload --runs 1   # just read current page

Exit codes: 0 = every run complete, 1 = some run incomplete/timed out,
2 = could not reach CDP or find a page target.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MARKERS = ("__sla_first_frame", "__sla_first_heartbeat")

EVALUATE_EXPRESSION = """(() => ({
  first_frame: window.__sla_first_frame ?? null,
  first_heartbeat: window.__sla_first_heartbeat ?? null,
  now: performance.now(),
  href: location.href,
  ready_state: document.readyState
}))()"""

CLEAR_EXPRESSION = (
    "window.__sla_first_frame = undefined;"
    "window.__sla_first_heartbeat = undefined;"
    "true"
)


# --------------------------------------------------------------------------
# Target discovery (urllib, /json/list with /json fallback)
# --------------------------------------------------------------------------

def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def fetch_targets(host: str, port: int, timeout: float) -> list[dict]:
    last_error: Exception | None = None
    for path in ("/json/list", "/json"):
        url = f"http://{_host_for_url(host)}:{port}{path}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            if isinstance(data, list):
                return [t for t in data if isinstance(t, dict)]
            last_error = ValueError(f"{url} did not return a JSON list")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last_error = exc
    raise ConnectionError(f"CDP discovery failed on {host}:{port}: {last_error}")


def select_target(targets: list[dict], url_contains: str) -> dict:
    pages = [
        t for t in targets
        if t.get("type") == "page" and t.get("webSocketDebuggerUrl")
    ]
    if url_contains:
        pages = [t for t in pages if url_contains in (t.get("url") or "")]
    if not pages:
        seen = [t.get("url") for t in targets]
        raise ConnectionError(
            f"no page target with webSocketDebuggerUrl found; targets seen: {seen}"
        )
    return pages[0]


def require_loopback(host: str) -> None:
    if host == "localhost":
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise ValueError(f"refusing non-loopback CDP host: {host!r}")


# --------------------------------------------------------------------------
# Minimal stdlib websocket client (fallback when websocket-client is absent)
# --------------------------------------------------------------------------

class StdlibWebSocket:
    """Just enough RFC 6455 for CDP: text frames, ping/pong, fragmentation."""

    def __init__(self, url: str, timeout: float) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "ws":
            raise ValueError(f"only ws:// CDP URLs are supported, got {url!r}")
        host = parsed.hostname or "127.0.0.1"
        require_loopback(host)
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buffer = bytearray()

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {_host_for_url(host)}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self._sock.sendall(request.encode("ascii"))
        header = self._read_until(b"\r\n\r\n").decode("iso-8859-1")
        status_line = header.split("\r\n", 1)[0]
        if " 101" not in status_line:
            self.close()
            raise ConnectionError(f"websocket upgrade refused: {status_line}")

    # -- buffered reads -----------------------------------------------------
    def _fill(self, count: int) -> None:
        while len(self._buffer) < count:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed by peer")
            self._buffer.extend(chunk)

    def _read_exact(self, count: int) -> bytes:
        self._fill(count)
        data = bytes(self._buffer[:count])
        del self._buffer[:count]
        return data

    def _read_until(self, marker: bytes) -> bytes:
        while True:
            index = self._buffer.find(marker)
            if index != -1:
                end = index + len(marker)
                data = bytes(self._buffer[:end])
                del self._buffer[:end]
                return data
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed during handshake")
            self._buffer.extend(chunk)

    # -- frames -------------------------------------------------------------
    def send(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", 0x80 | opcode, 0x80 | length)
        elif length <= 0xFFFF:
            header = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, length)
        else:
            header = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, length)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(header + mask + masked)

    def recv(self) -> str:
        fragments = bytearray()
        while True:
            first, second = self._read_exact(2)
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask is not None:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0x8:  # close
                raise ConnectionError("websocket closed by peer")
            if opcode in (0x1, 0x2, 0x0):  # text / binary / continuation
                fragments.extend(payload)
                if fin:
                    return fragments.decode("utf-8")
                continue
            # pong and anything else: ignore, keep reading

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# CDP client
# --------------------------------------------------------------------------

class CdpClient:
    def __init__(self, ws_url: str, timeout: float) -> None:
        self._next_id = 0
        try:
            import websocket  # websocket-client, if available
        except ImportError:
            self.transport = "stdlib-websocket (urllib /json discovery)"
            self._ws = StdlibWebSocket(ws_url, timeout)
        else:
            self.transport = "websocket-client (urllib /json discovery)"
            self._ws = websocket.create_connection(ws_url, timeout=timeout)

    def call(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        request_id = self._next_id
        self._ws.send(json.dumps(
            {"id": request_id, "method": method, "params": params or {}}
        ))
        while True:
            message = json.loads(self._ws.recv())
            if message.get("id") != request_id:
                continue  # event or unrelated message
            if "error" in message:
                raise RuntimeError(f"CDP {method} failed: {message['error']}")
            return message.get("result") or {}

    def evaluate(self, expression: str):
        result = self.call("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": False,
        })
        if result.get("exceptionDetails"):
            raise RuntimeError(f"page evaluation failed: {result['exceptionDetails']}")
        return (result.get("result") or {}).get("value")

    def close(self) -> None:
        try:
            self._ws.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Runs and aggregation
# --------------------------------------------------------------------------

def as_number(value) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, dict):
        for key in ("ms", "value", "timestamp", "time"):
            number = as_number(value.get(key))
            if number is not None:
                return number
    return None


def one_run(client: CdpClient, reload_page: bool,
            timeout: float, poll_interval: float) -> dict:
    started = time.monotonic()
    if reload_page:
        try:
            client.evaluate(CLEAR_EXPRESSION)
        except Exception:
            pass  # page may be mid-navigation; reload below is what matters
        client.call("Page.reload", {"ignoreCache": False})

    deadline = started + timeout
    snapshot: dict = {}
    while True:
        try:
            value = client.evaluate(EVALUATE_EXPRESSION)
            if isinstance(value, dict):
                snapshot = value
        except Exception:
            snapshot = {}  # execution context is replaced during reload
        first_frame = as_number(snapshot.get("first_frame"))
        heartbeat = as_number(snapshot.get("first_heartbeat"))
        if first_frame is not None and heartbeat is not None:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval)

    first_frame = as_number(snapshot.get("first_frame"))
    heartbeat = as_number(snapshot.get("first_heartbeat"))
    return {
        "complete": first_frame is not None and heartbeat is not None,
        "first_frame_ms": first_frame,
        "first_heartbeat_ms": heartbeat,
        "delta_ms": (
            heartbeat - first_frame
            if first_frame is not None and heartbeat is not None else None
        ),
        "waited_ms": round((time.monotonic() - started) * 1000, 3),
        "href": snapshot.get("href"),
        "ready_state": snapshot.get("ready_state"),
    }


def percentile(sorted_values: list[float], p: float) -> float:
    rank = max(1, -(-int(p) * len(sorted_values) // 100))  # ceil(p/100 * n)
    return sorted_values[min(rank, len(sorted_values)) - 1]


def aggregate(values: list[float]) -> dict | None:
    present = sorted(v for v in values if v is not None)
    if not present:
        return None
    return {
        "count": len(present),
        "min": present[0],
        "mean": sum(present) / len(present),
        "p50": percentile(present, 50),
        "p95": percentile(present, 95),
        "max": present[-1],
    }


def fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read window.__sla_first_frame / __sla_first_heartbeat "
                    "via CDP on loopback and aggregate N runs."
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="CDP host, loopback only (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9222,
                        help="CDP port (default 9222)")
    parser.add_argument("--runs", type=int, default=5,
                        help="number of runs to aggregate (default 5)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-run timeout in seconds (default 10)")
    parser.add_argument("--poll-interval", type=float, default=0.1,
                        help="poll interval in seconds (default 0.1)")
    parser.add_argument("--url-contains", default="",
                        help="only consider page targets whose URL contains this")
    parser.add_argument("--no-reload", action="store_true",
                        help="do not reload before each run; read the page as-is")
    parser.add_argument("--json", action="store_true",
                        help="print the full result as JSON")
    args = parser.parse_args(argv)

    if args.runs < 1:
        parser.error("--runs must be >= 1")
    if args.timeout <= 0 or args.poll_interval <= 0:
        parser.error("--timeout and --poll-interval must be > 0")
    try:
        require_loopback(args.host)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        targets = fetch_targets(args.host, args.port, timeout=min(args.timeout, 5.0))
        target = select_target(targets, args.url_contains)
        client = CdpClient(target["webSocketDebuggerUrl"], timeout=args.timeout)
    except (ConnectionError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        client.call("Runtime.enable")
        client.call("Page.enable")
        runs = [
            one_run(client, not args.no_reload, args.timeout, args.poll_interval)
            for _ in range(args.runs)
        ]
    finally:
        client.close()

    summary = {
        "target_url": target.get("url"),
        "transport": client.transport,
        "runs": runs,
        "aggregate": {
            "first_frame_ms": aggregate([r["first_frame_ms"] for r in runs]),
            "first_heartbeat_ms": aggregate(
                [r["first_heartbeat_ms"] for r in runs]),
            "delta_ms": aggregate([r["delta_ms"] for r in runs]),
        },
    }

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"target    {summary['target_url']}")
        print(f"transport {summary['transport']}")
        for index, run in enumerate(runs, start=1):
            state = "ok" if run["complete"] else "INCOMPLETE"
            print(
                f"run {index:<3} {state:<10} "
                f"first_frame={fmt(run['first_frame_ms'])} ms  "
                f"first_heartbeat={fmt(run['first_heartbeat_ms'])} ms  "
                f"delta={fmt(run['delta_ms'])} ms  "
                f"waited={fmt(run['waited_ms'])} ms"
            )
        for name, stats in summary["aggregate"].items():
            if stats is None:
                print(f"{name:<20} n/a (no values)")
            else:
                print(
                    f"{name:<20} n={stats['count']}  min={fmt(stats['min'])}  "
                    f"mean={fmt(stats['mean'])}  p50={fmt(stats['p50'])}  "
                    f"p95={fmt(stats['p95'])}  max={fmt(stats['max'])} ms"
                )

    return 0 if all(run["complete"] for run in runs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
