"""Charon's workbench for mitmproxy: records every raw TCP, UDP and WebSocket
message of the intercepted program, and drops or rewrites messages by rule.

Loaded by Charon's "Intercept with mitmproxy" button (mitmweb -s workbench.py).
Options:
  workbench_log     where to record, one JSON object per line
                    (default ~/.cache/charon/streams/<time>.jsonl)
  workbench_rules   rules file, re-read whenever it changes
                    (default ~/.config/charon/workbench.json)
  workbench_inject  directory Charon puts messages to send in
                    (default ~/.cache/charon/inject)

A rules file is a JSON list; each rule:
  {"name": "Drop pings",
   "direction": "client",       # client, server or both
   "match": "0a 00 ?? 01",      # hex, ?? matches any byte
   "action": "drop"}            # or "replace", with
   "replace": "0a 00 ff 01"     # the bytes that take the match's place

Messages are chunks of the stream as they arrived, not protocol messages.

An injection request is a JSON file in the inject directory:
  {"flow": "<id from the log>", "to": "server", "data": "<hex>",
   "repeat": 1, "interval": 0.0}
The message goes into the live connection as if the program (to server) or
the server (to client) had sent it, and is logged with "injected": true.
"""

import asyncio

import json
import os
import time
from pathlib import Path

from mitmproxy import ctx


def _cache() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")


def _config() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def parse_pattern(text: str) -> list[int | None]:
    """Hex bytes, spaces allowed; '??' matches any byte."""
    compact = "".join(text.split())
    if len(compact) % 2:
        raise ValueError(f"odd number of hex digits: {text!r}")
    pairs = [compact[i : i + 2] for i in range(0, len(compact), 2)]
    return [None if pair == "??" else int(pair, 16) for pair in pairs]


def find(data: bytes, pattern: list[int | None]) -> int:
    """Index of the first match, or -1."""
    for start in range(len(data) - len(pattern) + 1):
        if all(p is None or data[start + i] == p for i, p in enumerate(pattern)):
            return start
    return -1


class Rule:
    def __init__(self, spec: dict):
        self.name = spec.get("name", "rule")
        self.direction = spec.get("direction", "both")
        if self.direction not in ("client", "server", "both"):
            raise ValueError(f"{self.name}: direction must be client, server or both")
        self.pattern = parse_pattern(spec["match"])
        if not self.pattern:
            raise ValueError(f"{self.name}: match is empty")
        self.action = spec.get("action", "drop")
        if self.action == "replace":
            self.replacement = bytes(b for b in parse_pattern(spec["replace"]) if b is not None)
        elif self.action != "drop":
            raise ValueError(f"{self.name}: action must be drop or replace")

    def apply(self, data: bytes, from_client: bool) -> bytes | None:
        """The changed message, or None if the rule does not apply."""
        if self.direction == ("server" if from_client else "client"):
            return None
        at = find(data, self.pattern)
        if at < 0:
            return None
        if self.action == "drop":
            return b""
        return data[:at] + self.replacement + data[at + len(self.pattern) :]


class Workbench:
    def __init__(self):
        self.log = None
        # Connections still open, by id, for injecting into.
        self.live = {}
        # Injected messages not yet seen in a message hook: (flow, from_client, bytes).
        self.expected = []
        self.watcher = None
        self.live_protocols = {}
        self.rules: list[Rule] = []
        self.rules_mtime = None

    def load(self, loader):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        loader.add_option("workbench_log", str, str(_cache() / "charon" / "streams" / f"{stamp}.jsonl"),
                          "Where Charon's workbench records messages")
        loader.add_option("workbench_rules", str, str(_config() / "charon" / "workbench.json"),
                          "Rules to drop or rewrite messages")
        loader.add_option("workbench_inject", str, str(_cache() / "charon" / "inject"),
                          "Where Charon puts messages to inject")

    def running(self):
        path = Path(ctx.options.workbench_log)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.log = path.open("a", buffering=1)
        ctx.log.info(f"Workbench: recording messages to {path}")
        self.watcher = asyncio.get_running_loop().create_task(self._watch())

    def done(self):
        if self.watcher:
            self.watcher.cancel()
        if self.log:
            self.log.close()

    def _write(self, **record):
        if self.log and not self.log.closed:
            self.log.write(json.dumps(record) + "\n")

    def _reload_rules(self):
        path = Path(ctx.options.workbench_rules)
        try:
            mtime = path.stat().st_mtime
        except FileNotFoundError:
            self.rules, self.rules_mtime = [], None
            return
        if mtime == self.rules_mtime:
            return
        self.rules_mtime = mtime
        try:
            self.rules = [Rule(spec) for spec in json.loads(path.read_text())]
            ctx.log.info(f"Workbench: {len(self.rules)} rules from {path}")
        except (ValueError, KeyError, TypeError) as error:
            self.rules = []
            ctx.log.error(f"Workbench: rules in {path} are invalid, none active: {error}")

    async def _watch(self):
        """Takes injection requests from the inject directory."""
        directory = Path(ctx.options.workbench_inject)
        directory.mkdir(parents=True, exist_ok=True)
        while True:
            await asyncio.sleep(0.1)
            for path in sorted(directory.glob("*.json")):
                try:
                    request = json.loads(path.read_text())
                except (OSError, ValueError) as error:
                    ctx.log.error(f"Workbench: cannot read request {path.name}: {error}")
                    request = None
                path.unlink(missing_ok=True)
                if request:
                    asyncio.get_running_loop().create_task(self._inject(request))

    async def _inject(self, request: dict):
        flow = self.live.get(request.get("flow"))
        if flow is None:
            self._write(event="inject_failed", flow=request.get("flow"), time=time.time(),
                        reason="connection not open")
            ctx.log.warn("Workbench: the connection to inject into is no longer open")
            return
        try:
            data = bytes.fromhex(request["data"])
            repeat = max(1, min(int(request.get("repeat", 1)), 10_000))
            interval = max(0.0, float(request.get("interval", 0)))
        except (KeyError, TypeError, ValueError) as error:
            ctx.log.error(f"Workbench: invalid request: {error}")
            return
        to_client = request.get("to") == "client"
        websocket = getattr(flow, "websocket", None)
        kind = "inject.websocket" if websocket else f"inject.{self.live_protocols[flow.id]}"
        for i in range(repeat):
            if flow.id not in self.live:
                break
            self.expected.append((flow.id, not to_client, data))
            if websocket:
                ctx.master.commands.call(kind, flow, to_client, data, False)
            else:
                ctx.master.commands.call(kind, flow, to_client, data)
            if i + 1 < repeat:
                await asyncio.sleep(interval)

    def _opened(self, flow, protocol: str):
        self.live[flow.id] = flow
        self.live_protocols[flow.id] = protocol
        server = flow.server_conn.address
        self._write(event="open", flow=flow.id, protocol=protocol, time=time.time(),
                    client=f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}",
                    server=f"{server[0]}:{server[1]}" if server else "?",
                    sni=flow.server_conn.sni)

    def _message(self, flow, message):
        key = (flow.id, message.from_client, message.content)
        if key in self.expected:
            self.expected.remove(key)
            self._write(event="message", flow=flow.id, time=message.timestamp,
                        from_client=message.from_client, data=message.content.hex(),
                        sent=None, rule=None, injected=True)
            return
        self._reload_rules()
        original = message.content
        changed_by = None
        for rule in self.rules:
            result = rule.apply(message.content, message.from_client)
            if result is not None:
                message.content = result
                changed_by = rule.name
                if not result:
                    break  # dropped
        self._write(event="message", flow=flow.id, time=message.timestamp,
                    from_client=message.from_client, data=original.hex(),
                    sent=message.content.hex() if changed_by else None, rule=changed_by)

    def tcp_start(self, flow):
        self._opened(flow, "tcp")

    def udp_start(self, flow):
        self._opened(flow, "udp")

    def websocket_start(self, flow):
        self._opened(flow, "websocket")

    def tcp_message(self, flow):
        self._message(flow, flow.messages[-1])

    def udp_message(self, flow):
        self._message(flow, flow.messages[-1])

    def websocket_message(self, flow):
        self._message(flow, flow.websocket.messages[-1])

    def _closed(self, flow):
        self.live.pop(flow.id, None)
        self.live_protocols.pop(flow.id, None)
        self._write(event="close", flow=flow.id, time=time.time())

    def tcp_end(self, flow):
        self._closed(flow)

    def tcp_error(self, flow):
        self._closed(flow)

    def udp_end(self, flow):
        self._closed(flow)

    def udp_error(self, flow):
        self._closed(flow)

    def websocket_end(self, flow):
        self._closed(flow)


addons = [Workbench()]
