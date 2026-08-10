"""Client for a single upstream MCP server spoken over stdio.

An upstream is a long-lived child process that exchanges newline-delimited
JSON-RPC messages on its standard input and output, which is the most common
MCP server transport. A dedicated reader thread demultiplexes responses by their
request id, so many gateway worker threads can share one upstream connection
safely without blocking each other.
"""

import json
import os
import subprocess
import threading

from .errors import UpstreamError
from .jsonrpc import UPSTREAM_ERROR
from .version import PROTOCOL_VERSION, __version__


class _Pending:
    """A single in-flight request waiting for its matching response."""

    __slots__ = ("_event", "_message")

    def __init__(self):
        self._event = threading.Event()
        self._message = None

    def set(self, message):
        self._message = message
        self._event.set()

    def wait(self, timeout):
        if self._event.wait(timeout):
            return self._message
        return None


class StdioUpstream:
    def __init__(self, config, timeout=30.0):
        self.config = config
        self.name = config.name
        self.timeout = timeout
        self._proc = None
        self._write_lock = threading.Lock()
        self._next_id = 0
        self._pending = {}
        self._pending_lock = threading.Lock()
        self._reader = None
        self._started = False
        self.server_info = None
        self.capabilities = None

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        if self._started:
            return
        env = dict(os.environ)
        env.update(self.config.env or {})
        self._proc = subprocess.Popen(
            [self.config.command, *self.config.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=self.config.cwd,
            text=True,
            bufsize=1,
        )
        self._reader = threading.Thread(
            target=self._reader_loop, name=f"upstream-{self.name}", daemon=True
        )
        self._reader.start()

        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-gateway", "version": __version__},
            },
        )
        negotiated = result.get("protocolVersion")
        if negotiated != PROTOCOL_VERSION:
            self.stop()
            raise UpstreamError(
                f"upstream '{self.name}' selected unsupported protocol version "
                f"'{negotiated}' (expected '{PROTOCOL_VERSION}')"
            )
        self.server_info = result.get("serverInfo")
        self.capabilities = result.get("capabilities")
        self._notify("notifications/initialized")
        self._started = True

    def stop(self):
        if self._proc is None:
            return
        proc = self._proc
        # Closing stdin signals EOF to the child; terminate then ensures exit.
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        # The reader loop ends on stdout EOF once the child has exited; join it
        # before closing stdout so the two threads never race on the pipe.
        if self._reader is not None:
            self._reader.join(timeout=5)
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        self._started = False

    # -- public calls ------------------------------------------------------

    def list_tools(self):
        tools = []
        cursor = None
        seen_cursors = set()
        while True:
            params = {"cursor": cursor} if cursor is not None else {}
            result = self._request("tools/list", params)
            page = result.get("tools", [])
            if isinstance(page, list):
                tools.extend(page)
            cursor = result.get("nextCursor")
            if cursor is None:
                return tools
            if not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
                raise UpstreamError(
                    f"upstream '{self.name}' returned an invalid tools/list cursor"
                )
            seen_cursors.add(cursor)

    def call_tool(self, name, arguments):
        return self._request("tools/call", {"name": name, "arguments": arguments or {}})

    # -- transport ---------------------------------------------------------

    def _reader_loop(self):
        stdout = self._proc.stdout
        try:
            for line in stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                msg_id = message.get("id")
                if msg_id is None:
                    # Server-initiated notification; nothing in flight expects it.
                    continue
                with self._pending_lock:
                    pending = self._pending.pop(msg_id, None)
                if pending is not None:
                    pending.set(message)
        finally:
            # The process exited or its pipe closed. Release every waiter so no
            # caller blocks forever on a response that can never arrive.
            with self._pending_lock:
                stragglers = list(self._pending.values())
                self._pending.clear()
            for pending in stragglers:
                pending.set({"error": {"code": UPSTREAM_ERROR, "message": "upstream closed"}})

    def _request(self, method, params):
        if self._proc is None:
            raise UpstreamError(f"upstream '{self.name}' is not started")
        pending = _Pending()
        with self._write_lock:
            self._next_id += 1
            msg_id = self._next_id
            with self._pending_lock:
                self._pending[msg_id] = pending
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}
            )
            try:
                self._proc.stdin.write(payload + "\n")
                self._proc.stdin.flush()
            except (BrokenPipeError, ValueError) as exc:
                with self._pending_lock:
                    self._pending.pop(msg_id, None)
                raise UpstreamError(f"upstream '{self.name}' write failed: {exc}")

        message = pending.wait(self.timeout)
        if message is None:
            with self._pending_lock:
                self._pending.pop(msg_id, None)
            raise UpstreamError(
                f"upstream '{self.name}' timed out after {self.timeout}s on {method}"
            )

        err = message.get("error")
        if err:
            raise UpstreamError(err.get("message", "upstream error"), code=err.get("code"))
        return message.get("result", {})

    def _notify(self, method, params=None):
        if self._proc is None:
            return
        with self._write_lock:
            payload = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                payload["params"] = params
            try:
                self._proc.stdin.write(json.dumps(payload) + "\n")
                self._proc.stdin.flush()
            except (BrokenPipeError, ValueError):
                pass
