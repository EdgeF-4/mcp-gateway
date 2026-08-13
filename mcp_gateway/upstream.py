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
        try:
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
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise UpstreamError(
                f"upstream '{self.name}' could not start: {exc}. Next: verify its command, "
                "arguments, environment and working directory, then rerun --check-config "
                "and restart the gateway"
            ) from None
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
        self._require_object(result, "initialize result")
        negotiated = result.get("protocolVersion")
        if negotiated != PROTOCOL_VERSION:
            self.stop()
            raise UpstreamError(
                f"upstream '{self.name}' selected unsupported protocol version "
                f"'{negotiated}' (expected '{PROTOCOL_VERSION}'). Next: configure the "
                f"upstream for MCP {PROTOCOL_VERSION} or disable it, then restart the gateway"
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
            self._require_object(result, "tools/list result")
            page = result.get("tools", [])
            if not isinstance(page, list):
                raise self._protocol_error("tools/list field 'tools' is not a list")
            for index, tool in enumerate(page):
                if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                    raise self._protocol_error(
                        f"tools/list item {index} is not a tool object with a string name"
                    )
            tools.extend(page)
            cursor = result.get("nextCursor")
            if cursor is None:
                return tools
            if not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
                raise self._protocol_error("tools/list returned an invalid or repeated cursor")
            seen_cursors.add(cursor)

    def call_tool(self, name, arguments):
        result = self._request(
            "tools/call", {"name": name, "arguments": arguments or {}}
        )
        self._require_object(result, "tools/call result")
        return result

    # -- transport ---------------------------------------------------------

    def _reader_loop(self):
        stdout = self._proc.stdout if self._proc is not None else None
        if stdout is None:
            self._fail_pending(
                f"upstream '{self.name}' has no stdout pipe. Next: fix the upstream "
                "process configuration, then restart the gateway"
            )
            return
        try:
            for line in stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except (ValueError, UnicodeError):
                    self._fail_pending(
                        str(self._protocol_error("stdout contained invalid JSON"))
                    )
                    continue
                if not isinstance(message, dict):
                    self._fail_pending(
                        str(self._protocol_error("a JSON-RPC response is not an object"))
                    )
                    continue
                if message.get("jsonrpc") != "2.0":
                    self._fail_pending(
                        str(self._protocol_error("a response does not declare jsonrpc 2.0"))
                    )
                    continue
                msg_id = message.get("id")
                if msg_id is None:
                    # Server-initiated notification; nothing in flight expects it.
                    continue
                if isinstance(msg_id, bool) or not isinstance(msg_id, (int, float, str)):
                    self._fail_pending(
                        str(self._protocol_error("a response has an invalid request id"))
                    )
                    continue
                with self._pending_lock:
                    pending = self._pending.pop(msg_id, None)
                if pending is not None:
                    pending.set(message)
        except Exception:
            # A pipe decode/read failure must wake callers without printing an
            # unhandled reader-thread traceback that gives them no recovery.
            self._fail_pending(
                f"upstream '{self.name}' stdout could not be read. Next: inspect the "
                "upstream process and MCP stdio framing, then restart the gateway"
            )
        finally:
            # The process exited or its pipe closed. Release every waiter so no
            # caller blocks forever on a response that can never arrive.
            self._fail_pending(
                f"upstream '{self.name}' closed its stdout. Next: inspect why the upstream "
                "stopped, restart it and the gateway, then retry"
            )

    def _request(self, method, params):
        if self._proc is None:
            raise UpstreamError(
                f"upstream '{self.name}' is not started. Next: start the gateway and confirm "
                "the upstream initialises successfully before retrying"
            )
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
                if self._proc.stdin is None:
                    raise BrokenPipeError("stdin pipe is unavailable")
                self._proc.stdin.write(payload + "\n")
                self._proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                with self._pending_lock:
                    self._pending.pop(msg_id, None)
                raise UpstreamError(
                    f"upstream '{self.name}' write failed: {exc}. Next: inspect why the "
                    "upstream stopped accepting stdio, restart it and the gateway, then retry"
                ) from None

        message = pending.wait(self.timeout)
        if message is None:
            with self._pending_lock:
                self._pending.pop(msg_id, None)
            raise UpstreamError(
                f"upstream '{self.name}' timed out after {self.timeout}s on {method}. Next: "
                "check the upstream's health and logs, then retry or raise "
                "server.request_timeout_seconds only if that latency is expected"
            )

        if not isinstance(message, dict):
            raise self._protocol_error(f"{method} returned a non-object response")
        if message.get("jsonrpc") != "2.0":
            raise self._protocol_error(f"{method} returned a response without jsonrpc 2.0")
        err = message.get("error")
        if err is not None:
            if not isinstance(err, dict):
                raise self._protocol_error(f"{method} returned a non-object error")
            detail = err.get("message")
            if not isinstance(detail, str) or not detail:
                detail = "upstream returned an error without a message"
            raise UpstreamError(
                f"upstream '{self.name}' rejected {method}: {detail}. Next: inspect the "
                "upstream's logs and configuration, correct the reported failure, then retry",
                code=err.get("code"),
            )
        if "result" not in message:
            raise self._protocol_error(f"{method} returned neither result nor error")
        return message["result"]

    def _notify(self, method, params=None):
        if self._proc is None:
            raise UpstreamError(
                f"upstream '{self.name}' is not started. Next: start the gateway and confirm "
                "the upstream initialises successfully before sending notifications"
            )
        with self._write_lock:
            payload = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                payload["params"] = params
            try:
                if self._proc.stdin is None:
                    raise BrokenPipeError("stdin pipe is unavailable")
                self._proc.stdin.write(json.dumps(payload) + "\n")
                self._proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise UpstreamError(
                    f"upstream '{self.name}' notification write failed: {exc}. Next: inspect "
                    "why the upstream stopped accepting stdio, restart it and the gateway, "
                    "then retry"
                ) from None

    def _fail_pending(self, message):
        """Wake every in-flight request with one actionable transport failure."""
        with self._pending_lock:
            stragglers = list(self._pending.values())
            self._pending.clear()
        failure = {"jsonrpc": "2.0", "error": {"code": UPSTREAM_ERROR, "message": message}}
        for pending in stragglers:
            pending.set(failure)

    def _protocol_error(self, detail):
        return UpstreamError(
            f"upstream '{self.name}' returned an invalid MCP response: {detail}. Next: "
            "inspect the upstream's MCP version and stdio framing, fix or upgrade it, then "
            "restart the gateway"
        )

    def _require_object(self, value, label):
        if not isinstance(value, dict):
            raise self._protocol_error(f"{label} is not an object")
