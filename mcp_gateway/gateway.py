"""The gateway core: routing, the unified catalog, and the call pipeline.

A single :class:`Gateway` owns the upstream connections and the optional
control-plane components (authenticator, policy engine, rate limiter, audit
log, redactor). The HTTP layer hands it parsed JSON-RPC messages together with a
resolved client identity and gets back JSON-RPC responses.

Components are optional. When a component is absent the corresponding stage is a
pass-through, which keeps the pipeline a single straight line regardless of how
much of the control plane a given deployment has turned on.
"""

import threading
import time

from . import jsonrpc
from .errors import UpstreamError
from .identity import PUBLIC_IDENTITY
from .upstream import StdioUpstream
from .version import PROTOCOL_VERSION, __version__


class Gateway:
    def __init__(self, config):
        self.config = config
        self.separator = config.routing.namespace_separator
        self.upstreams = {}
        for upstream_cfg in config.enabled_upstreams:
            self.upstreams[upstream_cfg.name] = StdioUpstream(
                upstream_cfg, timeout=config.server.request_timeout_seconds
            )

        # Optional control-plane components. They are attached during build()
        # based on configuration; a value of None means that stage is skipped.
        self.authenticator = None
        self.policy = None
        self.limiter = None
        self.audit = None
        self.redactor = None

        self._catalog = None
        self._index = None
        self._catalog_lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        for upstream in self.upstreams.values():
            upstream.start()

    def stop(self):
        for upstream in self.upstreams.values():
            upstream.stop()
        if self.audit is not None:
            self.audit.close()

    # -- routing and catalog ----------------------------------------------

    def _build_catalog(self):
        entries = []
        for server_name, upstream in self.upstreams.items():
            for tool in upstream.list_tools():
                original = tool.get("name")
                if not original:
                    continue
                namespaced = dict(tool)
                namespaced["name"] = f"{server_name}{self.separator}{original}"
                entries.append(
                    {"server": server_name, "original": original, "tool": namespaced}
                )
        return entries

    def catalog(self):
        """Return the unified tool catalog, building and caching it on demand."""
        with self._catalog_lock:
            if self._catalog is None:
                self._catalog = self._build_catalog()
                self._index = {entry["tool"]["name"]: entry for entry in self._catalog}
            return self._catalog

    def lookup(self, namespaced_name):
        """Return the catalog entry for a namespaced tool name, or None.

        The gateway routes only to tools it has discovered. An unknown name is
        rejected here rather than forwarded to an upstream, so the gateway never
        leaks an upstream's behaviour for a tool it does not expose.
        """
        self.catalog()
        if not isinstance(namespaced_name, str):
            return None
        return self._index.get(namespaced_name)

    # -- authentication helper used by the HTTP layer ----------------------

    def authenticate(self, headers):
        """Resolve a request's identity from its headers.

        Returns a ``(identity, error_message)`` pair. When authentication is
        disabled every request maps to the shared public identity.
        """
        if self.authenticator is None:
            return PUBLIC_IDENTITY, None
        return self.authenticator.authenticate(headers)

    # -- MCP dispatch ------------------------------------------------------

    def handle(self, message, identity):
        """Dispatch one JSON-RPC message. Returns a response dict, or None for
        notifications that take no reply."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return jsonrpc.error(
                message.get("id") if isinstance(message, dict) else None,
                jsonrpc.INVALID_REQUEST,
                "invalid JSON-RPC request",
            )

        method = message.get("method")
        msg_id = message.get("id")
        is_notification = jsonrpc.is_notification(message)

        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            if is_notification:
                return None
            return jsonrpc.error(msg_id, jsonrpc.INVALID_PARAMS, "params must be an object")

        if method == "initialize":
            reply = jsonrpc.success(
                msg_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "mcp-gateway", "version": __version__},
                },
            )
            return None if is_notification else reply
        if method == "ping":
            return None if is_notification else jsonrpc.success(msg_id, {})
        if method == "tools/list":
            tools = [
                entry["tool"]
                for entry in self.catalog()
                if self._is_visible(identity, entry)
            ]
            reply = jsonrpc.success(msg_id, {"tools": tools})
            return None if is_notification else reply
        if method == "tools/call":
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                if is_notification:
                    return None
                return jsonrpc.error(
                    msg_id,
                    jsonrpc.INVALID_PARAMS,
                    "tools/call arguments must be an object",
                )
            reply = self._call_tool(
                msg_id, identity, params.get("name"), arguments
            )
            return None if is_notification else reply
        if is_notification:
            return None
        return jsonrpc.error(msg_id, jsonrpc.METHOD_NOT_FOUND, f"method not found: {method}")

    def _is_visible(self, identity, entry):
        """Catalog visibility mirrors policy: a client only sees tools it may call."""
        if self.policy is None:
            return True
        return self.policy.allows(identity, entry["server"], entry["original"])

    def _call_tool(self, msg_id, identity, namespaced_name, arguments):
        entry = self.lookup(namespaced_name)
        if entry is None:
            self._record(identity, "?", str(namespaced_name), arguments, "not_found", 0,
                         "no such tool")
            return jsonrpc.error(
                msg_id, jsonrpc.METHOD_NOT_FOUND, f"unknown tool: {namespaced_name}"
            )
        server_name, original = entry["server"], entry["original"]

        if self.policy is not None and not self.policy.allows(identity, server_name, original):
            self._record(identity, server_name, original, arguments, "denied", 0,
                         "policy denied")
            return jsonrpc.error(msg_id, jsonrpc.FORBIDDEN, "access to this tool is not permitted")

        if self.limiter is not None:
            decision = self.limiter.check(identity.client_id, server_name, namespaced_name)
            if not decision.allowed:
                self._record(identity, server_name, original, arguments, decision.status, 0,
                             decision.reason)
                return jsonrpc.error(msg_id, decision.code, decision.reason)

        started = time.monotonic()
        try:
            result = self.upstreams[server_name].call_tool(original, arguments)
        except UpstreamError as exc:
            latency_ms = int((time.monotonic() - started) * 1000)
            self._record(identity, server_name, original, arguments, "error", latency_ms,
                         str(exc))
            return jsonrpc.error(
                msg_id, jsonrpc.UPSTREAM_ERROR, self._redact_text(str(exc))
            )

        latency_ms = int((time.monotonic() - started) * 1000)
        status = "error" if isinstance(result, dict) and result.get("isError") else "ok"
        self._record(identity, server_name, original, arguments, status, latency_ms, None)
        if status == "error" and self.redactor is not None:
            result = self.redactor.redact(result)
        return jsonrpc.success(msg_id, result)

    # -- helpers wired by later stages -------------------------------------

    def _record(self, identity, server_name, tool, arguments, status, latency_ms, error):
        if self.audit is not None:
            self.audit.record(
                client_id=identity.client_id,
                server=server_name,
                tool=tool,
                arguments=arguments,
                status=status,
                latency_ms=latency_ms,
                error=error,
            )

    def _redact_text(self, text):
        if self.redactor is None:
            return text
        return self.redactor.redact_text(text)
