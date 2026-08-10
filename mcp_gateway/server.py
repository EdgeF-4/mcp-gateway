"""The HTTP front door.

Clients reach the gateway by POSTing JSON-RPC to ``/mcp``. Operational endpoints
(``/healthz`` and, once auditing is enabled, ``/audit``) are served alongside it.
A threaded server is enough here: the work is I/O bound on the upstream
processes, and the upstream client already demultiplexes concurrent calls.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlparse

from . import jsonrpc


class GatewayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, gateway):
        self.gateway = gateway
        super().__init__(address, GatewayRequestHandler)


class GatewayRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mcp-gateway"

    # Silence the default per-request stderr logging. The audit log is the
    # gateway's record of activity, not the HTTP access log.
    def log_message(self, *args):
        return

    @property
    def gateway(self):
        return self.server.gateway

    # -- helpers -----------------------------------------------------------

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _declared_length(self):
        try:
            return int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            return 0

    def _read_body(self, max_bytes):
        length = self._declared_length()
        if length <= 0:
            return b""
        # Clamp the read even when the declared length is within the limit, so a
        # client that under-declares Content-Length cannot stream past the cap.
        return self.rfile.read(min(length, max_bytes))

    def _reject_untrusted_origin(self):
        """Reject browser-originated requests unless explicitly allowed.

        Command-line and server-to-server clients normally omit ``Origin`` and
        continue to work. Denying unlisted origins closes the DNS-rebinding path
        to a gateway bound to a local interface.
        """
        origin = self.headers.get("Origin")
        if origin is None or origin in self.gateway.config.server.allowed_origins:
            return False
        self._send_json(403, {"error": "origin not allowed"})
        return True

    # -- routing -----------------------------------------------------------

    def do_GET(self):
        if self._reject_untrusted_origin():
            return
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if path == "/audit":
            self._handle_audit_query()
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self._reject_untrusted_origin():
            return
        path = urlparse(self.path).path
        if path == "/mcp":
            self._handle_mcp()
            return
        self._send_json(404, {"error": "not found"})

    # -- MCP endpoint ------------------------------------------------------

    def _handle_mcp(self):
        # Reject an oversized request from its declared length before doing any
        # authentication work or reading the body into memory.
        max_body = self.gateway.config.server.max_body_bytes
        if self._declared_length() > max_body:
            self._send_json(
                413,
                jsonrpc.error(
                    None, jsonrpc.INVALID_REQUEST, "request body exceeds the configured limit"
                ),
            )
            return

        identity, auth_error = self.gateway.authenticate(self.headers)
        if identity is None:
            self._send_json(
                401,
                jsonrpc.error(None, jsonrpc.UNAUTHORIZED, auth_error or "unauthorized"),
            )
            return

        raw = self._read_body(max_body)
        try:
            message = json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, jsonrpc.error(None, jsonrpc.PARSE_ERROR, "invalid JSON"))
            return
        if message is None:
            self._send_json(
                400, jsonrpc.error(None, jsonrpc.INVALID_REQUEST, "empty request body")
            )
            return

        if isinstance(message, list):
            if not message:
                self._send_json(
                    200,
                    jsonrpc.error(
                        None, jsonrpc.INVALID_REQUEST, "an empty JSON-RPC batch is invalid"
                    ),
                )
                return
            responses = []
            for item in message:
                reply = self.gateway.handle(item, identity)
                if reply is not None:
                    responses.append(reply)
            # A batch made entirely of notifications gets an empty 204.
            if not responses:
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(200, responses)
            return

        reply = self.gateway.handle(message, identity)
        if reply is None:
            self.send_response(204)
            self.end_headers()
            return
        self._send_json(200, reply)

    # -- audit endpoint (active once the audit component is attached) -------

    def _handle_audit_query(self):
        audit = self.gateway.audit
        if audit is None:
            self._send_json(404, {"error": "audit logging is not enabled"})
            return

        identity, auth_error = self.gateway.authenticate(self.headers)
        if identity is None:
            self._send_json(401, {"error": auth_error or "unauthorized"})
            return
        if not audit.is_admin(identity):
            self._send_json(403, {"error": "admin role required"})
            return

        params = dict(parse_qsl(urlparse(self.path).query))
        try:
            limit = int(params.pop("limit", "100"))
        except (TypeError, ValueError):
            limit = 100
        try:
            rows = audit.query(filters=params, limit=limit)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, {"count": len(rows), "events": rows})
