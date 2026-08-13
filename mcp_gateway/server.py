"""The HTTP front door.

Clients reach the gateway by POSTing JSON-RPC to ``/mcp``. Operational endpoints
(``/healthz`` and, once auditing is enabled, ``/audit``) are served alongside it.
A threaded server is enough here: the work is I/O bound on the upstream
processes, and the upstream client already demultiplexes concurrent calls.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlparse

from . import jsonrpc
from .errors import AuditError, UpstreamError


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

    def send_error(self, code, message=None, explain=None):
        """Replace stdlib HTML failures with one actionable JSON response."""
        actions = {
            400: "send a valid HTTP/1.1 request and retry",
            414: "shorten the request target and retry",
            431: "reduce the request headers and retry",
            501: "use GET for /healthz or /audit, or POST for /mcp",
        }
        description = message or self.responses.get(code, ("HTTP request failed",))[0]
        self._send_error(
            code,
            description,
            actions.get(code, "correct the HTTP request and retry against a documented endpoint"),
        )

    @property
    def gateway(self):
        return self.server.gateway

    # -- helpers -----------------------------------------------------------

    def _send_json(self, status, payload):
        try:
            body = json.dumps(payload).encode("utf-8")
        except (TypeError, ValueError):
            status = 500
            body = json.dumps(
                {
                    "error": (
                        "gateway response could not be encoded. Next: retry once; if it "
                        "repeats, ask the operator to run the test suite and inspect the "
                        "upstream response"
                    )
                }
            ).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            # The caller is gone, so there is no recipient for a recovery
            # response. Suppress BaseHTTPRequestHandler's raw thread traceback.
            return

    def _send_error(self, status, message, action):
        """Send a plain HTTP error whose message tells the caller what to do."""
        if "Next:" not in message:
            message = f"{message.rstrip('.')}. Next: {action}."
        self._send_json(status, {"error": message})

    def _send_empty(self, status):
        try:
            self.send_response(status)
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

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

    def _parsed_target(self):
        try:
            return urlparse(self.path)
        except ValueError:
            self._send_error(
                400,
                "request target is malformed",
                "send an origin-form path such as /mcp, /audit, or /healthz, then retry",
            )
            return None

    def _gateway_reply(self, message, identity):
        """Keep component failures inside the JSON-RPC response boundary."""
        msg_id = message.get("id") if isinstance(message, dict) else None
        notification = jsonrpc.is_notification(message)
        try:
            return self.gateway.handle(message, identity)
        except UpstreamError as exc:
            detail = self.gateway._redact_text(str(exc))
            if notification:
                print(
                    "notification failed because an upstream was unavailable. Next: check "
                    "the configured upstreams, restart the failed process and gateway, then retry.",
                    file=sys.stderr,
                )
                return None
            return jsonrpc.error(msg_id, jsonrpc.UPSTREAM_ERROR, detail)
        except AuditError as exc:
            detail = self.gateway._redact_text(str(exc))
            if notification:
                print(detail, file=sys.stderr)
                return None
            return jsonrpc.error(msg_id, jsonrpc.INTERNAL_ERROR, detail)
        except Exception:
            if notification:
                print(
                    "notification could not be completed. Next: run the full test suite, "
                    "inspect gateway health, then retry once the fault is fixed.",
                    file=sys.stderr,
                )
                return None
            return jsonrpc.error(
                msg_id,
                jsonrpc.INTERNAL_ERROR,
                "gateway could not complete the request",
            )

    def _reject_untrusted_origin(self):
        """Reject browser-originated requests unless explicitly allowed.

        Command-line and server-to-server clients normally omit ``Origin`` and
        continue to work. Denying unlisted origins closes the DNS-rebinding path
        to a gateway bound to a local interface.
        """
        origin = self.headers.get("Origin")
        if origin is None or origin in self.gateway.config.server.allowed_origins:
            return False
        self._send_error(
            403,
            "origin not allowed",
            "add the exact Origin to server.allowed_origins or omit Origin for a non-browser client",
        )
        return True

    # -- routing -----------------------------------------------------------

    def do_GET(self):
        if self._reject_untrusted_origin():
            return
        parsed = self._parsed_target()
        if parsed is None:
            return
        path = parsed.path
        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if path == "/audit":
            self._handle_audit_query(parsed)
            return
        self._send_error(
            404,
            "endpoint not found",
            "use GET /healthz, GET /audit, or POST /mcp",
        )

    def do_POST(self):
        if self._reject_untrusted_origin():
            return
        parsed = self._parsed_target()
        if parsed is None:
            return
        path = parsed.path
        if path == "/mcp":
            self._handle_mcp()
            return
        self._send_error(
            404,
            "endpoint not found",
            "use GET /healthz, GET /audit, or POST /mcp",
        )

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

        try:
            identity, auth_error = self.gateway.authenticate(self.headers)
        except Exception:
            self._send_error(
                503,
                "authentication service could not validate credentials",
                "verify the configured JWKS path or URL and authentication inputs, then retry",
            )
            return
        if identity is None:
            self._send_json(
                401,
                jsonrpc.error(None, jsonrpc.UNAUTHORIZED, auth_error or "unauthorized"),
            )
            return

        try:
            raw = self._read_body(max_body)
        except (OSError, TimeoutError):
            self._send_error(
                400,
                "request body could not be read",
                "reconnect, send the complete body with an accurate Content-Length, then retry",
            )
            return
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
                reply = self._gateway_reply(item, identity)
                if reply is not None:
                    responses.append(reply)
            # A batch made entirely of notifications gets an empty 204.
            if not responses:
                self._send_empty(204)
                return
            self._send_json(200, responses)
            return

        reply = self._gateway_reply(message, identity)
        if reply is None:
            self._send_empty(204)
            return
        self._send_json(200, reply)

    # -- audit endpoint (active once the audit component is attached) -------

    def _handle_audit_query(self, parsed_target=None):
        audit = self.gateway.audit
        if audit is None:
            self._send_error(
                404,
                "audit logging is not enabled",
                "set audit.enabled to true, validate the config, and restart the gateway",
            )
            return

        try:
            identity, auth_error = self.gateway.authenticate(self.headers)
        except Exception:
            self._send_error(
                503,
                "authentication service could not validate credentials",
                "verify the configured JWKS path or URL and authentication inputs, then retry",
            )
            return
        if identity is None:
            self._send_error(
                401,
                auth_error or "unauthorized",
                "send X-API-Key or Authorization with a configured credential",
            )
            return
        if not audit.is_admin(identity):
            self._send_error(
                403,
                "admin role required",
                "use a credential whose identity has a role listed in audit.admin_roles",
            )
            return

        if parsed_target is None:
            parsed_target = self._parsed_target()
            if parsed_target is None:
                return
        params = dict(parse_qsl(parsed_target.query))
        try:
            limit = int(params.pop("limit", "100"))
        except (TypeError, ValueError):
            limit = 100
        try:
            rows = audit.query(filters=params, limit=limit)
        except ValueError as exc:
            self._send_error(
                400,
                str(exc),
                "use only client, server, tool, status, since, until, and limit query fields",
            )
            return
        except AuditError as exc:
            self._send_error(
                503,
                str(exc),
                "verify the audit database is readable and healthy, restart the gateway, then retry",
            )
            return
        self._send_json(200, {"count": len(rows), "events": rows})
