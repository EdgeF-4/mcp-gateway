"""Minimal helpers for building and inspecting JSON-RPC 2.0 messages.

MCP rides on JSON-RPC 2.0. The gateway only needs a small, dependency-free set
of helpers to construct responses and to classify the error conditions it cares
about, so that is all this module provides.
"""

JSONRPC_VERSION = "2.0"

# Standard JSON-RPC 2.0 error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# Gateway specific codes, drawn from the implementation-defined server range
# (-32000 to -32099). Clients can rely on these to tell apart the policy
# decisions the gateway makes from genuine upstream failures.
UNAUTHORIZED = -32001
FORBIDDEN = -32002
RATE_LIMITED = -32003
QUOTA_EXCEEDED = -32004
UPSTREAM_ERROR = -32010


_NEXT_ACTION = {
    PARSE_ERROR: "send valid UTF-8 JSON",
    INVALID_REQUEST: "send one valid JSON-RPC 2.0 request object",
    METHOD_NOT_FOUND: "call tools/list and retry with a listed method or namespaced tool",
    INVALID_PARAMS: "send params as a JSON object matching the selected method",
    INTERNAL_ERROR: (
        "retry once; if it repeats, ask the operator to run the full test suite and inspect "
        "gateway health"
    ),
    UNAUTHORIZED: "send X-API-Key or Authorization with a configured credential",
    FORBIDDEN: "ask the operator to allow this namespaced tool for your client or role",
    RATE_LIMITED: "wait for the configured bucket to refill, then retry",
    QUOTA_EXCEEDED: "wait for the rolling 24-hour window or ask the operator to raise the quota",
    UPSTREAM_ERROR: "check that the named upstream is running and healthy, then retry",
}


def success(msg_id, result):
    """Build a JSON-RPC success response."""
    return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "result": result}


def error(msg_id, code, message, data=None):
    """Build a JSON-RPC error response with a concrete recovery action."""
    action = _NEXT_ACTION.get(
        code,
        "retry once; if it repeats, ask the operator to run the full test suite and inspect gateway health",
    )
    if "Next:" not in message:
        message = f"{message.rstrip('.')}. Next: {action}."
    body = {"code": code, "message": message}
    if data is not None:
        body["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "error": body}


def request(method, params=None, msg_id=None):
    """Build a JSON-RPC request (or a notification when ``msg_id`` is None)."""
    msg = {"jsonrpc": JSONRPC_VERSION, "method": method}
    if params is not None:
        msg["params"] = params
    if msg_id is not None:
        msg["id"] = msg_id
    return msg


def is_notification(msg):
    """A JSON-RPC message with no ``id`` is a notification and gets no reply."""
    return isinstance(msg, dict) and "id" not in msg
