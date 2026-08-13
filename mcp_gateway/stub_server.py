"""A small but real MCP server that speaks stdio.

It exists for two reasons: to give the gateway something concrete to proxy in
the test suite and in the Docker quickstart, and to exercise the parts of the
gateway that only matter when an upstream actually returns data, fails, or hands
back secret-looking values. It implements the slice of MCP the gateway uses:
the initialize handshake, tools/list, and tools/call.

Run it directly with ``python3 -m mcp_gateway.stub_server``.
"""

import json
import sys

from .version import PROTOCOL_VERSION

TOOLS = [
    {
        "name": "echo",
        "description": "Return the supplied text unchanged.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "add",
        "description": "Add two numbers and return the sum.",
        "inputSchema": {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
        },
    },
    {
        "name": "reveal_token",
        "description": "Return a sample credential string. Used to demonstrate redaction.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "boom",
        "description": "Always fail. Used to demonstrate error handling and auditing.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _ok(msg_id, result):
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _err(msg_id, code, message):
    if "Next:" not in message:
        if code == -32602:
            action = "send arguments as an object matching the selected tool schema"
        elif code == -32601:
            action = "call tools/list and retry with a listed method or tool"
        else:
            action = "correct the request or stub configuration, then retry"
        message = f"{message.rstrip('.')}. Next: {action}."
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _text(value):
    return {"content": [{"type": "text", "text": str(value)}]}


def _call_tool(msg_id, name, args):
    if name == "echo":
        return _ok(msg_id, _text(args.get("text", "")))
    if name == "add":
        try:
            total = float(args["a"]) + float(args["b"])
        except (KeyError, TypeError, ValueError):
            return _err(msg_id, -32602, "add requires numeric 'a' and 'b'")
        if total.is_integer():
            total = int(total)
        return _ok(msg_id, _text(total))
    if name == "reveal_token":
        return _ok(msg_id, _text("api_key=sk-live-3f9a2b8c7d6e5f4a3b2c1d0e9f8a7b6c"))
    if name == "boom":
        return _err(msg_id, -32000, "intentional upstream failure")
    return _err(msg_id, -32601, f"unknown tool: {name}")


def handle(message):
    if not isinstance(message, dict):
        return _err(None, -32600, "request must be a JSON-RPC object")
    method = message.get("method")
    msg_id = message.get("id")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return _err(msg_id, -32602, "params must be an object")

    if method == "initialize":
        return _ok(
            msg_id,
            {
                "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "stub-upstream", "version": "1.0.0"},
            },
        )
    if msg_id is None:
        # Notification (for example notifications/initialized). No reply.
        return None
    if method == "ping":
        return _ok(msg_id, {})
    if method == "tools/list":
        return _ok(msg_id, {"tools": TOOLS})
    if method == "tools/call":
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _err(msg_id, -32602, "tools/call arguments must be an object")
        return _call_tool(msg_id, params.get("name"), arguments)
    return _err(msg_id, -32601, f"method not found: {method}")


def main():
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                print(
                    "stub input error: invalid JSON. Next: send one newline-delimited "
                    "JSON-RPC 2.0 object, then retry.",
                    file=sys.stderr,
                )
                continue
            try:
                reply = handle(message)
            except Exception:
                reply = _err(
                    message.get("id") if isinstance(message, dict) else None,
                    -32603,
                    "stub could not complete the request",
                )
            if reply is not None:
                try:
                    sys.stdout.write(json.dumps(reply) + "\n")
                    sys.stdout.flush()
                except (BrokenPipeError, OSError):
                    print(
                        "stub output error: stdout closed. Next: restart the caller and stub, "
                        "then retry.",
                        file=sys.stderr,
                    )
                    return 1
    except (OSError, UnicodeError):
        print(
            "stub input error: stdin could not be read. Next: restart the caller and stub, "
            "then retry.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
