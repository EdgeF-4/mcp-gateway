"""One-command proof of the gateway's documented custom HTTP workflow.

The demo starts the bundled stdio server, binds the HTTP front door to an
available loopback port, exercises the control pipeline, and shuts everything
down. Credentials are generated in memory and are never printed.
"""

import json
import secrets
import sys
import threading
import urllib.error
import urllib.request

from .app import build_gateway
from .auth import sha256_hex
from .config import from_dict
from .redaction import PLACEHOLDER
from .server import GatewayHTTPServer


def _demo_config(reader_key, operator_key):
    return {
        "server": {
            "host": "127.0.0.1",
            "port": 0,
            "request_timeout_seconds": 10,
            "max_body_bytes": 1048576,
            "allowed_origins": [],
        },
        "routing": {"namespace_separator": "__"},
        "upstreams": [
            {
                "name": "demo",
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-m", "mcp_gateway.stub_server"],
                "env": {},
                "cwd": None,
                "enabled": True,
            }
        ],
        "auth": {
            "enabled": True,
            "api_keys": [
                {
                    "client_id": "demo-reader",
                    "key_sha256": sha256_hex(reader_key),
                    "roles": ["reader"],
                },
                {
                    "client_id": "demo-operator",
                    "key_sha256": sha256_hex(operator_key),
                    "roles": ["operator"],
                },
            ],
        },
        "policy": {
            "default": "deny",
            "rules": [
                {
                    "client_id": "demo-reader",
                    "allow": ["demo__echo", "demo__add"],
                    "deny": [],
                },
                {
                    "client_id": "demo-operator",
                    "allow": ["demo__*"],
                    "deny": [],
                },
            ],
        },
        "rate_limits": {
            "enabled": True,
            "default": {"per_minute": 600, "burst": 20},
            "per_client": {},
            "per_tool": {},
            "quotas": {},
        },
        "audit": {
            "enabled": True,
            "database_path": ":memory:",
            "redact": True,
            "admin_roles": ["operator"],
        },
    }


def _request(method, url, key=None, payload=None, raw=None):
    headers = {}
    if key is not None:
        headers["X-API-Key"] = key
    data = raw
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, _decode(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _decode(exc.read())


def _decode(raw):
    if not raw:
        return None
    return json.loads(raw.decode("utf-8"))


def _rpc(method, msg_id, params=None):
    request = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        request["params"] = params
    return request


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run_demo(show_failures=False, output=None):
    """Run the documented proof and return a process-style status code."""
    output = output or sys.stdout
    reader_key = "demo-reader-" + secrets.token_urlsafe(24)
    operator_key = "demo-operator-" + secrets.token_urlsafe(24)
    gateway = build_gateway(from_dict(_demo_config(reader_key, operator_key)))
    httpd = None
    thread = None

    try:
        gateway.start()
        httpd = GatewayHTTPServer(("127.0.0.1", 0), gateway)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        host, port = httpd.server_address
        base_url = f"http://{host}:{port}"

        status, health = _request("GET", base_url + "/healthz")
        _require(status == 200 and health == {"status": "ok"}, "health check failed")
        print("PASS health endpoint", file=output)

        status, catalog = _request(
            "POST", base_url + "/mcp", reader_key, _rpc("tools/list", 1)
        )
        names = {tool["name"] for tool in catalog.get("result", {}).get("tools", [])}
        _require(status == 200 and names == {"demo__echo", "demo__add"},
                 "policy-filtered catalog failed")
        print("PASS authentication and policy-filtered catalog", file=output)

        sensitive_value = secrets.token_urlsafe(24)
        status, called = _request(
            "POST",
            base_url + "/mcp",
            reader_key,
            _rpc(
                "tools/call",
                2,
                {
                    "name": "demo__echo",
                    "arguments": {"text": "hello", "api_key": sensitive_value},
                },
            ),
        )
        text = called.get("result", {}).get("content", [{}])[0].get("text")
        _require(status == 200 and text == "hello", "namespaced tool call failed")
        print("PASS namespaced tool call", file=output)

        status, audit = _request("GET", base_url + "/audit", operator_key)
        events = audit.get("events", [])
        redacted = any(
            event.get("tool") == "echo"
            and event.get("arguments", {}).get("api_key") == PLACEHOLDER
            for event in events
        )
        _require(status == 200 and redacted, "redacted audit query failed")
        print("PASS redacted audit trail", file=output)

        failures = []
        status, missing_auth = _request(
            "POST", base_url + "/mcp", payload=_rpc("tools/list", 3)
        )
        failures.append(("missing credential", status, missing_auth["error"]["message"]))

        status, invalid_json = _request(
            "POST", base_url + "/mcp", reader_key, raw=b"{"
        )
        failures.append(("invalid JSON", status, invalid_json["error"]["message"]))

        status, denied = _request(
            "POST",
            base_url + "/mcp",
            reader_key,
            _rpc(
                "tools/call",
                4,
                {"name": "demo__boom", "arguments": {}},
            ),
        )
        failures.append(("policy denial", status, denied["error"]["message"]))

        _require(
            all("Next:" in message for _, _, message in failures),
            "a client error did not include a next action",
        )
        print("PASS actionable client errors", file=output)
        if show_failures:
            for name, status, message in failures:
                print(f"FAILURE {name}: HTTP {status}: {message}", file=output)

        print(
            "SCOPE custom synchronous HTTP transport with legacy 2024-11-05 methods",
            file=output,
        )
        print("NOT VERIFIED current standard client interoperability", file=output)
        return 0
    except Exception as exc:
        print(
            f"DEMO FAILED: {exc}. Next: run the full test command from the README.",
            file=output,
        )
        return 1
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        gateway.stop()
        if thread is not None:
            thread.join(timeout=5)
