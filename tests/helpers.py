"""Shared test scaffolding.

The helpers here start a real gateway in-process: a real HTTP server bound to an
ephemeral port, proxying to a real stub upstream launched as a child process.
Tests therefore exercise the full path a production request takes rather than a
mock of it.
"""

import json
import os
import sys
import threading
import urllib.error
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from mcp_gateway.app import build_gateway  # noqa: E402
from mcp_gateway.config import from_dict  # noqa: E402
from mcp_gateway.server import GatewayHTTPServer  # noqa: E402


def stub_upstream(name="demo", env=None):
    """A config fragment for one stub upstream launched from this interpreter."""
    return {
        "name": name,
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "mcp_gateway.stub_server"],
        "env": env or {"PYTHONPATH": REPO_ROOT},
        "cwd": REPO_ROOT,
        "enabled": True,
    }


def base_config(**overrides):
    """A minimal valid config with a single stub upstream named ``demo``."""
    config = {
        "server": {"host": "127.0.0.1", "port": 0, "request_timeout_seconds": 10},
        "routing": {"namespace_separator": "__"},
        "upstreams": [stub_upstream()],
    }
    config.update(overrides)
    return config


class GatewayHarness:
    """Start a gateway and HTTP server for the duration of a ``with`` block."""

    def __init__(self, config_dict):
        self.config_dict = config_dict
        self.gateway = None
        self.httpd = None
        self._thread = None

    def __enter__(self):
        self.gateway = build_gateway(from_dict(self.config_dict))
        self.gateway.start()
        self.httpd = GatewayHTTPServer(("127.0.0.1", 0), self.gateway)
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.gateway is not None:
            self.gateway.stop()
        if self._thread is not None:
            self._thread.join(timeout=5)
        return False

    @property
    def base_url(self):
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def post_mcp(self, payload, headers=None):
        return http_request(
            "POST", self.base_url + "/mcp", body=payload, headers=headers
        )

    def get(self, path, headers=None):
        return http_request("GET", self.base_url + path, headers=headers)


def http_request(method, url, body=None, headers=None):
    """Return ``(status, parsed_body)`` for an HTTP call, decoding JSON bodies."""
    data = None
    request_headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, _decode(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _decode(exc.read())


def _decode(raw):
    if not raw:
        return None
    text = raw.decode("utf-8")
    try:
        return json.loads(text)
    except ValueError:
        return text


def call_tool_payload(name, arguments=None, msg_id=1):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }
