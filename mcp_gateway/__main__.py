"""Command-line entry point: ``python3 -m mcp_gateway --config config.json``."""

import argparse
import signal
import sys
import threading

from .app import build_gateway
from .config import load_config
from .errors import ConfigError
from .server import GatewayHTTPServer
from .version import __version__


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mcp-gateway",
        description="A control plane in front of Model Context Protocol servers.",
    )
    parser.add_argument(
        "--config", "-c", default="config.json", help="path to the configuration file"
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate the configuration and exit without serving",
    )
    parser.add_argument("--version", action="version", version=f"mcp-gateway {__version__}")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print(f"configuration is valid: {len(config.enabled_upstreams)} upstream(s) enabled")
        return 0

    gateway = build_gateway(config)
    httpd = None
    try:
        gateway.start()
        try:
            httpd = GatewayHTTPServer((config.server.host, config.server.port), gateway)
        except OSError as exc:
            print(
                f"server error: could not listen on "
                f"{config.server.host}:{config.server.port}: {exc}",
                file=sys.stderr,
            )
            return 1
        print(
            f"mcp-gateway {__version__} listening on "
            f"http://{config.server.host}:{config.server.port}/mcp",
            file=sys.stderr,
        )

        shutdown_started = threading.Event()

        def _shutdown(signum, frame):
            # BaseServer.shutdown() must run in a different thread from
            # serve_forever(). Signal handlers run on the main thread, so calling it
            # directly here deadlocks the process instead of stopping it.
            if shutdown_started.is_set():
                return
            shutdown_started.set()
            threading.Thread(
                target=httpd.shutdown, name="mcp-gateway-shutdown", daemon=True
            ).start()

        signal.signal(signal.SIGINT, _shutdown)
        signal.signal(signal.SIGTERM, _shutdown)

        httpd.serve_forever()
    finally:
        if httpd is not None:
            httpd.server_close()
        gateway.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
