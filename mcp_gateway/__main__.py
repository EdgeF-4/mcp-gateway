"""Command-line entry point: ``python3 -m mcp_gateway --config config.json``."""

import argparse
import signal
import sys
import threading

from .app import build_gateway
from .config import load_config
from .errors import AuditError, ConfigError, UpstreamError
from .server import GatewayHTTPServer
from .version import __version__


class ActionableArgumentParser(argparse.ArgumentParser):
    """Keep command-line syntax failures actionable."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(
            2,
            f"{self.prog}: error: {message}. Next: run "
            f"'{self.prog} --help', correct the arguments, then retry.\n",
        )


def main(argv=None):
    parser = ActionableArgumentParser(
        prog="mcp-gateway",
        description=(
            "A legacy MCP stdio policy proxy with a custom synchronous HTTP caller edge."
        ),
    )
    parser.add_argument(
        "--config", "-c", default="config.json", help="path to the configuration file"
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--check-config",
        action="store_true",
        help="validate the configuration and exit without serving",
    )
    mode_group.add_argument(
        "--demo",
        action="store_true",
        help="run a dependency-free end-to-end smoke test on an available local port",
    )
    mode_group.add_argument(
        "--demo-errors",
        action="store_true",
        help="run the smoke test and print three handled failure examples",
    )
    parser.add_argument("--version", action="version", version=f"mcp-gateway {__version__}")
    args = parser.parse_args(argv)

    if args.demo or args.demo_errors:
        from .demo import run_demo

        return run_demo(show_failures=args.demo_errors)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(
            f"configuration error: {exc}. Next: fix {args.config}, then run "
            f"'python3 -m mcp_gateway --config {args.config} --check-config'.",
            file=sys.stderr,
        )
        return 2

    if args.check_config:
        print(f"configuration is valid: {len(config.enabled_upstreams)} upstream(s) enabled")
        return 0

    try:
        gateway = build_gateway(config)
    except (AuditError, ConfigError, OSError) as exc:
        detail = str(exc)
        if "Next:" not in detail:
            detail = (
                f"{detail}. Next: verify the audit database directory and authentication "
                "inputs are readable and writable as required, then rerun --check-config "
                "and start again"
            )
        print(
            f"startup error: could not initialise the configured control plane: {detail}.",
            file=sys.stderr,
        )
        return 1
    httpd = None
    shutdown_failed = False
    try:
        try:
            gateway.start()
        except (OSError, UpstreamError) as exc:
            print(
                f"startup error: {exc}. Next: verify every enabled upstream command "
                "and working directory, then rerun --check-config and start again.",
                file=sys.stderr,
            )
            return 1
        try:
            httpd = GatewayHTTPServer((config.server.host, config.server.port), gateway)
        except OSError as exc:
            print(
                f"server error: could not listen on "
                f"{config.server.host}:{config.server.port}: {exc}. Next: stop the process "
                "using that port or set server.port to an available port, then start again.",
                file=sys.stderr,
            )
            return 1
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

        print(
            f"mcp-gateway {__version__} listening on "
            f"http://{config.server.host}:{config.server.port}/mcp",
            file=sys.stderr,
        )

        try:
            httpd.serve_forever()
        except OSError as exc:
            print(
                f"server error: request loop stopped: {exc}. Next: verify the listening "
                "interface and host networking, then restart the gateway.",
                file=sys.stderr,
            )
            return 1
    finally:
        if httpd is not None:
            try:
                httpd.server_close()
            except OSError as exc:
                shutdown_failed = True
                print(
                    f"shutdown error: could not close the HTTP listener: {exc}. Next: "
                    "verify host networking released the listening socket before restarting.",
                    file=sys.stderr,
                )
        try:
            gateway.stop()
        except (AuditError, OSError, UpstreamError) as exc:
            shutdown_failed = True
            detail = str(exc)
            if "Next:" not in detail:
                detail = (
                    f"{detail}. Next: preserve the audit database, inspect the upstream "
                    "processes and storage health, then restart the gateway"
                )
            print(f"shutdown error: {detail}.", file=sys.stderr)
    return 1 if shutdown_failed else 0


if __name__ == "__main__":
    sys.exit(main())
