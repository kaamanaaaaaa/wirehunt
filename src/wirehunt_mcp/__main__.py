"""Command line entry point: ``wirehunt-mcp``.

Defaults to stdio, which is what desktop MCP clients launch. The HTTP
transports exist for the field-maintenance case in the roadmap - one machine
next to the hardware, engineers connecting to it from elsewhere - and are
deliberately not the default, because binding a device-writing server to a
network port should be a decision someone makes on purpose.
"""

from __future__ import annotations

import argparse
import sys

from wirehunt_mcp import __version__
from wirehunt_mcp.capture import list_all_interfaces
from wirehunt_mcp.config import get_settings


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wirehunt-mcp",
        description=(
            "WireHunt MCP - let an AI agent capture, decode and safely drive "
            "USB, serial and network traffic."
        ),
        epilog=(
            "Licensed under the PolyForm Noncommercial License 1.0.0. "
            "Commercial use requires a paid license; see COMMERCIAL-LICENSE.md."
        ),
    )
    parser.add_argument("--version", action="version", version=f"wirehunt-mcp {__version__}")
    parser.add_argument(
        "--transport",
        choices=("stdio", "sse", "streamable-http"),
        default="stdio",
        help="MCP transport (default: stdio, which is what desktop clients use)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind address for the HTTP transports")
    parser.add_argument("--port", type=int, default=8931, help="port for the HTTP transports")
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="print the capture sources this machine can see, then exit",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="print the effective configuration and exit, without starting the server",
    )
    return parser


def _print_interfaces() -> int:
    interfaces = list_all_interfaces()
    width = max((len(interface.id) for interface in interfaces), default=10)
    for interface in interfaces:
        marker = " " if interface.available else "!"
        print(f"{marker} {interface.id.ljust(width)}  {interface.description}")
    if any(not interface.available for interface in interfaces):
        print("\n'!' marks a source that is present but not usable; the reason is shown above.")
    return 0


def _print_check() -> int:
    settings = get_settings()
    print(f"wirehunt-mcp {__version__}")
    for key, value in settings.describe().items():
        print(f"  {key:<28} {value}")
    if not settings.allow_write:
        print(
            "\nWrites to devices are DISABLED. Set WIREHUNT_ALLOW_WRITE=1 to enable "
            "stage_command / send_command."
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = _build_parser().parse_args(argv)

    if arguments.list_interfaces:
        return _print_interfaces()
    if arguments.check:
        return _print_check()

    # Imported late so --version and --check stay fast and work even if an
    # optional capture dependency is in a bad state.
    from wirehunt_mcp.server import build_server

    server = build_server()
    if arguments.transport == "stdio":
        server.run("stdio")
    else:
        print(
            f"WireHunt is listening on {arguments.host}:{arguments.port} over "
            f"{arguments.transport}. Anyone who can reach this port can drive the "
            "hardware attached to this machine - keep it on a trusted network.",
            file=sys.stderr,
        )
        server.run(arguments.transport, host=arguments.host, port=arguments.port)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
