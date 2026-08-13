"""Capture backends and the registry that resolves interface ids to them."""

from __future__ import annotations

from typing import Any

from wirehunt_mcp.capture.base import (
    CaptureBackend,
    CaptureLink,
    CaptureUnavailable,
    RawFrame,
    parse_hex,
)
from wirehunt_mcp.capture.mock import MockBackend
from wirehunt_mcp.capture.pcap import PcapBackend
from wirehunt_mcp.capture.serial_backend import SerialBackend
from wirehunt_mcp.capture.usbdev import UsbDeviceBackend
from wirehunt_mcp.capture.usbmon import UsbmonBackend
from wirehunt_mcp.models import InterfaceInfo

BACKENDS: dict[str, type[CaptureBackend]] = {
    backend.scheme: backend
    for backend in (MockBackend, SerialBackend, UsbmonBackend, UsbDeviceBackend, PcapBackend)
}


def split_interface_id(interface_id: str) -> tuple[str, str]:
    """``serial:/dev/ttyUSB0`` -> ``("serial", "/dev/ttyUSB0")``."""
    scheme, separator, target = interface_id.partition(":")
    if not separator:
        raise CaptureUnavailable(
            f"'{interface_id}' is not an interface id; expected <scheme>:<target>, "
            f"one of {', '.join(sorted(BACKENDS))}. Call list_interfaces to see what is attached."
        )
    return scheme.strip().lower(), target.strip()


def get_backend(scheme: str) -> type[CaptureBackend]:
    try:
        return BACKENDS[scheme]
    except KeyError:
        raise CaptureUnavailable(
            f"unknown capture scheme '{scheme}'; known schemes are {', '.join(sorted(BACKENDS))}"
        ) from None


def open_interface(interface_id: str, options: dict[str, Any] | None = None) -> CaptureLink:
    scheme, target = split_interface_id(interface_id)
    return get_backend(scheme).open(target, options or {})


def list_all_interfaces() -> list[InterfaceInfo]:
    """Every interface every backend can see, unavailable ones included.

    Unavailable entries are kept on purpose: "pyusb is not installed" is a far
    more useful thing for the agent to relay than an interface silently missing
    from the list.
    """
    interfaces: list[InterfaceInfo] = []
    for backend in BACKENDS.values():
        try:
            interfaces.extend(backend.list_interfaces())
        except Exception as exc:  # a broken backend must not hide the others
            interfaces.append(
                InterfaceInfo(
                    id=f"{backend.scheme}:<unavailable>",
                    kind=backend.scheme,
                    description=f"enumeration failed: {exc}",
                    available=False,
                )
            )
    return interfaces


__all__ = [
    "BACKENDS",
    "CaptureBackend",
    "CaptureLink",
    "CaptureUnavailable",
    "RawFrame",
    "get_backend",
    "list_all_interfaces",
    "open_interface",
    "parse_hex",
    "split_interface_id",
]
