"""Backend interface every capture source implements.

A backend is deliberately *synchronous and blocking*: it is driven from a
dedicated reader thread owned by :mod:`wirehunt_mcp.sessions`. That keeps the
device-facing code plain (a ``read()`` with a timeout is what every driver
library actually offers) and keeps the async MCP layer free of device I/O.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from wirehunt_mcp.models import Direction, InterfaceInfo


class CaptureUnavailable(RuntimeError):
    """The backend cannot run here - missing dependency, permission or device."""


@dataclass
class RawFrame:
    """What a backend hands back from :meth:`CaptureLink.poll`."""

    data: bytes
    direction: Direction = Direction.UNKNOWN
    timestamp: float | None = None
    meta: dict[str, Any] = field(default_factory=dict)


class CaptureLink(ABC):
    """An opened interface that can be polled for frames."""

    #: Whether :meth:`write` does anything on this link. Passive taps say False.
    supports_write: bool = False

    #: Human-readable label echoed back in session listings.
    label: str = "link"

    @abstractmethod
    def poll(self, timeout: float) -> list[RawFrame]:
        """Return frames available within ``timeout`` seconds. May return []."""

    def write(self, payload: bytes) -> dict[str, Any]:
        """Send ``payload`` to the device. Backends that can't, raise."""
        raise CaptureUnavailable(f"{self.label} is a read-only capture source")

    @abstractmethod
    def close(self) -> None:
        """Release the device. Must be safe to call twice."""


class CaptureBackend(ABC):
    """Factory for one family of capture sources."""

    #: URI-ish prefix used in interface ids, e.g. ``serial`` -> ``serial:/dev/ttyUSB0``.
    scheme: str = ""

    @classmethod
    def availability(cls) -> tuple[bool, str]:
        """``(usable, reason)``. ``reason`` explains a False for the operator."""
        return True, "ready"

    @classmethod
    @abstractmethod
    def list_interfaces(cls) -> list[InterfaceInfo]:
        """Enumerate what this backend can currently open."""

    @classmethod
    @abstractmethod
    def open(cls, target: str, options: dict[str, Any]) -> CaptureLink:
        """Open ``target`` (the part of the interface id after the scheme)."""


_HEX_CLEAN = re.compile(r"[^0-9a-fA-F]")


def parse_hex(text: str, *, field_name: str = "hex") -> bytes:
    """Parse loosely-formatted hex into bytes.

    Accepts everything an engineer is likely to paste out of a datasheet or a
    terminal: ``02 41 FF``, ``0241FF``, ``0x02,0x41,0xFF``, ``02-41-ff``.
    """
    if not isinstance(text, str):
        raise ValueError(f"{field_name} must be a string of hex digits")
    stripped = text.replace("0x", " ").replace("0X", " ")
    cleaned = _HEX_CLEAN.sub("", stripped)
    if not cleaned:
        raise ValueError(f"{field_name} contains no hex digits")
    if len(cleaned) % 2:
        raise ValueError(
            f"{field_name} has an odd number of hex digits ({len(cleaned)}); "
            "a byte needs two, so one digit is missing or extra"
        )
    return bytes.fromhex(cleaned)
