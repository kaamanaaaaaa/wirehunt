"""Data types shared across the capture, filter, decode and safety layers."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Direction(str, Enum):
    """Which way a frame travelled, from the host's point of view."""

    IN = "in"
    """Device -> host (a read, an IN transfer, an inbound packet)."""

    OUT = "out"
    """Host -> device (a write, an OUT transfer, an outbound packet)."""

    UNKNOWN = "unknown"


@dataclass(frozen=True)
class InterfaceInfo:
    """One capturable endpoint, as reported by a backend."""

    id: str
    """Opaque handle passed back to ``start_capture``, e.g. ``serial:/dev/ttyUSB0``."""

    kind: str
    """Backend family: ``serial``, ``usb``, ``pcap`` or ``mock``."""

    description: str
    available: bool = True
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "description": self.description,
            "available": self.available,
            **({"detail": self.detail} if self.detail else {}),
        }


@dataclass(frozen=True)
class Packet:
    """A single captured frame.

    ``index`` is monotonic within a session and is the cursor clients use to
    page through a capture: pass the last index you saw back as ``since``.
    """

    index: int
    timestamp: float
    direction: Direction
    data: bytes
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.data)

    def hex(self) -> str:
        return self.data.hex().upper()

    def to_dict(self, *, max_bytes: int | None = None) -> dict[str, Any]:
        data = self.data if max_bytes is None else self.data[:max_bytes]
        out: dict[str, Any] = {
            "index": self.index,
            "t": round(self.timestamp, 6),
            "dir": self.direction.value,
            "size": self.size,
            "hex": data.hex().upper(),
        }
        if max_bytes is not None and self.size > max_bytes:
            out["truncated"] = self.size - max_bytes
        if self.meta:
            out["meta"] = self.meta
        return out


@dataclass
class CaptureError:
    """A backend failure recorded against a session rather than raised.

    A capture runs in the background; if the device disappears mid-run we want
    the agent to be able to *ask* what went wrong, not to have the error vanish
    into a dead thread.
    """

    timestamp: float
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"t": round(self.timestamp, 6), "message": self.message}


@dataclass
class SpecChunk:
    """A retrievable slice of a device specification document."""

    spec_name: str
    chunk_id: int
    heading: str
    text: str
    page: int | None = None

    def citation(self) -> str:
        where = f"p.{self.page}" if self.page is not None else f"#{self.chunk_id}"
        return f"{self.spec_name} ({where})" + (f" > {self.heading}" if self.heading else "")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "spec": self.spec_name,
            "chunk_id": self.chunk_id,
            "citation": self.citation(),
            "text": self.text,
        }
        if self.heading:
            out["heading"] = self.heading
        if self.page is not None:
            out["page"] = self.page
        return out


class CommandState(str, Enum):
    PENDING = "pending"
    SENT = "sent"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    FAILED = "failed"


@dataclass
class StagedCommand:
    """A write the agent has proposed but that no human has approved yet.

    The payload is frozen at staging time and the confirmation code is bound to
    it, so an agent cannot get approval for one payload and then send another.
    """

    ticket: str
    session_id: str
    payload: bytes
    purpose: str
    confirmation_code: str
    created_at: float
    expires_at: float
    state: CommandState = CommandState.PENDING
    risk_notes: list[str] = field(default_factory=list)
    result: dict[str, Any] | None = None

    def is_expired(self, now: float | None = None) -> bool:
        return (now or time.time()) >= self.expires_at

    def to_dict(self, *, include_code: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ticket": self.ticket,
            "session_id": self.session_id,
            "state": self.state.value,
            "purpose": self.purpose,
            "payload_hex": self.payload.hex().upper(),
            "payload_bytes": len(self.payload),
            "expires_in_seconds": max(0, round(self.expires_at - time.time())),
            "risk_notes": list(self.risk_notes),
        }
        if include_code:
            out["confirmation_code"] = self.confirmation_code
        if self.result is not None:
            out["result"] = self.result
        return out
