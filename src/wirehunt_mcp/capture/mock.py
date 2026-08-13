"""A simulated device, so WireHunt is useful with no hardware attached.

This is not just a test double. It is how a new user - or a reviewer deciding
whether to buy a commercial license - sees the whole workflow end to end
before wiring up a real board. It emits the traffic shape that motivates the
smart filter: a heartbeat that repeats verbatim thousands of times, with the
occasional interesting frame buried in it.
"""

from __future__ import annotations

import random
import threading
import time
from typing import Any

from wirehunt_mcp.capture.base import CaptureBackend, CaptureLink, RawFrame
from wirehunt_mcp.models import Direction, InterfaceInfo

#: Frame layout of the fictional device, mirrored in
#: ``examples/specs/wh-t100_protocol.md`` so spec lookups have something to find.
_STX = 0x02
_ETX = 0x03


def _checksum(body: bytes) -> int:
    """Two's-complement of the sum of the body, truncated to 8 bits."""
    return (-sum(body)) & 0xFF


def _frame(command: int, payload: bytes) -> bytes:
    body = bytes([command, len(payload)]) + payload
    return bytes([_STX]) + body + bytes([_checksum(body), _ETX])


class MockLink(CaptureLink):
    """A pretend WH-T100 temperature sensor on a pretend serial bus."""

    supports_write = True
    label = "mock device"

    def __init__(self, profile: str = "sensor", seed: int | None = None) -> None:
        self.profile = profile
        self._rng = random.Random(seed if seed is not None else 0xC0FFEE)
        self._lock = threading.Lock()
        self._pending: list[RawFrame] = []
        self._tick = 0
        self._closed = False
        self._fault_after = self._rng.randint(18, 30)

    # -- generation -----------------------------------------------------
    def _next_frames(self) -> list[RawFrame]:
        self._tick += 1
        frames: list[RawFrame] = []

        # The heartbeat: byte-for-byte identical every time. This is the
        # traffic that makes raw logs unreadable and that the delta view is
        # designed to collapse.
        frames.append(RawFrame(_frame(0x10, b"\x00\x00"), Direction.IN, meta={"note": "heartbeat"}))

        # Every 4th tick, a temperature reading that drifts slowly - so only a
        # couple of bytes change between consecutive frames.
        if self._tick % 4 == 0:
            centi = 2350 + int(40 * self._rng.random()) + self._tick % 7
            frames.append(
                RawFrame(
                    _frame(0x21, centi.to_bytes(2, "big") + b"\x01"),
                    Direction.IN,
                    meta={"note": "temperature report"},
                )
            )

        # And eventually the fault the user is actually hunting for.
        if self._tick == self._fault_after:
            frames.append(
                RawFrame(
                    _frame(0x21, b"\xff\xff\x04"),
                    Direction.IN,
                    meta={"note": "sensor fault"},
                )
            )
        return frames

    # -- CaptureLink ----------------------------------------------------
    def poll(self, timeout: float) -> list[RawFrame]:
        if self._closed:
            return []
        # Pace generation so a capture over N seconds yields a plausible number
        # of frames rather than spinning the CPU.
        time.sleep(min(timeout, 0.02))
        with self._lock:
            out = self._pending
            self._pending = []
        return out + self._next_frames()

    def write(self, payload: bytes) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("mock link is closed")
        with self._lock:
            self._pending.append(RawFrame(payload, Direction.OUT, meta={"note": "host command"}))
            # A real device acknowledges; so does this one, including the
            # NACK path for a command it does not know.
            command = payload[1] if len(payload) > 1 else 0x00
            known = command in (0x10, 0x21, 0x30, 0x40)
            ack = _frame(0x80 if known else 0x8F, bytes([command]))
            self._pending.append(
                RawFrame(ack, Direction.IN, meta={"note": "ack" if known else "nack"})
            )
        return {"written": len(payload), "device": "mock WH-T100", "acknowledged": known}

    def close(self) -> None:
        self._closed = True


class MockBackend(CaptureBackend):
    scheme = "mock"

    @classmethod
    def list_interfaces(cls) -> list[InterfaceInfo]:
        return [
            InterfaceInfo(
                id="mock:sensor",
                kind="mock",
                description=(
                    "Simulated WH-T100 temperature sensor. Needs no hardware; "
                    "its protocol is documented in examples/specs/wh-t100_protocol.md."
                ),
                detail={"writable": True},
            )
        ]

    @classmethod
    def open(cls, target: str, options: dict[str, Any]) -> CaptureLink:
        seed = options.get("seed")
        return MockLink(profile=target or "sensor", seed=int(seed) if seed is not None else None)
