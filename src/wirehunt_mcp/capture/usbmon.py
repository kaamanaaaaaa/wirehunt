"""Passive USB bus capture on Linux via usbmon's text interface.

This is the closest thing to a hardware USB analyser that needs no hardware:
the kernel's ``usbmon`` module exposes every URB on a bus as text under
debugfs, which is exactly the "0x02 0x41 0xFF and a datasheet" problem WireHunt
exists to solve.

Setup, once per boot::

    sudo modprobe usbmon
    sudo mount -t debugfs none /sys/kernel/debug   # usually already mounted

Reading the stream needs root. This backend is strictly read-only; use the
``usbdev`` backend if you need to send to an endpoint.

Line format (the ``u`` variant), e.g.::

    ffff8800b8a4e900 3961803752 C Ii:1:003:1 0:8 8 = 00000000 00000000
    ^urb tag         ^µs        ^event       ^status ^len ^data

The address word is ``<type><dir>:<bus>:<device>:<endpoint>`` where type is one
of ``C``ontrol / ``Z``isochronous / ``I``nterrupt / ``B``ulk and dir is ``i``
(device to host) or ``o`` (host to device).
"""

from __future__ import annotations

import os
import queue
import re
import threading
from pathlib import Path
from typing import Any

from wirehunt_mcp.capture.base import CaptureBackend, CaptureLink, CaptureUnavailable, RawFrame
from wirehunt_mcp.models import Direction, InterfaceInfo

USBMON_DIR = Path("/sys/kernel/debug/usb/usbmon")

_TRANSFER_TYPES = {"C": "control", "Z": "isochronous", "I": "interrupt", "B": "bulk"}
_ADDRESS = re.compile(r"^([CZIB])([io]):(\d+):(\d+):(\d+)$")
_EVENTS = {"S": "submission", "C": "callback", "E": "error"}


def parse_usbmon_line(line: str) -> RawFrame | None:
    """Turn one usbmon text line into a frame, or None if it carries no data."""
    tokens = line.split()
    if len(tokens) < 5:
        return None

    address = _ADDRESS.match(tokens[3])
    if address is None:
        return None
    transfer, direction_char, bus, device, endpoint = address.groups()

    try:
        data_tag = tokens.index("=")
    except ValueError:
        return None  # no payload on this line (zero-length or truncated)

    payload = bytes.fromhex("".join(tokens[data_tag + 1 :]))
    if not payload:
        return None

    length_token = tokens[data_tag - 1] if data_tag >= 5 else "0"
    try:
        reported_length = int(length_token)
    except ValueError:
        reported_length = len(payload)

    try:
        timestamp = int(tokens[1]) / 1_000_000.0
    except ValueError:
        timestamp = None

    meta: dict[str, Any] = {
        "bus": int(bus),
        "device": int(device),
        "endpoint": int(endpoint),
        "transfer": _TRANSFER_TYPES.get(transfer, transfer),
        "event": _EVENTS.get(tokens[2], tokens[2]),
    }
    if reported_length > len(payload):
        # usbmon truncates payloads; say so rather than let the model assume
        # it is looking at the whole transfer.
        meta["captured_of"] = reported_length

    return RawFrame(
        data=payload,
        direction=Direction.IN if direction_char == "i" else Direction.OUT,
        timestamp=timestamp,
        meta=meta,
    )


class UsbmonLink(CaptureLink):
    supports_write = False

    def __init__(self, bus: str, options: dict[str, Any]) -> None:
        self.label = f"usbmon:{bus}"
        path = USBMON_DIR / f"{bus}u"
        if not path.exists():
            raise CaptureUnavailable(
                f"{path} does not exist. Run 'sudo modprobe usbmon' and make sure "
                "debugfs is mounted at /sys/kernel/debug."
            )
        try:
            self._stream = path.open("r", errors="replace")
        except PermissionError as exc:
            raise CaptureUnavailable(f"reading {path} requires root") from exc

        device_filter = options.get("device")
        self._device_filter = int(device_filter) if device_filter not in (None, "") else None

        self._queue: queue.Queue[RawFrame] = queue.Queue(maxsize=100_000)
        self._stop = threading.Event()
        self._reader = threading.Thread(target=self._run, name=f"wirehunt-usbmon-{bus}", daemon=True)
        self._reader.start()

    def _run(self) -> None:
        try:
            for line in self._stream:
                if self._stop.is_set():
                    return
                frame = parse_usbmon_line(line)
                if frame is None:
                    continue
                if self._device_filter is not None and frame.meta.get("device") != self._device_filter:
                    continue
                try:
                    self._queue.put_nowait(frame)
                except queue.Full:
                    # Dropping is better than blocking the kernel reader; the
                    # session's own ring buffer would have discarded these anyway.
                    pass
        except (ValueError, OSError):
            return  # stream closed underneath us

    def poll(self, timeout: float) -> list[RawFrame]:
        frames: list[RawFrame] = []
        try:
            frames.append(self._queue.get(timeout=timeout))
        except queue.Empty:
            return frames
        while True:
            try:
                frames.append(self._queue.get_nowait())
            except queue.Empty:
                return frames

    def close(self) -> None:
        self._stop.set()
        try:
            self._stream.close()
        except Exception:
            pass


class UsbmonBackend(CaptureBackend):
    scheme = "usbmon"

    @classmethod
    def availability(cls) -> tuple[bool, str]:
        if not USBMON_DIR.exists():
            return False, "usbmon is not available (Linux only; try 'sudo modprobe usbmon')"
        if os.geteuid() != 0:  # type: ignore[attr-defined]
            return False, "usbmon streams are readable only by root"
        return True, "ready"

    @classmethod
    def list_interfaces(cls) -> list[InterfaceInfo]:
        usable, reason = cls.availability()
        if not USBMON_DIR.exists():
            return [
                InterfaceInfo(
                    id="usbmon:<bus>",
                    kind="usbmon",
                    description=reason,
                    available=False,
                )
            ]

        interfaces: list[InterfaceInfo] = []
        for entry in sorted(USBMON_DIR.glob("*u")):
            bus = entry.name[:-1]
            label = "all USB buses" if bus == "0" else f"USB bus {bus}"
            interfaces.append(
                InterfaceInfo(
                    id=f"usbmon:{bus}",
                    kind="usbmon",
                    description=f"Passive capture of {label}" + ("" if usable else f" - {reason}"),
                    available=usable,
                    detail={"read_only": True},
                )
            )
        return interfaces

    @classmethod
    def open(cls, target: str, options: dict[str, Any]) -> CaptureLink:
        return UsbmonLink(target or "0", options)
