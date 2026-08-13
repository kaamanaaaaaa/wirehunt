"""Serial / USB-CDC capture via pyserial.

Serial is a byte stream, not a packet stream, so the hard part is deciding
where one frame ends and the next begins. Three strategies are offered because
real devices differ, and guessing wrong turns a readable log into noise:

``delimiter``  split after a terminator byte sequence (``0A``, ``03``, ...)
``fixed``      every ``frame_size`` bytes is a frame
``idle``       bytes are accumulated until the line goes quiet for
               ``idle_gap`` seconds - the equivalent of Modbus RTU's t3.5
"""

from __future__ import annotations

import time
from typing import Any

from wirehunt_mcp.capture.base import (
    CaptureBackend,
    CaptureLink,
    CaptureUnavailable,
    RawFrame,
    parse_hex,
)
from wirehunt_mcp.models import Direction, InterfaceInfo

_IMPORT_HINT = "pip install 'wirehunt-mcp[serial]'"


def _import_serial():  # pragma: no cover - trivial import shim
    try:
        import serial  # type: ignore[import-not-found]
        import serial.tools.list_ports  # type: ignore[import-not-found]
    except ImportError as exc:
        raise CaptureUnavailable(f"pyserial is not installed ({_IMPORT_HINT})") from exc
    return serial


class SerialLink(CaptureLink):
    supports_write = True

    def __init__(self, port: str, options: dict[str, Any]) -> None:
        serial = _import_serial()
        self.label = f"serial:{port}"
        self.framing = str(options.get("framing", "idle")).lower()
        self.frame_size = max(1, int(options.get("frame_size", 64)))
        self.idle_gap = max(0.001, float(options.get("idle_gap", 0.05)))
        delimiter = options.get("delimiter")
        self.delimiter = parse_hex(str(delimiter), field_name="delimiter") if delimiter else b"\n"
        self.max_frame = max(self.frame_size, int(options.get("max_frame", 4096)))

        try:
            self._port = serial.Serial(
                port=port,
                baudrate=int(options.get("baudrate", 115200)),
                bytesize=int(options.get("bytesize", 8)),
                parity=str(options.get("parity", "N"))[:1].upper(),
                stopbits=float(options.get("stopbits", 1)),
                timeout=0.02,
                write_timeout=float(options.get("write_timeout", 2.0)),
            )
        except Exception as exc:  # pyserial raises SerialException and friends
            raise CaptureUnavailable(f"cannot open {port}: {exc}") from exc

        self._buffer = bytearray()
        self._last_rx = time.monotonic()

    # -- framing --------------------------------------------------------
    def _drain(self, *, force: bool) -> list[RawFrame]:
        frames: list[RawFrame] = []

        if self.framing == "delimiter":
            while True:
                cut = self._buffer.find(self.delimiter)
                if cut < 0:
                    break
                end = cut + len(self.delimiter)
                frames.append(RawFrame(bytes(self._buffer[:end]), Direction.IN))
                del self._buffer[:end]
        elif self.framing == "fixed":
            while len(self._buffer) >= self.frame_size:
                frames.append(RawFrame(bytes(self._buffer[: self.frame_size]), Direction.IN))
                del self._buffer[: self.frame_size]
        else:  # idle
            quiet = (time.monotonic() - self._last_rx) >= self.idle_gap
            if self._buffer and (quiet or force):
                frames.append(RawFrame(bytes(self._buffer), Direction.IN))
                self._buffer.clear()

        # Never let a device that emits no delimiter grow the buffer forever.
        if len(self._buffer) >= self.max_frame:
            frames.append(
                RawFrame(
                    bytes(self._buffer[: self.max_frame]),
                    Direction.IN,
                    meta={"note": "max_frame reached without a frame boundary"},
                )
            )
            del self._buffer[: self.max_frame]
        return frames

    # -- CaptureLink ----------------------------------------------------
    def poll(self, timeout: float) -> list[RawFrame]:
        deadline = time.monotonic() + timeout
        frames: list[RawFrame] = []
        while True:
            waiting = self._port.in_waiting or 1
            chunk = self._port.read(waiting)
            if chunk:
                self._buffer.extend(chunk)
                self._last_rx = time.monotonic()
            frames.extend(self._drain(force=False))
            if frames or time.monotonic() >= deadline:
                return frames

    def write(self, payload: bytes) -> dict[str, Any]:
        written = self._port.write(payload)
        self._port.flush()
        return {"written": int(written or len(payload)), "port": self._port.name}

    def close(self) -> None:
        try:
            if self._port.is_open:
                self._port.close()
        except Exception:  # closing a vanished USB adapter is allowed to fail
            pass


class SerialBackend(CaptureBackend):
    scheme = "serial"

    @classmethod
    def availability(cls) -> tuple[bool, str]:
        try:
            _import_serial()
        except CaptureUnavailable as exc:
            return False, str(exc)
        return True, "ready"

    @classmethod
    def list_interfaces(cls) -> list[InterfaceInfo]:
        try:
            serial = _import_serial()
        except CaptureUnavailable as exc:
            return [
                InterfaceInfo(
                    id="serial:<port>",
                    kind="serial",
                    description=str(exc),
                    available=False,
                )
            ]

        interfaces: list[InterfaceInfo] = []
        for port in serial.tools.list_ports.comports():
            detail = {
                "vid": f"{port.vid:04X}" if port.vid is not None else None,
                "pid": f"{port.pid:04X}" if port.pid is not None else None,
                "serial_number": port.serial_number,
                "manufacturer": port.manufacturer,
            }
            interfaces.append(
                InterfaceInfo(
                    id=f"serial:{port.device}",
                    kind="serial",
                    description=port.description or port.device,
                    detail={k: v for k, v in detail.items() if v},
                )
            )
        return interfaces

    @classmethod
    def open(cls, target: str, options: dict[str, Any]) -> CaptureLink:
        if not target:
            raise CaptureUnavailable("serial interface id must include a port, e.g. serial:/dev/ttyUSB0")
        return SerialLink(target, options)
