"""Network capture by streaming classic pcap out of dumpcap/tshark.

Rather than depend on a packet-dissection library, WireHunt asks Wireshark's
own capture tool for a raw pcap stream on stdout and parses the (very small)
record format itself. The LLM wants bytes and timestamps; the dissection is
what the spec library and :mod:`wirehunt_mcp.decode` are for.

``dumpcap -P`` / ``tshark -F pcap`` force the classic format - both write
pcapng by default, which this parser does not read.
"""

from __future__ import annotations

import queue
import shutil
import struct
import subprocess
import threading
from typing import Any

from wirehunt_mcp.capture.base import CaptureBackend, CaptureLink, CaptureUnavailable, RawFrame
from wirehunt_mcp.config import BLOCKED_INTERFACES
from wirehunt_mcp.models import Direction, InterfaceInfo

_GLOBAL_HEADER = 24
_RECORD_HEADER = 16

_MAGICS = {
    0xA1B2C3D4: ("<", 1_000_000),  # little endian, microseconds
    0xD4C3B2A1: (">", 1_000_000),
    0xA1B23C4D: ("<", 1_000_000_000),  # nanosecond variant
    0x4D3CB2A1: (">", 1_000_000_000),
}

#: Wireshark link-layer types worth naming in the frame metadata.
_LINK_TYPES = {
    0: "null",
    1: "ethernet",
    101: "raw-ip",
    105: "802.11",
    189: "usb-linux",
    276: "usb-linux-mmapped",
}


def _capture_tool() -> list[str]:
    for tool, force_pcap in (("dumpcap", ["-P"]), ("tshark", ["-F", "pcap"])):
        path = shutil.which(tool)
        if path:
            return [path, *force_pcap]
    raise CaptureUnavailable(
        "neither dumpcap nor tshark was found on PATH - install Wireshark "
        "(the CLI package is enough: 'apt install tshark' / 'brew install wireshark')"
    )


class PcapStreamParser:
    """Incremental classic-pcap parser. Feed it bytes, get frames back."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._endian: str | None = None
        self._tick_divisor = 1_000_000
        self.link_type: int | None = None

    def feed(self, chunk: bytes) -> list[RawFrame]:
        self._buffer.extend(chunk)
        frames: list[RawFrame] = []

        if self._endian is None:
            if len(self._buffer) < _GLOBAL_HEADER:
                return frames
            magic = struct.unpack("<I", self._buffer[:4])[0]
            if magic not in _MAGICS:
                raise CaptureUnavailable(
                    f"unexpected capture format (magic 0x{magic:08X}); expected classic pcap"
                )
            self._endian, self._tick_divisor = _MAGICS[magic]
            self.link_type = struct.unpack(f"{self._endian}I", self._buffer[20:24])[0]
            del self._buffer[:_GLOBAL_HEADER]

        while len(self._buffer) >= _RECORD_HEADER:
            seconds, ticks, captured, original = struct.unpack(
                f"{self._endian}IIII", self._buffer[:_RECORD_HEADER]
            )
            end = _RECORD_HEADER + captured
            if len(self._buffer) < end:
                break
            payload = bytes(self._buffer[_RECORD_HEADER:end])
            del self._buffer[:end]

            meta: dict[str, Any] = {}
            if self.link_type is not None:
                meta["link"] = _LINK_TYPES.get(self.link_type, f"linktype-{self.link_type}")
            if original > captured:
                meta["captured_of"] = original
            frames.append(
                RawFrame(
                    payload,
                    Direction.UNKNOWN,
                    timestamp=seconds + ticks / self._tick_divisor,
                    meta=meta,
                )
            )
        return frames


class PcapLink(CaptureLink):
    supports_write = False

    def __init__(self, interface: str, options: dict[str, Any]) -> None:
        if interface.lower() in BLOCKED_INTERFACES:
            raise CaptureUnavailable(
                f"capturing on '{interface}' is blocked; loopback traffic is unrelated to "
                "the device under test and sweeps up everything else on this machine"
            )
        self.label = f"pcap:{interface}"
        command = [*_capture_tool(), "-i", interface, "-w", "-", "-q"]
        if options.get("bpf_filter"):
            command += ["-f", str(options["bpf_filter"])]
        if options.get("snaplen"):
            command += ["-s", str(int(options["snaplen"]))]

        try:
            self._process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
        except OSError as exc:
            raise CaptureUnavailable(f"cannot start capture: {exc}") from exc

        self._parser = PcapStreamParser()
        self._queue: queue.Queue[RawFrame] = queue.Queue(maxsize=100_000)
        self._error: str | None = None
        self._stop = threading.Event()
        self._reader = threading.Thread(target=self._run, name="wirehunt-pcap", daemon=True)
        self._reader.start()

    def _run(self) -> None:
        assert self._process.stdout is not None
        try:
            while not self._stop.is_set():
                chunk = self._process.stdout.read(65536)
                if not chunk:
                    break
                for frame in self._parser.feed(chunk):
                    try:
                        self._queue.put_nowait(frame)
                    except queue.Full:
                        pass
        except (OSError, ValueError, CaptureUnavailable) as exc:
            self._error = str(exc)

        if self._stop.is_set():
            return
        # The tool exited on its own - usually "you are not a member of the
        # wireshark group" or "no such interface". Surface that verbatim.
        if self._process.stderr is not None:
            stderr = self._process.stderr.read().decode("utf-8", "replace").strip()
            if stderr:
                self._error = stderr.splitlines()[-1]

    def poll(self, timeout: float) -> list[RawFrame]:
        if self._error:
            error, self._error = self._error, None
            raise CaptureUnavailable(error)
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
        if self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._process.kill()
        for stream in (self._process.stdout, self._process.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass


class PcapBackend(CaptureBackend):
    scheme = "pcap"

    @classmethod
    def availability(cls) -> tuple[bool, str]:
        try:
            _capture_tool()
        except CaptureUnavailable as exc:
            return False, str(exc)
        return True, "ready"

    @classmethod
    def list_interfaces(cls) -> list[InterfaceInfo]:
        try:
            tool = _capture_tool()[0]
        except CaptureUnavailable as exc:
            return [InterfaceInfo(id="pcap:<iface>", kind="pcap", description=str(exc), available=False)]

        try:
            listing = subprocess.run(
                [tool, "-D"], capture_output=True, text=True, timeout=10, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [InterfaceInfo(id="pcap:<iface>", kind="pcap", description=str(exc), available=False)]

        if listing.returncode != 0:
            reason = (listing.stderr or "").strip().splitlines()
            return [
                InterfaceInfo(
                    id="pcap:<iface>",
                    kind="pcap",
                    description=reason[-1] if reason else "cannot list interfaces",
                    available=False,
                )
            ]

        interfaces: list[InterfaceInfo] = []
        for line in listing.stdout.splitlines():
            # "1. eth0 (Ethernet)" -> name eth0, description Ethernet
            _, _, rest = line.partition(". ")
            if not rest:
                continue
            name, _, description = rest.partition(" ")
            if name.lower() in BLOCKED_INTERFACES:
                continue
            interfaces.append(
                InterfaceInfo(
                    id=f"pcap:{name}",
                    kind="pcap",
                    description=description.strip("() ") or name,
                    detail={"read_only": True},
                )
            )
        return interfaces

    @classmethod
    def open(cls, target: str, options: dict[str, Any]) -> CaptureLink:
        if not target:
            raise CaptureUnavailable("pcap interface id must include a name, e.g. pcap:eth0")
        return PcapLink(target, options)
