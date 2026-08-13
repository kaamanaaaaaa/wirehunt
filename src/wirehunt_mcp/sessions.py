"""Capture session lifecycle.

Each session owns one opened interface and one reader thread that drains it
into a bounded deque. Bounded matters: a capture left running overnight must
degrade into "the last N frames" rather than into an OOM kill.
"""

from __future__ import annotations

import itertools
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from wirehunt_mcp.capture import CaptureLink, CaptureUnavailable, open_interface
from wirehunt_mcp.config import Settings, get_settings
from wirehunt_mcp.models import CaptureError, Direction, Packet

_ID_COUNTER = itertools.count(1)


class SessionError(RuntimeError):
    """Raised for anything the caller can fix by passing different arguments."""


@dataclass
class CaptureSession:
    """One running (or stopped) capture."""

    id: str
    interface_id: str
    link: CaptureLink
    options: dict[str, Any]
    buffer_size: int
    started_at: float = field(default_factory=time.time)
    stopped_at: float | None = None

    _packets: deque[Packet] = field(init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _next_index: int = field(default=0, init=False, repr=False)
    _dropped: int = field(default=0, init=False, repr=False)
    _total: int = field(default=0, init=False, repr=False)
    _errors: list[CaptureError] = field(default_factory=list, init=False, repr=False)

    def __post_init__(self) -> None:
        self._packets = deque(maxlen=self.buffer_size)

    # -- lifecycle ------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name=f"wirehunt-{self.id}", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                frames = self.link.poll(timeout=0.25)
            except CaptureUnavailable as exc:
                self._record_error(str(exc))
                return
            except Exception as exc:  # a driver blowing up must not kill the server
                self._record_error(f"{type(exc).__name__}: {exc}")
                return

            if not frames:
                continue
            now = time.time()
            with self._lock:
                for frame in frames:
                    if len(self._packets) == self.buffer_size:
                        self._dropped += 1
                    self._packets.append(
                        Packet(
                            index=self._next_index,
                            timestamp=frame.timestamp if frame.timestamp is not None else now,
                            direction=frame.direction,
                            data=frame.data,
                            meta=dict(frame.meta),
                        )
                    )
                    self._next_index += 1
                    self._total += 1

    def _record_error(self, message: str) -> None:
        with self._lock:
            self._errors.append(CaptureError(time.time(), message))
        self.stopped_at = time.time()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        self.link.close()
        if self.stopped_at is None:
            self.stopped_at = time.time()

    @property
    def running(self) -> bool:
        return not self._stop.is_set() and self._thread is not None and self._thread.is_alive()

    # -- data access ----------------------------------------------------
    def packets(self) -> list[Packet]:
        with self._lock:
            return list(self._packets)

    def inject(self, data: bytes, direction: Direction, meta: dict[str, Any] | None = None) -> Packet:
        """Record a frame WireHunt itself sent, so it appears in the timeline.

        Without this, an agent's own writes would be invisible in the log it
        then reads back, which is the fastest way to misread a conversation.
        """
        with self._lock:
            packet = Packet(
                index=self._next_index,
                timestamp=time.time(),
                direction=direction,
                data=data,
                meta=dict(meta or {}),
            )
            self._packets.append(packet)
            self._next_index += 1
            self._total += 1
            return packet

    def status(self) -> dict[str, Any]:
        with self._lock:
            buffered = len(self._packets)
            first = self._packets[0].index if self._packets else None
            last = self._packets[-1].index if self._packets else None
            errors = [error.to_dict() for error in self._errors]
            dropped, total = self._dropped, self._total

        status: dict[str, Any] = {
            "session_id": self.id,
            "interface": self.interface_id,
            "state": "running" if self.running else "stopped",
            "writable": self.link.supports_write,
            "frames_captured": total,
            "frames_buffered": buffered,
            "buffer_size": self.buffer_size,
            "index_range": [first, last],
            "started_at": round(self.started_at, 3),
            "elapsed_seconds": round((self.stopped_at or time.time()) - self.started_at, 2),
        }
        if dropped:
            status["frames_dropped"] = dropped
            status["warning"] = (
                f"{dropped} of the oldest frames fell out of the ring buffer. "
                "Raise WIREHUNT_BUFFER_SIZE or read more often to keep them."
            )
        if errors:
            status["errors"] = errors
        return status


class SessionManager:
    """Owns every live capture. One instance per server process."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._sessions: dict[str, CaptureSession] = {}
        self._lock = threading.Lock()

    @property
    def settings(self) -> Settings:
        return self._settings

    def start(self, interface_id: str, options: dict[str, Any] | None = None) -> CaptureSession:
        options = dict(options or {})
        with self._lock:
            live = [session for session in self._sessions.values() if session.running]
            if len(live) >= self._settings.max_sessions:
                raise SessionError(
                    f"{len(live)} captures are already running (limit {self._settings.max_sessions}). "
                    "Stop one with stop_capture first."
                )
            existing = next(
                (s for s in live if s.interface_id == interface_id),
                None,
            )
            if existing is not None:
                raise SessionError(
                    f"{interface_id} is already being captured by session {existing.id}. "
                    "Read from that session, or stop it before reopening the device."
                )

        link = open_interface(interface_id, options)
        session = CaptureSession(
            id=f"cap-{next(_ID_COUNTER):03d}",
            interface_id=interface_id,
            link=link,
            options=options,
            buffer_size=int(options.get("buffer_size") or self._settings.buffer_size),
        )
        session.start()
        with self._lock:
            self._sessions[session.id] = session
        return session

    def get(self, session_id: str) -> CaptureSession:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            known = ", ".join(sorted(self._sessions)) or "none"
            raise SessionError(f"no capture session '{session_id}'. Open sessions: {known}.")
        return session

    def stop(self, session_id: str) -> dict[str, Any]:
        session = self.get(session_id)
        session.stop()
        return session.status()

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            sessions = list(self._sessions.values())
        return [session.status() for session in sessions]

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            try:
                session.stop()
            except Exception:
                pass
