"""Runtime configuration.

Everything is driven by ``WIREHUNT_*`` environment variables so that an MCP
client (Claude Desktop, an IDE, a CI job) can configure the server purely
through its ``env`` block, without a config file the agent could rewrite.

The defaults are deliberately the safe ones: writing to a device is disabled
until the operator turns it on.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

#: Interfaces the server will never open, regardless of configuration.
#: Loopback capture on a developer machine is rarely what anyone wants from a
#: hardware tool and is a cheap way to hoover up unrelated local traffic.
BLOCKED_INTERFACES = frozenset({"lo", "lo0", "loopback"})


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value is None or value.strip() == "" else value.strip()


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "enable", "enabled"}


#: How the confirmation code for a staged write reaches a human.
#:
#: ``elicit``   ask the MCP client to prompt the user. The strongest option -
#:              the model never sees an approval it could replay - but it fails
#:              closed on clients that do not implement elicitation.
#: ``code``     return the code in ``stage_command``'s result. Works everywhere.
#:              The human still reads the exact bytes before approving the
#:              ``send_command`` call, but the model can see the code too, so
#:              this mode trusts the client's own tool-approval prompt.
#: ``console``  print the code only on the server's stderr. Right when you run
#:              the server yourself in a terminal next to the hardware.
#: ``auto``     ``elicit`` where the client supports it, ``code`` otherwise.
APPROVAL_MODES = ("auto", "elicit", "code", "console")


def _normalize_approval_mode(value: str) -> str:
    mode = value.strip().lower()
    return mode if mode in APPROVAL_MODES else "auto"


def _env_list(name: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return tuple(part.strip() for part in raw.split(",") if part.strip())


@dataclass(frozen=True)
class Settings:
    """Immutable view of the server's configuration."""

    # --- storage -------------------------------------------------------
    state_dir: Path = field(default_factory=lambda: Path(_env_str("WIREHUNT_STATE_DIR", "~/.wirehunt")))
    spec_dir: Path | None = None

    # --- capture limits ------------------------------------------------
    #: Packets retained per capture session. Older packets fall off the ring.
    buffer_size: int = 20_000
    #: Hard ceiling on packets returned by a single ``read_packets`` call.
    max_packets_per_read: int = 200
    #: Hard ceiling on bytes rendered for a single packet.
    max_bytes_per_packet: int = 512
    #: Concurrent capture sessions.
    max_sessions: int = 8

    # --- spec library --------------------------------------------------
    max_spec_bytes: int = 8 * 1024 * 1024
    spec_chunk_chars: int = 1_200

    # --- command execution ---------------------------------------------
    #: Master switch. When false, ``send_command`` refuses everything.
    allow_write: bool = False
    #: Largest payload, in bytes, that may be written to a device.
    max_write_bytes: int = 256
    #: How a human approves a staged write. See ``APPROVAL_MODES``.
    approval_mode: str = "auto"
    #: Seconds a staged command stays valid before it must be re-staged.
    approval_ttl_seconds: int = 300
    #: Maximum writes per rolling minute, across all sessions.
    write_rate_limit_per_minute: int = 30
    #: Regex patterns matched against the uppercase hex payload. If
    #: ``write_allow_patterns`` is non-empty, a payload must match one of them.
    write_allow_patterns: tuple[str, ...] = ()
    #: Payloads matching any of these are always refused, even with approval.
    write_deny_patterns: tuple[str, ...] = ()

    @property
    def audit_log_path(self) -> Path:
        return self.state_dir / "audit.jsonl"

    def describe(self) -> dict[str, object]:
        """A JSON-friendly summary, safe to expose to the model."""
        return {
            "state_dir": str(self.state_dir),
            "spec_dir": str(self.spec_dir) if self.spec_dir else None,
            "buffer_size": self.buffer_size,
            "max_packets_per_read": self.max_packets_per_read,
            "max_bytes_per_packet": self.max_bytes_per_packet,
            "max_sessions": self.max_sessions,
            "allow_write": self.allow_write,
            "approval_mode": self.approval_mode,
            "max_write_bytes": self.max_write_bytes,
            "approval_ttl_seconds": self.approval_ttl_seconds,
            "write_rate_limit_per_minute": self.write_rate_limit_per_minute,
            "write_allow_patterns": list(self.write_allow_patterns),
            "write_deny_patterns": list(self.write_deny_patterns),
            "blocked_interfaces": sorted(BLOCKED_INTERFACES),
        }


def load_settings() -> Settings:
    """Build a :class:`Settings` from the current environment."""
    state_dir = Path(_env_str("WIREHUNT_STATE_DIR", "~/.wirehunt")).expanduser()
    raw_spec_dir = os.environ.get("WIREHUNT_SPEC_DIR", "").strip()
    spec_dir = Path(raw_spec_dir).expanduser() if raw_spec_dir else None

    return Settings(
        state_dir=state_dir,
        spec_dir=spec_dir,
        buffer_size=_env_int("WIREHUNT_BUFFER_SIZE", 20_000, minimum=100),
        max_packets_per_read=_env_int("WIREHUNT_MAX_PACKETS_PER_READ", 200, minimum=1),
        max_bytes_per_packet=_env_int("WIREHUNT_MAX_BYTES_PER_PACKET", 512, minimum=16),
        max_sessions=_env_int("WIREHUNT_MAX_SESSIONS", 8, minimum=1),
        max_spec_bytes=_env_int("WIREHUNT_MAX_SPEC_BYTES", 8 * 1024 * 1024, minimum=1024),
        spec_chunk_chars=_env_int("WIREHUNT_SPEC_CHUNK_CHARS", 1_200, minimum=200),
        allow_write=_env_bool("WIREHUNT_ALLOW_WRITE", False),
        approval_mode=_normalize_approval_mode(_env_str("WIREHUNT_APPROVAL_MODE", "auto")),
        max_write_bytes=_env_int("WIREHUNT_MAX_WRITE_BYTES", 256, minimum=1),
        approval_ttl_seconds=_env_int("WIREHUNT_APPROVAL_TTL", 300, minimum=10),
        write_rate_limit_per_minute=_env_int("WIREHUNT_WRITE_RATE_LIMIT", 30, minimum=1),
        write_allow_patterns=_env_list("WIREHUNT_WRITE_ALLOW"),
        write_deny_patterns=_env_list("WIREHUNT_WRITE_DENY"),
    )


_settings: Settings | None = None


def get_settings() -> Settings:
    """Process-wide settings, read from the environment on first use."""
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def set_settings(settings: Settings | None) -> None:
    """Override the cached settings. Intended for tests and embedding."""
    global _settings
    _settings = settings
