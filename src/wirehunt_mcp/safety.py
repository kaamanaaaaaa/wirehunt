"""The gate between an agent's intention and a physical device.

Sending bytes to hardware is not undoable. A wrong write can put a controller
into bootloader mode, trip a machine mid-cycle, or brick a device on a customer
site. So the design assumption here is not "the model is careful" - it is
"the model will eventually be wrong, and a human must be standing between it
and the device."

Five independent barriers, in the order they apply:

1. **Off by default.** ``WIREHUNT_ALLOW_WRITE`` must be turned on by the person
   who set up the server, in the MCP client's config, not by the agent.
2. **Policy.** Size limits, an optional allow-list of payload patterns, and a
   deny-list that overrides everything.
3. **Staging.** The payload is frozen and analysed before anyone approves it.
   Approval is bound to *those exact bytes* - an agent cannot get a heartbeat
   approved and then send a firmware erase.
4. **Human approval.** Either an MCP elicitation (a real prompt in the client
   UI) or, on clients without elicitation, a confirmation code the human has to
   read back. The code never appears in the staging tool's own result.
5. **Audit.** Every attempt, approved or refused, is appended to a JSONL log.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from wirehunt_mcp.config import Settings, get_settings
from wirehunt_mcp.decode import analyze_frame
from wirehunt_mcp.models import CommandState, StagedCommand

#: Byte patterns that historically mean "something irreversible is about to
#: happen" across common embedded protocols. Matching one is not a refusal - it
#: is a warning shown to the human before they approve.
_RISK_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x00\x00\x00\x00\x00\x00\x00\x00", "eight zero bytes - often an erase or a null-fill command"),
    (b"\xff\xff\xff\xff", "0xFFFFFFFF - often an erase pattern or a broadcast address"),
    (b"ERASE", "the ASCII text 'ERASE'"),
    (b"FORMAT", "the ASCII text 'FORMAT'"),
    (b"RESET", "the ASCII text 'RESET'"),
    (b"BOOT", "the ASCII text 'BOOT' - may enter a bootloader"),
    (b"\x7f\x7f", "0x7F 0x7F - the STM32 bootloader entry sequence"),
)

_RISK_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("erase", "the description mentions erasing"),
    ("flash", "the description mentions flashing firmware"),
    ("firmware", "the description mentions firmware"),
    ("factory", "the description mentions a factory reset"),
    ("bootloader", "the description mentions a bootloader"),
    ("消去", "the description mentions erasing (消去)"),
    ("初期化", "the description mentions initialisation/reset (初期化)"),
    ("書き込み", "the description mentions writing/flashing (書き込み)"),
)


class PolicyViolation(RuntimeError):
    """The write is refused outright. No amount of approval overrides this."""


class ApprovalError(RuntimeError):
    """The approval step failed: wrong code, expired ticket, already used."""


class AuditLog:
    """Append-only JSONL record of every write WireHunt considered."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def record(self, event: str, **fields: Any) -> None:
        entry = {"t": round(time.time(), 3), "event": event, **fields}
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError:
                # An unwritable audit log must not stop a capture, but it must
                # not silently pass for a write either - the caller checks
                # `writable` before allowing one.
                pass

    @property
    def writable(self) -> bool:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8"):
                return True
        except OSError:
            return False

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self._lock:
            lines = deque(self.path.read_text(encoding="utf-8").splitlines(), maxlen=limit)
        entries: list[dict[str, Any]] = []
        for line in lines:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries


class CommandGuard:
    """Applies the policy, stages commands, and checks approvals."""

    def __init__(self, settings: Settings | None = None, audit: AuditLog | None = None) -> None:
        self._settings = settings or get_settings()
        self.audit = audit or AuditLog(self._settings.audit_log_path)
        self._staged: dict[str, StagedCommand] = {}
        self._recent_writes: deque[float] = deque()
        self._lock = threading.Lock()
        self._allow = [re.compile(pattern, re.IGNORECASE) for pattern in self._settings.write_allow_patterns]
        self._deny = [re.compile(pattern, re.IGNORECASE) for pattern in self._settings.write_deny_patterns]

    @property
    def settings(self) -> Settings:
        return self._settings

    # -- policy ---------------------------------------------------------
    def check_policy(self, payload: bytes) -> None:
        """Raise :class:`PolicyViolation` if this payload may never be sent."""
        settings = self._settings
        if not settings.allow_write:
            raise PolicyViolation(
                "Writing to devices is disabled. The operator must set WIREHUNT_ALLOW_WRITE=1 "
                "in the MCP client's server configuration and restart the server. This is "
                "deliberately not something the agent can change at runtime."
            )
        if not payload:
            raise PolicyViolation("the payload is empty")
        if len(payload) > settings.max_write_bytes:
            raise PolicyViolation(
                f"the payload is {len(payload)} bytes, over the {settings.max_write_bytes} byte "
                "limit set by WIREHUNT_MAX_WRITE_BYTES"
            )

        hex_payload = payload.hex().upper()
        for pattern in self._deny:
            if pattern.search(hex_payload):
                raise PolicyViolation(
                    f"the payload matches the deny pattern /{pattern.pattern}/ from "
                    "WIREHUNT_WRITE_DENY and will not be sent under any circumstances"
                )
        if self._allow and not any(pattern.search(hex_payload) for pattern in self._allow):
            raise PolicyViolation(
                "the payload matches none of the allow patterns in WIREHUNT_WRITE_ALLOW "
                f"({', '.join(p.pattern for p in self._allow)}); only payloads matching one "
                "of them may be sent"
            )

    def check_rate_limit(self) -> None:
        limit = self._settings.write_rate_limit_per_minute
        now = time.time()
        with self._lock:
            while self._recent_writes and now - self._recent_writes[0] > 60:
                self._recent_writes.popleft()
            if len(self._recent_writes) >= limit:
                raise PolicyViolation(
                    f"{limit} writes have already been sent in the last minute "
                    "(WIREHUNT_WRITE_RATE_LIMIT). Wait before sending more - a device being "
                    "hammered by a retry loop is the usual cause of hitting this."
                )

    def _note_write(self) -> None:
        with self._lock:
            self._recent_writes.append(time.time())

    # -- risk assessment ------------------------------------------------
    def assess_risk(self, payload: bytes, purpose: str) -> list[str]:
        """Plain-language warnings for the human who is about to approve."""
        notes: list[str] = []
        upper_payload = payload.upper()
        for signature, description in _RISK_SIGNATURES:
            if signature in upper_payload or signature in payload:
                notes.append(f"Payload contains {description}.")
        lowered_purpose = purpose.lower()
        for keyword, description in _RISK_KEYWORDS:
            if keyword in lowered_purpose:
                notes.append(f"Stated purpose: {description}.")
        if len(payload) > 64:
            notes.append(
                f"{len(payload)} bytes is a large single write - check it is not a firmware "
                "image being pushed in one transfer."
            )
        return notes

    # -- staging --------------------------------------------------------
    def stage(self, session_id: str, payload: bytes, purpose: str) -> StagedCommand:
        """Freeze a payload and mint a one-time confirmation code for it."""
        self.check_policy(payload)
        if not self.audit.writable:
            raise PolicyViolation(
                f"the audit log at {self.audit.path} is not writable, and WireHunt will not "
                "send to a device it cannot record. Fix the permissions on that path or set "
                "WIREHUNT_STATE_DIR somewhere writable."
            )

        now = time.time()
        command = StagedCommand(
            ticket=f"cmd-{secrets.token_hex(4)}",
            session_id=session_id,
            payload=payload,
            purpose=purpose.strip() or "(no purpose given)",
            # Six digits: long enough not to be guessed inside the TTL, short
            # enough that a person reads it back without complaint.
            confirmation_code=f"{secrets.randbelow(1_000_000):06d}",
            created_at=now,
            expires_at=now + self._settings.approval_ttl_seconds,
            risk_notes=self.assess_risk(payload, purpose),
        )
        with self._lock:
            self._prune_locked(now)
            self._staged[command.ticket] = command
        self.audit.record(
            "staged",
            ticket=command.ticket,
            session=session_id,
            payload=command.payload.hex().upper(),
            purpose=command.purpose,
            risk_notes=command.risk_notes,
        )
        return command

    def _prune_locked(self, now: float) -> None:
        for ticket, command in list(self._staged.items()):
            if command.state is CommandState.PENDING and command.is_expired(now):
                command.state = CommandState.EXPIRED
            if command.state is not CommandState.PENDING and now - command.created_at > 3600:
                del self._staged[ticket]

    def get(self, ticket: str) -> StagedCommand:
        with self._lock:
            command = self._staged.get(ticket)
        if command is None:
            raise ApprovalError(
                f"no staged command '{ticket}'. Tickets are forgotten an hour after they are "
                "resolved; stage the command again with stage_command."
            )
        return command

    def pending(self) -> list[StagedCommand]:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            return [c for c in self._staged.values() if c.state is CommandState.PENDING]

    def cancel(self, ticket: str, reason: str = "cancelled by user") -> StagedCommand:
        command = self.get(ticket)
        if command.state is CommandState.PENDING:
            command.state = CommandState.CANCELLED
            self.audit.record("cancelled", ticket=ticket, reason=reason)
        return command

    # -- approval -------------------------------------------------------
    def approve(self, ticket: str, confirmation_code: str) -> StagedCommand:
        """Validate a human's approval of a staged command.

        The comparison is constant-time and the ticket is single-use: a failed
        attempt burns the ticket rather than allowing the code to be guessed
        one digit at a time.
        """
        command = self.get(ticket)

        if command.state is not CommandState.PENDING:
            raise ApprovalError(
                f"command {ticket} is already {command.state.value}; each staged command "
                "can be sent at most once. Stage it again to repeat it."
            )
        if command.is_expired():
            command.state = CommandState.EXPIRED
            self.audit.record("expired", ticket=ticket)
            raise ApprovalError(
                f"the approval for {ticket} expired after "
                f"{self._settings.approval_ttl_seconds}s. Stage the command again so the "
                "operator is looking at a current request."
            )

        supplied = re.sub(r"\D", "", confirmation_code or "")
        if not secrets.compare_digest(supplied, command.confirmation_code):
            command.state = CommandState.REJECTED
            self.audit.record("rejected", ticket=ticket, reason="wrong confirmation code")
            raise ApprovalError(
                f"that confirmation code does not match, so {ticket} has been discarded. "
                "Ask the operator to read the code from the staging output again, then stage "
                "a fresh command."
            )

        self.check_policy(command.payload)  # policy may have changed since staging
        self.check_rate_limit()
        return command

    def record_result(self, command: StagedCommand, state: CommandState, result: dict[str, Any]) -> None:
        command.state = state
        command.result = result
        if state is CommandState.SENT:
            self._note_write()
        self.audit.record(
            "sent" if state is CommandState.SENT else "failed",
            ticket=command.ticket,
            session=command.session_id,
            payload=command.payload.hex().upper(),
            purpose=command.purpose,
            result=result,
        )

    # -- presentation ---------------------------------------------------
    def approval_prompt(self, command: StagedCommand) -> str:
        """The text a human reads before deciding. Bytes first, prose second."""
        analysis = analyze_frame(command.payload, integer_readings=False)
        lines = [
            "WireHunt is asking to SEND BYTES TO A PHYSICAL DEVICE.",
            "",
            f"  Session : {command.session_id}",
            f"  Purpose : {command.purpose}",
            f"  Payload : {command.payload.hex(' ').upper()}  ({len(command.payload)} bytes)",
            "",
            analysis["hexdump"],
        ]
        if analysis.get("as_text"):
            lines += ["", f"  As text : {analysis['as_text']!r}"]
        if command.risk_notes:
            lines += ["", "  WARNINGS:"]
            lines += [f"    - {note}" for note in command.risk_notes]
        lines += [
            "",
            "This cannot be undone. Approve only if you can see the device and these bytes",
            "are what you intend to send to it.",
        ]
        return "\n".join(lines)
