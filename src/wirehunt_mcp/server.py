"""The MCP surface: every tool, prompt and resource WireHunt exposes.

Tool descriptions here are written for the model, not for a human reader, and
they carry more context than usual on purpose. An agent that picks
``mode='raw'`` on a 40,000-frame capture burns the context window it needs for
the actual analysis, so the description of ``read_packets`` says which mode to
reach for and why.
"""

from __future__ import annotations

import sys
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import BaseModel, Field

from wirehunt_mcp import __version__
from wirehunt_mcp.capture import CaptureUnavailable, list_all_interfaces, parse_hex
from wirehunt_mcp.config import Settings, get_settings
from wirehunt_mcp.decode import analyze_frame, analyze_structure
from wirehunt_mcp.filtering import FilterOptions, apply_filter, summarize
from wirehunt_mcp.models import CommandState, Direction
from wirehunt_mcp.safety import ApprovalError, CommandGuard, PolicyViolation
from wirehunt_mcp.sessions import SessionError, SessionManager
from wirehunt_mcp.specs import SpecError, SpecLibrary, hex_query_terms

INSTRUCTIONS = """\
WireHunt turns raw USB / serial / network traffic into answers about a device.

A normal investigation runs in this order:

1. `list_interfaces` - see what is attached.
2. `start_capture` - open one interface. Nothing is captured until you do.
3. `summarize_capture` - always look at this before reading frames. It tells you
   how repetitive the traffic is and therefore how to read it.
4. `read_packets` - page through frames. Keep the default mode='delta'; it
   collapses repeated frames and shows only the bytes that changed.
5. `add_spec` / `search_spec` - index the device's datasheet, then look up the
   specific bytes you are trying to explain. Cite the chunk you used.
6. `decode_frame` - mechanical analysis of one frame: checksum candidates,
   length fields, integer readings. Combine it with the spec text; do not
   assert a field meaning the spec does not support.

Sending bytes to a device is a separate, deliberate path: `stage_command` then
`send_command`. It requires a human approval that you cannot give on the user's
behalf, and it is disabled entirely unless the operator enabled it. If a write
is refused, relay the reason - do not look for another way to send it.

Report what the bytes show. When the capture does not answer the question, say
so and suggest what to capture next.
"""


class Approval(BaseModel):
    """Schema for the client-side approval prompt (MCP elicitation)."""

    decision: str = Field(
        description="Type APPROVE to send these exact bytes to the device, or anything else to refuse.",
    )


def _direction(value: str | None) -> Direction | None:
    if not value or value.lower() == "any":
        return None
    try:
        return Direction(value.lower())
    except ValueError:
        raise ValueError("direction must be 'in', 'out' or 'any'") from None


def build_server(settings: Settings | None = None) -> MCPServer:
    """Construct the MCP server with all state wired up.

    Built as a function rather than at import time so tests (and anyone
    embedding WireHunt) can hand in their own settings.
    """
    settings = settings or get_settings()
    sessions = SessionManager(settings)
    specs = SpecLibrary(settings)
    guard = CommandGuard(settings)
    specs.load_spec_dir()

    server = MCPServer(
        name="wirehunt",
        title="WireHunt MCP",
        version=__version__,
        instructions=INSTRUCTIONS,
        website_url="https://github.com/kaamanaaaaaa/wirehunt",
    )

    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    stateful = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False)
    destructive = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False)

    # ------------------------------------------------------------------
    # capture
    # ------------------------------------------------------------------
    @server.tool(annotations=read_only)
    def list_interfaces() -> dict[str, Any]:
        """List every capture source on this machine: serial ports, USB devices,
        USB buses (Linux usbmon), network interfaces, and the built-in mock device.

        Entries with available=false include the reason - a missing driver package
        or missing root - which is usually the whole answer to "why can't you see
        my device". Start here; the ids returned are what start_capture expects.
        """
        interfaces = [interface.to_dict() for interface in list_all_interfaces()]
        return {
            "interfaces": interfaces,
            "count": len(interfaces),
            "hint": (
                "No hardware to hand? Start with mock:sensor - it simulates a device whose "
                "protocol is documented in examples/specs/wh-t100_protocol.md."
            ),
        }

    @server.tool(annotations=stateful)
    def start_capture(
        interface_id: str,
        baudrate: int = 115200,
        framing: str = "idle",
        delimiter: str = "",
        frame_size: int = 0,
        bpf_filter: str = "",
        buffer_size: int = 0,
    ) -> dict[str, Any]:
        """Open an interface and start capturing into a ring buffer.

        Capture runs in the background; this returns immediately, so wait a few
        seconds before reading if the device is slow to talk.

        Serial arguments (ignored by other backends). Serial is a byte stream, so
        framing decides where one frame ends:
          framing='idle'      (default) a gap in traffic ends the frame. Right for
                              most binary protocols, including Modbus RTU.
          framing='delimiter' split after `delimiter`, e.g. '0A' for line-based
                              text protocols or '03' for STX/ETX framing.
          framing='fixed'     every `frame_size` bytes is one frame.
        Getting framing wrong is the usual cause of a log full of nonsense; if
        frames look misaligned, try a different mode before doubting the device.

        bpf_filter applies to pcap: interfaces only, e.g. 'tcp port 502'.
        """
        options: dict[str, Any] = {"baudrate": baudrate, "framing": framing}
        if delimiter:
            options["delimiter"] = delimiter
        if frame_size:
            options["frame_size"] = frame_size
            options["framing"] = "fixed" if framing == "idle" else framing
        if bpf_filter:
            options["bpf_filter"] = bpf_filter
        if buffer_size:
            options["buffer_size"] = buffer_size

        try:
            session = sessions.start(interface_id, options)
        except (CaptureUnavailable, SessionError) as exc:
            raise ValueError(str(exc)) from exc

        return {
            "session": session.status(),
            "next_step": (
                "Let the device talk for a few seconds, then call summarize_capture "
                f"with session_id='{session.id}' before reading individual frames."
            ),
        }

    @server.tool(annotations=read_only)
    def list_captures() -> dict[str, Any]:
        """Show every capture session this server has opened, running or stopped.

        Stopped sessions keep their buffered frames, so a capture you finished
        earlier in the conversation is still readable through read_packets.
        """
        return {"sessions": sessions.list()}

    @server.tool(annotations=read_only)
    def capture_status(session_id: str) -> dict[str, Any]:
        """Frame counts, buffer usage and any backend error for one session.

        Check this if reads come back empty: it distinguishes "the device has sent
        nothing" from "the capture died", and reports when frames have fallen out
        of the ring buffer.
        """
        try:
            return sessions.get(session_id).status()
        except SessionError as exc:
            raise ValueError(str(exc)) from exc

    @server.tool(annotations=stateful)
    def stop_capture(session_id: str) -> dict[str, Any]:
        """Stop a capture and release the device. Buffered frames stay readable."""
        try:
            return {"stopped": sessions.stop(session_id)}
        except SessionError as exc:
            raise ValueError(str(exc)) from exc

    @server.tool(annotations=read_only)
    def summarize_capture(session_id: str) -> dict[str, Any]:
        """Statistical overview of a capture. Call this before read_packets.

        Returns frame and byte counts, the rate, how many distinct payloads there
        are, the most frequent payloads with their share of the traffic, and any
        quiet gaps in the timeline. A capture that is 95% one payload is a
        heartbeat with something buried in it - and the gaps usually bracket the
        event worth looking at.
        """
        try:
            session = sessions.get(session_id)
        except SessionError as exc:
            raise ValueError(str(exc)) from exc
        return {"session_id": session_id, **summarize(session.packets())}

    @server.tool(annotations=read_only)
    def read_packets(
        session_id: str,
        mode: str = "delta",
        since: int = -1,
        limit: int = 50,
        direction: str = "any",
        contains_hex: str = "",
        starts_with_hex: str = "",
        min_size: int = 0,
        max_size: int = 0,
    ) -> dict[str, Any]:
        """Read captured frames, compressed so a long capture stays affordable.

        mode:
          'delta'  (default) identical consecutive frames collapse into a repeat
                   count, and a frame differing from the one above in a few bytes
                   shows only 'offset: from -> to'. Ordering and timing are kept.
          'unique' one row per distinct payload, most frequent first. The cheapest
                   way to see a device's whole vocabulary. Timing is lost.
          'raw'    every frame in full. Only for a range you have already narrowed.

        Paging: pass the returned next_since back as `since` to continue.
        Filters: contains_hex / starts_with_hex accept any hex notation
        ('02 41 FF', '0241FF', '0x02,0x41'). Filtering to one command byte with
        starts_with_hex is far more effective than raising limit.
        """
        try:
            session = sessions.get(session_id)
        except SessionError as exc:
            raise ValueError(str(exc)) from exc

        if mode.lower() not in {"delta", "unique", "raw"}:
            raise ValueError(f"mode must be 'delta', 'unique' or 'raw', not '{mode}'")

        options = FilterOptions(
            since=since if since >= 0 else None,
            limit=max(1, min(limit, settings.max_packets_per_read)),
            mode=mode,
            direction=_direction(direction),
            contains=parse_hex(contains_hex, field_name="contains_hex") if contains_hex else None,
            starts_with=parse_hex(starts_with_hex, field_name="starts_with_hex") if starts_with_hex else None,
            min_size=min_size or None,
            max_size=max_size or None,
            max_bytes_per_packet=settings.max_bytes_per_packet,
        )
        view = apply_filter(session.packets(), options)
        return {"session_id": session_id, "mode": mode, **view.to_dict()}

    @server.tool(annotations=read_only)
    def analyze_capture_structure(session_id: str, max_frames: int = 500) -> dict[str, Any]:
        """Work out the frame layout from the traffic itself, without a datasheet.

        Groups frames by size and reports, per byte offset, whether it is constant
        (framing, address, version), takes a handful of values (a command or status
        code - these are the ones to look up in the spec), increments (a sequence
        number), or varies widely (data or checksum).

        This is the tool to reach for when there is no specification, or to check
        that the specification you were given matches what the device actually does.
        """
        try:
            session = sessions.get(session_id)
        except SessionError as exc:
            raise ValueError(str(exc)) from exc
        return {"session_id": session_id, **analyze_structure(session.packets(), max_frames=max_frames)}

    # ------------------------------------------------------------------
    # specifications
    # ------------------------------------------------------------------
    @server.tool(annotations=stateful)
    def add_spec(path: str = "", text: str = "", name: str = "") -> dict[str, Any]:
        """Index a device specification so frames can be explained from it.

        Give either `path` (a .pdf, .md, .txt or .rst file on this machine) or
        `text` (specification content pasted into the conversation, which needs a
        `name`). PDFs need the [pdf] extra; scanned PDFs must be OCR'd first,
        since there is no text to extract.

        Indexing is local and lexical - no network call, no embedding model - so
        this works on an isolated maintenance laptop.
        """
        try:
            if path and text:
                raise ValueError("give either path or text, not both")
            if path:
                document = specs.add_file(path, name or None)
            elif text:
                if not name:
                    raise ValueError("indexing pasted text needs a name to cite it by")
                document = specs.add_text(name, text)
            else:
                raise ValueError("nothing to index: give path or text")
        except SpecError as exc:
            raise ValueError(str(exc)) from exc

        return {
            "indexed": document.to_dict(),
            "next_step": f"Search it with search_spec(query=..., spec='{document.name}').",
        }

    @server.tool(annotations=read_only)
    def list_specs() -> dict[str, Any]:
        """List the indexed specifications, with the chunk and character count of each.

        Use it to check that the document you expect is loaded, and under what name -
        that name is what search_spec's `spec` argument and every citation refer to.
        """
        documents = [document.to_dict() for document in specs.documents()]
        return {
            "specs": documents,
            "count": len(documents),
            **(
                {}
                if documents
                else {
                    "hint": (
                        "Nothing indexed yet. Use add_spec, or set WIREHUNT_SPEC_DIR so the "
                        "server indexes a folder of datasheets at startup."
                    )
                }
            ),
        }

    @server.tool(annotations=read_only)
    def search_spec(query: str, top_k: int = 5, spec: str = "") -> dict[str, Any]:
        """Search indexed specifications and return citable excerpts.

        Search using the notation a datasheet uses: a command byte ('0x21'), a
        field name ('checksum'), an error condition ('sensor fault'). Hex is
        normalised, so '0x21', '21H' and '21' all match each other. Japanese
        queries work against Japanese datasheets.

        Every result carries a citation. Quote it when you explain a field - it is
        what lets the user check you against their own document.
        """
        results = specs.search(query, top_k=max(1, min(top_k, 20)), spec=spec or None)
        if not results and specs.is_empty():
            return {
                "query": query,
                "results": [],
                "note": "No specification is indexed. Call add_spec first.",
            }
        return {
            "query": query,
            "results": [{**chunk.to_dict(), "score": score} for chunk, score in results],
            **(
                {}
                if results
                else {
                    "note": (
                        "No chunk matched. Try the vendor's own wording, the hex value on its "
                        "own, or a field name rather than a description of the behaviour."
                    )
                }
            ),
        }

    @server.tool(annotations=stateful)
    def remove_spec(name: str) -> dict[str, Any]:
        """Remove an indexed specification from the library.

        Worth doing when you have indexed the wrong revision of a datasheet: leaving
        both in place means searches return contradictory text with no way to tell
        which revision the device actually implements.
        """
        return {"removed": specs.remove(name), "name": name}

    # ------------------------------------------------------------------
    # decoding
    # ------------------------------------------------------------------
    @server.tool(annotations=read_only)
    def decode_frame(
        hex: str = "",
        session_id: str = "",
        index: int = -1,
        consult_spec: bool = True,
    ) -> dict[str, Any]:
        """Analyse one frame and pull the specification text that bears on it.

        Give `hex` directly, or `session_id` plus the frame's `index` from
        read_packets.

        Returns a hexdump, every standard checksum that reproduces the trailing
        bytes (CRC-16/MODBUS, CCITT, XMODEM, CRC-8, sums, XOR) with the range it
        covers, candidate length fields, how each 2- and 4-byte window reads as an
        integer in both endiannesses, and the matching spec excerpts.

        These are candidates, not conclusions. A checksum match over three bytes
        can be coincidence; a match across several frames is evidence. State what
        the spec supports and flag what you inferred.
        """
        if hex and session_id:
            raise ValueError("give either hex or session_id+index, not both")

        if session_id:
            try:
                session = sessions.get(session_id)
            except SessionError as exc:
                raise ValueError(str(exc)) from exc
            packets = session.packets()
            if not packets:
                raise ValueError(f"session {session_id} has captured nothing yet")
            if index < 0:
                packet = packets[-1]
            else:
                packet = next((p for p in packets if p.index == index), None)
                if packet is None:
                    raise ValueError(
                        f"frame {index} is not in session {session_id}'s buffer "
                        f"(it holds {packets[0].index}..{packets[-1].index})"
                    )
            payload = packet.data
            source: dict[str, Any] = {"session_id": session_id, "index": packet.index}
        elif hex:
            payload = parse_hex(hex)
            source = {"source": "hex argument"}
        else:
            raise ValueError("nothing to decode: give hex, or session_id and index")

        result: dict[str, Any] = {**source, **analyze_frame(payload)}

        if consult_spec and not specs.is_empty():
            terms = hex_query_terms(payload)
            matches = specs.search(" ".join(terms), top_k=4)
            result["spec_matches"] = [{**chunk.to_dict(), "score": score} for chunk, score in matches]
            if not matches:
                result["spec_note"] = (
                    "No spec chunk matched these byte values. Search the spec yourself with "
                    "search_spec using the field name or behaviour you are looking for."
                )
        elif consult_spec:
            result["spec_note"] = "No specification indexed - add_spec would make this decode far better."

        return result

    # ------------------------------------------------------------------
    # writing to devices
    # ------------------------------------------------------------------
    @server.tool(annotations=stateful)
    def stage_command(session_id: str, hex: str, purpose: str) -> dict[str, Any]:
        """Prepare a write to a device for a human to approve. Sends nothing.

        This is step one of two, and the split is the point: the payload is frozen
        and analysed here, and the approval in send_command is bound to these exact
        bytes, so an approved heartbeat cannot become a firmware erase.

        `purpose` is shown to the human who decides. Write it for them - what the
        command does and why you want to send it now - not for the log.

        Returns a preview, any risk warnings, and how approval will be collected.
        """
        try:
            payload = parse_hex(hex)
            command = guard.stage(session_id, payload, purpose)
        except (PolicyViolation, ValueError) as exc:
            raise ValueError(str(exc)) from exc

        mode = settings.approval_mode
        response: dict[str, Any] = {
            "command": command.to_dict(),
            "preview": guard.approval_prompt(command),
            "approval_mode": mode,
        }

        if mode == "console":
            print(
                f"\n[WireHunt] approval required for {command.ticket}\n"
                f"{guard.approval_prompt(command)}\n"
                f"  Confirmation code: {command.confirmation_code}\n",
                file=sys.stderr,
                flush=True,
            )
            response["next_step"] = (
                "The confirmation code was printed on the WireHunt server's console. Show the "
                "user the preview above and ask them to read the code from that console, then "
                "call send_command with it."
            )
        elif mode == "elicit":
            response["next_step"] = (
                "Call send_command with this ticket. The user's client will prompt them to "
                "approve; you cannot answer that prompt."
            )
        else:  # auto / code
            response["confirmation_code"] = command.confirmation_code
            response["next_step"] = (
                "Show the user the preview above, in full, and ask them to confirm. Their "
                "client will also ask them to approve the send_command call itself. Do not "
                "call send_command until the user has said yes in this conversation."
            )
        return response

    @server.tool(annotations=destructive)
    async def send_command(ticket: str, confirmation_code: str = "", ctx: Context = None) -> dict[str, Any]:
        """Send a staged command to the device. This physically writes bytes and
        cannot be undone.

        Requires a human approval, collected either through the client's own
        approval prompt or with the confirmation code from stage_command. A ticket
        is single-use, expires, and is discarded on a wrong code.

        Never call this to "check whether it works". If it is refused, relay the
        reason to the user and stop - the refusal is the answer, not an obstacle.
        """
        try:
            command = guard.get(ticket)
        except ApprovalError as exc:
            raise ValueError(str(exc)) from exc

        approved_by = "confirmation code"
        if not confirmation_code and settings.approval_mode in ("auto", "elicit") and ctx is not None:
            elicited = await _elicit_approval(ctx, guard.approval_prompt(command))
            if elicited is True:
                confirmation_code = command.confirmation_code
                approved_by = "client approval prompt"
            elif elicited is False:
                guard.cancel(ticket, reason="declined at the client approval prompt")
                return {
                    "sent": False,
                    "reason": "The user declined the approval prompt. Nothing was sent.",
                    "command": command.to_dict(),
                }
            elif settings.approval_mode == "elicit":
                raise ValueError(
                    "WIREHUNT_APPROVAL_MODE=elicit, but this MCP client cannot show an approval "
                    "prompt. The operator must switch to WIREHUNT_APPROVAL_MODE=code or console."
                )

        try:
            command = guard.approve(ticket, confirmation_code)
        except (ApprovalError, PolicyViolation) as exc:
            raise ValueError(str(exc)) from exc

        try:
            session = sessions.get(command.session_id)
        except SessionError as exc:
            guard.record_result(command, CommandState.FAILED, {"error": str(exc)})
            raise ValueError(str(exc)) from exc

        if not session.link.supports_write:
            error = (
                f"{session.interface_id} is a passive capture source and cannot transmit. "
                "Open a writable interface (serial, usb) to send to the device."
            )
            guard.record_result(command, CommandState.FAILED, {"error": error})
            raise ValueError(error)

        try:
            result = session.link.write(command.payload)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            guard.record_result(command, CommandState.FAILED, {"error": error})
            raise ValueError(f"the write failed: {error}") from exc

        packet = session.inject(
            command.payload,
            Direction.OUT,
            meta={"note": "sent by WireHunt", "ticket": command.ticket, "purpose": command.purpose},
        )
        guard.record_result(command, CommandState.SENT, {**result, "approved_by": approved_by})

        return {
            "sent": True,
            "approved_by": approved_by,
            "command": command.to_dict(),
            "write_result": result,
            "recorded_at_index": packet.index,
            "next_step": (
                f"The write is in the capture at index {packet.index}. Read frames after it with "
                f"read_packets(session_id='{command.session_id}', since={packet.index}) to see how "
                "the device answered."
            ),
        }

    @server.tool(annotations=read_only)
    def list_pending_commands() -> dict[str, Any]:
        """Staged commands still waiting for approval, with their remaining time.

        Each entry shows the exact payload, the stated purpose and the seconds left
        before the ticket expires. Check here before staging another command, so
        you do not queue a second copy of one that is already waiting.
        """
        return {"pending": [command.to_dict() for command in guard.pending()]}

    @server.tool(annotations=stateful)
    def cancel_command(ticket: str, reason: str = "no longer needed") -> dict[str, Any]:
        """Discard a staged command without sending it.

        Use it when a plan changes, when a payload turns out to be wrong, or when
        a staged command is no longer relevant. Cancelling is always safe: nothing
        has reached the device at this point.
        """
        try:
            return {"command": guard.cancel(ticket, reason).to_dict()}
        except ApprovalError as exc:
            raise ValueError(str(exc)) from exc

    @server.tool(annotations=read_only)
    def get_audit_log(limit: int = 25) -> dict[str, Any]:
        """Recent entries from the write audit log: staged, sent, refused, failed.

        Every write WireHunt considered is here, whether or not it happened. Use it
        to answer "what did you send to my device" precisely rather than from memory.
        """
        return {
            "path": str(guard.audit.path),
            "entries": guard.audit.tail(max(1, min(limit, 200))),
        }

    @server.tool(annotations=read_only)
    def server_info() -> dict[str, Any]:
        """WireHunt's version, limits and safety configuration.

        Check this before troubleshooting anything: whether writes are enabled, how
        approval is collected, and which limits are in force are all here, and most
        "why did that not work" questions are answered by it.
        """
        return {
            "name": "WireHunt MCP",
            "version": __version__,
            "license": "PolyForm Noncommercial 1.0.0 - commercial use needs a paid license",
            "settings": settings.describe(),
            "specs_indexed": len(specs.documents()),
            "capture_sessions": len(sessions.list()),
            "audit_log_writable": guard.audit.writable,
        }

    # ------------------------------------------------------------------
    # resources and prompts
    # ------------------------------------------------------------------
    @server.resource("wirehunt://policy", mime_type="application/json")
    def policy_resource() -> dict[str, Any]:
        """The safety policy currently in force."""
        return {
            "settings": settings.describe(),
            "write_flow": [
                "stage_command freezes the payload and analyses it",
                "a human approves those exact bytes",
                "send_command writes once, then the ticket is spent",
            ],
        }

    @server.resource("wirehunt://license", mime_type="text/plain")
    def license_resource() -> str:
        """Licence summary."""
        return (
            "WireHunt MCP is licensed under the PolyForm Noncommercial License 1.0.0.\n"
            "Personal, hobby, academic and other noncommercial use is free.\n"
            "Any use by or for a business requires a paid commercial license.\n"
            "See COMMERCIAL-LICENSE.md in the repository.\n"
        )

    @server.prompt()
    def investigate_device(interface_id: str = "mock:sensor", symptom: str = "") -> str:
        """A guided first pass over an unfamiliar device."""
        return (
            f"Investigate the device on interface `{interface_id}` with WireHunt.\n"
            + (f"Reported symptom: {symptom}\n" if symptom else "")
            + "\nWork in this order and show your reasoning at each step:\n"
            "1. start_capture on that interface, then wait a few seconds.\n"
            "2. summarize_capture - report the frame rate, how repetitive the traffic is, "
            "and any quiet gaps.\n"
            "3. analyze_capture_structure - describe the frame layout you can infer: which "
            "offsets are framing, which look like command or status codes, where the "
            "checksum is.\n"
            "4. read_packets in delta mode - point at the frames that differ from the "
            "heartbeat, since those are where the answer usually is.\n"
            "5. If a specification is indexed, search_spec for the command bytes you found "
            "and quote the citation. If none is indexed, say which document you would need.\n"
            "6. Finish with a plain-language account of what this device is doing"
            + (" and what most likely causes the symptom." if symptom else ".")
            + "\n\nDo not send anything to the device unless the user asks you to."
        )

    @server.prompt()
    def explain_frame(hex: str) -> str:
        """Explain one frame in plain language, grounded in the spec."""
        return (
            f"Explain this frame byte by byte: {hex}\n\n"
            "Call decode_frame on it, then search_spec for the command byte and any status "
            "value. For each field, give the offset, the raw bytes, your reading of it, and "
            "the spec citation that supports it. Where you are inferring rather than citing, "
            "say so explicitly. Finish with one sentence a maintenance technician who does "
            "not read hex would understand."
        )

    server.wirehunt_state = {  # type: ignore[attr-defined]
        "sessions": sessions,
        "specs": specs,
        "guard": guard,
        "settings": settings,
    }
    return server


async def _elicit_approval(ctx: Context, prompt: str) -> bool | None:
    """Ask the client to prompt its user. None means the client cannot.

    Deliberately fails to ``None`` rather than to approval: a client that does
    not implement elicitation must not be read as a user saying yes.
    """
    try:
        result = await ctx.elicit(
            message=prompt + "\n\nType APPROVE to send these bytes.",
            schema=Approval,
        )
    except Exception:
        return None

    action = getattr(result, "action", None)
    if action != "accept":
        return False
    data = getattr(result, "data", None)
    decision = (getattr(data, "decision", "") or "").strip().upper()
    return decision == "APPROVE"


def create_server() -> MCPServer:
    """Entry point used by the CLI and by ``mcp dev``."""
    return build_server()


def main(argv: list[str] | None = None) -> int:
    """Run the server. See :mod:`wirehunt_mcp.__main__` for argument parsing."""
    from wirehunt_mcp.__main__ import main as cli_main

    return cli_main(argv)


__all__ = ["build_server", "create_server", "main", "INSTRUCTIONS"]
