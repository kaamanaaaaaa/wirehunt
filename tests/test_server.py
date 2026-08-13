"""End-to-end tests through the MCP tool surface, as a client would see it."""

from __future__ import annotations

import json
import time
from dataclasses import replace

import pytest

from wirehunt_mcp.server import build_server

SPEC = """
# WH-T100

## Status byte

Bit 2 (0x04) indicates a sensor fault: the sensing element is open circuit.
"""


async def call(server, tool_name, /, **arguments):
    # Positional-only so a tool argument called "name" does not collide.
    """Invoke a tool the way a client does and return the parsed result."""
    result = await server.call_tool(tool_name, arguments)
    if result.structured_content is not None:
        return result.structured_content
    text = "".join(getattr(block, "text", "") for block in result.content)
    return json.loads(text) if text.strip().startswith(("{", "[")) else text


@pytest.fixture
def server(settings):
    built = build_server(settings)
    yield built
    built.wirehunt_state["sessions"].close_all()


async def test_the_tool_surface_is_stable(server):
    """A rename is a breaking change for every prompt written against it."""
    names = {tool.name for tool in await server.list_tools()}

    assert names == {
        "list_interfaces",
        "start_capture",
        "list_captures",
        "capture_status",
        "stop_capture",
        "summarize_capture",
        "read_packets",
        "analyze_capture_structure",
        "add_spec",
        "list_specs",
        "search_spec",
        "remove_spec",
        "decode_frame",
        "stage_command",
        "send_command",
        "list_pending_commands",
        "cancel_command",
        "get_audit_log",
        "server_info",
    }


async def test_only_send_command_is_marked_destructive(server):
    destructive = {
        tool.name
        for tool in await server.list_tools()
        if tool.annotations and tool.annotations.destructive_hint
    }
    assert destructive == {"send_command"}


async def test_read_only_tools_are_annotated_as_such(server):
    read_only = {
        tool.name
        for tool in await server.list_tools()
        if tool.annotations and tool.annotations.read_only_hint
    }
    assert "read_packets" in read_only
    assert "search_spec" in read_only
    assert "stage_command" not in read_only


async def test_every_tool_documents_itself(server):
    for tool in await server.list_tools():
        assert tool.description and len(tool.description) > 60, f"{tool.name} is underdocumented"


async def test_list_interfaces_always_offers_the_mock(server):
    result = await call(server, "list_interfaces")
    assert any(interface["id"] == "mock:sensor" for interface in result["interfaces"])


async def test_the_full_capture_and_read_workflow(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]
    time.sleep(0.4)

    summary = await call(server, "summarize_capture", session_id=session_id)
    assert summary["frames"] > 0
    assert summary["distinct_payloads"] >= 1

    frames = await call(server, "read_packets", session_id=session_id, limit=20)
    assert frames["packets"]
    assert frames["frames_matched"] > 0

    stopped = await call(server, "stop_capture", session_id=session_id)
    assert stopped["stopped"]["state"] == "stopped"


async def test_reading_compresses_the_heartbeat(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]
    time.sleep(0.5)

    frames = await call(server, "read_packets", session_id=session_id, mode="delta", limit=50)

    assert any("repeat" in row for row in frames["packets"]), "heartbeats should collapse"
    assert frames["frames_represented"] >= len(frames["packets"])


async def test_structure_analysis_runs_over_a_real_capture(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    time.sleep(0.3)

    structure = await call(
        server, "analyze_capture_structure", session_id=started["session"]["session_id"]
    )

    assert structure["frames_analysed"] > 0
    assert structure["groups"][0]["constant_offsets"]


async def test_an_unknown_session_id_is_a_clear_error(server):
    with pytest.raises(Exception, match="no capture session"):
        await call(server, "read_packets", session_id="cap-999")


async def test_an_unknown_interface_names_the_valid_schemes(server):
    with pytest.raises(Exception, match="scheme"):
        await call(server, "start_capture", interface_id="ttyUSB0")


async def test_an_invalid_mode_is_rejected(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    with pytest.raises(Exception, match="mode must be"):
        await call(server, "read_packets", session_id=started["session"]["session_id"], mode="all")


async def test_specs_can_be_added_and_searched(server):
    added = await call(server, "add_spec", text=SPEC, name="wh-t100")
    assert added["indexed"]["chunks"] >= 1

    found = await call(server, "search_spec", query="sensor fault")
    assert found["results"]
    assert "sensor fault" in found["results"][0]["text"].lower()
    assert found["results"][0]["citation"].startswith("wh-t100")

    listed = await call(server, "list_specs")
    assert listed["count"] == 1


async def test_searching_with_no_spec_indexed_says_so(server):
    result = await call(server, "search_spec", query="anything")
    assert result["results"] == []
    assert "add_spec" in result["note"]


async def test_adding_a_spec_with_neither_path_nor_text_fails(server):
    with pytest.raises(Exception, match="nothing to index"):
        await call(server, "add_spec")


async def test_decode_frame_analyses_hex_and_cites_the_spec(server):
    await call(server, "add_spec", text=SPEC, name="wh-t100")

    result = await call(server, "decode_frame", hex="02 21 03 FF FF 04 DA 03")

    assert result["bytes"] == 8
    assert any(
        c["algorithm"] == "sum8 two's complement" for c in result["checksum_candidates"]
    )
    assert "hexdump" in result
    assert "spec_matches" in result


async def test_decode_frame_can_read_a_frame_out_of_a_capture(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]
    time.sleep(0.3)
    frames = await call(server, "read_packets", session_id=session_id, mode="raw", limit=1)
    index = frames["packets"][0]["index"]

    result = await call(server, "decode_frame", session_id=session_id, index=index)

    assert result["index"] == index
    assert result["bytes"] > 0


async def test_decode_frame_rejects_ambiguous_arguments(server):
    with pytest.raises(Exception, match="either hex or session_id"):
        await call(server, "decode_frame", hex="0102", session_id="cap-001")


# ---------------------------------------------------------------- write path
async def test_writes_are_refused_when_disabled(settings):
    server = build_server(replace(settings, allow_write=False))
    try:
        await call(server, "start_capture", interface_id="mock:sensor")
        with pytest.raises(Exception, match="WIREHUNT_ALLOW_WRITE"):
            await call(server, "stage_command", session_id="cap-001", hex="023000D003", purpose="x")
    finally:
        server.wirehunt_state["sessions"].close_all()


async def test_staging_never_sends_anything(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]
    before = len(server.wirehunt_state["sessions"].get(session_id).packets())

    staged = await call(
        server,
        "stage_command",
        session_id=session_id,
        hex="02 30 00 D0 03",
        purpose="read the device status",
    )

    assert staged["command"]["state"] == "pending"
    assert "cannot be undone" in staged["preview"]
    sent = [
        packet
        for packet in server.wirehunt_state["sessions"].get(session_id).packets()[before:]
        if packet.meta.get("ticket")
    ]
    assert sent == [], "stage_command must not put anything on the wire"


async def test_the_approved_write_reaches_the_device_and_is_logged(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]

    staged = await call(
        server,
        "stage_command",
        session_id=session_id,
        hex="02 30 00 D0 03",
        purpose="read the device status",
    )
    result = await call(
        server,
        "send_command",
        ticket=staged["command"]["ticket"],
        confirmation_code=staged["confirmation_code"],
    )

    assert result["sent"] is True
    assert result["write_result"]["written"] == 5

    # The write must be visible in the capture the agent reads back.
    frames = await call(
        server, "read_packets", session_id=session_id, mode="raw", direction="out", limit=10
    )
    assert any(row["hex"] == "023000D003" for row in frames["packets"])

    events = [entry["event"] for entry in (await call(server, "get_audit_log"))["entries"]]
    assert events == ["staged", "sent"]


async def test_a_wrong_confirmation_code_sends_nothing(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]
    staged = await call(
        server, "stage_command", session_id=session_id, hex="023000D003", purpose="read status"
    )

    with pytest.raises(Exception, match="does not match"):
        await call(server, "send_command", ticket=staged["command"]["ticket"], confirmation_code="000000")

    frames = await call(server, "read_packets", session_id=session_id, mode="raw", direction="out")
    assert frames["packets"] == []


async def test_a_ticket_cannot_be_spent_twice(server):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    staged = await call(
        server,
        "stage_command",
        session_id=started["session"]["session_id"],
        hex="023000D003",
        purpose="read status",
    )
    ticket, code = staged["command"]["ticket"], staged["confirmation_code"]

    await call(server, "send_command", ticket=ticket, confirmation_code=code)
    with pytest.raises(Exception, match="already sent"):
        await call(server, "send_command", ticket=ticket, confirmation_code=code)


async def test_writing_to_a_passive_source_is_refused_with_a_reason(server, monkeypatch):
    started = await call(server, "start_capture", interface_id="mock:sensor")
    session_id = started["session"]["session_id"]
    session = server.wirehunt_state["sessions"].get(session_id)
    monkeypatch.setattr(session.link, "supports_write", False)

    staged = await call(
        server, "stage_command", session_id=session_id, hex="023000D003", purpose="read status"
    )
    with pytest.raises(Exception, match="passive capture source"):
        await call(
            server,
            "send_command",
            ticket=staged["command"]["ticket"],
            confirmation_code=staged["confirmation_code"],
        )


async def test_pending_commands_can_be_listed_and_cancelled(server):
    await call(server, "start_capture", interface_id="mock:sensor")
    staged = await call(
        server, "stage_command", session_id="cap-x", hex="023000D003", purpose="read status"
    )

    pending = await call(server, "list_pending_commands")
    assert len(pending["pending"]) == 1

    await call(server, "cancel_command", ticket=staged["command"]["ticket"])
    assert (await call(server, "list_pending_commands"))["pending"] == []


async def test_server_info_reports_the_safety_configuration(server):
    info = await call(server, "server_info")

    assert info["settings"]["allow_write"] is True
    assert info["settings"]["approval_mode"] == "code"
    assert "Noncommercial" in info["license"]


async def test_the_prompts_guide_the_workflow(server):
    prompts = {prompt.name for prompt in await server.list_prompts()}
    assert prompts == {"investigate_device", "explain_frame"}

    rendered = await server.get_prompt("investigate_device", {"interface_id": "mock:sensor"})
    text = " ".join(
        getattr(message.content, "text", "") for message in rendered.messages
    )
    assert "summarize_capture" in text
    assert "Do not send anything to the device" in text
