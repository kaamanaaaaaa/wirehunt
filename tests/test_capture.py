from __future__ import annotations

import time

import pytest

from wirehunt_mcp.capture import CaptureUnavailable, list_all_interfaces, parse_hex, split_interface_id
from wirehunt_mcp.capture.mock import MockBackend
from wirehunt_mcp.capture.pcap import PcapStreamParser
from wirehunt_mcp.capture.usbmon import parse_usbmon_line
from wirehunt_mcp.models import Direction
from wirehunt_mcp.sessions import SessionError, SessionManager


# ---------------------------------------------------------------- hex parsing
@pytest.mark.parametrize(
    "text",
    ["02 41 FF", "0241FF", "0x02 0x41 0xFF", "02-41-ff", "02:41:FF", "02,41,FF"],
)
def test_hex_is_accepted_in_every_notation_an_engineer_might_paste(text):
    assert parse_hex(text) == b"\x02\x41\xff"


def test_an_odd_number_of_hex_digits_is_a_clear_error():
    with pytest.raises(ValueError, match="odd number"):
        parse_hex("02 41 F")


def test_non_hex_input_is_rejected():
    with pytest.raises(ValueError, match="no hex digits"):
        parse_hex("zzz")


# ------------------------------------------------------------------- registry
def test_interface_ids_split_into_scheme_and_target():
    assert split_interface_id("serial:/dev/ttyUSB0") == ("serial", "/dev/ttyUSB0")
    assert split_interface_id("usb:1A86:7523") == ("usb", "1A86:7523")


def test_an_id_without_a_scheme_says_what_the_valid_ones_are():
    with pytest.raises(CaptureUnavailable, match="scheme"):
        split_interface_id("/dev/ttyUSB0")


def test_enumeration_never_raises_and_always_offers_the_mock():
    interfaces = list_all_interfaces()
    assert any(interface.id == "mock:sensor" for interface in interfaces)


def test_unavailable_backends_are_listed_with_their_reason():
    """A missing dependency should be reported, not silently hidden."""
    for interface in list_all_interfaces():
        assert interface.description, f"{interface.id} has no explanation"


# ----------------------------------------------------------------- mock device
def test_the_mock_device_emits_a_repeating_heartbeat():
    link = MockBackend.open("sensor", {"seed": 1})
    try:
        frames = [frame for _ in range(6) for frame in link.poll(0.01)]
    finally:
        link.close()

    heartbeats = [f for f in frames if f.data == bytes.fromhex("021002 0000EE03".replace(" ", ""))]
    assert len(heartbeats) >= 5
    assert all(frame.direction is Direction.IN for frame in heartbeats)


def test_the_mock_device_acknowledges_a_known_command():
    link = MockBackend.open("sensor", {"seed": 1})
    try:
        result = link.write(bytes.fromhex("023000D003"))
        frames = link.poll(0.01)
    finally:
        link.close()

    assert result["acknowledged"] is True
    assert any(frame.direction is Direction.OUT for frame in frames)
    assert any(frame.meta.get("note") == "ack" for frame in frames)


def test_the_mock_device_nacks_an_unknown_command():
    link = MockBackend.open("sensor", {"seed": 1})
    try:
        assert link.write(bytes.fromhex("029900FF03"))["acknowledged"] is False
    finally:
        link.close()


def test_the_mock_device_eventually_reports_the_fault():
    link = MockBackend.open("sensor", {"seed": 7})
    try:
        frames = [frame for _ in range(40) for frame in link.poll(0.001)]
    finally:
        link.close()

    assert any(b"\xff\xff\x04" in frame.data for frame in frames), "the seeded fault should appear"


# --------------------------------------------------------------------- usbmon
def test_a_usbmon_line_parses_into_a_frame():
    line = "ffff8800b8a4e900 3961803752 C Bi:1:003:1 0:8 4 = 01020304"

    frame = parse_usbmon_line(line)

    assert frame is not None
    assert frame.data == b"\x01\x02\x03\x04"
    assert frame.direction is Direction.IN
    assert frame.meta["bus"] == 1
    assert frame.meta["device"] == 3
    assert frame.meta["transfer"] == "bulk"
    assert frame.timestamp == pytest.approx(3961.803752)


def test_an_outbound_usbmon_line_is_marked_out():
    frame = parse_usbmon_line("ffff88 100 S Bo:2:005:2 -115 2 = AABB")
    assert frame is not None
    assert frame.direction is Direction.OUT


def test_usbmon_reports_when_the_kernel_truncated_a_transfer():
    frame = parse_usbmon_line("ffff88 100 C Bi:1:003:1 0:8 64 = 01020304")
    assert frame is not None
    assert frame.meta["captured_of"] == 64


def test_usbmon_lines_without_payload_are_skipped():
    assert parse_usbmon_line("ffff8800b8a4e900 3961803752 S Ii:1:003:1 -115 0") is None
    assert parse_usbmon_line("") is None
    assert parse_usbmon_line("garbage line here now") is None


# ----------------------------------------------------------------------- pcap
def _pcap_bytes(*records: bytes) -> bytes:
    import struct

    stream = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for index, payload in enumerate(records):
        stream += struct.pack("<IIII", 1700000000 + index, 500, len(payload), len(payload))
        stream += payload
    return stream


def test_a_pcap_stream_parses_into_frames():
    parser = PcapStreamParser()

    frames = parser.feed(_pcap_bytes(b"\xaa\xbb", b"\xcc\xdd\xee"))

    assert [frame.data for frame in frames] == [b"\xaa\xbb", b"\xcc\xdd\xee"]
    assert parser.link_type == 1
    assert frames[0].meta["link"] == "ethernet"
    assert frames[0].timestamp == pytest.approx(1700000000.0005)


def test_a_pcap_stream_split_across_reads_is_reassembled():
    """Frames arrive in 64 KiB chunks that do not align with record boundaries."""
    stream = _pcap_bytes(b"\x01\x02\x03\x04")
    parser = PcapStreamParser()

    assert parser.feed(stream[:20]) == []
    assert parser.feed(stream[20:30]) == []
    frames = parser.feed(stream[30:])

    assert [frame.data for frame in frames] == [b"\x01\x02\x03\x04"]


def test_a_non_pcap_stream_is_reported_clearly():
    with pytest.raises(CaptureUnavailable, match="classic pcap"):
        PcapStreamParser().feed(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)


# ------------------------------------------------------------------- sessions
def test_a_session_captures_into_a_ring_buffer(settings):
    manager = SessionManager(settings)
    session = manager.start("mock:sensor", {"seed": 1})
    try:
        time.sleep(0.3)
        packets = session.packets()
    finally:
        manager.close_all()

    assert packets, "the mock device should have produced frames"
    assert [packet.index for packet in packets] == list(range(len(packets)))
    assert session.status()["frames_captured"] >= len(packets)


def test_the_ring_buffer_drops_the_oldest_frames_and_says_so(settings):
    from dataclasses import replace

    manager = SessionManager(replace(settings, buffer_size=100))
    session = manager.start("mock:sensor", {"seed": 1, "buffer_size": 10})
    try:
        time.sleep(0.4)
        status = session.status()
    finally:
        manager.close_all()

    assert status["frames_buffered"] <= 10
    if status["frames_captured"] > 10:
        assert status["frames_dropped"] > 0
        assert "ring buffer" in status["warning"]


def test_sent_frames_are_injected_into_the_timeline(settings):
    manager = SessionManager(settings)
    session = manager.start("mock:sensor", {"seed": 1})
    try:
        packet = session.inject(b"\x02\x30\x00\xd0\x03", Direction.OUT, {"note": "test"})
        assert packet in session.packets()
        assert packet.direction is Direction.OUT
    finally:
        manager.close_all()


def test_one_interface_cannot_be_opened_twice(settings):
    manager = SessionManager(settings)
    try:
        manager.start("mock:sensor", {"seed": 1})
        with pytest.raises(SessionError, match="already being captured"):
            manager.start("mock:sensor", {"seed": 1})
    finally:
        manager.close_all()


def test_the_session_limit_is_enforced(settings):
    from dataclasses import replace

    manager = SessionManager(replace(settings, max_sessions=1))
    try:
        manager.start("mock:sensor", {"seed": 1})
        with pytest.raises(SessionError, match="already running"):
            manager.start("mock:other", {"seed": 2})
    finally:
        manager.close_all()


def test_an_unknown_session_id_lists_the_known_ones(settings):
    manager = SessionManager(settings)
    with pytest.raises(SessionError, match="no capture session"):
        manager.get("cap-999")


def test_stopping_keeps_the_buffer_readable(settings):
    manager = SessionManager(settings)
    session = manager.start("mock:sensor", {"seed": 1})
    time.sleep(0.2)

    status = manager.stop(session.id)

    assert status["state"] == "stopped"
    assert session.packets(), "frames captured before the stop must survive it"
