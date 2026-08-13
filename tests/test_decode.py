from __future__ import annotations

import os

import pytest

from wirehunt_mcp.decode import (
    analyze_frame,
    analyze_structure,
    crc16_ccitt_false,
    crc16_modbus,
    find_checksum_candidates,
    find_length_field_candidates,
    hexdump,
    looks_random,
    shannon_entropy,
)
from wirehunt_mcp.models import Direction, Packet

# The WH-T100 heartbeat from examples/specs/wh-t100_protocol.md.
HEARTBEAT = bytes.fromhex("021002 0000EE03".replace(" ", ""))
FAULT = bytes.fromhex("02210 3FFFF04DA03".replace(" ", ""))


def test_known_crc_vectors():
    # "123456789" is the standard check vector for both algorithms.
    assert crc16_modbus(b"123456789") == 0x4B37
    assert crc16_ccitt_false(b"123456789") == 0x29B1


def test_finds_the_two_s_complement_checksum_of_the_example_protocol():
    candidates = find_checksum_candidates(HEARTBEAT)

    match = next(
        c
        for c in candidates
        if c["algorithm"] == "sum8 two's complement" and c["covers"] == "bytes 1..4"
    )
    assert match["value"] == "EE"
    assert match["trailing_bytes_excluded"] == 1  # the ETX is not covered


def test_finds_the_checksum_of_the_fault_frame():
    algorithms = {c["algorithm"] for c in find_checksum_candidates(FAULT)}
    assert "sum8 two's complement" in algorithms


def test_finds_the_length_field():
    candidates = find_length_field_candidates(FAULT)
    assert any(c["offset"] == 2 and c["value"] == 3 for c in candidates)


def test_short_frames_produce_no_checksum_guesses():
    assert find_checksum_candidates(b"\x01\x02") == []


def test_ascii_payloads_are_flagged_and_decoded():
    result = analyze_frame(b"$GPGGA,123519,4807.038,N*47\r\n")

    assert result["printable_ratio"] > 0.9
    assert "GPGGA" in result["as_text"]
    assert any("text protocol" in note for note in result["observations"])


@pytest.mark.parametrize("size", [64, 512])
def test_high_entropy_payloads_are_called_out(size):
    """A short random frame is still random - the check must scale with size."""
    result = analyze_frame(os.urandom(size))

    assert any("encrypted or compressed" in note for note in result["observations"])


@pytest.mark.parametrize(
    "payload",
    [
        bytes([0x02, 0x21, 0x03] * 16),
        bytes(range(64)),  # a counter ramp maxes out entropy but is not random
        b'{"temp":23.5,"status":"ok","id":42}' * 2,
    ],
)
def test_structured_frames_are_not_mistaken_for_ciphertext(payload):
    assert not looks_random(payload)
    assert not any("encrypted" in note for note in analyze_frame(payload)["observations"])


def test_frames_too_short_to_judge_are_not_called_random():
    assert not looks_random(os.urandom(8))


def test_a_uniform_fill_is_recognised():
    result = analyze_frame(b"\xff" * 16)
    assert any("fill, idle or erased" in note for note in result["observations"])


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 32) == 0.0
    assert 7.0 < shannon_entropy(bytes(range(256))) <= 8.0


def test_hexdump_has_offsets_and_an_ascii_gutter():
    dump = hexdump(b"AB\x00\xff")
    assert dump.startswith("0000  41 42 00 FF")
    assert dump.endswith("|AB..|")


def test_integer_readings_expose_the_temperature_field():
    result = analyze_frame(FAULT)
    readings = {(r["offset"], r["width"]): r for r in result["integer_readings"]}
    # Payload starts at offset 3; the temperature is the next two bytes.
    assert readings[(3, 2)]["u_be"] == 0xFFFF
    assert readings[(3, 2)]["s_be"] == -1


def test_structure_analysis_separates_constant_from_variable_offsets():
    payloads = [
        bytes([0x02, 0x21, 0x03, 0x09, 0x2E + n, 0x01, 0xA4 - n, 0x03]) for n in range(10)
    ]
    packets = [Packet(i, float(i), Direction.IN, p) for i, p in enumerate(payloads)]

    structure = analyze_structure(packets)
    group = structure["groups"][0]

    constant = {entry["offset"] for entry in group["constant_offsets"]}
    variable = {entry["offset"] for entry in group["variable_offsets"]}
    assert {0, 1, 2, 3, 5, 7} <= constant
    assert variable == {4, 6}
    assert group["constant_prefix"] == "02210309"


def test_structure_analysis_groups_by_frame_size():
    packets = [
        Packet(0, 0.0, Direction.IN, b"\x01\x02"),
        Packet(1, 1.0, Direction.IN, b"\x01\x03"),
        Packet(2, 2.0, Direction.IN, b"\xaa\xbb\xcc\xdd"),
    ]

    structure = analyze_structure(packets)

    assert structure["distinct_frame_sizes"] == 2
    assert structure["groups"][0]["frame_size"] == 2


def test_structure_analysis_spots_a_sequence_number():
    payloads = [bytes([0x02, n, 0x03, 0x00]) for n in range(20)]
    packets = [Packet(i, float(i), Direction.IN, p) for i, p in enumerate(payloads)]

    group = analyze_structure(packets)["groups"][0]
    offset_one = next(e for e in group["variable_offsets"] if e["offset"] == 1)
    assert "sequence number" in offset_one["hint"]


def test_empty_input_is_handled():
    assert analyze_frame(b"")["bytes"] == 0
    assert analyze_structure([])["frames"] == 0
