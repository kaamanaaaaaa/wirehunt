from __future__ import annotations

from wirehunt_mcp.filtering import FilterOptions, apply_filter, summarize
from wirehunt_mcp.models import Direction, Packet


def make_packets(payloads: list[bytes], *, start: float = 1000.0, step: float = 0.02) -> list[Packet]:
    return [
        Packet(index=index, timestamp=start + index * step, direction=Direction.IN, data=payload)
        for index, payload in enumerate(payloads)
    ]


def test_identical_frames_collapse_into_a_repeat_count():
    packets = make_packets([b"\x02\x10\x02\x00\x00\xee\x03"] * 50)

    view = apply_filter(packets, FilterOptions(mode="delta", limit=100))

    assert len(view.rows) == 1
    assert view.rows[0]["repeat"] == 50
    assert view.rows[0]["last_index"] == 49
    assert view.returned == 50


def test_small_changes_render_as_byte_deltas_not_full_payloads():
    packets = make_packets(
        [
            bytes.fromhex("022103092E01A403"),
            bytes.fromhex("022103092F01A303"),
        ]
    )

    view = apply_filter(packets, FilterOptions(mode="delta", limit=10))

    second = view.rows[1]
    assert "hex" not in second, "a near-identical frame should not repeat the whole payload"
    assert second["delta_from"] == 0
    assert [(c["offset"], c["from"], c["to"]) for c in second["delta"]] == [
        (4, "2E", "2F"),
        (6, "A4", "A3"),
    ]


def test_a_wholly_different_frame_keeps_its_full_hex():
    packets = make_packets([b"\x02\x10\x02\x00\x00\xee\x03", b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"])

    view = apply_filter(packets, FilterOptions(mode="delta", limit=10))

    assert "hex" in view.rows[1]
    assert "delta" not in view.rows[1]


def test_unique_mode_orders_by_frequency():
    packets = make_packets([b"\x01"] * 10 + [b"\x02"] * 3 + [b"\x03"])

    view = apply_filter(packets, FilterOptions(mode="unique", limit=10))

    assert [row["hex"] for row in view.rows] == ["01", "02", "03"]
    assert [row["count"] for row in view.rows] == [10, 3, 1]


def test_raw_mode_returns_every_frame_and_pages():
    packets = make_packets([bytes([i]) for i in range(30)])

    view = apply_filter(packets, FilterOptions(mode="raw", limit=10))

    assert len(view.rows) == 10
    assert view.truncated is True
    assert view.next_since == 9

    rest = apply_filter(packets, FilterOptions(mode="raw", limit=100, since=view.next_since))
    assert len(rest.rows) == 20
    assert rest.truncated is False


def test_filters_narrow_by_content_direction_and_size():
    packets = [
        Packet(0, 1.0, Direction.IN, b"\x02\x10\x00"),
        Packet(1, 2.0, Direction.OUT, b"\x02\x30\x00"),
        Packet(2, 3.0, Direction.IN, b"\x02\x21\x03\xff\xff\x04"),
    ]

    assert apply_filter(packets, FilterOptions(direction=Direction.OUT)).matched == 1
    assert apply_filter(packets, FilterOptions(contains=b"\xff\xff")).matched == 1
    assert apply_filter(packets, FilterOptions(starts_with=b"\x02\x21")).matched == 1
    assert apply_filter(packets, FilterOptions(min_size=6)).matched == 1


def test_truncation_reports_where_to_resume():
    packets = make_packets([bytes([i, 0xFF]) for i in range(20)])

    view = apply_filter(packets, FilterOptions(mode="delta", limit=5))

    assert view.truncated is True
    assert view.next_since is not None
    assert any("since=" in note for note in view.notes)


def test_long_payloads_are_truncated_to_the_byte_budget():
    packets = make_packets([bytes(range(256))])

    view = apply_filter(packets, FilterOptions(mode="raw", max_bytes_per_packet=16))

    assert len(view.rows[0]["hex"]) == 32
    assert view.rows[0]["truncated"] == 240


def test_summary_reports_repetition_and_gaps():
    packets = (
        make_packets([b"\x01\x02"] * 20)
        + [Packet(20, 1005.0, Direction.IN, b"\xff\xee")]
        + [Packet(21, 1005.02, Direction.OUT, b"\x09")]
    )

    summary = summarize(packets)

    assert summary["frames"] == 22
    assert summary["distinct_payloads"] == 3
    assert summary["by_direction"] == {"in": 21, "out": 1}
    assert summary["top_payloads"][0]["count"] == 20
    assert summary["quiet_gaps"], "a five-second silence should be reported"


def test_summary_of_an_empty_capture_is_not_an_error():
    assert summarize([])["frames"] == 0
