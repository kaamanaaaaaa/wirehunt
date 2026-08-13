"""The smart filter: turning a capture into something that fits in a context window.

A one-minute capture of a chatty sensor is tens of thousands of frames, and
almost all of them are the same heartbeat repeated verbatim. Handing that to a
model costs a fortune in tokens and buries the three frames that matter.

Three view modes trade detail for compression:

``raw``     every matching frame, full hex. Use when you already know the range.
``delta``   consecutive identical frames collapse into a repeat count, and a
            frame that differs from its predecessor in only a few bytes is
            rendered as those byte changes instead of the whole payload.
``unique``  one row per distinct payload, ordered by how often it occurred.

``delta`` is the default because it is the one that preserves *ordering and
timing* - which is what protocol debugging actually needs - while still
collapsing the boring parts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from wirehunt_mcp.models import Direction, Packet

#: A frame is rendered as a delta only if at most this fraction of its bytes
#: changed. Beyond that the delta list is longer than the payload itself.
_DELTA_MAX_FRACTION = 0.4
#: ...and never more than this many individual byte changes.
_DELTA_MAX_CHANGES = 12


@dataclass
class FilterOptions:
    """Everything ``read_packets`` can narrow a capture by."""

    since: int | None = None
    """Return frames with ``index`` strictly greater than this."""

    limit: int = 100
    mode: str = "delta"
    direction: Direction | None = None
    contains: bytes | None = None
    """Keep only frames whose payload contains this byte sequence."""

    starts_with: bytes | None = None
    min_size: int | None = None
    max_size: int | None = None
    max_bytes_per_packet: int = 512

    def matches(self, packet: Packet) -> bool:
        if self.since is not None and packet.index <= self.since:
            return False
        if self.direction is not None and packet.direction is not self.direction:
            return False
        if self.min_size is not None and packet.size < self.min_size:
            return False
        if self.max_size is not None and packet.size > self.max_size:
            return False
        if self.contains and self.contains not in packet.data:
            return False
        if self.starts_with and not packet.data.startswith(self.starts_with):
            return False
        return True


@dataclass
class FilteredView:
    """The result of applying a filter, ready to be handed to the model."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    matched: int = 0
    """Frames that passed the filter, before compression or the limit."""

    returned: int = 0
    """Frames actually represented in ``rows`` (a repeat row represents many)."""

    next_since: int | None = None
    """Cursor for the next page. None when the caller has reached the end."""

    truncated: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "mode_rows": len(self.rows),
            "frames_matched": self.matched,
            "frames_represented": self.returned,
            "truncated": self.truncated,
            "packets": self.rows,
        }
        if self.next_since is not None:
            out["next_since"] = self.next_since
        if self.notes:
            out["notes"] = self.notes
        return out


def _byte_deltas(previous: bytes, current: bytes) -> list[dict[str, Any]] | None:
    """Byte-level changes, or None if the two frames are too different to bother."""
    if len(previous) != len(current) or not current:
        return None
    changes = [i for i, (a, b) in enumerate(zip(previous, current, strict=True)) if a != b]
    if not changes:
        return []
    if len(changes) > _DELTA_MAX_CHANGES or len(changes) > len(current) * _DELTA_MAX_FRACTION:
        return None
    return [
        {"offset": i, "from": f"{previous[i]:02X}", "to": f"{current[i]:02X}"} for i in changes
    ]


def _row(packet: Packet, max_bytes: int) -> dict[str, Any]:
    return packet.to_dict(max_bytes=max_bytes)


def apply_filter(packets: list[Packet], options: FilterOptions) -> FilteredView:
    """Filter and compress ``packets`` according to ``options``."""
    matching = [packet for packet in packets if options.matches(packet)]
    view = FilteredView(matched=len(matching))
    if not matching:
        return view

    mode = options.mode.lower()
    if mode == "unique":
        return _unique_view(matching, options, view)
    if mode == "raw":
        return _raw_view(matching, options, view)
    return _delta_view(matching, options, view)


def _finish(view: FilteredView, matching: list[Packet], consumed: int) -> FilteredView:
    view.returned = consumed
    if consumed < len(matching):
        view.truncated = True
        view.next_since = matching[consumed - 1].index if consumed else None
        view.notes.append(
            f"{len(matching) - consumed} more frames matched. "
            f"Call read_packets again with since={view.next_since} to continue."
        )
    return view


def _raw_view(packets: list[Packet], options: FilterOptions, view: FilteredView) -> FilteredView:
    for packet in packets[: options.limit]:
        view.rows.append(_row(packet, options.max_bytes_per_packet))
    return _finish(view, packets, min(options.limit, len(packets)))


def _delta_view(packets: list[Packet], options: FilterOptions, view: FilteredView) -> FilteredView:
    previous: bytes | None = None
    previous_index: int | None = None
    consumed = 0
    collapsed = 0

    for packet in packets:
        if len(view.rows) >= options.limit:
            break
        consumed += 1

        # Case 1: byte-for-byte identical to the frame above it. Fold it in.
        if previous is not None and packet.data == previous and view.rows:
            last = view.rows[-1]
            last["repeat"] = last.get("repeat", 1) + 1
            last["last_index"] = packet.index
            last["last_t"] = round(packet.timestamp, 6)
            collapsed += 1
            continue

        row = _row(packet, options.max_bytes_per_packet)

        # Case 2: same shape, a few bytes different. Show only what moved.
        if previous is not None:
            deltas = _byte_deltas(previous, packet.data)
            if deltas:
                row.pop("hex", None)
                row["delta_from"] = previous_index
                row["delta"] = deltas
                collapsed += 1

        view.rows.append(row)
        previous = packet.data
        previous_index = packet.index

    if collapsed:
        view.notes.append(
            f"{collapsed} of {consumed} frames were compressed: 'repeat' means the frame "
            "above repeated byte-for-byte, and 'delta' lists only the byte offsets that "
            "changed since frame 'delta_from'. Use mode='raw' for full payloads."
        )
    return _finish(view, packets, consumed)


def _unique_view(packets: list[Packet], options: FilterOptions, view: FilteredView) -> FilteredView:
    groups: dict[bytes, dict[str, Any]] = {}
    for packet in packets:
        entry = groups.get(packet.data)
        if entry is None:
            entry = _row(packet, options.max_bytes_per_packet)
            entry["count"] = 0
            entry["first_index"] = packet.index
            entry.pop("index", None)
            groups[packet.data] = entry
        entry["count"] += 1
        entry["last_index"] = packet.index

    ordered = sorted(groups.values(), key=lambda item: (-item["count"], item["first_index"]))
    view.rows = ordered[: options.limit]
    view.returned = len(packets)
    if len(ordered) > options.limit:
        view.truncated = True
        view.notes.append(
            f"{len(ordered) - options.limit} further distinct payloads were omitted; "
            "raise limit or narrow the filter to see them."
        )
    view.notes.append(
        f"{len(packets)} frames collapsed into {len(ordered)} distinct payloads, "
        "ordered by frequency. Timing and ordering are lost in this view."
    )
    return view


def summarize(packets: list[Packet], *, top: int = 8) -> dict[str, Any]:
    """A statistical overview of a capture - the first thing to look at.

    Cheap in tokens and usually enough to decide *where* to look, which beats
    paging through frames until something stands out.
    """
    if not packets:
        return {"frames": 0, "note": "nothing captured yet"}

    counts: dict[bytes, int] = {}
    by_direction: dict[str, int] = {}
    sizes: list[int] = []
    total_bytes = 0

    for packet in packets:
        counts[packet.data] = counts.get(packet.data, 0) + 1
        by_direction[packet.direction.value] = by_direction.get(packet.direction.value, 0) + 1
        sizes.append(packet.size)
        total_bytes += packet.size

    start, end = packets[0].timestamp, packets[-1].timestamp
    duration = max(0.0, end - start)
    ordered = sorted(counts.items(), key=lambda item: -item[1])

    # Where did the traffic go quiet? A long gap usually brackets the event the
    # user is hunting for.
    gaps: list[dict[str, Any]] = []
    for previous, current in zip(packets, packets[1:], strict=False):
        delta = current.timestamp - previous.timestamp
        if delta > 0.5:
            gaps.append(
                {"after_index": previous.index, "seconds": round(delta, 3)}
            )

    return {
        "frames": len(packets),
        "distinct_payloads": len(counts),
        "total_bytes": total_bytes,
        "duration_seconds": round(duration, 3),
        "frames_per_second": round(len(packets) / duration, 2) if duration > 0 else None,
        "index_range": [packets[0].index, packets[-1].index],
        "by_direction": by_direction,
        "size_bytes": {
            "min": min(sizes),
            "max": max(sizes),
            "mean": round(sum(sizes) / len(sizes), 1),
        },
        "top_payloads": [
            {
                "hex": payload.hex().upper()[:128],
                "bytes": len(payload),
                "count": count,
                "share": f"{100 * count / len(packets):.1f}%",
            }
            for payload, count in ordered[:top]
        ],
        "quiet_gaps": gaps[:5],
        "compression_hint": (
            f"{len(counts)} distinct payloads out of {len(packets)} frames - "
            "mode='unique' will show all of them cheaply"
            if len(counts) * 4 < len(packets)
            else "payloads vary a lot; mode='delta' with a narrower filter will read better"
        ),
    }
