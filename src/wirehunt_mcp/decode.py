"""Structural analysis of raw frames.

WireHunt does not try to *be* the protocol expert - the LLM is, once it has the
datasheet. What this module does is the mechanical work an engineer does first
and does badly by hand: hexdump it, test every plausible checksum, look for a
length field, work out which byte positions are constant across a hundred
frames and which ones move.

The output is evidence, phrased as candidates with confidence, never as a
verdict. "Byte 4 matches CRC-16/MODBUS over bytes 0..3" is something the model
can check against the spec; "this is Modbus" is something it would have to
take on faith.
"""

from __future__ import annotations

import math
import string
from collections.abc import Sequence
from typing import Any

from wirehunt_mcp.models import Packet

_PRINTABLE = set(bytes(string.printable[:-5], "ascii"))


# --------------------------------------------------------------------------
# checksum algorithms
# --------------------------------------------------------------------------
def sum8(data: bytes) -> int:
    return sum(data) & 0xFF


def sum8_twos_complement(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def xor8(data: bytes) -> int:
    value = 0
    for byte in data:
        value ^= byte
    return value


def crc8(data: bytes, poly: int = 0x07, init: int = 0x00) -> int:
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def crc8_maxim(data: bytes) -> int:
    """Dallas/Maxim 1-Wire CRC-8 (reflected, poly 0x31 -> 0x8C)."""
    crc = 0x00
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8C if crc & 0x01 else crc >> 1
    return crc


def crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 0x0001 else crc >> 1
    return crc


def _crc16_msb(data: bytes, init: int) -> int:
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def crc16_ccitt_false(data: bytes) -> int:
    return _crc16_msb(data, 0xFFFF)


def crc16_xmodem(data: bytes) -> int:
    return _crc16_msb(data, 0x0000)


def crc32(data: bytes) -> int:
    import zlib

    return zlib.crc32(data) & 0xFFFFFFFF


_ONE_BYTE_ALGORITHMS: dict[str, Any] = {
    "sum8": sum8,
    "sum8 two's complement": sum8_twos_complement,
    "xor8": xor8,
    "CRC-8": crc8,
    "CRC-8/MAXIM": crc8_maxim,
}

_TWO_BYTE_ALGORITHMS: dict[str, Any] = {
    "CRC-16/MODBUS": crc16_modbus,
    "CRC-16/CCITT-FALSE": crc16_ccitt_false,
    "CRC-16/XMODEM": crc16_xmodem,
    "sum16": lambda data: sum(data) & 0xFFFF,
}


def find_checksum_candidates(data: bytes) -> list[dict[str, Any]]:
    """Every (algorithm, covered range) pair that reproduces a trailing field.

    Both the width of the trailing field and where the covered range starts are
    unknown, so all plausible combinations are tried. Framed protocols normally
    exclude a leading STX and a trailing ETX from the covered range, which is
    why offsets 0-2 and a 0-2 byte tail are searched.
    """
    candidates: list[dict[str, Any]] = []
    length = len(data)
    if length < 3:
        return candidates

    for width, algorithms in ((1, _ONE_BYTE_ALGORITHMS), (2, _TWO_BYTE_ALGORITHMS), (4, {"CRC-32": crc32})):
        for tail in range(0, 3):  # bytes after the checksum, e.g. an ETX
            end = length - tail
            start_of_checksum = end - width
            if start_of_checksum <= 0:
                continue
            field = data[start_of_checksum:end]
            for begin in range(0, min(3, start_of_checksum)):
                covered = data[begin:start_of_checksum]
                if len(covered) < 1:
                    continue
                for name, function in algorithms.items():
                    computed = function(covered)
                    for endianness in ("big", "little") if width > 1 else ("big",):
                        if computed.to_bytes(width, endianness) == field:
                            candidates.append(
                                {
                                    "algorithm": name,
                                    "width_bytes": width,
                                    "covers": f"bytes {begin}..{start_of_checksum - 1}",
                                    "checksum_at": f"bytes {start_of_checksum}..{end - 1}",
                                    "trailing_bytes_excluded": tail,
                                    "byte_order": endianness if width > 1 else None,
                                    "value": field.hex().upper(),
                                }
                            )
    return candidates


def find_length_field_candidates(data: bytes) -> list[dict[str, Any]]:
    """Byte positions whose value equals some measure of the frame's length."""
    length = len(data)
    candidates: list[dict[str, Any]] = []
    for offset in range(min(4, length)):
        value = data[offset]
        for description, expected in (
            ("total frame length", length),
            ("bytes after this field", length - offset - 1),
            ("payload length (frame minus header and 2-byte trailer)", length - offset - 3),
            ("payload length (frame minus header and 1-byte trailer)", length - offset - 2),
        ):
            if value == expected and expected > 0:
                candidates.append({"offset": offset, "value": value, "interpretation": description})
    return candidates


def shannon_entropy(data: bytes) -> float:
    """Bits of entropy per byte. ~8.0 means encrypted or compressed."""
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _entropy_ceiling(size: int) -> float:
    """The most entropy ``size`` bytes could have.

    A 64-byte frame cannot exceed 6 bits/byte however random its contents, so
    comparing against a flat 8.0 would mean the check never fires on the frame
    sizes hardware actually uses.
    """
    return math.log2(min(size, 256)) if size > 1 else 0.0


def looks_random(data: bytes) -> bool:
    """Whether a payload is plausibly encrypted or compressed.

    High entropy on its own is not enough: a counter ramp (``00 01 02 ...``)
    maxes out the entropy of its own length while being the most structured
    data imaginable. Excluding constant-step sequences removes that whole class
    of false positive, which matters because calling a sequence number
    "encrypted" would send the reader down the wrong path entirely.
    """
    if len(data) < 32:
        return False
    ceiling = _entropy_ceiling(len(data))
    if ceiling <= 0 or shannon_entropy(data) < 0.85 * ceiling:
        return False
    steps = {(b - a) % 256 for a, b in zip(data, data[1:], strict=False)}
    return len(steps) > 1


def hexdump(data: bytes, *, width: int = 16, max_bytes: int = 512) -> str:
    """Classic offset / hex / ASCII dump."""
    view = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_part = " ".join(f"{byte:02X}" for byte in chunk).ljust(width * 3 - 1)
        ascii_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append(f"{offset:04X}  {hex_part}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... {len(data) - max_bytes} more bytes")
    return "\n".join(lines)


def _integer_readings(data: bytes) -> list[dict[str, Any]]:
    """How each 2- and 4-byte window reads as an integer.

    Sensor values are almost always a scaled integer somewhere in the payload,
    and the tedious part of finding it is trying both endiannesses at every
    offset. That is cheap to do exhaustively for short frames.
    """
    readings: list[dict[str, Any]] = []
    if len(data) > 32:
        return readings
    for width in (2, 4):
        for offset in range(0, len(data) - width + 1):
            window = data[offset : offset + width]
            big = int.from_bytes(window, "big")
            little = int.from_bytes(window, "little")
            signed_big = int.from_bytes(window, "big", signed=True)
            readings.append(
                {
                    "offset": offset,
                    "width": width,
                    "hex": window.hex().upper(),
                    "u_be": big,
                    "u_le": little,
                    "s_be": signed_big,
                    **({"scaled_be_x0.01": round(signed_big / 100, 2)} if width == 2 else {}),
                }
            )
    return readings


def analyze_frame(data: bytes, *, integer_readings: bool = True) -> dict[str, Any]:
    """Everything mechanical that can be said about a single frame."""
    if not data:
        return {"bytes": 0, "note": "empty frame"}

    printable = sum(1 for byte in data if byte in _PRINTABLE)
    printable_ratio = printable / len(data)
    entropy = shannon_entropy(data)
    ceiling = _entropy_ceiling(len(data))

    observations: list[str] = []
    if printable_ratio > 0.9:
        observations.append(
            "Almost every byte is printable ASCII - this is probably a text protocol, "
            "so read the decoded text rather than the hex."
        )
    if looks_random(data):
        observations.append(
            f"Entropy is {entropy:.2f} bits/byte against a {ceiling:.2f} maximum for a frame "
            "this size: the payload is likely encrypted or compressed, and byte-level "
            "decoding will not get anywhere."
        )
    if len(set(data)) == 1:
        observations.append(f"Every byte is 0x{data[0]:02X} - a fill, idle or erased pattern.")

    result: dict[str, Any] = {
        "bytes": len(data),
        "hex": data.hex().upper(),
        "hexdump": hexdump(data),
        "first_byte": f"0x{data[0]:02X}",
        "last_byte": f"0x{data[-1]:02X}",
        "printable_ratio": round(printable_ratio, 2),
        "entropy_bits_per_byte": round(entropy, 2),
        "checksum_candidates": find_checksum_candidates(data),
        "length_field_candidates": find_length_field_candidates(data),
    }
    if printable_ratio > 0.6:
        result["as_text"] = data.decode("ascii", errors="replace")
    if integer_readings:
        result["integer_readings"] = _integer_readings(data)
    if not result["checksum_candidates"]:
        observations.append(
            "No standard checksum reproduces the trailing bytes. Either the frame uses a "
            "vendor-specific check, the checksum covers a different range, or these frames "
            "are fragments rather than whole frames - check the framing settings."
        )
    result["observations"] = observations
    return result


def analyze_structure(packets: Sequence[Packet], *, max_frames: int = 500) -> dict[str, Any]:
    """Cross-frame field analysis: which byte positions are fixed, which move.

    Grouping by length first is what makes this readable - a device usually
    speaks a handful of fixed-size frame types, and mixing them makes every
    offset look variable.
    """
    sample = [packet for packet in packets[:max_frames] if packet.data]
    if not sample:
        return {"frames": 0, "note": "no frames to analyse"}

    by_length: dict[int, list[bytes]] = {}
    for packet in sample:
        by_length.setdefault(packet.size, []).append(packet.data)

    groups: list[dict[str, Any]] = []
    for size, payloads in sorted(by_length.items(), key=lambda item: -len(item[1]))[:6]:
        constant: list[dict[str, str]] = []
        variable: list[dict[str, Any]] = []
        for offset in range(size):
            values = [payload[offset] for payload in payloads]
            distinct = sorted(set(values))
            if len(distinct) == 1:
                constant.append({"offset": offset, "value": f"0x{distinct[0]:02X}"})
                continue
            entry: dict[str, Any] = {
                "offset": offset,
                "distinct_values": len(distinct),
                "min": f"0x{distinct[0]:02X}",
                "max": f"0x{distinct[-1]:02X}",
            }
            if len(distinct) <= 6:
                entry["values"] = [f"0x{value:02X}" for value in distinct]
                entry["hint"] = "small value set - looks like a command, type or status code"
            elif _looks_like_counter(values):
                entry["hint"] = "increments frame to frame - looks like a sequence number"
            else:
                entry["hint"] = "varies widely - looks like data or part of a checksum"
            variable.append(entry)

        groups.append(
            {
                "frame_size": size,
                "frames": len(payloads),
                "constant_offsets": constant,
                "variable_offsets": variable,
                "constant_prefix": _common_prefix(payloads).hex().upper() or None,
                "constant_suffix": _common_suffix(payloads).hex().upper() or None,
            }
        )

    return {
        "frames_analysed": len(sample),
        "distinct_frame_sizes": len(by_length),
        "groups": groups,
        "reading_guide": (
            "Constant offsets are usually framing (STX/ETX), addresses or protocol version. "
            "Offsets with a small value set are usually command or status codes - those are "
            "the ones to look up in the specification. Offsets that vary widely at the end of "
            "a frame are usually the checksum."
        ),
    }


def _looks_like_counter(values: list[int]) -> bool:
    if len(values) < 4:
        return False
    steps = [(b - a) % 256 for a, b in zip(values, values[1:], strict=False)]
    return len(set(steps)) == 1 and steps[0] not in (0,)


def _common_prefix(payloads: list[bytes]) -> bytes:
    if not payloads:
        return b""
    prefix = payloads[0]
    for payload in payloads[1:]:
        limit = min(len(prefix), len(payload))
        cut = limit
        for i in range(limit):
            if prefix[i] != payload[i]:
                cut = i
                break
        prefix = prefix[:cut]
        if not prefix:
            break
    return prefix


def _common_suffix(payloads: list[bytes]) -> bytes:
    reversed_payloads = [payload[::-1] for payload in payloads]
    return _common_prefix(reversed_payloads)[::-1]
