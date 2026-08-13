from __future__ import annotations

import pytest

from wirehunt_mcp.specs import SpecError, SpecLibrary, hex_query_terms, tokenize

SPEC = """
# WH-T100 Protocol

## 3. Command codes

| CMD | Name |
| --- | --- |
| 0x21 | Temperature report |
| 0x40 | Soft reset |

## 5.1 Status byte

Bit 2 (mask 0x04) indicates a sensor fault. The sensing element is open
circuit or shorted, and the temperature field is set to 0xFFFF.

## 6. Soft reset

Payload 0xA5 performs a factory reset and erases calibration data.
"""

JAPANESE_SPEC = """
# WH-T100 通信仕様

## 3. コマンド一覧

0x21 は温度レポートです。

## 5. ステータスバイト

ビット2 (0x04) はセンサ異常を示します。温度フィールドは 0xFFFF になります。
"""


def test_hex_notations_normalise_to_the_same_term():
    assert tokenize("0x21")[0] == tokenize("21H")[0] == tokenize("21")[0]


def test_leading_zeros_do_not_split_a_term():
    assert tokenize("0x02") == tokenize("02") == tokenize("2")


def test_japanese_text_produces_bigrams():
    tokens = tokenize("センサ異常")
    assert "センサ" not in tokens
    assert "異常" in tokens


def test_search_finds_the_chunk_describing_a_status_bit(settings):
    library = SpecLibrary(settings)
    library.add_text("wh-t100", SPEC)

    results = library.search("sensor fault 0x04")

    assert results, "the status byte section should match"
    assert "sensor fault" in results[0][0].text.lower()
    assert results[0][0].citation().startswith("wh-t100")


def test_search_matches_a_command_byte_written_either_way(settings):
    library = SpecLibrary(settings)
    library.add_text("wh-t100", SPEC)

    by_prefixed = library.search("0x40")
    by_bare = library.search("40")

    assert by_prefixed and by_bare
    assert by_prefixed[0][0].chunk_id == by_bare[0][0].chunk_id


def test_japanese_query_matches_japanese_spec(settings):
    library = SpecLibrary(settings)
    library.add_text("wh-t100-ja", JAPANESE_SPEC)

    results = library.search("センサ異常")

    assert results
    assert "センサ異常" in results[0][0].text


def test_search_can_be_scoped_to_one_document(settings):
    library = SpecLibrary(settings)
    library.add_text("english", SPEC)
    library.add_text("japanese", JAPANESE_SPEC)

    results = library.search("0x21", spec="japanese")

    assert results
    assert all(chunk.spec_name == "japanese" for chunk, _ in results)


def test_chunks_are_split_on_headings(settings):
    library = SpecLibrary(settings)
    document = library.add_text("wh-t100", SPEC)

    headings = {chunk.heading for chunk in document.chunks}
    assert "3. Command codes" in headings
    assert "6. Soft reset" in headings


def test_searching_an_empty_library_returns_nothing(settings):
    library = SpecLibrary(settings)
    assert library.is_empty()
    assert library.search("anything") == []


def test_markdown_files_can_be_indexed(settings, tmp_path):
    path = tmp_path / "protocol.md"
    path.write_text(SPEC, encoding="utf-8")

    library = SpecLibrary(settings)
    document = library.add_file(path)

    assert document.name == "protocol"
    assert library.search("factory reset")


def test_unsupported_extensions_are_refused(settings, tmp_path):
    path = tmp_path / "firmware.bin"
    path.write_bytes(b"\x00\x01\x02")

    with pytest.raises(SpecError, match="unsupported extension"):
        SpecLibrary(settings).add_file(path)


def test_a_spec_dir_confines_which_files_can_be_indexed(settings, tmp_path):
    """An agent must not be able to aim the indexer at arbitrary files."""
    allowed = tmp_path / "specs"
    allowed.mkdir()
    (allowed / "ok.md").write_text(SPEC, encoding="utf-8")
    outside = tmp_path / "elsewhere.md"
    outside.write_text("secret", encoding="utf-8")

    from dataclasses import replace

    library = SpecLibrary(replace(settings, spec_dir=allowed))

    library.add_file(allowed / "ok.md")
    with pytest.raises(SpecError, match="outside the configured"):
        library.add_file(outside)


def test_oversized_specs_are_refused(settings, tmp_path):
    from dataclasses import replace

    path = tmp_path / "huge.md"
    path.write_text("x" * 5000, encoding="utf-8")

    with pytest.raises(SpecError, match="limit"):
        SpecLibrary(replace(settings, max_spec_bytes=1024)).add_file(path)


def test_removing_a_spec_removes_it_from_search(settings):
    library = SpecLibrary(settings)
    library.add_text("wh-t100", SPEC)
    assert library.search("sensor fault")

    assert library.remove("wh-t100") is True
    assert library.search("sensor fault") == []
    assert library.remove("wh-t100") is False


def test_spec_dir_is_indexed_at_startup(settings, tmp_path):
    from dataclasses import replace

    spec_dir = tmp_path / "datasheets"
    spec_dir.mkdir()
    (spec_dir / "a.md").write_text(SPEC, encoding="utf-8")
    (spec_dir / "ignored.bin").write_bytes(b"\x00")

    library = SpecLibrary(replace(settings, spec_dir=spec_dir))
    loaded = library.load_spec_dir()

    assert [document.name for document in loaded] == ["a"]


def test_hex_query_terms_cover_the_notations_datasheets_use():
    assert hex_query_terms(b"\x21") == ["0x21", "21H", "33"]
