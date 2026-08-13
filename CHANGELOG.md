# Changelog

All notable changes to WireHunt MCP are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

The MCP tool surface is part of the public API: renaming or removing a tool, or
changing the meaning of an argument, is a breaking change.

## [0.1.0] - 2026-08-13

First release. The MVP described in the project proposal: capture and smart
filtering, spec-linked decoding, and human-approved command execution.

### Added

**Capture**
- Backends for serial (pyserial), Linux `usbmon` passive USB bus capture,
  direct USB endpoint I/O (pyusb), network capture via dumpcap/tshark, and a
  built-in simulated device that needs no hardware.
- Ring-buffered capture sessions with background readers, so a long capture
  degrades to "the last N frames" rather than exhausting memory.
- Three serial framing strategies - idle gap, delimiter and fixed size.

**Smart filtering**
- `delta`, `unique` and `raw` view modes. `delta` collapses runs of identical
  frames into a repeat count and renders near-identical frames as byte-level
  changes, keeping ordering and timing intact.
- Filtering by direction, content, prefix and size, with index-based paging.
- `summarize_capture` for a cheap statistical overview, including repetition
  share and quiet gaps in the timeline.

**Decoding**
- Checksum candidate search across CRC-16/MODBUS, CRC-16/CCITT-FALSE,
  CRC-16/XMODEM, CRC-8, CRC-8/MAXIM, CRC-32, 8- and 16-bit sums and XOR, over
  every plausible covered range.
- Length-field detection, integer readings in both endiannesses, entropy with a
  size-aware randomness test, and printable-ASCII detection.
- `analyze_capture_structure`: cross-frame field analysis that infers frame
  layout from traffic alone.

**Specifications**
- PDF and Markdown ingestion with heading-aware chunking and citations.
- BM25 retrieval with no network call and no embedding model.
- Hex notation normalisation (`0x21` = `21H` = `21`) and CJK bigram tokenisation
  so Japanese datasheets are searchable in Japanese.
- `WIREHUNT_SPEC_DIR` indexes a folder at startup and confines indexing to it.

**Command execution**
- Two-phase `stage_command` / `send_command` with approval bound to the exact
  payload bytes.
- Approval by MCP elicitation, confirmation code or server console, selected
  with `WIREHUNT_APPROVAL_MODE`.
- Policy engine: master switch (off by default), size cap, allow/deny regexes
  and a rolling rate limit.
- Risk assessment of payloads and stated purposes, in English and Japanese.
- Append-only JSONL audit log; writes are refused if it cannot be written.
- Sent frames are injected into the capture timeline so the agent sees its own
  traffic in the log it reads back.

**Server**
- 19 MCP tools, 2 prompts and 2 resources, with read-only and destructive tool
  annotations.
- `wirehunt-mcp` CLI with stdio, SSE and streamable-HTTP transports, plus
  `--list-interfaces` and `--check`.

[0.1.0]: https://github.com/kaamanaaaaaa/wirehunt/releases/tag/v0.1.0
