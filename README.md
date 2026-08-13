# WireHunt MCP

**Let an AI agent read your device's traffic, explain it from the datasheet, and — only with your approval — talk back to it.**

[![CI](https://github.com/kaamanaaaaaa/wirehunt/actions/workflows/ci.yml/badge.svg)](https://github.com/kaamanaaaaaa/wirehunt/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)

*English first. 日本語版は[こちら](#wirehunt-mcp-日本語)（同じ内容です）。*

---

## The problem

Debugging a device means holding two things in your head at once: a screen of
hex, and a 300-page datasheet. `0x02 0x41 0xFF` means nothing until you have
found the page that says what byte 3 is, and the traffic that carries it is 95%
heartbeat.

That work is mechanical, and it is exactly the work that gets skipped under
pressure — which is how a field engineer ends up replacing a controller when the
fault was in a sensor cable, or how a maintenance call waits three days for a
specialist to fly out.

WireHunt gives an LLM agent the three capabilities it needs to do that work
with you:

| | What it does |
| --- | --- |
| **Capture & filter** | Reads USB, serial and network traffic, then compresses it so a 40,000-frame capture fits in a context window instead of costing a fortune in tokens. |
| **Decode against the spec** | Indexes your datasheet (PDF or Markdown, English or Japanese) and retrieves the paragraph that explains the bytes in front of you — with a citation you can check. |
| **Send commands, safely** | Writes bytes back to the device, but only after a human has approved those exact bytes. Off by default. |

It speaks [MCP](https://modelcontextprotocol.io), so it plugs into Claude
Desktop, Claude Code, or any other MCP client, and needs no special analyser
hardware.

---

## Quick start (no hardware required)

```bash
pip install wirehunt-mcp
```

Add it to your MCP client. For Claude Desktop, in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "wirehunt": {
      "command": "wirehunt-mcp"
    }
  }
}
```

Restart the client and ask:

> Use WireHunt to investigate the device on `mock:sensor`. Index
> `examples/specs/wh-t100_protocol.md` first, then tell me what it is doing.

`mock:sensor` is a built-in simulated temperature sensor with a documented
protocol, so you can see the whole workflow before wiring up a real board. It
emits a heartbeat that repeats verbatim, a slowly drifting temperature reading,
and — eventually — a fault.

Check what your machine can actually see:

```bash
wirehunt-mcp --list-interfaces
```

```
  mock:sensor        Simulated WH-T100 temperature sensor. Needs no hardware.
  serial:/dev/ttyUSB0  USB-SERIAL CH340
! usbmon:1           Passive capture of USB bus 1 - usbmon streams are readable only by root
! pcap:<iface>       neither dumpcap nor tshark was found on PATH
```

`!` marks a source that exists but is not usable, with the reason. That line is
usually the whole answer to "why can't it see my device".

---

## What it looks like in use

**You:** *The sensor on /dev/ttyUSB0 started reporting nonsense this morning. What's wrong?*

The agent starts a capture, looks at the summary first, and finds the traffic is
80% heartbeat:

```json
{
  "frames": 74, "distinct_payloads": 13, "frames_per_second": 62.9,
  "top_payloads": [
    { "hex": "0210020000EE03", "count": 59, "share": "79.7%" }
  ],
  "compression_hint": "13 distinct payloads out of 74 frames - mode='unique' will show all of them cheaply"
}
```

It reads the frames in `delta` mode, where runs of repeated heartbeats collapse
to a count and a near-identical frame shows only the bytes that moved — here 20
captured frames are represented in 5 rows:

```json
{ "index": 0,  "hex": "0210020000EE03", "repeat": 4, "last_index": 3 },
{ "index": 4,  "hex": "022103094A018803" },
{ "index": 5,  "hex": "0210020000EE03", "repeat": 4, "last_index": 8 },
{ "index": 9,  "delta_from": 4, "delta": [
    { "offset": 4, "from": "4A", "to": "2F" },
    { "offset": 6, "from": "88", "to": "A3" } ] },
{ "index": 31, "hex": "022103FFFF04DA03" }
```

It decodes that last odd frame and searches the datasheet for the bytes in it:

```
0000  02 21 03 FF FF 04 DA 03                          |.!......|

checksum: sum8 two's complement over bytes 1..5 == 0xDA  (ETX excluded)
spec:     wh-t100_protocol (#8) > 5.2 The fault frame
```

**Agent:** *Byte 5 is the status byte and bit 2 (`0x04`) is set, which section
5.1 of the datasheet defines as a sensor fault — the sensing element is open
circuit or shorted. The temperature field is `0xFFFF`, which the spec says to
ignore when that bit is set. So the device is not reading −0.01 °C; it is not
reading at all. Section 7 says this is a fault in the sensing element or its
cable, not in the controller — replacing the controller will not fix it.*

That last paragraph is the point. The bytes were always there; what was
expensive was the twenty minutes of cross-referencing.

---

## Capture sources

| Interface id | Backend | Reads | Writes | Needs |
| --- | --- | --- | --- | --- |
| `mock:sensor` | built-in | yes | yes | nothing |
| `serial:/dev/ttyUSB0`<br>`serial:COM3` | pyserial | yes | yes | `pip install 'wirehunt-mcp[serial]'` |
| `usbmon:1` | Linux usbmon | yes | no | root, `modprobe usbmon` |
| `usb:1A86:7523` | pyusb | yes | yes | `pip install 'wirehunt-mcp[usb]'`, libusb |
| `pcap:eth0` | dumpcap / tshark | yes | no | Wireshark CLI (`apt install tshark`) |

`usbmon` is passive USB **bus** capture — the closest thing to a hardware
analyser that needs no hardware. `usb:` is the other thing: WireHunt becomes the
host side of the conversation and drives an endpoint directly.

Serial is a byte stream, not a packet stream, so `start_capture` takes a
`framing` argument that decides where one frame ends: `idle` (a gap in traffic —
the right default, and what Modbus RTU does), `delimiter` (split after `0A`,
`03`, …), or `fixed`. Getting this wrong is the usual cause of a log that looks
like garbage.

---

## The tools

Nineteen tools, grouped by what you are doing.

**Capture** — `list_interfaces`, `start_capture`, `list_captures`,
`capture_status`, `stop_capture`, `summarize_capture`, `read_packets`,
`analyze_capture_structure`

**Specifications** — `add_spec`, `list_specs`, `search_spec`, `remove_spec`

**Decoding** — `decode_frame`

**Writing to a device** — `stage_command`, `send_command`,
`list_pending_commands`, `cancel_command`, `get_audit_log`

**Diagnostics** — `server_info`

Two prompts ship with it: `investigate_device` walks an unfamiliar device from
first capture to plain-language summary, and `explain_frame` explains a single
frame field by field with citations.

### The three that matter

**`read_packets`** is where the token savings live. Three modes:

- `delta` (default) — identical consecutive frames collapse into a repeat count;
  a frame differing from the one above in a few bytes renders as
  `offset: from → to`. Ordering and timing survive, which is what protocol
  debugging actually needs.
- `unique` — one row per distinct payload, most frequent first. The cheapest way
  to see a device's whole vocabulary.
- `raw` — everything, for a range you have already narrowed.

**`analyze_capture_structure`** infers the frame layout from the traffic alone,
with no datasheet: it groups frames by size and reports, per byte offset,
whether it is constant (framing, address), takes a handful of values (a command
or status code — look those up in the spec), increments (a sequence number), or
varies widely (data or checksum). This is the tool for an undocumented device,
and for checking that the datasheet you were handed matches reality.

**`decode_frame`** does the mechanical work on one frame: a hexdump, every
standard checksum that reproduces the trailing bytes (CRC-16/MODBUS, CCITT,
XMODEM, CRC-8, CRC-8/MAXIM, sums, XOR) with the byte range it covers, candidate
length fields, how each 2- and 4-byte window reads as an integer in both
endiannesses, entropy, and the spec excerpts that match. It reports *candidates*,
not conclusions — a checksum match over three bytes can be coincidence, and the
model is told to say which parts it inferred.

---

## Specifications: local, lexical, bilingual

`add_spec` indexes a PDF or Markdown datasheet; `search_spec` retrieves the
chunks that bear on a query, each with a citation.

Retrieval is BM25 over the document's own vocabulary. No embedding model, no
vector database, **no network call** — because a maintenance laptop on a factory
floor does not have internet, and because the query terms here (`0x21`, `CRC`,
`sensor fault`) *are* the document's vocabulary, which is the case lexical search
was made for.

Two details that matter in practice:

- **Hex notation is normalised.** `0x21`, `21H` and `21` all match each other, so
  a query written the way you type it finds a datasheet written the other way.
- **Japanese datasheets work.** The tokenizer emits character bigrams for CJK
  runs, so a Japanese query matches Japanese text with no morphological analyser
  and no extra dependency.

Point `WIREHUNT_SPEC_DIR` at a folder of datasheets and they are all indexed at
startup. Setting it also **confines** indexing to that folder, which is the
difference between a document tool and a file reader an agent could aim anywhere.

---

## Sending commands to a device

Sending bytes to hardware is not undoable. A wrong write can put a controller
into bootloader mode, trip a machine mid-cycle, or brick a device on a customer
site. So the design assumption is not "the model is careful" — it is **"the model
will eventually be wrong, and a human must be standing between it and the
device."**

Five independent barriers:

1. **Off by default.** `WIREHUNT_ALLOW_WRITE=1` is set by the person who
   configured the server, in the MCP client's config. The agent cannot change it.
2. **Policy.** Size cap, an optional allow-list of payload patterns, and a
   deny-list that overrides everything — including human approval.
3. **Staging.** `stage_command` freezes the payload, analyses it, and mints a
   one-time confirmation code **bound to those exact bytes**. An approved
   heartbeat cannot become a firmware erase.
4. **Human approval.** `send_command` needs it. The ticket is single-use,
   expires (5 minutes by default), and is discarded outright on a wrong code, so
   the code cannot be brute-forced.
5. **Audit.** Every attempt — staged, sent, refused, failed — is appended to
   `~/.wirehunt/audit.jsonl`. WireHunt refuses to write to a device if it cannot
   write that log.

The staged command is shown to the human as bytes first, prose second:

```
WireHunt is asking to SEND BYTES TO A PHYSICAL DEVICE.

  Session : cap-001
  Purpose : Clear the latched sensor fault so we can see whether it returns
  Payload : 02 40 01 01 BE 03  (6 bytes)

0000  02 40 01 01 BE 03                                |.@....|

This cannot be undone. Approve only if you can see the device and these bytes
are what you intend to send to it.
```

Risky payloads and purposes are flagged — erase patterns, bootloader entry
sequences, and purposes mentioning firmware or a factory reset, in English or
Japanese.

### How approval is collected — and what it actually guarantees

`WIREHUNT_APPROVAL_MODE` picks the mechanism:

| Mode | How the human approves | Guarantee |
| --- | --- | --- |
| `elicit` | The MCP client shows a real approval prompt ([elicitation](https://modelcontextprotocol.io/specification/draft/client/elicitation)). | Strongest. The model never sees anything it could replay. Fails closed on clients that don't implement elicitation. |
| `code` | The confirmation code is returned in `stage_command`'s result, so you read the exact bytes in the transcript before approving the `send_command` call. | The model can also see the code. This mode leans on your client's own tool-approval prompt. |
| `console` | The code is printed **only** on the server's stderr. | Strong, and right when you run the server yourself in a terminal next to the hardware. |
| `auto` (default) | `elicit` where the client supports it, `code` otherwise. | — |

Being plain about mode `code`: it does not make it *impossible* for a model to
approve its own write. What it does is make every write visible, bounded,
policy-checked, rate-limited, single-use and logged, with the exact bytes in
front of you before anything happens. **If you need the stronger property, use
`elicit` or `console`** — and in any setup, `WIREHUNT_WRITE_DENY` is the one
barrier no approval can cross.

---

## Configuration

Everything is environment variables, so the client's config file is the single
place it lives and no agent can rewrite it.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WIREHUNT_STATE_DIR` | `~/.wirehunt` | Where the audit log is written |
| `WIREHUNT_SPEC_DIR` | — | Folder of datasheets, indexed at startup; also confines `add_spec` to it |
| `WIREHUNT_BUFFER_SIZE` | `20000` | Frames retained per capture (a ring buffer — the oldest fall off) |
| `WIREHUNT_MAX_PACKETS_PER_READ` | `200` | Ceiling on one `read_packets` call |
| `WIREHUNT_MAX_BYTES_PER_PACKET` | `512` | Ceiling on bytes rendered per frame |
| `WIREHUNT_MAX_SESSIONS` | `8` | Concurrent captures |
| `WIREHUNT_ALLOW_WRITE` | `0` | Master switch for sending to devices |
| `WIREHUNT_APPROVAL_MODE` | `auto` | `auto`, `elicit`, `code` or `console` |
| `WIREHUNT_MAX_WRITE_BYTES` | `256` | Largest payload that may be sent |
| `WIREHUNT_APPROVAL_TTL` | `300` | Seconds a staged command stays valid |
| `WIREHUNT_WRITE_RATE_LIMIT` | `30` | Writes per rolling minute |
| `WIREHUNT_WRITE_ALLOW` | — | Comma-separated regexes; if set, a payload must match one |
| `WIREHUNT_WRITE_DENY` | — | Comma-separated regexes; a match is always refused |

`examples/claude_desktop_config.json` has a working read-only setup and a
locked-down writable one. `wirehunt-mcp --check` prints the effective
configuration without starting the server.

---

## Development

```bash
git clone https://github.com/kaamanaaaaaa/wirehunt
cd wirehunt
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,serial,pdf]"

pytest              # 119 tests, no hardware needed
ruff check src tests
```

The mock backend means the whole test suite — including the capture, decode and
approval paths — runs on any machine with nothing plugged in.

---

## License

WireHunt MCP is **source-available**: free for personal and noncommercial use,
paid for commercial use.

- **Free** — individuals (study, hobby projects, experimentation, research), and
  schools, universities, public research bodies, charities, public-safety and
  government institutions. Use it, modify it, redistribute it.
- **Paid** — any use by or for a business, including purely internal engineering
  work, consulting, and embedding it in a product you ship.

The governing text is [`LICENSE`](LICENSE) (PolyForm Noncommercial License
1.0.0). Commercial terms, tiers and how to get one are in
[`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md). If you are unsure which side
of the line you are on, ask before you deploy.

Contributions are welcome under the same license — see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

---
---

# WireHunt MCP (日本語)

**AI エージェントに機器の通信を読ませ、仕様書に基づいて説明させ、そして承認したときだけ機器へコマンドを送らせる。**

*This is the Japanese version of the document above. 内容は英語版と同一です。*

---

## 解決する課題

機器のデバッグとは、2 つのものを同時に頭に入れておく作業です。画面いっぱいの
16 進数と、300 ページのデータシート。`0x02 0x41 0xFF` は、バイト 3 が何を意味するかを
書いたページを見つけるまで何の意味も持ちません。しかもそれを運んでいる通信の
95% はハートビートです。

この作業は機械的であり、だからこそ時間に追われると省略されます。その結果、
現場のエンジニアはセンサケーブルの故障に対してコントローラを交換してしまい、
保守の依頼は専門家が出張してくるまで 3 日間待たされることになります。

WireHunt は、その作業をあなたと一緒に行うために必要な 3 つの機能を LLM
エージェントに与えます。

| | 機能 |
| --- | --- |
| **キャプチャとフィルタ** | USB、シリアル、ネットワークの通信を取得し、40,000 フレームのキャプチャが膨大なトークンを消費せずコンテキストウィンドウに収まるよう圧縮します。 |
| **仕様書に基づくデコード** | データシート（PDF または Markdown、英語でも日本語でも）をインデックス化し、目の前のバイト列を説明する段落を、検証可能な出典付きで取り出します。 |
| **安全なコマンド送信** | 機器へバイト列を書き込みます。ただし人間がその正確なバイト列を承認した後に限ります。既定では無効です。 |

[MCP](https://modelcontextprotocol.io) に準拠しているため、Claude Desktop、
Claude Code、その他の MCP クライアントにそのまま接続でき、専用のアナライザ
ハードウェアは必要ありません。

---

## クイックスタート（ハードウェア不要）

```bash
pip install wirehunt-mcp
```

MCP クライアントに登録します。Claude Desktop なら `claude_desktop_config.json` に：

```json
{
  "mcpServers": {
    "wirehunt": {
      "command": "wirehunt-mcp"
    }
  }
}
```

クライアントを再起動して、こう聞いてみてください。

> WireHunt で `mock:sensor` の機器を調査してください。まず
> `examples/specs/wh-t100_protocol.md` をインデックス化してから、
> この機器が何をしているか教えてください。

`mock:sensor` は、仕様書が用意された組み込みのシミュレート温度センサです。
実機を配線する前にワークフロー全体を確認できます。一字一句同じハートビートと、
ゆっくり変動する温度値、そして最終的に発生する異常を出力します。

このマシンで実際に何が見えるかを確認するには：

```bash
wirehunt-mcp --list-interfaces
```

```
  mock:sensor        Simulated WH-T100 temperature sensor. Needs no hardware.
  serial:/dev/ttyUSB0  USB-SERIAL CH340
! usbmon:1           Passive capture of USB bus 1 - usbmon streams are readable only by root
! pcap:<iface>       neither dumpcap nor tshark was found on PATH
```

`!` は、存在するが利用できないソースを理由付きで示します。「なぜ自分の機器が
見えないのか」の答えは、たいていこの行に書かれています。

---

## 実際の利用イメージ

**あなた：** *「/dev/ttyUSB0 のセンサが今朝からおかしな値を報告している。何が起きている？」*

エージェントはキャプチャを開始し、まずサマリを確認して、通信の 80% が
ハートビートであることを見つけます。

```json
{
  "frames": 74, "distinct_payloads": 13, "frames_per_second": 62.9,
  "top_payloads": [
    { "hex": "0210020000EE03", "count": 59, "share": "79.7%" }
  ],
  "compression_hint": "13 distinct payloads out of 74 frames - mode='unique' will show all of them cheaply"
}
```

次に `delta` モードでフレームを読みます。連続する繰り返しのハートビートは
回数にまとめられ、ほぼ同一のフレームは変化したバイトだけが表示されます。
ここでは 20 フレームが 5 行で表現されています。

```json
{ "index": 0,  "hex": "0210020000EE03", "repeat": 4, "last_index": 3 },
{ "index": 4,  "hex": "022103094A018803" },
{ "index": 5,  "hex": "0210020000EE03", "repeat": 4, "last_index": 8 },
{ "index": 9,  "delta_from": 4, "delta": [
    { "offset": 4, "from": "4A", "to": "2F" },
    { "offset": 6, "from": "88", "to": "A3" } ] },
{ "index": 31, "hex": "022103FFFF04DA03" }
```

最後の異質なフレームをデコードし、そのバイト列についてデータシートを検索します。

```
0000  02 21 03 FF FF 04 DA 03                          |.!......|

checksum: sum8 two's complement over bytes 1..5 == 0xDA  (ETX excluded)
spec:     wh-t100_protocol (#8) > 5.2 The fault frame
```

**エージェント：** *「バイト 5 がステータスバイトで、ビット 2（`0x04`）が
立っています。データシート 5.1 節はこれをセンサ異常と定義しており、感温素子の
断線または短絡を意味します。温度フィールドは `0xFFFF` ですが、このビットが
立っているときは無視すべきと仕様書に明記されています。つまりこの機器は
−0.01 °C を読んでいるのではなく、読めていません。7 節によれば、これは感温素子
またはそのケーブルの故障であり、コントローラの故障ではありません。
コントローラを交換しても直りません。」*

最後の段落こそが本質です。バイト列は最初からそこにありました。高価だったのは、
突き合わせに費やす 20 分のほうです。

---

## キャプチャソース

| インターフェース ID | バックエンド | 読み | 書き | 必要なもの |
| --- | --- | --- | --- | --- |
| `mock:sensor` | 組み込み | 可 | 可 | なし |
| `serial:/dev/ttyUSB0`<br>`serial:COM3` | pyserial | 可 | 可 | `pip install 'wirehunt-mcp[serial]'` |
| `usbmon:1` | Linux usbmon | 可 | 不可 | root 権限、`modprobe usbmon` |
| `usb:1A86:7523` | pyusb | 可 | 可 | `pip install 'wirehunt-mcp[usb]'`、libusb |
| `pcap:eth0` | dumpcap / tshark | 可 | 不可 | Wireshark CLI（`apt install tshark`） |

`usbmon` は USB **バス**のパッシブキャプチャであり、ハードウェアを必要としない
方法としてはハードウェアアナライザに最も近いものです。`usb:` はこれとは別物で、
WireHunt 自身が通信のホスト側となり、エンドポイントを直接駆動します。

シリアルはパケットではなくバイトストリームであるため、`start_capture` には
フレームの区切りを決める `framing` 引数があります。`idle`（通信の途切れで
区切る。既定であり、Modbus RTU の方式）、`delimiter`（`0A` や `03` などの後で
区切る）、`fixed` の 3 つです。ここを間違えることが、ログがゴミのように
見える最も多い原因です。

---

## ツール一覧

19 個のツールを、作業内容ごとにまとめています。

**キャプチャ** — `list_interfaces`、`start_capture`、`list_captures`、
`capture_status`、`stop_capture`、`summarize_capture`、`read_packets`、
`analyze_capture_structure`

**仕様書** — `add_spec`、`list_specs`、`search_spec`、`remove_spec`

**デコード** — `decode_frame`

**機器への書き込み** — `stage_command`、`send_command`、
`list_pending_commands`、`cancel_command`、`get_audit_log`

**診断** — `server_info`

プロンプトも 2 つ同梱しています。`investigate_device` は未知の機器を最初の
キャプチャから平易な言葉でのまとめまで導き、`explain_frame` は 1 つのフレームを
出典付きでフィールドごとに解説します。

### 特に重要な 3 つ

**`read_packets`** がトークン削減の中核です。3 つのモードがあります。

- `delta`（既定）— 連続する同一フレームは繰り返し回数にまとめられ、直前と
  数バイトだけ異なるフレームは `offset: from → to` として表示されます。順序と
  タイミングが保たれるため、プロトコルのデバッグに実際に必要な情報が残ります。
- `unique` — 異なるペイロードごとに 1 行、頻度順。機器の「語彙」全体を最も
  安価に把握できます。
- `raw` — すべてを表示。範囲を既に絞り込んである場合に使います。

**`analyze_capture_structure`** は、データシートなしで通信そのものからフレーム
構造を推定します。フレームをサイズごとにグループ化し、バイト位置ごとに、
固定値か（フレーミング、アドレス）、数種類の値しか取らないか（コマンドや
ステータスコード — 仕様書で調べるべきはここです）、増加していくか
（シーケンス番号）、大きく変動するか（データまたはチェックサム）を報告します。
仕様書のない機器のためのツールであり、渡された仕様書が実機と一致しているかの
確認にも使えます。

**`decode_frame`** は 1 つのフレームに対する機械的な作業を行います。hexdump、
末尾バイトを再現する標準チェックサムのすべて（CRC-16/MODBUS、CCITT、XMODEM、
CRC-8、CRC-8/MAXIM、各種サム、XOR）とその対象範囲、長さフィールドの候補、
2 バイトおよび 4 バイト単位の各位置をビッグ／リトルエンディアン双方の整数として
読んだ値、エントロピー、そして一致する仕様書の抜粋です。報告されるのは
**結論ではなく候補**です。3 バイトに対するチェックサムの一致は偶然でも起こり得るため、
どこが推測かを明示するようモデルに指示しています。

---

## 仕様書：ローカル、字句検索、日英対応

`add_spec` が PDF または Markdown のデータシートをインデックス化し、
`search_spec` がクエリに関連するチャンクを出典付きで取り出します。

検索は、その文書自身の語彙に対する BM25 です。埋め込みモデルもベクトル
データベースも、そして**ネットワーク通信も一切ありません**。工場の現場にある
保守用ノート PC にはインターネットがないからであり、またここでのクエリ語
（`0x21`、`CRC`、`センサ異常`）は文書自身の語彙そのものであって、まさに
字句検索が想定してきた状況だからです。

実務上重要な点が 2 つあります。

- **16 進表記が正規化されます。** `0x21`、`21H`、`21` は互いに一致します。
  自分が書く表記でクエリを打てば、別の表記で書かれたデータシートも見つかります。
- **日本語のデータシートに対応しています。** トークナイザが CJK の連続に対して
  文字バイグラムを生成するため、形態素解析器も追加の依存関係もなしに、日本語の
  クエリが日本語の本文に一致します。

`WIREHUNT_SPEC_DIR` にデータシートのフォルダを指定すると、起動時にすべて
インデックス化されます。この設定はインデックス対象をそのフォルダに**限定**
する働きも持ちます。これが、文書ツールと、エージェントが任意の場所に向けられる
ファイルリーダーとの違いです。

---

## 機器へのコマンド送信

ハードウェアへのバイト送信は取り消せません。誤った書き込みは、コントローラを
ブートローダモードに落とし、稼働中の機械を停止させ、顧客先の機器を再起不能に
し得ます。したがって設計上の前提は「モデルは慎重である」ではなく、
**「モデルはいつか必ず間違える。だから人間が機器との間に立たなければならない」**
です。

5 つの独立した防壁があります。

1. **既定で無効。** `WIREHUNT_ALLOW_WRITE=1` は、サーバーを設定した人が MCP
   クライアントの設定ファイルで指定します。エージェントには変更できません。
2. **ポリシー。** サイズ上限、任意のペイロードパターン許可リスト、そして
   人間の承認を含むすべてに優先する拒否リスト。
3. **ステージング。** `stage_command` がペイロードを凍結して解析し、
   **その正確なバイト列に紐付いた**ワンタイムの確認コードを発行します。
   承認されたハートビートがファームウェア消去に化けることはありません。
4. **人間による承認。** `send_command` に必須です。チケットは 1 回限りで、
   有効期限があり（既定 5 分）、誤ったコードが入力された時点で破棄されるため、
   総当たりはできません。
5. **監査。** ステージング、送信、拒否、失敗のすべてが
   `~/.wirehunt/audit.jsonl` に追記されます。この監査ログに書き込めない場合、
   WireHunt は機器への書き込みを拒否します。

ステージングされたコマンドは、散文よりバイト列を先に、人間へ提示されます。

```
WireHunt is asking to SEND BYTES TO A PHYSICAL DEVICE.

  Session : cap-001
  Purpose : Clear the latched sensor fault so we can see whether it returns
  Payload : 02 40 01 01 BE 03  (6 bytes)

0000  02 40 01 01 BE 03                                |.@....|

This cannot be undone. Approve only if you can see the device and these bytes
are what you intend to send to it.
```

危険なペイロードと目的には警告が付きます。消去パターン、ブートローダ突入
シーケンス、そしてファームウェアや初期化に言及する目的が対象で、英語でも
日本語でも検出します。

### 承認の収集方法と、それが実際に保証するもの

`WIREHUNT_APPROVAL_MODE` で方式を選びます。

| モード | 人間の承認方法 | 保証の強さ |
| --- | --- | --- |
| `elicit` | MCP クライアントが実際の承認ダイアログを表示（[elicitation](https://modelcontextprotocol.io/specification/draft/client/elicitation)）。 | 最も強力。モデルは再利用できる情報を一切見ません。elicitation 未実装のクライアントでは安全側に倒れて失敗します。 |
| `code` | 確認コードが `stage_command` の結果に含まれ、`send_command` の呼び出しを承認する前に会話の中で正確なバイト列を確認できます。 | モデルもコードを見られます。このモードはクライアント自身のツール承認ダイアログに依存します。 |
| `console` | コードはサーバーの stderr に**のみ**出力されます。 | 強力。ハードウェアの隣のターミナルで自分でサーバーを動かす場合に最適です。 |
| `auto`（既定） | クライアントが対応していれば `elicit`、そうでなければ `code`。 | — |

`code` モードについて率直に述べます。これは、モデルが自らの書き込みを承認すること
を*不可能*にするものではありません。このモードが行うのは、すべての書き込みを
可視化し、上限を設け、ポリシーで検査し、レート制限をかけ、1 回限りにし、記録に
残すこと、そして何かが起きる前に正確なバイト列を目の前に示すことです。
**より強い性質が必要な場合は `elicit` または `console` を使ってください。**
そしてどの構成であっても、`WIREHUNT_WRITE_DENY` はいかなる承認でも越えられない
唯一の防壁です。

---

## 設定

すべて環境変数です。クライアントの設定ファイルが唯一の設定場所となり、
エージェントが書き換えることはできません。

| 変数 | 既定値 | 意味 |
| --- | --- | --- |
| `WIREHUNT_STATE_DIR` | `~/.wirehunt` | 監査ログの出力先 |
| `WIREHUNT_SPEC_DIR` | — | 起動時にインデックス化するデータシートのフォルダ。`add_spec` の対象もここに限定される |
| `WIREHUNT_BUFFER_SIZE` | `20000` | キャプチャごとの保持フレーム数（リングバッファ。古いものから破棄） |
| `WIREHUNT_MAX_PACKETS_PER_READ` | `200` | `read_packets` 1 回あたりの上限 |
| `WIREHUNT_MAX_BYTES_PER_PACKET` | `512` | 1 フレームあたりの表示バイト数上限 |
| `WIREHUNT_MAX_SESSIONS` | `8` | 同時キャプチャ数 |
| `WIREHUNT_ALLOW_WRITE` | `0` | 機器への送信の主スイッチ |
| `WIREHUNT_APPROVAL_MODE` | `auto` | `auto`、`elicit`、`code`、`console` |
| `WIREHUNT_MAX_WRITE_BYTES` | `256` | 送信可能な最大ペイロードサイズ |
| `WIREHUNT_APPROVAL_TTL` | `300` | ステージング済みコマンドの有効秒数 |
| `WIREHUNT_WRITE_RATE_LIMIT` | `30` | 直近 1 分あたりの書き込み回数 |
| `WIREHUNT_WRITE_ALLOW` | — | カンマ区切りの正規表現。設定時はいずれかに一致するペイロードのみ許可 |
| `WIREHUNT_WRITE_DENY` | — | カンマ区切りの正規表現。一致したものは常に拒否 |

`examples/claude_desktop_config.json` に、動作する読み取り専用の設定と、
厳しく制限した書き込み可能な設定の両方があります。
`wirehunt-mcp --check` は、サーバーを起動せずに有効な設定を表示します。

---

## 開発

```bash
git clone https://github.com/kaamanaaaaaa/wirehunt
cd wirehunt
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,serial,pdf]"

pytest              # 119 件のテスト。ハードウェア不要
ruff check src tests
```

モックバックエンドがあるため、キャプチャ・デコード・承認の各経路を含む
テストスイート全体が、何も接続していない任意のマシンで実行できます。

---

## ライセンス

WireHunt MCP は**ソースコード公開型（source-available）**です。個人利用および
非商用利用は無料、商用利用は有償です。

- **無料** — 個人（学習、趣味のプロジェクト、実験、研究）、および学校、大学、
  公的研究機関、慈善団体、公共の安全・政府機関。利用、改変、再配布が可能です。
- **有償** — 企業による、または企業のための利用すべて。純粋な社内エンジニアリング
  業務、コンサルティング、出荷製品への組み込みを含みます。

法的に有効な条文は [`LICENSE`](LICENSE)（PolyForm Noncommercial License 1.0.0）
です。商用条件、区分、取得方法は [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md)
に記載しています。どちらに該当するか判断できない場合は、導入前にお問い合わせください。

コントリビューションは同じライセンスの下で歓迎します。
[`CONTRIBUTING.md`](CONTRIBUTING.md) をご覧ください。
