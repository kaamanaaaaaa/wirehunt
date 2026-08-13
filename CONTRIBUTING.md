# Contributing to WireHunt MCP

*(English first, 日本語は下部にあります)*

---

## English

Contributions are welcome. Issues, bug reports and capture backends for devices
we have never seen are all useful.

### Licensing of contributions

WireHunt is source-available, not open source in the OSI sense, and that affects
what you are agreeing to. By opening a pull request you agree that:

1. Your contribution is licensed under the
   [PolyForm Noncommercial License 1.0.0](LICENSE), the same terms as the rest
   of the project.
2. You grant the maintainers the right to license your contribution — as part of
   the combined work — under the commercial terms described in
   [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). Without this, commercial
   licenses could not be granted for a codebase with outside contributions.
3. You have the right to make the contribution: it is your own work, or you have
   permission from whoever owns it, and it does not include code under an
   incompatible license.

If that arrangement does not work for you, please open an issue rather than a
pull request — a described bug is still a real contribution.

### Getting set up

```bash
git clone https://github.com/kaamanaaaaaa/wirehunt
cd wirehunt
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,serial,pdf]"

pytest
ruff check src tests
```

The mock backend means the whole suite runs with nothing plugged in. Keep it
that way: **a test must never require hardware.** If you are adding a backend,
test its parsing and framing logic against recorded bytes, the way
`tests/test_capture.py` tests the usbmon and pcap parsers.

### What a good change looks like

- **Error messages are a feature.** The user is often an agent relaying to a
  technician who cannot read hex. "cannot open port" is not good enough; say
  what to do about it. Look at how `CaptureUnavailable` messages are written.
- **Tool descriptions are prompts.** Text in a `@server.tool` docstring goes
  into a model's context and steers its behaviour. Say which argument to reach
  for and why, not just what the argument is called.
- **Nothing new may write to a device outside `stage_command` / `send_command`.**
  That path exists so that every write is staged, approved, bounded and audited.
  A backend's `write()` is called only from there.
- Match the surrounding style. Comments explain *why*; the code says what.

### Adding a capture backend

1. Subclass `CaptureBackend` and `CaptureLink` in `src/wirehunt_mcp/capture/`.
2. Register it in `BACKENDS` in `capture/__init__.py`.
3. `list_interfaces()` must return entries with `available=False` and a useful
   reason when the backend cannot run, rather than an empty list — "pyusb is not
   installed" is the answer to the user's real question.
4. Set `supports_write` honestly. A passive tap must refuse writes.
5. Add tests over recorded bytes.

### Reporting a security issue

Do not open a public issue for a flaw in the approval, policy or audit path.
Open a private security advisory on the repository instead.

---

## 日本語

コントリビューションを歓迎します。Issue、バグ報告、そして私たちが見たことのない
機器向けのキャプチャバックエンドは、いずれも有用です。

### コントリビューションのライセンス

WireHunt はソースコード公開型（source-available）であり、OSI の定義における
オープンソースではありません。この点が、同意いただく内容に影響します。
プルリクエストを作成することで、以下に同意したものとみなされます。

1. あなたのコントリビューションは、プロジェクトの他の部分と同じ
   [PolyForm Noncommercial License 1.0.0](LICENSE) の下でライセンスされます。
2. メンテナに対し、あなたのコントリビューションを結合著作物の一部として
   [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) に記載の商用条件で
   ライセンスする権利を付与します。これがなければ、外部からの
   コントリビューションを含むコードベースに商用ライセンスを付与できません。
3. あなたにはコントリビューションを行う権利があります。すなわち、それはあなた
   自身の成果物であるか、権利者の許諾を得たものであり、非互換なライセンスの
   コードを含みません。

この条件が受け入れられない場合は、プルリクエストではなく Issue を作成して
ください。バグの説明も立派なコントリビューションです。

### 開発環境の構築

```bash
git clone https://github.com/kaamanaaaaaa/wirehunt
cd wirehunt
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,serial,pdf]"

pytest
ruff check src tests
```

モックバックエンドがあるため、何も接続していない状態でテストスイート全体が
実行できます。この性質を維持してください。**テストがハードウェアを必要としては
いけません。** バックエンドを追加する場合は、`tests/test_capture.py` が usbmon
と pcap のパーサをテストしているのと同様に、記録済みのバイト列に対して
パース処理とフレーミング処理をテストしてください。

### 良い変更とは

- **エラーメッセージは機能です。** 利用者は多くの場合、16 進数を読めない技術者へ
  内容を伝えるエージェントです。「ポートを開けません」では不十分で、どうすれば
  よいかを示してください。`CaptureUnavailable` のメッセージの書き方を参考にしてください。
- **ツールの説明文はプロンプトです。** `@server.tool` の docstring はモデルの
  コンテキストに入り、その挙動を左右します。引数の名前を説明するだけでなく、
  どの引数をどんなときに使うべきか、その理由まで書いてください。
- **`stage_command` / `send_command` 以外から機器へ書き込んではいけません。**
  この経路は、すべての書き込みがステージングされ、承認され、上限が課され、
  監査されるために存在します。バックエンドの `write()` はここからのみ呼ばれます。
- 周囲のコードのスタイルに合わせてください。コメントは*なぜ*を説明し、
  何をしているかはコード自身が語ります。

### キャプチャバックエンドの追加

1. `src/wirehunt_mcp/capture/` に `CaptureBackend` と `CaptureLink` の
   サブクラスを作成します。
2. `capture/__init__.py` の `BACKENDS` に登録します。
3. バックエンドが動作できない場合、`list_interfaces()` は空のリストではなく、
   `available=False` と有用な理由を持つエントリを返してください。
   「pyusb がインストールされていません」こそが、利用者の本当の疑問への答えです。
4. `supports_write` は正直に設定してください。パッシブなタップは書き込みを
   拒否しなければなりません。
5. 記録済みバイト列に対するテストを追加してください。

### セキュリティ問題の報告

承認・ポリシー・監査の経路に関する不具合について、公開 Issue を作成しないで
ください。リポジトリの非公開セキュリティアドバイザリをご利用ください。
