"""スキャン中にネットワーク通信を試みないことの確認（M3、NFR-03。Phase 2 の AC-05b と同じ方法を Phase 1 に適用）。

CLI を別プロセスで実行し、そのプロセスの中だけで Python の監査フック（sys.addaudithook）を登録する。
監査フックは一度登録すると外せないため、pytest のプロセスには登録しない。
記録するのは、通信に関わる監査イベントの名前と、外部プログラムの起動（subprocess.Popen）だけ。
ファイルの中身や検出値は記録しない。

限界: 監査フックが見えるのは Python の処理だけである。起動した git の中の動作や、C 拡張の内部の通信は
見えない（要件定義書 7.6節）。git については、起動するのが `git ls-files`（ローカルの索引を読むだけ）で
あることを確かめる。
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from test_mandatory_conditions import _build_corpus, _git

SRC = Path(__file__).resolve().parents[1] / "src"

# 通信に関わる監査イベント（Python 3.11 の監査イベント一覧から）
_NETWORK_EVENT_PREFIXES = (
    "socket.", "urllib.", "http.client.", "ftplib.", "smtplib.", "poplib.", "imaplib.",
    "nntplib.", "telnetlib.", "webbrowser.", "ssl.",
)

# 別プロセスで実行するコード。監査フックを登録してから CLI を実行し、記録を JSON ファイルに書く
_BOOTSTRAP = r"""
import json, os, sys
PREFIXES = tuple(json.loads(os.environ["PII_TEST_NET_PREFIXES"]))
record = {"network": [], "popen": []}
def hook(event, args):
    if event.startswith(PREFIXES):
        record["network"].append(event)
    elif event == "subprocess.Popen":
        # args は (executable, args, cwd, env)。executable は None のことがあり、
        # Windows では args が連結済みのコマンドライン文字列になる
        cmd = args[1]
        if isinstance(cmd, (str, bytes, os.PathLike)):
            import shlex
            argv = [a.strip('"') for a in shlex.split(os.fsdecode(cmd), posix=False)]
        else:
            argv = [os.fsdecode(a) for a in cmd]
        record["popen"].append([os.path.basename(argv[0])] + argv[1:])
sys.addaudithook(hook)
code = 0
try:
    mode = sys.argv[1]
    if mode == "probe":  # フックが働くことの確認用。ソケットを作るだけで、どこにも接続しない
        import socket
        socket.socket().close()
    else:
        from pii_scanner.cli import main
        code = main(sys.argv[2:])
finally:
    with open(os.environ["PII_TEST_NET_RECORD"], "w", encoding="utf-8") as fh:
        json.dump(record, fh)
sys.exit(code)
"""


def _run_with_hook(tmp_path: Path, *args: str):
    record_file = tmp_path / "audit.json"
    env = dict(
        os.environ,
        PYTHONPATH=str(SRC),
        PYTHONIOENCODING="utf-8",
        PII_TEST_NET_RECORD=str(record_file),
        PII_TEST_NET_PREFIXES=json.dumps(_NETWORK_EVENT_PREFIXES),
    )
    proc = subprocess.run(
        [sys.executable, "-c", _BOOTSTRAP, *args],
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=120,
    )
    return proc, json.loads(record_file.read_text(encoding="utf-8"))


def test_audit_hook_detects_socket_creation(tmp_path):
    # 対照: フックが通信の試みを捕まえられること（捕まえられなければ下のテストは意味を持たない）
    proc, record = _run_with_hook(tmp_path, "probe")
    assert proc.returncode == 0
    assert any(e.startswith("socket.") for e in record["network"])


@pytest.mark.parametrize("mode", ["plain", "git"])
def test_scan_makes_no_network_attempt(tmp_path, mode):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    _build_corpus(target)  # Phase 1 の全カテゴリを含むコーパス
    if mode == "git":
        _git(target, "init", "-q")
        _git(target, "add", "-A")
        _git(target, "commit", "-q", "-m", "init")

    proc, record = _run_with_hook(tmp_path, "scan", str(target), "--out", str(out))

    assert proc.returncode == 1  # 検出あり。スキャンが最後まで動いたことの確認
    assert len(list(out.iterdir())) == 1
    assert record["network"] == []
    if mode == "git":
        # 起動する外部プログラムは git ls-files の1回だけ
        assert len(record["popen"]) == 1
        exe, *argv = record["popen"][0]
        assert exe.lower() in ("git", "git.exe")
        assert "ls-files" in argv
    else:
        assert record["popen"] == []
