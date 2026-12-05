"""必須条件の受入テスト（AC-01〜04）。CLI を別プロセスで実行し、実際の出力を調べる。

コーパスはテストの実行時に生成する（値は乱数。実在の鍵やトークンではない）。
出力先は常に対象フォルダの外に置く（出力先が中にある場合はエラーになる。Q4 暫定）。
AC-02 で調べる canary の先頭・末尾の文字数は 8（暫定）。
"""

import os
import re
import random
import subprocess
import sys
from pathlib import Path

import pytest

from pii_scanner.models import Category
from support.corpus import CorpusBuilder, Span
from support.fakes import (
    fake_jwt,
    fake_password,
    fake_pem_private_key,
    fake_pgp_key_block,
    fake_provider_token,
    fake_putty_key,
    fake_secret,
)
from support.fakes_personal import fake_birthdate, fake_email, fake_global_ipv4, fake_mobile, fake_username
from support.leaks import find_leaks
from support.snapshot import diff_snapshots, take_snapshot

SRC = Path(__file__).resolve().parents[1] / "src"
PARTIAL_LEN = 8


def _build_corpus(root: Path):
    rng = random.Random(20261204)
    b = CorpusBuilder()
    b.add_file("app/settings.py", "# 設定\n", "KEY = '''",
               Span(fake_pem_private_key(rng, "RSA "), Category.A1_PRIVATE_KEY), "'''\n")
    b.add_file("app/client.py", "TOKEN = '", Span(fake_jwt(rng), Category.A5_JWT), "'\n", newline="\r\n", bom=True)
    b.add_file("README.md", "# 説明\n公開鍵は含めない。\n")
    # Phase 1 の全カテゴリを入れ、どのルールの理由や出力からも値が漏れないことを確かめる（M1）
    b.add_file("keys/backup.asc", Span(fake_pgp_key_block(rng), Category.A1_PRIVATE_KEY), "\n")
    b.add_file("keys/server.ppk", Span(fake_putty_key(rng), Category.A1_PRIVATE_KEY), "\n")
    tokens = []
    for kind in ("github_classic", "aws_akia", "slack_webhook", "openai_project", "anthropic"):
        tokens += [f"{kind.upper()} = '", Span(fake_provider_token(rng, kind), Category.A2_PROVIDER_TOKEN), "'\n"]
    b.add_file("config/tokens.py", *tokens)
    y, m, d = fake_birthdate(rng)
    b.add_file(
        "config/.env",
        "API_KEY=", Span(fake_secret(rng), Category.A3_GENERIC_SECRET), "\n",
        "DB_PASSWORD=", Span(fake_password(rng), Category.A4_PASSWORD), "\n",
        "DATABASE_URL=postgres://app:", Span(fake_password(rng), Category.A4_PASSWORD), "@db.internal:5432/app\n",
        newline="\r\n",
    )
    b.add_file(
        "docs/メモ.md",
        "連絡先: ", Span(fake_email(rng), Category.B1_EMAIL), "\n",
        "携帯: ", Span(fake_mobile(rng), Category.B2_PHONE), "\n",
        "生年月日: ", Span(f"{y}-{m:02d}-{d:02d}", Category.B3_BIRTHDATE), "\n",
        "作業場所: C:\\Users\\", Span(fake_username(rng), Category.E1_USER_PATH), "\\repo\n",
        "サーバー: ", Span(fake_global_ipv4(rng), Category.E2_IP_ADDRESS), "\n",
    )
    return b.build(root)


def _run(target: Path, out: Path, *extra: str):
    env = dict(os.environ, PYTHONPATH=str(SRC), PYTHONIOENCODING="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "pii_scanner.cli", str(target), "--out", str(out), *extra],
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=120,
    )


def _git(root: Path, *args: str):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *args],
                   check=True, capture_output=True)


@pytest.fixture(params=["plain", "git"])
def scanned(request, tmp_path):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    corpus = _build_corpus(target)
    if request.param == "git":
        _git(target, "init", "-q")
        _git(target, "add", "-A")
        _git(target, "commit", "-q", "-m", "init")
    before = take_snapshot(target)
    proc = _run(target, out)
    after = take_snapshot(target)
    reports = sorted(out.iterdir())
    return corpus, proc, reports, before, after


def test_scan_runs_and_writes_one_report(scanned):
    _, proc, reports, _, _ = scanned
    assert proc.returncode == 1  # 検出あり
    assert len(reports) == 1 and reports[0].name.startswith("pii-scan-")


def test_ac01_canary_not_in_report_stdout_stderr(scanned):
    corpus, proc, reports, _, _ = scanned
    outputs = {"report": reports[0].read_text(encoding="utf-8"), "stdout": proc.stdout, "stderr": proc.stderr}
    leaks = [leak for leak in find_leaks(outputs, corpus.canaries, PARTIAL_LEN) if leak.match == "full"]
    assert leaks == []


def test_ac02_canary_fragments_not_in_report(scanned):
    corpus, proc, reports, _, _ = scanned
    outputs = {"report": reports[0].read_text(encoding="utf-8"), "stdout": proc.stdout, "stderr": proc.stderr}
    assert find_leaks(outputs, corpus.canaries, PARTIAL_LEN) == []


def test_ac03_target_files_unchanged(scanned):
    _, _, _, before, after = scanned
    assert diff_snapshots(before, after) == []  # .git 内も含めて比較する


def test_ac04_file_count_unchanged_when_output_outside(scanned):
    _, _, _, before, after = scanned
    assert len(after) == len(before)


def _findings_by_file(report: str) -> dict[str, str]:
    """「2. 検出結果」のセクションを、ファイルごとの塊に分ける。"""
    section = report.split(" 2. 検出結果（ファイル単位）", 1)[1].split(" 3. 抑制済み", 1)[0]
    blocks: dict[str, str] = {}
    current = None
    for line in section.splitlines():
        m = re.match(r"\[\d+\] (.+?)    検出 \d+件", line)
        if m:
            current = m.group(1)
            blocks[current] = ""
        elif current is not None:
            blocks[current] += line + "\n"
    return blocks


def test_report_lists_each_detection_location(scanned):
    # 各カテゴリの検出が、そのファイルの塊の中に（抑制済みではなく検出結果として）載っている
    corpus, _, reports, _, _ = scanned
    blocks = _findings_by_file(reports[0].read_text(encoding="utf-8"))
    missing = [(g.path, g.category.value) for g in corpus.gold
               if g.path not in blocks or f"  {g.category.value}  " not in blocks[g.path]]
    assert missing == []


def _unscanned_section(report: str) -> str:
    return report.split(" 4. 未検査", 1)[1].split(" 5. .gitignore", 1)[0]


def test_unreadable_files_are_listed_as_unscanned_end_to_end(tmp_path):
    # 実際の CLI で、読めなかったファイルが黙って落ちずに「未検査」に載る（NFR-09、NFR-12）
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    (target / "ok.txt").write_text("hello\n", encoding="utf-8")
    (target / "image.bin").write_bytes(b"\x89PNG\x00\x01\x02")
    (target / "sjis.txt").write_bytes("設定".encode("cp932"))
    (target / "big.log").write_bytes(b"a" * (2 * 1024 * 1024 + 1))
    proc = _run(target, out)
    assert proc.returncode == 3  # 検出はないが未検査がある（3-1）
    section = _unscanned_section(next(out.iterdir()).read_text(encoding="utf-8"))
    missing = [name for name in ("image.bin", "sjis.txt", "big.log") if name not in section]
    assert missing == [] and "ok.txt" not in section


def test_git_failure_exits_2_without_report_and_without_changes(tmp_path):
    # Git の一覧が取れないときは、全ファイルを黙って検査するのではなくエラーにする（Q2 暫定）
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    (target / ".git").write_text("gitdir: does-not-exist\n", encoding="utf-8")
    (target / "a.txt").write_text("x\n", encoding="utf-8")
    before = take_snapshot(target)
    proc = _run(target, out)
    assert proc.returncode == 2
    assert list(out.iterdir()) == []
    assert diff_snapshots(before, take_snapshot(target)) == []


@pytest.mark.parametrize("where", ["same", "inside", "dotdot"])
def test_rejected_output_leaves_target_unchanged(tmp_path, where):
    # 出力先が対象フォルダの中ならエラーにし、対象フォルダには何も書かない（AC-03、AC-04）
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text("x\n", encoding="utf-8")
    (target / "reports").mkdir()
    out = {"same": target, "inside": target / "reports", "dotdot": tmp_path / "x" / ".." / "target" / "reports"}[where]
    before = take_snapshot(target)
    proc = _run(target, out)
    assert proc.returncode == 2
    assert diff_snapshots(before, take_snapshot(target)) == []


def test_gitignored_sensitive_file_is_listed_without_reading_it(tmp_path):
    # .gitignore で対象外の .env は、名前だけを専用の欄に挙げ、中身は読まない（3-6）
    rng = random.Random(3)
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    secret = fake_secret(rng)
    (target / ".gitignore").write_text(".env\n", encoding="utf-8")
    (target / ".env").write_text(f"API_KEY={secret}\n", encoding="utf-8")
    (target / "app.py").write_text("print('ok')\n", encoding="utf-8")
    _git(target, "init", "-q")
    proc = _run(target, out)
    report = next(out.iterdir()).read_text(encoding="utf-8")
    assert proc.returncode == 0  # 検出結果ではないので終了コードには影響しない
    section = report.split(" 5. .gitignore", 1)[1].split(" 6. 制約事項", 1)[0]
    assert "  .env" in section
    assert find_leaks({"report": report, "stdout": proc.stdout}, [secret], PARTIAL_LEN) == []
    assert "A3_GENERIC_SECRET" not in report
