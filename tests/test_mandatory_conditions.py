"""必須条件の受入テスト（AC-01〜04）。CLI を別プロセスで実行し、実際の出力を調べる。

コーパスはテストの実行時に生成する（値は乱数。実在の鍵やトークンではない）。
出力先は常に対象フォルダの外に置く（出力先が中にある場合はエラーになる。Q4 暫定）。
AC-02 で調べる canary の先頭・末尾の文字数は 8（暫定）。
"""

import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from pii_scanner.models import Category
from support.corpus import CorpusBuilder, Span
from support.fakes import fake_jwt, fake_pem_private_key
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


def test_report_lists_each_detection_location(scanned):
    corpus, _, reports, _, _ = scanned
    report = reports[0].read_text(encoding="utf-8")
    for g in corpus.gold:
        assert g.path in report and g.category.value in report
