"""既存の合成テストデータ（Phase 2 の技術検証で作成）の読み込みと整合性の確認。

データはリポジトリの外にあり、リポジトリにはコピーしない（合成の氏名・住所を含むため）。
場所は環境変数 PII_SCANNER_OPF_CORPUS で指定する。未設定ならこのモジュールのテストはスキップする。
  例: PII_SCANNER_OPF_CORPUS=D:\\opf-verify\\data\\corpus

データは読み取りだけを行う。モジュールの前後でスナップショットを比べ、変更がないことも確認する。
失敗時のメッセージに値が出ないよう、比較は件数と真偽値で行う。
"""

import json
import os
from collections import Counter
from pathlib import Path

import pytest

from support.snapshot import diff_snapshots, take_snapshot

ENV = "PII_SCANNER_OPF_CORPUS"
BOM = b"\xef\xbb\xbf"

pytestmark = pytest.mark.skipif(not os.environ.get(ENV), reason=f"{ENV} が未設定")


@pytest.fixture(scope="module")
def corpus_dir():
    path = Path(os.environ[ENV])
    assert path.is_dir(), f"{ENV} のフォルダが存在しない"
    before = take_snapshot(path)
    yield path
    assert diff_snapshots(before, take_snapshot(path)) == [], "既存データが変更された"


def _jsonl(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


@pytest.fixture(scope="module")
def texts(corpus_dir):
    """ファイル名 → 本文（BOMを除いてデコード。改行は変換しない。gold の文字位置の基準）。"""
    result = {}
    for p in sorted((corpus_dir / "files").iterdir()):
        data = p.read_bytes()
        result[p.name] = data[len(BOM):].decode("utf-8") if data.startswith(BOM) else data.decode("utf-8")
    return result


def test_expected_files_exist(corpus_dir):
    for name in ("gold.jsonl", "files.jsonl", "canaries.txt"):
        assert (corpus_dir / name).is_file(), name
    assert (corpus_dir / "files").is_dir()


def test_file_list_matches_attributes(corpus_dir, texts):
    attrs = _jsonl(corpus_dir / "files.jsonl")
    names = sorted(texts)  # 本文を含む dict を assert の式に入れない
    assert len(names) == 40
    assert sorted(a["file"] for a in attrs) == names


def test_file_attributes_match_bytes(corpus_dir, texts):
    for a in _jsonl(corpus_dir / "files.jsonl"):
        data = (corpus_dir / "files" / a["file"]).read_bytes()
        text = texts[a["file"]]
        has_bom = data.startswith(BOM)
        crlf_count, lf_count, cr_count = text.count("\r\n"), text.count("\n"), text.count("\r")
        n_chars = len(text)
        del data, text  # 以降の assert で本文が表示されないようにする
        assert has_bom is a["bom"], a["file"]
        if a["crlf"]:
            assert crlf_count > 0 and lf_count == crlf_count == cr_count, a["file"]
        else:
            assert cr_count == 0, a["file"]
        assert n_chars == a["chars"], a["file"]
        assert a["file"].endswith("." + a["ext"]), a["file"]


def test_gold_label_counts(corpus_dir):
    gold = _jsonl(corpus_dir / "gold.jsonl")
    counts = Counter((g["label"], g["kind"]) for g in gold)
    assert counts == {
        ("private_person", "positive"): 100,
        ("private_address", "positive"): 100,
        ("negative", "negative"): 100,
    }


def test_gold_offsets_and_line_numbers_are_consistent(corpus_dir, texts):
    for g in _jsonl(corpus_dir / "gold.jsonl"):
        exists = g["file"] in texts
        assert exists, g["file"]
        text = texts[g["file"]]
        start, end, n_chars = g["start"], g["end"], len(text)
        in_range = 0 <= start < end <= n_chars
        line_start = text.count("\n", 0, start) + 1 if in_range else None
        line_end = text.count("\n", 0, end - 1) + 1 if in_range else None
        del text  # 以降の assert で本文が表示されないようにする
        where = (g["file"], g["line_start"])
        assert in_range, where
        assert line_start == g["line_start"], where
        assert line_end == g["line_end"], where


def test_canaries_match_positive_spans(corpus_dir, texts):
    gold = _jsonl(corpus_dir / "gold.jsonl")
    spans = {texts[g["file"]][g["start"]:g["end"]] for g in gold if g["kind"] == "positive"}
    with open(corpus_dir / "canaries.txt", encoding="utf-8") as fh:
        # canaries.txt では改行を \r\n・\n の文字列に置き換えて保存している
        canaries = {line.rstrip("\n").replace("\\r\\n", "\r\n").replace("\\n", "\n") for line in fh if line.strip()}
    missing, extra = len(spans - canaries), len(canaries - spans)
    assert (missing, extra) == (0, 0)


def test_negative_spans_are_not_canaries(corpus_dir, texts):
    gold = _jsonl(corpus_dir / "gold.jsonl")
    positives = {texts[g["file"]][g["start"]:g["end"]] for g in gold if g["kind"] == "positive"}
    overlap = sum(1 for g in gold if g["kind"] == "negative" and texts[g["file"]][g["start"]:g["end"]] in positives)
    assert overlap == 0
