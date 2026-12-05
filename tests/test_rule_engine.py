"""rule_engine のテスト。正解データとの照合と、検出結果に値が含まれないこと（M1）を確認する。"""

import random

from pii_scanner.models import Category
from pii_scanner.rule_engine import detect
from support.corpus import CorpusBuilder, Span
from support.fakes import fake_jwt, fake_pem_private_key
from support.leaks import find_leaks


def _build(tmp_path, newline="\n", bom=False):
    rng = random.Random(7)
    b = CorpusBuilder()
    b.add_file(
        "config/settings.py",
        "# settings\n",
        "KEY = '''", Span(fake_pem_private_key(rng, "RSA "), Category.A1_PRIVATE_KEY), "'''\n",
        "TOKEN = '", Span(fake_jwt(rng), Category.A5_JWT), "'\n",
        "PUB = '''", Span("-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
                          Category.A1_PRIVATE_KEY, kind="negative"), "'''\n",
        newline=newline, bom=bom,
    )
    return b.build(tmp_path)


def _read(corpus, path):
    data = (corpus.root / path).read_bytes()
    return data.decode("utf-8-sig")  # 本番の reader（1-3）ができるまでの暫定の読み込み


def test_findings_match_gold_lines(tmp_path):
    for newline, bom in [("\n", False), ("\r\n", True)]:
        corpus = _build(tmp_path / f"{len(newline)}{bom}", newline, bom)
        path = corpus.paths[0]
        found = {(f.category, f.line_start, f.line_end) for f in detect(_read(corpus, path), path)}
        positives = {(g.category, g.line_start, g.line_end) for g in corpus.gold if g.kind == "positive"}
        negatives = {(g.category, g.line_start, g.line_end) for g in corpus.gold if g.kind == "negative"}
        assert found == positives
        assert not (found & negatives)


def test_findings_do_not_contain_detected_values(tmp_path):
    corpus = _build(tmp_path)
    path = corpus.paths[0]
    findings = detect(_read(corpus, path), path)
    assert findings
    rendered = "\n".join(repr(f) + str(f) for f in findings)
    assert find_leaks({"findings": rendered}, corpus.canaries, partial_len=8) == []


def test_no_findings_for_empty_text():
    assert detect("", "empty.txt") == []


# --- ファイル名の検査と伏せ字（3-2） --------------------------------------------

def test_detect_in_path_reports_location_path_with_column():
    from pii_scanner.models import Location
    from pii_scanner.rule_engine import detect_in_path
    path = "docs/alice92@mailsrv.jp.txt"
    found = detect_in_path(path)
    assert [(f.location, f.line_start, f.column, f.category) for f in found] == [
        (Location.PATH, 1, 6, Category.B1_EMAIL)]


def test_mask_path_replaces_hits_with_fixed_marker():
    from pii_scanner.rule_engine import MASK, mask_path
    assert mask_path("src/app.py") == "src/app.py"
    masked = mask_path("docs/alice92@mailsrv.jp and bob11@mailsrv.jp.txt")
    assert masked == f"docs/{MASK} and {MASK}.txt"
    assert "alice" not in masked and "mailsrv" not in masked
