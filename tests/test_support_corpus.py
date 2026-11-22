"""テストコーパス生成の仕組みのテスト。埋め込む値はカテゴリと無関係なダミー文字列を使う。"""

import pytest

from pii_scanner.models import Category
from support.corpus import BOM, CorpusBuilder, GoldItem, Span

CAT = Category.B1_EMAIL  # カテゴリは記録の確認にだけ使う。値の形式とは無関係


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("bom", [False, True])
def test_line_numbers_do_not_depend_on_newline_or_bom(tmp_path, newline, bom):
    b = CorpusBuilder()
    b.add_file("a.txt", "line1\nline2 ", Span("DUMMY-ONE", CAT), "\nline3\n", newline=newline, bom=bom)
    corpus = b.build(tmp_path)

    assert corpus.gold == (GoldItem("a.txt", CAT, "positive", 2, 2),)
    data = (tmp_path / "a.txt").read_bytes()
    assert data.startswith(BOM.encode("utf-8")) is bom
    assert (b"\r\n" in data) is (newline == "\r\n")
    assert data.count(b"\n") == 3


def test_multiline_span_records_start_and_end_lines(tmp_path):
    b = CorpusBuilder()
    b.add_file("k.txt", "head\n", Span("BEGIN\nmiddle\nEND", CAT), "\n", newline="\r\n")
    corpus = b.build(tmp_path)
    assert (corpus.gold[0].line_start, corpus.gold[0].line_end) == (2, 4)
    # CRLF に変換した後の値が canary になる
    assert corpus.canaries == ("BEGIN\r\nmiddle\r\nEND",)


def test_only_positive_spans_become_canaries(tmp_path):
    b = CorpusBuilder()
    b.add_file("a.txt", Span("POS-VALUE", CAT), "\n", Span("NEG-VALUE", CAT, kind="negative"), "\n")
    corpus = b.build(tmp_path)
    assert corpus.canaries == ("POS-VALUE",)
    assert [g.kind for g in corpus.gold] == ["positive", "negative"]
    assert [g.line_start for g in corpus.gold] == [1, 2]


def test_build_writes_nested_paths_and_lists_them(tmp_path):
    b = CorpusBuilder()
    b.add_file("src/app/config.py", "x = 1\n")
    b.add_file("README.md", "# t\n")
    corpus = b.build(tmp_path)
    assert corpus.paths == ("README.md", "src/app/config.py")
    assert (tmp_path / "src" / "app" / "config.py").is_file()


def test_build_does_not_overwrite_existing_files(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"original")
    b = CorpusBuilder()
    b.add_file("a.txt", "new\n")
    with pytest.raises(FileExistsError):
        b.build(tmp_path)
    assert (tmp_path / "a.txt").read_bytes() == b"original"


@pytest.mark.parametrize("relpath", ["../out.txt", "/abs.txt", "a/../../b.txt"])
def test_rejects_paths_outside_corpus(relpath):
    with pytest.raises(ValueError):
        CorpusBuilder().add_file(relpath, "x\n")


def test_rejects_duplicate_path_and_empty_span():
    b = CorpusBuilder()
    b.add_file("a.txt", "x\n")
    with pytest.raises(ValueError):
        b.add_file("a.txt", "y\n")
    with pytest.raises(ValueError):
        b.add_file("b.txt", Span("", CAT))
    with pytest.raises(ValueError):
        Span("x", CAT, kind="other")
