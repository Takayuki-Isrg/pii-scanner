"""ファイルの読み取り（reader）のテスト。内容はすべて架空のダミー文字列。"""

import os
import sys
from pathlib import Path

import pytest

from pii_scanner import reader
from pii_scanner.models import ReadLimits
from pii_scanner.reader import read_file
from support.snapshot import diff_snapshots, take_snapshot

LIMITS = ReadLimits()


def _put(root: Path, rel: str, data: bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _reasons(result):
    return [(u.path, u.reason, u.line) for u in result.unscanned]


def test_reads_plain_utf8(tmp_path):
    _put(tmp_path, "a.txt", "dummy 日本語\nline2\n".encode())
    result = read_file(tmp_path, "a.txt", LIMITS)
    assert result.text == "dummy 日本語\nline2\n"
    assert result.unscanned == ()


def test_reads_file_in_subdirectory_and_without_extension(tmp_path):
    _put(tmp_path, "sub/dir/Makefile", b"all:\n\techo dummy\n")
    result = read_file(tmp_path, "sub/dir/Makefile", LIMITS)
    assert result.text == "all:\n\techo dummy\n"


def test_empty_file(tmp_path):
    _put(tmp_path, "e.txt", b"")
    result = read_file(tmp_path, "e.txt", LIMITS)
    assert result.text == "" and result.unscanned == ()


def test_strips_utf8_bom(tmp_path):
    _put(tmp_path, "b.txt", b"\xef\xbb\xbfdummy\n")
    result = read_file(tmp_path, "b.txt", LIMITS)
    assert result.text == "dummy\n"


def test_keeps_crlf(tmp_path):
    _put(tmp_path, "c.txt", b"a\r\nb\r\n")
    result = read_file(tmp_path, "c.txt", LIMITS)
    assert result.text == "a\r\nb\r\n"


def test_nul_byte_is_binary(tmp_path):
    _put(tmp_path, "bin.dat", b"abc\0def")
    result = read_file(tmp_path, "bin.dat", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("bin.dat", reader.REASON_BINARY, None)]


@pytest.mark.parametrize(
    "data",
    [
        "dummy".encode("utf-16"),  # BOM 付き（この環境のバイト順）
        b"\xff\xfe" + "dummy".encode("utf-16-le"),  # BOM 付き、リトルエンディアン
        b"\xfe\xff" + "dummy".encode("utf-16-be"),  # BOM 付き、ビッグエンディアン
    ],
    ids=["utf16", "utf16le-bom", "utf16be-bom"],
)
def test_utf16_with_bom_is_not_utf8(tmp_path, data):
    # 評価記録 5章 #4（2026-12-08 決定）: バイナリではなく「UTF-8として読めない」と記録する
    _put(tmp_path, "u16.txt", data)
    result = read_file(tmp_path, "u16.txt", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("u16.txt", reader.REASON_NOT_UTF8, None)]


def test_utf16_without_bom_is_still_binary(tmp_path):
    # BOM がなければ UTF-16 と判別できないので、NULバイトによりバイナリとみなす（FR-12）
    _put(tmp_path, "u16.txt", "dummy".encode("utf-16-le"))
    result = read_file(tmp_path, "u16.txt", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("u16.txt", reader.REASON_BINARY, None)]


def test_utf8_bom_with_nul_byte_is_still_binary(tmp_path):
    _put(tmp_path, "b.dat", b"\xef\xbb\xbfabc\0def")
    result = read_file(tmp_path, "b.dat", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("b.dat", reader.REASON_BINARY, None)]


def test_invalid_utf8_is_unscanned_without_cp932_retry(tmp_path):
    _put(tmp_path, "sj.txt", "ダミー".encode("cp932"))
    result = read_file(tmp_path, "sj.txt", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("sj.txt", reader.REASON_NOT_UTF8, None)]


def test_truncated_multibyte_is_unscanned(tmp_path):
    _put(tmp_path, "t.txt", "あ".encode()[:2])
    assert read_file(tmp_path, "t.txt", LIMITS).text is None


@pytest.mark.parametrize(
    "name",
    [
        "x.pdf", "x.doc", "x.docx", "x.xls", "x.xlsx", "x.ppt", "x.pptx",
        "x.png", "x.jpg", "x.jpeg", "x.gif", "x.bmp", "x.ico", "x.webp",
        "x.zip", "x.gz", "x.tar", "x.7z", "x.rar", "sub/UPPER.PDF", "a.tar.gz",
    ],
)  # fmt: skip
def test_out_of_scope_extensions_are_not_read(tmp_path, monkeypatch, name):
    _put(tmp_path, name, b"dummy text")

    def fail_open(*args, **kwargs):
        raise AssertionError("対象外の形式のファイルを開いた")

    monkeypatch.setattr("builtins.open", fail_open)
    result = read_file(tmp_path, name, LIMITS)
    assert result.text is None
    assert _reasons(result) == [(name, reader.REASON_OUT_OF_SCOPE, None)]


@pytest.mark.parametrize("name", ["x.ipynb", "x.csv", "x.html", "x.md", "x.json", "x.py"])
def test_in_scope_text_formats_are_read(tmp_path, name):
    _put(tmp_path, name, b"dummy\n")
    assert read_file(tmp_path, name, LIMITS).text == "dummy\n"


def test_file_at_size_limit_is_read(tmp_path):
    _put(tmp_path, "s.txt", b"a" * 100)
    result = read_file(tmp_path, "s.txt", ReadLimits(max_file_bytes=100))
    assert result.text is not None and len(result.text) == 100


def test_file_over_size_limit_is_not_read(tmp_path, monkeypatch):
    _put(tmp_path, "s.txt", b"a" * 101)

    def fail_open(*args, **kwargs):
        raise AssertionError("上限を超えるファイルを開いた")

    monkeypatch.setattr("builtins.open", fail_open)
    result = read_file(tmp_path, "s.txt", ReadLimits(max_file_bytes=100))
    assert result.text is None
    assert _reasons(result) == [("s.txt", reader.REASON_TOO_LARGE, None)]


def test_reads_at_most_limit_plus_one_bytes(tmp_path, monkeypatch):
    # stat の後にファイルが大きくなった場合を、stat の結果を小さく見せて再現する
    _put(tmp_path, "g.txt", b"a" * 1000)
    real_lstat = os.lstat

    class SmallStat:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            if name == "st_size":
                return 10
            return getattr(self._st, name)

    monkeypatch.setattr(reader.os, "lstat", lambda p: SmallStat(real_lstat(p)))
    sizes = []
    real_open = open

    class SpyFile:
        def __init__(self, fh):
            self._fh = fh

        def read(self, n=-1):
            sizes.append(n)
            return self._fh.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()

    monkeypatch.setattr("builtins.open", lambda *a, **k: SpyFile(real_open(*a, **k)))
    result = read_file(tmp_path, "g.txt", ReadLimits(max_file_bytes=10))
    assert sizes == [11]
    assert result.text is None
    assert _reasons(result) == [("g.txt", reader.REASON_TOO_LARGE, None)]


def test_opens_read_only_binary(tmp_path, monkeypatch):
    _put(tmp_path, "a.txt", b"dummy\n")
    modes = []
    real_open = open

    def spy_open(file, mode="r", *args, **kwargs):
        modes.append(mode)
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", spy_open)
    read_file(tmp_path, "a.txt", LIMITS)
    assert modes == ["rb"]


def test_long_line_is_blanked_and_line_numbers_kept(tmp_path):
    long_line = "x" * 11
    _put(tmp_path, "l.txt", f"ok1\n{long_line}\nok3\n{long_line}".encode())
    result = read_file(tmp_path, "l.txt", ReadLimits(max_line_chars=10))
    assert result.text == "ok1\n\nok3\n"
    assert result.text.split("\n")[2] == "ok3"
    assert _reasons(result) == [
        ("l.txt", reader.REASON_LONG_LINE, 2),
        ("l.txt", reader.REASON_LONG_LINE, 4),
    ]


def test_line_at_limit_is_kept(tmp_path):
    _put(tmp_path, "l.txt", b"y" * 10 + b"\r\n")  # CR は行の長さに数えない
    result = read_file(tmp_path, "l.txt", ReadLimits(max_line_chars=10))
    assert result.text == "y" * 10 + "\r\n"
    assert result.unscanned == ()


def test_long_line_with_crlf_keeps_other_lines(tmp_path):
    _put(tmp_path, "l.txt", b"a\r\n" + b"z" * 20 + b"\r\nb\r\n")
    result = read_file(tmp_path, "l.txt", ReadLimits(max_line_chars=10))
    assert result.text == "a\r\n\nb\r\n"
    assert [u.line for u in result.unscanned] == [2]


def test_long_line_counts_characters_not_bytes(tmp_path):
    _put(tmp_path, "l.txt", ("あ" * 10 + "\n").encode())  # 30バイト、10文字
    result = read_file(tmp_path, "l.txt", ReadLimits(max_line_chars=10))
    assert result.unscanned == ()


def test_missing_file_reports_exception_type_only(tmp_path):
    result = read_file(tmp_path, "missing.txt", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("missing.txt", "読み取りに失敗した（FileNotFoundError）", None)]


def test_permission_error_reports_type_only(tmp_path, monkeypatch):
    _put(tmp_path, "p.txt", b"CANARY_SHOULD_NOT_APPEAR\n")

    def deny(*args, **kwargs):
        raise PermissionError(13, "CANARY_SHOULD_NOT_APPEAR")

    monkeypatch.setattr("builtins.open", deny)
    result = read_file(tmp_path, "p.txt", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("p.txt", "読み取りに失敗した（PermissionError）", None)]
    assert ("CANARY" in result.unscanned[0].reason) is False


def test_directory_is_not_read(tmp_path):
    (tmp_path / "d").mkdir()
    result = read_file(tmp_path, "d", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("d", reader.REASON_NOT_REGULAR, None)]


@pytest.mark.parametrize("rel", ["../outside.txt", "a/../../outside.txt"])
def test_paths_outside_root_are_rejected(tmp_path, rel):
    root = tmp_path / "root"
    root.mkdir()
    _put(tmp_path, "outside.txt", b"dummy\n")
    result = read_file(root, rel, LIMITS)
    assert result.text is None
    assert _reasons(result) == [(rel, reader.REASON_BAD_PATH, None)]


def test_absolute_path_is_rejected(tmp_path):
    _put(tmp_path, "outside.txt", b"dummy\n")
    root = tmp_path / "root"
    root.mkdir()
    rel = (tmp_path / "outside.txt").as_posix()
    assert read_file(root, rel, LIMITS).text is None


def test_symlink_is_not_followed(tmp_path):
    _put(tmp_path, "outside.txt", b"dummy\n")
    root = tmp_path / "root"
    root.mkdir()
    try:
        os.symlink(tmp_path / "outside.txt", root / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("シンボリックリンクを作れない環境")
    _put(root, "inner.txt", b"dummy\n")
    try:
        os.symlink(root / "inner.txt", root / "inner_link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("シンボリックリンクを作れない環境")
    result = read_file(root, "link.txt", LIMITS)
    assert result.text is None
    assert _reasons(result) == [("link.txt", reader.REASON_BAD_PATH, None)]
    result = read_file(root, "inner_link.txt", LIMITS)  # 中を指すリンクも辿らない
    assert result.text is None
    assert _reasons(result) == [("inner_link.txt", reader.REASON_NOT_REGULAR, None)]


def test_reading_does_not_change_folder(tmp_path):
    files = {
        "a.txt": "dummy\n".encode(),
        "bom.txt": b"\xef\xbb\xbfdummy\r\n",
        "bin.dat": b"\0\1\2",
        "sj.txt": "ダミー".encode("cp932"),
        "x.pdf": b"%PDF-dummy",
        "big.txt": b"a" * 50,
        "long.txt": b"b" * 30 + b"\n",
    }
    for rel, data in files.items():
        _put(tmp_path, rel, data)
    before = take_snapshot(tmp_path)
    limits = ReadLimits(max_file_bytes=40, max_line_chars=20)
    for rel in files:
        read_file(tmp_path, rel, limits)
    assert diff_snapshots(before, take_snapshot(tmp_path)) == []


@pytest.mark.skipif(sys.platform != "win32", reason="ジャンクションは Windows だけ")
def test_file_under_junction_is_not_read(tmp_path):
    import _winapi

    _put(tmp_path, "outside/o.txt", b"dummy\n")
    root = tmp_path / "root"
    root.mkdir()
    _winapi.CreateJunction(str(tmp_path / "outside"), str(root / "junc"))
    for rel in ["junc", "junc/o.txt"]:
        result = read_file(root, rel, LIMITS)
        assert result.text is None
        assert len(result.unscanned) == 1
