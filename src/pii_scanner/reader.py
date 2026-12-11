"""ファイルの読み取り（実装計画 1-3、要件定義書 5.2節）。

ファイルは読み取り専用のバイナリモードで開き（FR-10、M2）、UTF-8 として解釈する（FR-11）。
検査できないものは「未検査」として理由とともに返す（NFR-12）。
理由は固定の文で、ファイルの内容を含めない（FR-43、NFR-02）。
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pii_scanner.models import ReadLimits, Unscanned

REASON_OUT_OF_SCOPE = "MVPの対象外の形式のため検査していない"
REASON_TOO_LARGE = "サイズの上限を超えるため検査していない"
REASON_BINARY = "NULバイトを含むためバイナリとみなし、検査していない"
REASON_NOT_UTF8 = "UTF-8として読めないため検査していない"
REASON_LONG_LINE = "行の長さの上限を超えるため、この行は検査していない"
REASON_NOT_REGULAR = "通常のファイルではないため検査していない"
REASON_BAD_PATH = "対象フォルダの外を指すため検査していない"

# FR-14: PDF、Office文書、画像、アーカイブ。拡張子だけで判定し、中身は読まない
OUT_OF_SCOPE_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp",
        ".zip", ".gz", ".tar", ".7z", ".rar",
    }
)  # fmt: skip

_UTF8_BOM = b"\xef\xbb\xbf"
# UTF-16 の BOM（リトルエンディアン、ビッグエンディアン）。UTF-16 のテキストは NULバイトを含むが、
# バイナリではなく「UTF-8として読めない」と記録する（評価記録 5章 #4、2026-12-08 決定）。
# BOM のない UTF-16 は判別できないので、NULバイトによりバイナリとみなす（FR-12）
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")


@dataclass(frozen=True)
class ReadResult:
    text: str | None  # None ならファイル全体を検査しない
    unscanned: tuple[Unscanned, ...]  # ファイル単位（line=None）または行単位の記録


def read_file(root: Path, relpath: str, limits: ReadLimits) -> ReadResult:
    """root からの相対パス relpath のファイルを読み、検査に使う文字列を返す。

    長すぎる行は空の行に置き換える（改行は残すので、後の行の行番号は変わらない）。
    改行コード CRLF はそのまま残す。先頭の UTF-8 BOM は取り除く。
    """
    rel = PurePosixPath(relpath)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts or (os.name == "nt" and ":" in relpath):
        return _whole(relpath, REASON_BAD_PATH)

    if rel.suffix.lower() in OUT_OF_SCOPE_EXTENSIONS:
        return _whole(relpath, REASON_OUT_OF_SCOPE)

    path = Path(root, *rel.parts)
    try:
        # 途中のリンクやジャンクションで対象フォルダの外に出るパスは読まない（NFR-04）
        if not path.resolve().is_relative_to(Path(root).resolve()):
            return _whole(relpath, REASON_BAD_PATH)
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or _is_reparse_point(st):
            return _whole(relpath, REASON_NOT_REGULAR)  # リンクは辿らない（FR-05）
        if st.st_size > limits.max_file_bytes:
            return _whole(relpath, REASON_TOO_LARGE)  # 読まずに判定する（FR-13）
        with open(path, "rb") as fh:  # 読み取り専用（FR-10）
            data = fh.read(limits.max_file_bytes + 1)
    except OSError as e:
        return _whole(relpath, f"読み取りに失敗した（{type(e).__name__}）")

    if len(data) > limits.max_file_bytes:
        return _whole(relpath, REASON_TOO_LARGE)  # stat の後に大きくなった場合
    if data.startswith(_UTF16_BOMS):
        return _whole(relpath, REASON_NOT_UTF8)
    if b"\0" in data:
        return _whole(relpath, REASON_BINARY)  # FR-12
    if data.startswith(_UTF8_BOM):
        data = data[len(_UTF8_BOM) :]
    try:
        text = data.decode("utf-8")  # CP932 などでの読み直しはしない（FR-11）
    except UnicodeDecodeError:
        return _whole(relpath, REASON_NOT_UTF8)

    return _limit_lines(relpath, text, limits.max_line_chars)


def _limit_lines(relpath: str, text: str, max_line_chars: int) -> ReadResult:
    """上限を超える行の内容を空にし、行単位の未検査として記録する。行番号は LF で数える。"""
    lines = text.split("\n")
    skipped: list[Unscanned] = []
    for i, line in enumerate(lines):
        # 行末の CR は行の内容に数えない
        length = len(line) - 1 if line.endswith("\r") else len(line)
        if length > max_line_chars:
            lines[i] = ""
            skipped.append(Unscanned(relpath, REASON_LONG_LINE, line=i + 1))
    if not skipped:
        return ReadResult(text, ())
    return ReadResult("\n".join(lines), tuple(skipped))


def _whole(relpath: str, reason: str) -> ReadResult:
    return ReadResult(None, (Unscanned(relpath, reason),))


def _is_reparse_point(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
