"""テストコーパスを実行時に生成する仕組み（要件定義書 9章）。

本物に似た形式の値はリポジトリに保存せず、テストの実行時にこの仕組みで一時フォルダに書き出す。
埋め込む値（Span）ごとに、正解データ（ファイル、行範囲、カテゴリ、陽性/陰性）を記録する。
陽性の値は canary としても記録し、漏えいの確認（AC-01、AC-02）に使う。

どのカテゴリにどんな値を埋めるかは、各ルールを実装する工程（1-4）で決める。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from pii_scanner.models import Category

BOM = "﻿"
KINDS = ("positive", "negative")


@dataclass(frozen=True)
class Span:
    """コーパスに埋め込む値。kind が positive なら検出されるべき値、negative なら検出されてはならない値。"""

    text: str
    category: Category
    kind: str = "positive"

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}")


@dataclass(frozen=True)
class GoldItem:
    """正解データ1件。値そのものは持たない。"""

    path: str
    category: Category
    kind: str
    line_start: int
    line_end: int


@dataclass(frozen=True)
class Corpus:
    root: Path
    paths: tuple[str, ...]
    gold: tuple[GoldItem, ...]
    canaries: tuple[str, ...]


@dataclass
class _File:
    data: bytes
    gold: list[GoldItem] = field(default_factory=list)
    canaries: list[str] = field(default_factory=list)


class CorpusBuilder:
    """ファイルを組み立て、build() で指定フォルダに書き出す。既存のファイルは上書きしない。"""

    def __init__(self) -> None:
        self._files: dict[str, _File] = {}

    def add_file(self, relpath: str, *parts: str | Span, newline: str = "\n", bom: bool = False) -> None:
        """parts を連結して1ファイルにする。文字列中の "\\n" は newline に置き換える。"""
        if newline not in ("\n", "\r\n"):
            raise ValueError("newline must be LF or CRLF")
        rel = PurePosixPath(relpath)
        if rel.is_absolute() or ".." in rel.parts or relpath in self._files:
            raise ValueError("relpath must be a new relative path inside the corpus")

        text, spans = "", []
        for part in parts:
            chunk = (part.text if isinstance(part, Span) else part).replace("\n", newline)
            if isinstance(part, Span):
                spans.append((part, len(text), len(text) + len(chunk), chunk))
            text += chunk

        f = _File(data=((BOM if bom else "") + text).encode("utf-8"))
        for span, start, end, chunk in spans:
            if start == end:
                raise ValueError("span must not be empty")
            line_start = text.count("\n", 0, start) + 1
            line_end = text.count("\n", 0, end - 1) + 1
            f.gold.append(GoldItem(relpath, span.category, span.kind, line_start, line_end))
            if span.kind == "positive":
                f.canaries.append(chunk)
        self._files[relpath] = f

    def build(self, root: Path) -> Corpus:
        for relpath, f in self._files.items():
            path = root / relpath
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "xb") as fh:  # 既存のファイルがあれば失敗させる
                fh.write(f.data)
        return Corpus(
            root=root,
            paths=tuple(sorted(self._files)),
            gold=tuple(g for f in self._files.values() for g in f.gold),
            canaries=tuple(sorted({c for f in self._files.values() for c in f.canaries})),
        )
