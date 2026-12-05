"""ルールを本文に適用し、検出結果を作る（実装計画 3.1節 `rule_engine`）。

本文の文字位置を行番号と列に変換して Finding にする。検出値は Finding に入れない（M1）。
行は LF で区切る（CRLF の場合も LF の数で数える）。行番号と列は1から数える。
重複の統合（FR-25）は aggregator で行う。

ファイル名の検査（3-2）: 対象フォルダからの相対パスにも同じルールを当てる。ファイル名も GitHub に
公開されるため、当たったものは検出結果（場所はファイル名）にし、レポートに書くパスでは当たった部分を
MASK に置き換える（M1。値の長さも出さないよう、置き換える文字列は長さによらず同じ）。
ファイル名では、各階層の末尾の既知の拡張子（.txt など）の「.」を区切りとみなしてからルールを当てる
（`alice@mail.jp.txt` の `.txt` がドメインの一部と読まれないようにするため。文字数は変えないので列はずれない）。
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable

from pii_scanner.models import DetectionSettings, Finding, Location, Source
from pii_scanner.rules import RULES, Rule

_NEWLINE = re.compile("\n")
MASK = "[伏字]"
_FILE_EXTENSIONS = frozenset({
    "txt", "md", "log", "csv", "tsv", "json", "yml", "yaml", "toml", "ini", "cfg", "conf", "env", "xml",
    "html", "htm", "css", "js", "mjs", "cjs", "ts", "tsx", "jsx", "py", "rb", "go", "java", "kt", "c", "h",
    "cpp", "cs", "php", "sh", "ps1", "bat", "cmd", "sql", "db", "sqlite", "bak", "old", "tmp", "bin", "dat",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico",
    "zip", "gz", "tar", "7z", "rar", "key", "pem", "ppk", "asc", "p12", "pfx", "crt", "cer", "der", "jks",
    "jwt", "token", "eml", "msg", "vcf", "lock",
})
_SEGMENT_SUFFIX = re.compile(r"\.([A-Za-z0-9]{1,8})(?=/|$)")


def _path_view(path: str) -> str:
    """ルールを当てるためのパス。既知の拡張子の前の「.」を「/」に置き換える（文字数は同じ）。"""
    return _SEGMENT_SUFFIX.sub(
        lambda m: ("/" + m.group(1)) if m.group(1).lower() in _FILE_EXTENSIONS else m.group(0), path)


def detect(
    text: str,
    path: str,
    settings: DetectionSettings = DetectionSettings(),
    rules: Iterable[Rule] = RULES,
) -> list[Finding]:
    line_starts = [0] + [m.end() for m in _NEWLINE.finditer(text)]
    findings = []
    for rule in rules:
        for m in rule.find(text, settings):
            line_start = bisect_right(line_starts, m.start)
            line_end = bisect_right(line_starts, max(m.end - 1, m.start))
            findings.append(Finding(
                path=path,
                line_start=line_start,
                line_end=line_end,
                column=m.start - line_starts[line_start - 1] + 1,
                category=rule.category,
                rule_id=rule.rule_id,
                confidence=m.confidence,
                source=Source.RULE,
                reason=m.reason,
            ))
    findings.sort(key=lambda f: (f.line_start, f.column, f.rule_id))
    return findings


def detect_in_path(
    path: str,
    settings: DetectionSettings = DetectionSettings(),
    rules: Iterable[Rule] = RULES,
) -> list[Finding]:
    """相対パスの文字列にルールを当てる。結果の行は1、列はパスの中での位置（1から）。"""
    findings = [
        Finding(
            path=path,
            line_start=1,
            line_end=1,
            column=m.start + 1,
            category=rule.category,
            rule_id=rule.rule_id,
            confidence=m.confidence,
            source=Source.RULE,
            reason=m.reason,
            location=Location.PATH,
        )
        for rule in rules
        for m in rule.find(_path_view(path), settings)
    ]
    findings.sort(key=lambda f: (f.column, f.rule_id))
    return findings


def mask_path(
    path: str,
    settings: DetectionSettings = DetectionSettings(),
    rules: Iterable[Rule] = RULES,
) -> str:
    """相対パスのうちルールに当たった部分を MASK に置き換える。重なる範囲はまとめて1つにする。"""
    view = _path_view(path)
    spans = sorted((m.start, m.end) for rule in rules for m in rule.find(view, settings) if m.end > m.start)
    if not spans:
        return path
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out, pos = [], 0
    for start, end in merged:
        out += [path[pos:start], MASK]
        pos = end
    out.append(path[pos:])
    return "".join(out)
