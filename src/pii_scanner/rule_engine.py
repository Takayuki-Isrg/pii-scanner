"""ルールを本文に適用し、検出結果を作る（実装計画 3.1節 `rule_engine`）。

本文の文字位置を行番号と列に変換して Finding にする。検出値は Finding に入れない（M1）。
行は LF で区切る（CRLF の場合も LF の数で数える）。行番号と列は1から数える。
重複の統合（FR-25）は aggregator で行う。
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable

from pii_scanner.models import DetectionSettings, Finding, Source
from pii_scanner.rules import RULES, Rule

_NEWLINE = re.compile("\n")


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
