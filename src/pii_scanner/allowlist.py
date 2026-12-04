"""allowlist による抑制（実装計画 1-5、要件定義書 5.6節、D14）。

一致した検出結果は削除せず、suppressed_by にエントリの識別名を設定するだけとする（FR-51、FR-54）。
照合はパスの完全一致と、カテゴリ・ルールIDの一致で行い、検出値は使わない（Q3）。
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Sequence

from pii_scanner.config import AllowEntry
from pii_scanner.models import Finding


def apply_allowlist(findings: Iterable[Finding], entries: Sequence[AllowEntry]) -> list[Finding]:
    """各検出結果に、最初に一致したエントリの識別名を設定して返す。件数と順序は変えない。

    すでに suppressed_by が設定されている検出結果はそのまま返す。
    """
    result: list[Finding] = []
    for finding in findings:
        if finding.suppressed_by is None:
            entry = _first_match(finding, entries)
            if entry is not None:
                finding = dataclasses.replace(finding, suppressed_by=entry.name)
        result.append(finding)
    return result


def _first_match(finding: Finding, entries: Sequence[AllowEntry]) -> AllowEntry | None:
    for entry in entries:
        if _matches(finding, entry):
            return entry
    return None


def _matches(finding: Finding, entry: AllowEntry) -> bool:
    # category と rule_id がどちらもないエントリは config で拒否しているが、
    # 万一渡されても全件を抑制しないよう、ここでも一致としない（FR-53）
    if entry.category is None and entry.rule_id is None:
        return False
    if finding.path != entry.path:
        return False
    if entry.category is not None and finding.category != entry.category:
        return False
    if entry.rule_id is not None and finding.rule_id != entry.rule_id:
        return False
    return True
