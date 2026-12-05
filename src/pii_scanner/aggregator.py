"""検出結果の統合と並べ替え（実装計画 1-5、FR-25、要件定義書 6.2節）。

同じ箇所（パス、場所の種類（本文かファイル名か）、開始行、開始列が同じ）の検出は、カテゴリが違っても1件にまとめる（FR-25）。
残す1件は次の順で決め、出力を決定的にする（NFR-05）。

1. 抑制されていないもの（allowlist を先に適用した場合に、抑制されていない検出を隠さないため）
2. 確信度が高いもの（高 > 中 > 低）
3. 行の範囲が長いもの
4. ルールIDが小さいもの
5. カテゴリ名、理由、抑制エントリ名が小さいもの（上記で決まらない場合の最終手段）
"""

from __future__ import annotations

from collections.abc import Iterable

from pii_scanner.models import Confidence, Finding, Location

_CONFIDENCE_RANK = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}


def aggregate(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """同じ箇所の検出を1件にまとめ、(path, line_start, column, rule_id) の順に並べて返す。"""
    best: dict[tuple[str, str, int, int], Finding] = {}
    for finding in findings:
        place = (finding.path, finding.location.value, finding.line_start, finding.column)
        current = best.get(place)
        if current is None or _preference(finding) < _preference(current):
            best[place] = finding
    return tuple(sorted(best.values(), key=sort_key))


def sort_key(finding: Finding) -> tuple[str, int, int, int, str]:
    """レポートの並び順（6.2節）。パスは相対パスの文字列としての昇順。同じファイルではファイル名の検出を先にする。"""
    in_content = 0 if finding.location is Location.PATH else 1
    return (finding.path, in_content, finding.line_start, finding.column, finding.rule_id)


def _preference(finding: Finding) -> tuple:
    return (
        finding.suppressed_by is not None,
        _CONFIDENCE_RANK[finding.confidence],
        -(finding.line_end - finding.line_start),
        finding.rule_id,
        finding.category.value,
        finding.reason,
        finding.suppressed_by or "",
    )
