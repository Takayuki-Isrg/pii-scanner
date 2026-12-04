"""ルールの共通の型。

各ルールは、本文と調整値を受け取り、検出範囲（開始と終了の文字位置）・確信度・理由を返す。
検出値そのものは返さない（M1）。理由は定型文とし、値やキー名を含めない（FR-40〜42、Q7）。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from pii_scanner.models import Category, Confidence, DetectionSettings


@dataclass(frozen=True)
class Match:
    start: int  # 本文中の文字位置（0から）
    end: int
    confidence: Confidence
    reason: str


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: Category
    find: Callable[[str, DetectionSettings], Iterator[Match]]
