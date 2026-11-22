"""検出結果と未検査の記録のデータ構造（実装計画 3.1節 `models`）。

M1（検出値の完全マスク）を構造で守るため、検出結果は検出値を持たない。
値そのもの、値の一部、ハッシュ、長さ、行の本文のいずれも保持しない（FR-40〜42）。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, StrEnum


class Category(StrEnum):
    """Phase 1 の検出カテゴリ（要件定義書 3.1節）。"""

    A1_PRIVATE_KEY = "A1_PRIVATE_KEY"
    A2_PROVIDER_TOKEN = "A2_PROVIDER_TOKEN"
    A3_GENERIC_SECRET = "A3_GENERIC_SECRET"
    A4_PASSWORD = "A4_PASSWORD"
    A5_JWT = "A5_JWT"
    B1_EMAIL = "B1_EMAIL"
    B2_PHONE = "B2_PHONE"
    B3_BIRTHDATE = "B3_BIRTHDATE"
    B6_CARD_NUMBER = "B6_CARD_NUMBER"
    E1_USER_PATH = "E1_USER_PATH"
    E2_IP_ADDRESS = "E2_IP_ADDRESS"


class Confidence(Enum):
    """確信度（FR-21）。"""

    HIGH = "高"
    MEDIUM = "中"
    LOW = "低"


class Source(StrEnum):
    """検出元（要件定義書 6.2節）。`llm` は Phase 2 で追加する。"""

    RULE = "rule"


@dataclass(frozen=True, slots=True)
class Finding:
    """1件の検出結果。検出値は持たない（M1）。

    path は対象フォルダからの相対パス。行番号と列は1から数える。
    suppressed_by は、allowlist で抑制した場合のエントリの識別名（FR-51、FR-54）。
    """

    path: str
    line_start: int
    line_end: int
    column: int
    category: Category
    rule_id: str
    confidence: Confidence
    source: Source
    reason: str
    suppressed_by: str | None = None

    def __post_init__(self) -> None:
        if self.line_start < 1 or self.column < 1:
            raise ValueError("line_start and column must be >= 1")
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")


@dataclass(frozen=True, slots=True)
class Unscanned:
    """検査しなかったファイルまたは行と、その理由（FR-11〜14、NFR-12）。

    line はファイル全体を検査しなかった場合は None。
    """

    path: str
    reason: str
    line: int | None = None

    def __post_init__(self) -> None:
        if self.line is not None and self.line < 1:
            raise ValueError("line must be >= 1")
