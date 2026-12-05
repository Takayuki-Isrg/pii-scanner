"""検出結果と未検査の記録のデータ構造（実装計画 3.1節 `models`）。

M1（検出値の完全マスク）を構造で守るため、検出結果は検出値を持たない。
値そのもの、値の一部、ハッシュ、長さ、行の本文のいずれも保持しない（FR-40〜42）。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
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


class Location(StrEnum):
    """検出した場所。PATH はファイル名（対象フォルダからの相対パス）の中での検出（3-2）。"""

    CONTENT = "content"
    PATH = "path"


class Source(StrEnum):
    """検出元（要件定義書 6.2節）。`llm` は Phase 2 で追加する。"""

    RULE = "rule"


@dataclass(frozen=True, slots=True)
class Finding:
    """1件の検出結果。検出値は持たない（M1）。

    path は対象フォルダからの相対パス。行番号と列は1から数える。
    suppressed_by は、allowlist で抑制した場合のエントリの識別名（FR-51、FR-54）。
    location が PATH の場合はファイル名の中での検出で、行は常に1、列はパスの中での位置（3-2）。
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
    location: Location = Location.CONTENT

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


@dataclass(frozen=True, slots=True)
class ReadLimits:
    """読み取りの上限（D13、FR-13）。設定ファイルで変更できる（FR-70）。

    暫定値の根拠: 通常のソースコードや設定ファイルは数百KB以下。これを超えるのは
    ロックファイル、生成物、データファイルが多い。超えたものは検査せず「未検査」として記録する。
    """

    max_file_bytes: int = 2 * 1024 * 1024
    max_line_chars: int = 20_000

    def __post_init__(self) -> None:
        if self.max_file_bytes < 1 or self.max_line_chars < 1:
            raise ValueError("limits must be >= 1")


@dataclass(frozen=True, slots=True)
class DetectionSettings:
    """検出の調整値（D13）。設定ファイルで変更できる（FR-70）。

    A3（汎用Secret）の値の最小長とエントロピー（1文字あたりのビット数）のしきい値。
    暫定値の根拠: 16文字以上・3.5ビット以上は、ランダムに生成されたトークン（英数字で約5.2〜6ビット）を
    拾いつつ、英単語や連番（3ビット前後以下）を除くための初期値。1-7で実測して調整する。
    """

    secret_min_length: int = 16
    secret_min_entropy: float = 3.5


@dataclass(frozen=True, slots=True)
class ScanResult:
    """1回のスキャンの結果。レポート（reporter）への入力。検出値は含まない。

    findings は抑制済み（suppressed_by が設定されたもの）を含み、並べ替え済みとする。
    target_name は対象フォルダの末尾の名前だけ（6.2節。絶対パスはユーザー名を含むため出さない）。
    """

    target_name: str
    started_at: datetime
    tool_version: str
    files_scanned: int
    files_excluded_by_gitignore: int
    git_used: bool
    findings: tuple[Finding, ...]
    unscanned: tuple[Unscanned, ...]
    # .gitignore で対象外にしたファイルのうち、機密情報を含みやすい名前のもの（3-6）。中身は検査していない
    ignored_sensitive: tuple[str, ...] = ()
