"""検出ルールの一覧（実装計画 3.1節 `rules`）。

カテゴリのグループごとにモジュールを分ける。ルールを追加するときは、各モジュールの RULES に加える（NFR-13）。
  credentials: A群（認証情報）
  personal:    B群（個人情報）
  environment: E群（環境情報）
"""

from pii_scanner.rules import credentials, environment, personal
from pii_scanner.rules.base import Match, Rule

RULES: tuple[Rule, ...] = credentials.RULES + personal.RULES + environment.RULES

__all__ = ["Match", "Rule", "RULES"]
