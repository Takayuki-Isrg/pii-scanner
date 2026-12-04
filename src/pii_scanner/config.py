"""設定ファイルの読み込みと検証（実装計画 1-5、要件定義書 5.6節・5.8節）。

形式は TOML（標準ライブラリの tomllib。Q3 の暫定案）。次の3つの表だけを受け付ける。

    [limits]
    max_file_bytes = 2097152
    max_line_chars = 20000

    [detection]
    secret_min_length = 16
    secret_min_entropy = 3.5

    [[allowlist]]
    name = "author-contact"
    path = "LICENSE"
    category = "B1_EMAIL"      # category と rule_id の少なくとも一方が必要
    rule_id = "R-B1-EMAIL"

設定ファイルがなければ初期値で動作する（FR-71）。不正な内容は ConfigError とし、
スキャンを開始させない（FR-72）。検出値を書くキーは用意しない（Q3。値を設定ファイルに
書かせると、設定ファイル自体が機密情報の置き場所になるため）。
エラーメッセージには設定ファイルの値を含めず、キー名とエントリの位置だけを示す。
設定ファイルがスキャン対象の外にあることの確認は CLI が行う。
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pii_scanner.models import Category, DetectionSettings, ReadLimits


class ConfigError(Exception):
    """設定ファイルが読めない、または内容が不正なときに送出する（FR-72）。"""


@dataclass(frozen=True)
class AllowEntry:
    """allowlist の1エントリ（FR-50〜54）。

    path は対象フォルダからの POSIX 形式の相対パスで、完全一致で照合する。
    category と rule_id の少なくとも一方を持つ。両方あれば両方が一致したときだけ抑制する。
    """

    name: str
    path: str
    category: Category | None
    rule_id: str | None


@dataclass(frozen=True)
class Config:
    """検証済みの設定。"""

    read_limits: ReadLimits
    detection: DetectionSettings
    allowlist: tuple[AllowEntry, ...]


_TOP_KEYS = frozenset({"limits", "detection", "allowlist"})
_LIMIT_KEYS = frozenset({"max_file_bytes", "max_line_chars"})
_DETECTION_KEYS = frozenset({"secret_min_length", "secret_min_entropy"})
_ENTRY_KEYS = frozenset({"name", "path", "category", "rule_id"})
# 完全一致で照合するため、ワイルドカードは働かない。誤解による一括抑制の意図を防ぐため拒否する（FR-53）
_WILDCARD_CHARS = frozenset("*?[]{}")


def load_config(path: Path | None) -> Config:
    """設定ファイルを読み、検証済みの Config を返す。path が None なら初期値（FR-71）。"""
    if path is None:
        return Config(ReadLimits(), DetectionSettings(), ())
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError("設定ファイルが見つからない") from None
    except tomllib.TOMLDecodeError as e:
        # tomllib のメッセージは位置（行・列）と種類だけで、値は含まない
        raise ConfigError(f"設定ファイルを TOML として読めない: {e}") from None
    except UnicodeDecodeError:
        raise ConfigError("設定ファイルを UTF-8 として読めない") from None
    except OSError:
        raise ConfigError("設定ファイルを読めない") from None
    return _parse(data)


def _parse(data: dict[str, Any]) -> Config:
    _reject_unknown_keys(data, _TOP_KEYS, "設定ファイルの最上位")

    limits_table = _table(data, "limits")
    _reject_unknown_keys(limits_table, _LIMIT_KEYS, "[limits]")
    defaults_limits = ReadLimits()
    read_limits = ReadLimits(
        max_file_bytes=_positive_int(
            limits_table, "max_file_bytes", defaults_limits.max_file_bytes, "[limits]"
        ),
        max_line_chars=_positive_int(
            limits_table, "max_line_chars", defaults_limits.max_line_chars, "[limits]"
        ),
    )

    detection_table = _table(data, "detection")
    _reject_unknown_keys(detection_table, _DETECTION_KEYS, "[detection]")
    defaults_detection = DetectionSettings()
    detection = DetectionSettings(
        secret_min_length=_positive_int(
            detection_table,
            "secret_min_length",
            defaults_detection.secret_min_length,
            "[detection]",
        ),
        secret_min_entropy=_non_negative_number(
            detection_table,
            "secret_min_entropy",
            defaults_detection.secret_min_entropy,
            "[detection]",
        ),
    )

    return Config(read_limits, detection, _parse_allowlist(data.get("allowlist", [])))


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] は表でなければならない")
    return value


def _reject_unknown_keys(table: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"{where} に未知のキーがある: {', '.join(unknown)}")


def _positive_int(table: dict[str, Any], key: str, default: int, where: str) -> int:
    if key not in table:
        return default
    value = table[key]
    # bool は int のサブクラスなので明示的に除く
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} の {key} は整数でなければならない")
    if value < 1:
        raise ConfigError(f"{where} の {key} は1以上でなければならない")
    return value


def _non_negative_number(table: dict[str, Any], key: str, default: float, where: str) -> float:
    if key not in table:
        return default
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{where} の {key} は数値でなければならない")
    if value != value or value in (float("inf"), float("-inf")):  # NaN と無限大を除く
        raise ConfigError(f"{where} の {key} は有限の数値でなければならない")
    if value < 0:
        raise ConfigError(f"{where} の {key} は0以上でなければならない")
    return float(value)


def _parse_allowlist(value: Any) -> tuple[AllowEntry, ...]:
    if not isinstance(value, list):
        raise ConfigError("allowlist は [[allowlist]] の配列でなければならない")
    entries: list[AllowEntry] = []
    seen_names: set[str] = set()
    for index, item in enumerate(value, start=1):
        where = f"allowlist の {index} 番目のエントリ"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} は表でなければならない")
        _reject_unknown_keys(item, _ENTRY_KEYS, where)
        name = _required_str(item, "name", where)
        path = _required_str(item, "path", where)
        _validate_entry_path(path, where)
        category = _optional_category(item, where)
        rule_id = _optional_str(item, "rule_id", where)
        if category is None and rule_id is None:
            # 全カテゴリ・全ルールを一括で抑制する指定は受け付けない（FR-53）
            raise ConfigError(f"{where} には category と rule_id の少なくとも一方が必要")
        if name in seen_names:
            raise ConfigError(f"{where} の name が重複している: {name}")
        seen_names.add(name)
        entries.append(AllowEntry(name=name, path=path, category=category, rule_id=rule_id))
    return tuple(entries)


def _required_str(item: dict[str, Any], key: str, where: str) -> str:
    if key not in item:
        raise ConfigError(f"{where} に {key} がない")
    value = item[key]
    if not isinstance(value, str):
        raise ConfigError(f"{where} の {key} は文字列でなければならない")
    if not value.strip():
        raise ConfigError(f"{where} の {key} が空である")
    return value


def _optional_str(item: dict[str, Any], key: str, where: str) -> str | None:
    if key not in item:
        return None
    return _required_str(item, key, where)


def _optional_category(item: dict[str, Any], where: str) -> Category | None:
    name = _optional_str(item, "category", where)
    if name is None:
        return None
    try:
        return Category(name)
    except ValueError:
        raise ConfigError(f"{where} の category が未知のカテゴリである") from None


def _validate_entry_path(path: str, where: str) -> None:
    """path が対象フォルダからの POSIX 形式の相対パス（1ファイル）であることを確認する。"""
    if path != path.strip():
        raise ConfigError(f"{where} の path の前後に空白がある")
    if "\\" in path:
        raise ConfigError(f"{where} の path は区切りに / を使う相対パスでなければならない")
    if path.startswith("/") or (len(path) >= 2 and path[1] == ":"):
        raise ConfigError(f"{where} の path は絶対パスにできない")
    if any(c in _WILDCARD_CHARS for c in path):
        raise ConfigError(f"{where} の path にワイルドカードは使えない")
    segments = path.split("/")
    if any(s == ".." for s in segments):
        raise ConfigError(f"{where} の path に .. は使えない")
    if any(s in ("", ".") for s in segments):
        # "./a"、"a//b"、"dir/" は検出結果のパスと一致しないため、誤記として拒否する
        raise ConfigError(f"{where} の path は正規化された相対パスでなければならない")
