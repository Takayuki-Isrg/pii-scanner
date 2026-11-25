"""検出ルールの定義（実装計画 3.1節 `rules`）。

各ルールは、本文から検出範囲（開始と終了の文字位置）と確信度を返す関数を持つ。
検出値そのものは返さない。ルールを追加するときは、関数を書いて RULES に加える（NFR-13）。
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from pii_scanner.models import Category, Confidence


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
    find: Callable[[str], Iterator[Match]]


# --- A1 秘密鍵（PEM形式、OpenSSH形式） ------------------------------------
#
# 対象は「PRIVATE KEY」を含む BEGIN 行で始まるブロックだけ。公開鍵と証明書は対象外（3.2節）。
# 確信度（暫定。根拠は下記）:
#   高: 対応する END 行があり、本文に Base64 の文字が 40 文字以上ある
#   中: END 行が見つからない（途中で切れた鍵、または END の書き間違い）
#   低: END 行はあるが本文がほとんどない（説明用の例やプレースホルダの可能性）
# 40 文字は、最も短い鍵（Ed25519 の PKCS#8 で本文 64 文字程度）より十分短く、
# 「...」や「<key>」のようなプレースホルダより長い値として選んだ。見落としを避けるため、
# 本文が短くても検出はする（確信度を下げるだけ）。

_PEM_BEGIN = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----")
_BASE64_CHARS = re.compile(r"[A-Za-z0-9+/=]")
_PEM_MIN_BODY = 40


def _find_private_keys(text: str) -> Iterator[Match]:
    pos = 0
    while (m := _PEM_BEGIN.search(text, pos)) is not None:
        end_marker = f"-----END {m.group(1)}PRIVATE KEY-----"
        next_begin = _PEM_BEGIN.search(text, m.end())
        # 次の BEGIN 行までの範囲だけを探す（各範囲を1回ずつ調べるので、全体で線形時間になる）
        limit = next_begin.start() if next_begin is not None else len(text)
        end_at = text.find(end_marker, m.end(), limit)
        if end_at == -1:
            yield Match(m.start(), m.end(), Confidence.MEDIUM,
                        "秘密鍵の開始行があるが、対応する終了行が見つからない")
            pos = m.end()
            continue
        body = text[m.end():end_at].replace("\\n", "").replace("\\r", "")
        block_end = end_at + len(end_marker)
        if len(_BASE64_CHARS.findall(body)) >= _PEM_MIN_BODY:
            yield Match(m.start(), block_end, Confidence.HIGH,
                        "秘密鍵のブロック（開始行、鍵の本文、終了行）がある")
        else:
            yield Match(m.start(), block_end, Confidence.LOW,
                        "秘密鍵の開始行と終了行があるが、鍵の本文が短い（例示の可能性）")
        pos = block_end


# --- A5 JWT ---------------------------------------------------------------
#
# ヘッダとペイロードは JSON の Base64URL なので、どちらも「eyJ」（'{"' の符号化）で始まる。
# 署名のない JWT（alg: none）も認証に使われうるため、署名部が空でも検出する。
# 確信度: ヘッダを復号でき、"alg" を含む JSON なら高。復号できなければ中。
# 各部の最小長 10 文字は、「eyJ...」のような省略表記を除くための暫定値。

_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{7,})\.(eyJ[A-Za-z0-9_-]{7,})\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-])"
)


def _jwt_header_is_json(segment: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        header = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and "alg" in header


def _find_jwts(text: str) -> Iterator[Match]:
    for m in _JWT.finditer(text):
        if _jwt_header_is_json(m.group(1)):
            yield Match(m.start(), m.end(), Confidence.HIGH,
                        "JWTの形式（3つの部分）に一致し、ヘッダが署名方式を含むJSONである")
        else:
            yield Match(m.start(), m.end(), Confidence.MEDIUM,
                        "JWTの形式（3つの部分）に一致した")


RULES: tuple[Rule, ...] = (
    Rule("R-A1-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_private_keys),
    Rule("R-A5-JWT", Category.A5_JWT, _find_jwts),
)
