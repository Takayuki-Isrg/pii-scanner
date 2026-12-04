"""A群（認証情報）のルール。

ルールを追加するときは、末尾の RULES に加える。正規表現は、入力の長さに比例する時間で
終わるように書く（NFR-10）。同じ範囲を何度も読み直さないように、前の文字を見る条件
（`(?<!...)`）で開始位置を絞り、繰り返しには強欲な量指定子（`*+`、`++`、`{n,}+`）を使う。
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Iterator

from pii_scanner.models import Category, Confidence, DetectionSettings
from pii_scanner.rules.base import Match, Rule


# --- A1 秘密鍵（PEM形式、OpenSSH形式、PGP形式、PuTTY形式） -----------------
#
# PEM/OpenSSH: 「PRIVATE KEY」を含む BEGIN 行で始まるブロック。公開鍵と証明書は対象外（3.2節）。
# PGP:         「BEGIN PGP PRIVATE KEY BLOCK」の行で始まるブロック。公開鍵のブロックは対象外。
# PuTTY:       .ppk ファイルの見出し（形式の版 2 または 3）の行から、Private-MAC の行まで。
# （このファイル自体が検出されないよう、コメントには開始行の完全な形を書かない）
#              パスフレーズで暗号化されたものも、されていないものも検出する（ファイルが漏れると
#              総当たりの対象になるため）。
# 確信度（暫定。根拠は下記）:
#   高: 対応する終了行（PuTTY は Private-MAC 行）があり、本文に Base64 の文字が 40 文字以上ある
#   中: 終了行が見つからない（途中で切れた鍵、または END の書き間違い）
#   低: 終了行はあるが本文がほとんどない（説明用の例やプレースホルダの可能性）
# 40 文字は、最も短い鍵（Ed25519 の PKCS#8 で本文 64 文字程度）より十分短く、
# 「...」や「<key>」のようなプレースホルダより長い値として選んだ。見落としを避けるため、
# 本文が短くても検出はする（確信度を下げるだけ）。

_PEM_BEGIN = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----")
_PGP_BEGIN = re.compile(r"-{5}BEGIN PGP PRIVATE KEY BLOCK-{5}")
_PGP_END = "-" * 5 + "END PGP PRIVATE KEY BLOCK" + "-" * 5
_PUTTY_BEGIN = re.compile(r"PuTTY-User-Key-File-[23]:")
_PUTTY_MAC = "Private-MAC:"
_PUTTY_PRIVATE_LINES = "Private-Lines:"
_PUTTY_MAC_VALUE = re.compile(r"[ \t]*+[0-9A-Fa-f]*+")
_BASE64_CHARS = re.compile(r"[A-Za-z0-9+/=]")
_PEM_MIN_BODY = 40

_REASON_KEY_NO_END = "秘密鍵の開始行があるが、対応する終了行が見つからない"
_REASON_KEY_BLOCK = "秘密鍵のブロック（開始行、鍵の本文、終了行）がある"
_REASON_KEY_SHORT = "秘密鍵の開始行と終了行があるが、鍵の本文が短い（例示の可能性）"


def _body_is_long(body: str) -> bool:
    body = body.replace("\\n", "").replace("\\r", "")
    return len(_BASE64_CHARS.findall(body)) >= _PEM_MIN_BODY


def _find_key_blocks(
    text: str,
    begin: re.Pattern[str],
    end_marker: Callable[[re.Match[str]], str],
) -> Iterator[Match]:
    """開始行から終了行までのブロックを探す（PEM形式と PGP形式で共通）。"""
    pos = 0
    while (m := begin.search(text, pos)) is not None:
        marker = end_marker(m)
        next_begin = begin.search(text, m.end())
        # 次の BEGIN 行までの範囲だけを探す（各範囲を1回ずつ調べるので、全体で線形時間になる）
        limit = next_begin.start() if next_begin is not None else len(text)
        end_at = text.find(marker, m.end(), limit)
        if end_at == -1:
            yield Match(m.start(), m.end(), Confidence.MEDIUM, _REASON_KEY_NO_END)
            pos = m.end()
            continue
        block_end = end_at + len(marker)
        if _body_is_long(text[m.end():end_at]):
            yield Match(m.start(), block_end, Confidence.HIGH, _REASON_KEY_BLOCK)
        else:
            yield Match(m.start(), block_end, Confidence.LOW, _REASON_KEY_SHORT)
        pos = block_end


def _find_private_keys(text: str, settings: DetectionSettings) -> Iterator[Match]:
    yield from _find_key_blocks(text, _PEM_BEGIN, lambda m: f"-----END {m.group(1)}PRIVATE KEY-----")


def _find_pgp_private_keys(text: str, settings: DetectionSettings) -> Iterator[Match]:
    yield from _find_key_blocks(text, _PGP_BEGIN, lambda m: _PGP_END)


def _find_putty_private_keys(text: str, settings: DetectionSettings) -> Iterator[Match]:
    pos = 0
    while (m := _PUTTY_BEGIN.search(text, pos)) is not None:
        next_begin = _PUTTY_BEGIN.search(text, m.end())
        limit = next_begin.start() if next_begin is not None else len(text)
        mac_at = text.find(_PUTTY_MAC, m.end(), limit)
        if mac_at == -1:
            yield Match(m.start(), m.end(), Confidence.MEDIUM, _REASON_KEY_NO_END)
            pos = m.end()
            continue
        # 鍵の本文は Private-Lines 行の後ろ（なければ見出しの後ろ全体）
        priv_at = text.find(_PUTTY_PRIVATE_LINES, m.end(), mac_at)
        body_from = priv_at + len(_PUTTY_PRIVATE_LINES) if priv_at != -1 else m.end()
        # 終わりは Private-MAC の値（16進数）の末尾
        block_end = _PUTTY_MAC_VALUE.match(text, mac_at + len(_PUTTY_MAC)).end()
        if _body_is_long(text[body_from:mac_at]):
            yield Match(m.start(), block_end, Confidence.HIGH, _REASON_KEY_BLOCK)
        else:
            yield Match(m.start(), block_end, Confidence.LOW, _REASON_KEY_SHORT)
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


def _find_jwts(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _JWT.finditer(text):
        if _jwt_header_is_json(m.group(1)):
            yield Match(m.start(), m.end(), Confidence.HIGH,
                        "JWTの形式（3つの部分）に一致し、ヘッダが署名方式を含むJSONである")
        else:
            yield Match(m.start(), m.end(), Confidence.MEDIUM,
                        "JWTの形式（3つの部分）に一致した")


RULES: tuple[Rule, ...] = (
    Rule("R-A1-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_private_keys),
    Rule("R-A1-PGP-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_pgp_private_keys),
    Rule("R-A1-PUTTY-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_putty_private_keys),
    Rule("R-A5-JWT", Category.A5_JWT, _find_jwts),
)
