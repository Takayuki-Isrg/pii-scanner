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


# --- 共通: プレースホルダと参照の判定 --------------------------------------
#
# 3.2節の「含めない」に当たる値（プレースホルダ、環境変数の参照、入力処理のコード）の判定を、
# A2〜A4 で共通に使うため、ここにまとめる。一覧は暫定値で、1-7 で実測して調整する。
#
# プレースホルダとみなすもの（_is_placeholder）:
#   - 空、または区切り文字（空白 _ - .）だけの値
#   - 1種類の文字の繰り返し（xxxx、****、0000 など。マスク済みの値を含む）
#   - 下記 _PLACEHOLDER_EXACT と一致する値（大文字小文字と区切り文字を無視）
#   - 「your」で始まる値（YOUR_API_KEY、your-password など）
#   - 下記 _PLACEHOLDER_SUBSTRINGS を含む値（example、changeme、xxxx など）
#   - 括弧で囲まれた値（<token>、[REDACTED]、{token}、(none)）
#   - 省略記号（...、…）や、3文字以上続く * を含む値（マスク済みの値）
# 実在のトークンが偶然これらを含む確率は小さい（36文字のランダムな英数字が「xxxx」を含む確率は
# 約 0.01%）。見落としの危険と、例示の誤検出の多さを比べて、除外を選んだ。

_PLACEHOLDER_EXACT = frozenset({
    "null", "none", "nil", "undefined", "true", "false", "empty",
    "todo", "tbd", "fixme", "na", "n/a",
    "string", "str", "integer", "int", "number", "boolean", "bool",  # スキーマやドキュメントの型名
    "required", "optional", "value",
})
_PLACEHOLDER_SUBSTRINGS = (
    "xxxx", "example", "placeholder", "changeme", "replaceme", "replacewith",
    "dummy", "redacted", "sample",
)
_SEPARATORS = re.compile(r"[\s_.\-]+")
_BRACKETS = ("<>", "[]", "{}", "()")


def _is_placeholder(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    norm = _SEPARATORS.sub("", v.lower())
    if not norm or len(set(norm)) == 1:
        return True
    if norm in _PLACEHOLDER_EXACT or norm.startswith("your"):
        return True
    if any(s in norm for s in _PLACEHOLDER_SUBSTRINGS):
        return True
    if len(v) >= 2 and v[0] + v[-1] in _BRACKETS:
        return True
    return "..." in v or "…" in v or "***" in v


# 環境変数・シークレット管理の参照と、入力処理のコード。値のどこかに含まれていれば除外する。
# ただし「$名前」は値の先頭にある場合だけ（パスワードの途中の $ は参照とみなさない）。
_REFERENCE = re.compile(
    r"^\$[A-Za-z_]|\$\{|\$\(|%[A-Za-z_]\w*+%|\{\{|#\{"
    r"|os\.environ|process\.env|import\.meta\.env|getenv|\bENV\[|\benv\("
    r"|GetEnvironmentVariable|\bgetpass\b|\binput\(|\bprompt\(|readline|Read-Host"
)


def _is_reference(value: str) -> bool:
    return _REFERENCE.search(value) is not None


# 仮の値の可能性が高い一般的な語。検出はするが確信度を「低」にする（A4、接続文字列）。
_GENERIC_VALUES = frozenset({
    "password", "passwd", "pass", "pwd", "secret", "token", "apikey", "key",
    "test", "demo", "default", "changeit", "パスワード",
})


def _has_sequential_run(value: str, run: int = 6) -> bool:
    """「123456」「abcdef」のような連続した文字の並びを含むか（説明用の例に多い）。"""
    count = 1
    low = value.lower()
    for a, b in zip(low, low[1:]):
        count = count + 1 if b.isalnum() and ord(b) - ord(a) == 1 else 1
        if count >= run:
            return True
    return False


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


# --- A2 形式が決まっているAPIキー・アクセストークン ------------------------
#
# 対象（暫定）: 公開されている仕様で接頭辞と文字種が決まっていて、誤検出が少ない形式を選んだ。
#   GitHub      ghp_（個人用）、github_pat_（細粒度）、gho_/ghu_/ghs_/ghr_（OAuth、アプリ、更新用）
#   GitLab      glpat-（個人用アクセストークン）
#   AWS         AKIA/ASIA + 英大文字・数字16文字（アクセスキーID。秘密アクセスキーは A3 で拾う）
#   Slack       xoxb-/xoxp-/xoxa-/xoxr-/xoxs-/xoxo-/xoxe-（トークン）、Incoming Webhook の URL
#   Discord     Webhook の URL（URL自体が投稿の権限を持つ）
#   Stripe      sk_live_/rk_live_（本番の秘密キー、制限付きキー。テスト用キーは対象外）
#   Google      AIza + 35文字（APIキー）
#   OpenAI      sk-proj-/sk-svcacct-/sk-admin-、旧形式 sk-（T3BlbkFJ を含む48文字）、
#               それ以外の sk- + 英数字32文字以上（他社の形式の可能性もあるため確信度は中）
#   Anthropic   sk-ant-<種別>-
#   npm         npm_ + 36文字
#   SendGrid    SG.<22文字>.<43文字>
#   Hugging Face hf_ + 34文字以上
#   PyPI        pypi-AgEIcHlwaS5vcmc（"pypi.org" を含むマカロンの先頭）
# 除外: 本体部分がプレースホルダ（_is_placeholder）、または使われている文字が6種類未満のもの
#       （ghp_000…、xoxb-aaaa… のような明らかな繰り返し）。
# 確信度: 高。ただし「123456」「abcdef」のような連続した並びを含むものは説明用の例の可能性があるため低。
# 前後の文字の条件で、より長い英数字の並びの一部に一致することを防ぐ。

_A2_MIN_DISTINCT = 6
_REASON_A2_EXAMPLE = "既知のトークンの形式に一致するが、連続した文字の並びを含む（例示の可能性）"


def _body_of(m: re.Match[str]) -> str:
    """本体部分（接頭辞を除いた部分）。形式の候補が複数ある場合は、名前が body で始まるグループのうち一致したもの。"""
    return next(v for k, v in m.groupdict().items() if k.startswith("body") and v is not None)


def _provider(rule_id: str, pattern: str, reason: str,
              confidence: Callable[[re.Match[str]], Confidence] = lambda m: Confidence.HIGH) -> Rule:
    compiled = re.compile(pattern)

    def find(text: str, settings: DetectionSettings) -> Iterator[Match]:
        for m in compiled.finditer(text):
            body = _body_of(m)
            if _is_placeholder(body) or len(set(body)) < _A2_MIN_DISTINCT:
                continue
            if _has_sequential_run(body):
                yield Match(m.start(), m.end(), Confidence.LOW, _REASON_A2_EXAMPLE)
            else:
                yield Match(m.start(), m.end(), confidence(m), reason)

    find.__name__ = f"_find_{rule_id}"
    return Rule(rule_id, Category.A2_PROVIDER_TOKEN, find)


def _openai_confidence(m: re.Match[str]) -> Confidence:
    # 用途の接頭辞（proj など）か旧形式の目印があれば高。sk- と英数字だけなら他社の形式の可能性もあるため中
    if m.group("kind") or "T3BlbkFJ" in _body_of(m):
        return Confidence.HIGH
    return Confidence.MEDIUM


_A2_RULES: tuple[Rule, ...] = (
    _provider("R-A2-GITHUB-PAT",
              r"(?<![A-Za-z0-9_])(?:ghp_(?P<body>[A-Za-z0-9]{36,}+)|github_pat_(?P<body_fine>[A-Za-z0-9_]{50,}+))"
              r"(?![A-Za-z0-9_])",
              "GitHubの個人用アクセストークンの形式に一致した"),
    _provider("R-A2-GITHUB-TOKEN",
              r"(?<![A-Za-z0-9_])gh[ousr]_(?P<body>[A-Za-z0-9]{36,}+)(?![A-Za-z0-9_])",
              "GitHubのアクセストークン（OAuth、アプリ、更新用）の形式に一致した"),
    _provider("R-A2-GITLAB-PAT",
              r"(?<![A-Za-z0-9_-])glpat-(?P<body>[A-Za-z0-9_-]{20,}+(?:\.[A-Za-z0-9_-]++)*+)",
              "GitLabの個人用アクセストークンの形式に一致した"),
    _provider("R-A2-AWS-ACCESS-KEY-ID",
              r"(?<![A-Za-z0-9])(?:AKIA|ASIA)(?P<body>[A-Z0-9]{16})(?![A-Za-z0-9])",
              "AWSのアクセスキーIDの形式に一致した"),
    _provider("R-A2-SLACK-TOKEN",
              r"(?<![A-Za-z0-9_-])xox[abeoprs]-(?P<body>[A-Za-z0-9-]{10,}+)",
              "Slackのトークンの形式に一致した"),
    _provider("R-A2-SLACK-WEBHOOK",
              r"(?<![\w.-])(?:https?://)?hooks\.slack\.com/(?:services|workflows|triggers)/"
              r"T[A-Z0-9]{6,}+/[A-Z0-9]{6,}+/(?P<body>[A-Za-z0-9]{16,}+)",
              "SlackのWebhookのURLの形式に一致した"),
    _provider("R-A2-DISCORD-WEBHOOK",
              r"(?<![\w.-])(?:https?://)?(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/"
              r"[0-9]{15,22}+/(?P<body>[A-Za-z0-9_-]{50,}+)",
              "DiscordのWebhookのURLの形式に一致した"),
    _provider("R-A2-STRIPE-SECRET-KEY",
              r"(?<![A-Za-z0-9_])[sr]k_live_(?P<body>[A-Za-z0-9]{20,}+)(?![A-Za-z0-9_])",
              "Stripeの本番用の秘密キーの形式に一致した"),
    _provider("R-A2-GOOGLE-API-KEY",
              r"(?<![A-Za-z0-9_-])AIza(?P<body>[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])",
              "GoogleのAPIキーの形式に一致した"),
    _provider("R-A2-OPENAI-KEY",
              r"(?<![A-Za-z0-9_-])sk-(?:(?P<kind>proj|svcacct|admin)-(?P<body>[A-Za-z0-9_-]{20,}+)"
              r"|(?P<body_legacy>[A-Za-z0-9]{32,}+)(?![A-Za-z0-9_-]))",
              "OpenAIのAPIキーの形式に一致した",
              _openai_confidence),
    _provider("R-A2-ANTHROPIC-KEY",
              r"(?<![A-Za-z0-9_-])sk-ant-[a-z0-9]{2,}+-(?P<body>[A-Za-z0-9_-]{32,}+)",
              "AnthropicのAPIキーの形式に一致した"),
    _provider("R-A2-NPM-TOKEN",
              r"(?<![A-Za-z0-9_])npm_(?P<body>[A-Za-z0-9]{36})(?![A-Za-z0-9_])",
              "npmのアクセストークンの形式に一致した"),
    _provider("R-A2-SENDGRID-KEY",
              r"(?<![A-Za-z0-9_-])SG\.(?P<body>[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])",
              "SendGridのAPIキーの形式に一致した"),
    _provider("R-A2-HUGGINGFACE-TOKEN",
              r"(?<![A-Za-z0-9_])hf_(?P<body>[A-Za-z0-9]{34,}+)(?![A-Za-z0-9_])",
              "Hugging Faceのアクセストークンの形式に一致した"),
    _provider("R-A2-PYPI-TOKEN",
              r"(?<![A-Za-z0-9_-])pypi-AgEIcHlwaS5vcmc(?P<body>[A-Za-z0-9_-]{50,}+)",
              "PyPIのAPIトークンの形式に一致した"),
)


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
    *_A2_RULES,
    Rule("R-A5-JWT", Category.A5_JWT, _find_jwts),
)
