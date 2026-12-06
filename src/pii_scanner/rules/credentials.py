"""A群（認証情報）のルール。

ルールを追加するときは、末尾の RULES に加える。正規表現は、入力の長さに比例する時間で
終わるように書く（NFR-10）。同じ範囲を何度も読み直さないように、前の文字を見る条件
（`(?<!...)`）で開始位置を絞り、繰り返しには強欲な量指定子（`*+`、`++`、`{n,}+`）を使う。
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections import Counter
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


# 明確なプレースホルダを作る語（A4 で使う。3-4）。値をこれらの語だけに分けられ、かつ目印の語
# （_PLACEHOLDER_MARKERS。your、here、example など）を1つ以上含むなら、「your_password_here」のような
# 説明用の値とみなして除外する。目印のない値（password、db_password_value）は従来どおり確信度 低で検出する。
# 1語でも別の語（数字や記号を含む語など）が混ざる値は、人が付けた実際のパスワードの可能性があるため除外しない。
_PLACEHOLDER_WORDS = frozenset({
    "your", "my", "the", "a", "an", "new", "own", "real", "actual", "secure", "strong",
    "example", "sample", "dummy", "placeholder", "redacted", "changeme", "change", "me", "replaceme",
    "replace", "with", "here", "this", "insert", "enter", "put", "set", "fill", "in", "goes",
    "password", "passwd", "pass", "pwd", "passphrase", "secret", "token", "key", "api", "apikey",
    "db", "database", "user", "username", "admin", "root", "app", "service", "account", "value",
})
_PLACEHOLDER_MARKERS = frozenset({
    "your", "my", "the", "new", "example", "sample", "dummy", "placeholder", "redacted", "changeme",
    "change", "replaceme", "replace", "here", "insert", "enter", "put", "fill", "goes",
})
_WORD_SPLIT = re.compile(r"[\s_.\-]+|(?<=[a-z0-9])(?=[A-Z])")


def _is_placeholder(value: str) -> bool:
    """A2・A3 で使う判定。明確なプレースホルダに加え、仮の値らしい語を含む値も除外する。"""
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


def _is_clear_placeholder(value: str) -> bool:
    """A4 で使う判定（3-4）。説明用の値だと明らかなものだけを真にする。

    _is_placeholder のうち、「your で始まる」「example などを含む」だけに当たる値（Sample2024! など）は、
    人が付けた実際のパスワードの可能性があるため偽にする（呼び出し側で確信度 低として検出する）。
    """
    v = value.strip()
    if not v:
        return True
    norm = _SEPARATORS.sub("", v.lower())
    if not norm or len(set(norm)) == 1 or norm in _PLACEHOLDER_EXACT:
        return True
    if len(v) >= 2 and v[0] + v[-1] in _BRACKETS:
        return True
    if "..." in v or "…" in v or "***" in v:
        return True
    words = [w.lower() for w in _WORD_SPLIT.split(v) if w]
    is_x = lambda w: set(w) == {"x"}  # noqa: E731
    return (all(w in _PLACEHOLDER_WORDS or is_x(w) for w in words)
            and any(w in _PLACEHOLDER_MARKERS or is_x(w) for w in words))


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
#   Stripe      sk_live_/rk_live_（本番の秘密キー、制限付きキー）。テスト用キー sk_test_/rk_test_ は
#               実際の決済はできないが、アカウントの情報を読めるため確信度 低で検出する（3-7。暫定）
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
    _provider("R-A2-STRIPE-TEST-KEY",
              r"(?<![A-Za-z0-9_])[sr]k_test_(?P<body>[A-Za-z0-9]{20,}+)(?![A-Za-z0-9_])",
              "Stripeのテスト用の秘密キーの形式に一致した（実際の決済には使えない）",
              lambda m: Confidence.LOW),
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


# --- A3・A4 共通: キーと値の組（代入、設定値）の読み取り --------------------
#
# 対応する書き方: KEY=value、key: value、"key": "value"、key = "value"、key='value'、
# key := "value"（Go）、'key' => 'value'（PHP、Ruby）、config["key"] = "value"、
# key: str = "value"（型注釈）、{\"key\": \"value\"}（文字列の中の JSON）、全角コロン（：）の形。
# キーは英字（または日本語の文字）で始まり、英数字・_・. からなる。前の文字が英数字や . の位置からは
# 始めない（同じ識別子を何度も読み直さないため。線形時間）。- はキーに含めないので、
# client-secret や --password=… は末尾の語（secret、password）をキーとして読む。
# 比較（==、===、=~）、URL の「://」、C++ の「::」は代入とみなさない。

_ASSIGNMENT = re.compile(
    r"(?<![\w.])(?:\\?[\"'])?(?P<key>[^\W\d][\w.]*+)(?:\\?[\"'])?\]?[ \t]*+"
    r"(?P<op>:=|=>|=(?![=~])|:(?![:/\\])|：)[ \t]*+"
)
# 型注釈「key: 型 = 値」の「型 =」の部分
_TYPE_HINT = re.compile(r"[A-Za-z_][\w.\[\], |]*+=(?!=)[ \t]*+")
# 引用符で囲まれていない値の終わり: 空白、引用符、区切り（, ; &）、閉じ括弧、山括弧、代入の記号（= : ：）。
# 代入の記号で区切るのは、a=b=c=… のような並びで同じ範囲を何度も読み直さないため（線形時間）と、
# URL のクエリや「Server=…;Password=…」の各組を別々に読むため。
_BARE = re.compile(r"[^\s\"'`,;&)\]}<>=:：]++")
_QUOTED = {
    q: re.compile(q + r"([^" + q + r"\\\n]*+(?:\\.[^" + q + r"\\\n]*+)*+)" + q)
    for q in "\"'`"
}


def _read_value(text: str, pos: int, op: str) -> tuple[int, int, bool] | None:
    """値の範囲（開始、終了）と、引用符で囲まれていたかを返す。値がなければ None。"""
    if op == ":" and (hint := _TYPE_HINT.match(text, pos)) is not None:
        pos = hint.end()
    if text.startswith(("\\\"", "\\'"), pos):  # 文字列の中に書かれた "…"（\"…\"）
        quote = text[pos:pos + 2]
        line_end = text.find("\n", pos)
        close = text.find(quote, pos + 2, line_end if line_end != -1 else len(text))
        return (pos + 2, close, True) if close != -1 else None
    template = False
    if pos + 1 < len(text) and text[pos] in "rRbBuUfF" and text[pos + 1] in "\"'":
        template = text[pos] in "fF"  # Python の f 文字列は式を含みうる
        pos += 1
    if pos < len(text) and text[pos] in _QUOTED:
        m = _QUOTED[text[pos]].match(text, pos)
        if m is None or (template and "{" in m.group(1)):
            return None
        return m.start(1), m.end(1), True
    m = _BARE.match(text, pos)
    if m is None or text[pos] in "{[(":  # オブジェクト、配列、式の始まり
        return None
    return m.start(), m.end(), False


def _iter_assignments(text: str) -> Iterator[tuple[str, int, int, bool]]:
    """キー、値の開始・終了位置、引用符の有無を返す。値の中にある別の代入も読む（URL のクエリなど）。"""
    for m in _ASSIGNMENT.finditer(text):
        value = _read_value(text, m.end(), m.group("op"))
        if value is not None and value[1] > value[0]:
            yield m.group("key"), *value


# 引用符のない値がコード（変数、属性、関数呼び出し）に見えるか
_ATTRIBUTE = re.compile(r"[A-Za-z_$][\w$]*+(?:\.[A-Za-z_$][\w$]*+)++")
_VARIABLE_NAME = re.compile(
    r"[a-z][a-z0-9]*+(?:_[a-z0-9]++)++"        # snake_case
    r"|[A-Z][A-Z0-9]*+(?:_[A-Z0-9]++)++"       # UPPER_SNAKE_CASE
    r"|[a-z]{2,}+(?:[A-Z][a-z]{2,}+)++"        # camelCase
    r"|(?:[A-Z][a-z]{2,}+){2,}+"               # PascalCase
)
_CODE_WORDS = frozenset({"self", "this", "cls", "lambda", "new", "await", "function"})
# 添字や型引数（arg_names[i]、config['password']、list[torch.Tensor]、Optional[str]、PATTERNS[name]）。
# 「[」の前が、小文字の識別子・属性・PascalCase の語・UPPER_SNAKE_CASE のときだけコードとみなす
# （Xk2[… のようなランダムな値は除外しない）。1-7 で実在のコードを検査したとき、A3 の誤検出の約8割がこの形だった。
# A3 では除外し、A4 では除外せず確信度 低にする（.env の引用符のないパスワードに「[」が入ることがあるため）
_SUBSCRIPT = re.compile(
    r"(?:[a-z_][a-z0-9_]*+|[A-Za-z_]\w*+(?:\.[A-Za-z_]\w*+)++|(?:[A-Z][a-z]++)++|[A-Z][A-Z0-9]*+(?:_[A-Z0-9]++)++)\["
)


def _key_tail(key: str) -> str:
    return key.rsplit(".", 1)[-1].lower()


def _is_code(value: str, key: str) -> bool:
    if any(s in value for s in ("(", ")", "->", "::")):
        return True
    low = value.lower()
    return _is_key_name(value, key) or low in _CODE_WORDS or _ATTRIBUTE.fullmatch(value) is not None


def _is_key_name(value: str, key: str) -> bool:
    """値がキーと同じ名前か（列挙型の定義 A_TOKEN = "A_TOKEN" や、引数の受け渡し token=token）。"""
    low = value.lower()
    return low == key.lower() or low == _key_tail(key)


_PATH_OR_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*+://|/|~/|\.\.?/|[A-Za-z]:[\\/]")
_RANDOM_SEGMENT_MIN = 16


def _looks_like_path_or_url(value: str) -> bool:
    """値が URL やファイルパスに見えるか。

    base64 の値（AWS の秘密アクセスキーなど）は「/」で始まりうる。「/」で区切った部分に、英大文字・小文字・
    数字が混ざった長い部分（16文字以上）があれば、パスではなくランダムな値とみなす（評価で見つけた見逃し）。
    """
    if _PATH_OR_URL.match(value) is None:
        return False
    if value.startswith("/"):
        for segment in value.split("/"):
            if (len(segment) >= _RANDOM_SEGMENT_MIN and any(c.isupper() for c in segment)
                    and any(c.islower() for c in segment) and any(c.isdigit() for c in segment)):
                return False
    return True


# --- A3 汎用の Secret Key・トークン -----------------------------------------
#
# キー名が secret / token / key / credential を含み（大文字小文字を区別しない）、値がリテラルで、
# 長さとエントロピー（1文字あたりのビット数）が DetectionSettings のしきい値以上のものを検出する。
# 除外（3.2節）:
#   - 環境変数などの参照（_is_reference）、プレースホルダ（_is_placeholder）
#   - 変数名や式（引用符のない値が、関数呼び出し・属性・キーと同じ名前・snake_case などの識別子）
#   - 引用符で囲まれていても、小文字の語を _ や . でつないだだけの値（翻訳キーなど）
#   - ロックファイルなどのハッシュ値（sha512-…、sha1-…、sha256:… の形の値）。integrity などの
#     キーはそもそもキー名の条件に当たらない
#   - URL やファイルパス（token_url、key_file など。URL のクエリにある token=… は別の組として読む）
#   - ASCII 以外の文字を含む値（日本語の文など。秘密の値は ASCII で作られるため）
#   - 秘密鍵のブロックを含む値（サービスアカウントの JSON の private_key など。A1 が報告する）
# エントロピーのしきい値: 16進数だけの値（英字と数字の両方を含むもの）は secret_min_entropy − 0.5（暫定。_min_entropy）。
# 引用符で囲まれた値に空白があるときは、空白で区切った最も長い部分を値とみなす（"Bearer <値>" など）。
# 確信度: 中（キー名と値の性質からの推定のため）。検出位置は値の先頭。
# 値全体が A2（既知の形式）や A5（JWT）に当たる場合は、そちらだけが報告する（_covered_by_specific_rule）。

# keyword、keyboard などは「key」を含むが秘密情報のキーではない（1-7 の実測で誤検出が多かった）
_A3_KEY = re.compile(r"secret|token|key(?!word|board|stroke|frame|press|note|pad)|credential", re.IGNORECASE)
_HASH_VALUE = re.compile(r"(?:sha\d*+|md5)[-:]", re.IGNORECASE)
# 語をつないだだけの値（翻訳キー、定数名、bare-quoted-string、urn:ietf:params:oauth:grant-type:token-exchange）。
# 「-」「:」でつなぐ形は、各部分が英小文字だけのときに限る（a3f9c2-b7e1d4 のような値を除外しないため）
_WORDLIKE = re.compile(
    r"[a-z][a-z0-9]*+(?:[._][a-z][a-z0-9]*+)++|[A-Z][A-Z0-9]*+(?:_[A-Z][A-Z0-9]*+)++|[a-z]++(?:[-:][a-z]++)++"
)
_WHITESPACE_PIECE = re.compile(r"\S++")
_REASON_A3 = "秘密情報を表すキーに、長くランダムな値が設定されている"
_PRIVATE_KEY_IN_VALUE = "PRIVATE KEY-----"


def _covered_by_specific_rule(candidate: str, settings: DetectionSettings) -> bool:
    """値全体が A2（既知の形式）または A5（JWT）のルールで検出されるか。

    その場合は形式が分かっている方の検出結果だけを残し、A3 では報告しない（同じ値を2つのカテゴリで
    重複して報告しないため）。A2・A5 は値だけを渡しても判定できる（前後の文字の条件は値の外側）。
    """
    for find in (*(rule.find for rule in _A2_RULES), _find_jwts):
        if any(m.start == 0 and m.end == len(candidate) for m in find(candidate, settings)):
            return True
    return False


def _shannon_entropy(value: str) -> float:
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values())


# 16進数の値は1文字あたり最大4ビットしかなく、ランダムな値でも 3.5 を下回ることが多い
# （評価: 32文字のランダムな16進数の約20%が 3.5 未満）。16進数だけの値はしきい値を下げる（暫定）。
# 数字だけの値（ID、時刻など）は対象にしないため、英字（a〜f）と数字の両方を含むものに限る。
_HEX_VALUE = re.compile(r"(?=[^a-fA-F]*+[a-fA-F])(?=\D*+\d)[0-9a-fA-F]++")
_HEX_ENTROPY_OFFSET = 0.5


def _min_entropy(candidate: str, settings: DetectionSettings) -> float:
    if _HEX_VALUE.fullmatch(candidate):
        return settings.secret_min_entropy - _HEX_ENTROPY_OFFSET
    return settings.secret_min_entropy


def _find_generic_secrets(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for key, start, end, quoted in _iter_assignments(text):
        if _A3_KEY.search(key) is None:
            continue
        value = text[start:end]
        if _is_reference(value) or _PRIVATE_KEY_IN_VALUE in value:
            continue  # JSON などに埋め込まれた秘密鍵は A1 が報告する
        if not quoted and (_is_code(value, key) or _VARIABLE_NAME.fullmatch(value) or _SUBSCRIPT.match(value)):
            continue
        piece = max(_WHITESPACE_PIECE.finditer(value), key=lambda p: len(p.group()), default=None)
        if piece is None:
            continue
        candidate = piece.group()
        if (not candidate.isascii() or not candidate.isprintable()
                or len(candidate) < settings.secret_min_length
                or _is_placeholder(candidate)
                or _HASH_VALUE.match(candidate)
                or _looks_like_path_or_url(candidate)
                or (quoted and (_WORDLIKE.fullmatch(candidate) or _is_key_name(candidate, key)))
                or _shannon_entropy(candidate) < _min_entropy(candidate, settings)):
            continue
        if _covered_by_specific_rule(candidate, settings):
            continue
        yield Match(start + piece.start(), start + piece.end(), Confidence.MEDIUM, _REASON_A3)


# --- A4 パスワード ----------------------------------------------------------
#
# (1) キーと値の組: キー名が password / passwd / passphrase / pwd / パスワード を含むか、
#     語に分けたとき pass または pw という語があるもの（passport、compass、bypass は対象外）。
#     設定項目の名前に多い修飾語（_A4_KEY_EXCLUDE_WORDS。length、policy、hint、file など）を
#     語として含むキーは、値がパスワードそのものではない可能性が高いため、確信度 低で検出する
#     （3-5。暫定実装。1-7 で実測して判断する）。このとき、数字だけの値（長さや回数の設定）は除外する。
#     値が空でないリテラルなら検出する。
#     除外: 空、明確なプレースホルダ（_is_clear_placeholder）、マスク済み（***）、参照、
#           入力処理のコード（getpass、input など）、関数呼び出し・属性・キーと同じ名前の値、ファイルパス・URL。
#     「your」で始まる値や example、sample などを含むだけの値（Sample2024! など）は除外せず、確信度 低（3-4）。
#     確信度: 中。引用符のない値が識別子に見える（変数名の可能性）か、一般的な語（password など）
#     なら低。見落としを避けるため、変数名に見えるだけでは除外しない（.env では引用符を付けないため）。
# (2) 接続文字列: URL のユーザー情報（scheme の後の「ユーザー名、コロン、パスワード、@」）。
#     パスワードの部分を検出する。
#     確信度: 高（書式が明確なため）。一般的な語や、仮の値らしい語を含む値なら低。
#     参照と明確なプレースホルダは除外。

_A4_KEY_SUBSTRINGS = ("password", "passwd", "passphrase", "pwd", "パスワード")
_A4_KEY_WORDS = frozenset({"pass", "pw"})
_A4_KEY_EXCLUDE_WORDS = frozenset({
    "length", "len", "min", "max", "policy", "policies", "hint", "label", "prompt", "placeholder",
    "pattern", "regex", "rule", "rules", "field", "reset", "expire", "expires", "expiry",
    "expiration", "expired", "strength", "complexity", "required", "enabled", "enable", "disabled",
    "file", "path", "dir", "env", "var", "type", "input", "url", "uri", "endpoint",
    "error", "errors", "message", "msg", "text", "title", "help", "visible", "visibility", "show",
    "mode", "encoder", "hasher", "algorithm", "salt", "rounds", "iterations",
    "rate", "count", "ratio", "score", "threshold", "changed", "updated", "age", "history",
    "validator", "validators", "form", "button", "icon", "id", "selector", "element", "widget", "box",
    "symbols", "chars", "characters", "charset", "alphabet",
})
_KEY_WORD_SPLIT = re.compile(r"[_.\-]+|(?<=[a-z0-9])(?=[A-Z])")
_CONNECTION = re.compile(
    r"(?<![\w+.\-])[A-Za-z][\w+.\-]*+://[^\s:/@'\"]*+:(?P<pw>[^\s/@'\"]++)@"
)

_REASON_A4 = "パスワードを表すキーに、リテラルの値が設定されている"
_REASON_A4_VARIABLE = "パスワードを表すキーに値が設定されているが、変数名の可能性がある"
_REASON_A4_GENERIC = "パスワードを表すキーに値が設定されているが、仮の値の可能性がある"
_REASON_A4_SETTING_KEY = "パスワードに関する設定項目の名前のキーに値が設定されている（パスワードそのものでない可能性）"
_REASON_A4_URL = "接続文字列（URL）にパスワードが埋め込まれている"
_REASON_A4_URL_GENERIC = "接続文字列（URL）にパスワードの欄があるが、仮の値の可能性がある"


_KEY_PASSWORD, _KEY_SETTING = "password", "setting"


def _password_key_kind(key: str) -> str | None:
    """パスワードのキーなら _KEY_PASSWORD、パスワードに関する設定項目の名前なら _KEY_SETTING。"""
    words = [w.lower() for w in _KEY_WORD_SPLIT.split(key) if w]
    low = key.lower()
    if not (any(s in low for s in _A4_KEY_SUBSTRINGS) or any(w in _A4_KEY_WORDS for w in words)):
        return None
    if any(w in _A4_KEY_EXCLUDE_WORDS for w in words):
        return _KEY_SETTING
    return _KEY_PASSWORD


def _find_password_assignments(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for key, start, end, quoted in _iter_assignments(text):
        kind = _password_key_kind(key)
        if kind is None:
            continue
        value = text[start:end]
        if _is_reference(value) or _is_clear_placeholder(value) or _looks_like_path_or_url(value):
            continue
        if not quoted and _is_code(value, key):
            continue
        # 引用符付きでキーと同じ名前の値は定数の定義（A4_PASSWORD = "A4_PASSWORD"）。ただし
        # キーと同じ一般的な語（password など）は、弱いパスワードの可能性があるため下で「低」にする
        if quoted and _is_key_name(value, key) and value.lower() not in _GENERIC_VALUES:
            continue
        if kind == _KEY_SETTING:
            if not value.isdigit():  # 数字だけの値は長さや回数の設定
                yield Match(start, end, Confidence.LOW, _REASON_A4_SETTING_KEY)
        elif value.lower() in _GENERIC_VALUES or _is_placeholder(value):
            yield Match(start, end, Confidence.LOW, _REASON_A4_GENERIC)
        elif not quoted and (value.isalpha() or _VARIABLE_NAME.fullmatch(value) or _SUBSCRIPT.match(value)):
            yield Match(start, end, Confidence.LOW, _REASON_A4_VARIABLE)
        else:
            yield Match(start, end, Confidence.MEDIUM, _REASON_A4)


def _find_connection_passwords(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _CONNECTION.finditer(text):
        pw = m.group("pw")
        if _is_reference(pw) or _is_clear_placeholder(pw):
            continue
        if pw.lower() in _GENERIC_VALUES or _is_placeholder(pw):
            yield Match(m.start("pw"), m.end("pw"), Confidence.LOW, _REASON_A4_URL_GENERIC)
        else:
            yield Match(m.start("pw"), m.end("pw"), Confidence.HIGH, _REASON_A4_URL)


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


# --- A3 Bearer トークン（7-1。2026-12-06 決定） ------------------------------
#
# HTTP の Authorization ヘッダの形 `Bearer <値>`（README の curl の例、HTTP のログなど）。キー名の条件に
# 当たらないため、A3 のキーと値の組とは別に読む。値の条件（長さ、エントロピー、プレースホルダ、参照）は A3 と同じ。
# 値全体が A2・A5 の形式に当たる場合はそちらだけが報告する。確信度: 中。
# `f"Bearer {token}"`、`"Bearer " + token`、`Bearer ${TOKEN}`、`Bearer token`（文中の語）は値の条件に当たらない。

_BEARER = re.compile(r"(?i)(?<![\w-])bearer[ \t]++(?P<v>[A-Za-z0-9\-._~+/]++=*+)")
_REASON_A3_BEARER = "Authorizationヘッダの形式（Bearer）で、長くランダムな値が書かれている"


def _find_bearer_tokens(text: str, settings: DetectionSettings) -> Iterator[Match]:
    generic_spans: set[tuple[int, int]] | None = None  # キーと値の組の A3 が同じ範囲を報告するなら重ねない
    for m in _BEARER.finditer(text):
        value = m.group("v")
        if (len(value) < settings.secret_min_length
                or _is_reference(value) or _is_placeholder(value)
                or _shannon_entropy(value) < _min_entropy(value, settings)
                or _covered_by_specific_rule(value, settings)):
            continue
        if generic_spans is None:
            generic_spans = {(g.start, g.end) for g in _find_generic_secrets(text, settings)}
        if (m.start("v"), m.end("v")) in generic_spans:
            continue
        yield Match(m.start("v"), m.end("v"), Confidence.MEDIUM, _REASON_A3_BEARER)


# --- A4 .netrc の形式（7-2。2026-12-06 決定） --------------------------------
#
# `machine <ホスト> [login <名前>] password <値>`。項目は空白・改行で区切られ、複数行に分かれることもある。
# 「password <値>」だけの文（英文の説明など）と区別するため、machine で始まる並びに限る。
# 値の除外は A4 と同じ（参照、明確なプレースホルダ）。確信度: 中。仮の値らしい値は低。
# コマンドラインの `-p<値>`（mysql など）は対象外（制約事項に書く）。

_NETRC = re.compile(
    r"(?<![\w-])machine[ \t\r\n]++\S++(?:[ \t\r\n]++(?:login|account|port)[ \t\r\n]++\S++){0,3}"
    r"[ \t\r\n]++password[ \t\r\n]++(?P<pw>\S++)"
)
_REASON_A4_NETRC = ".netrc の形式（machine、password の並び）でパスワードが書かれている"


def _find_netrc_passwords(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _NETRC.finditer(text):
        pw = m.group("pw")
        if _is_reference(pw) or _is_clear_placeholder(pw):
            continue
        weak = pw.lower() in _GENERIC_VALUES or _is_placeholder(pw)
        yield Match(m.start("pw"), m.end("pw"), Confidence.LOW if weak else Confidence.MEDIUM,
                    _REASON_A4_GENERIC if weak else _REASON_A4_NETRC)


RULES: tuple[Rule, ...] = (
    Rule("R-A1-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_private_keys),
    Rule("R-A1-PGP-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_pgp_private_keys),
    Rule("R-A1-PUTTY-PRIVATE-KEY", Category.A1_PRIVATE_KEY, _find_putty_private_keys),
    *_A2_RULES,
    Rule("R-A3-GENERIC-SECRET", Category.A3_GENERIC_SECRET, _find_generic_secrets),
    Rule("R-A4-PASSWORD", Category.A4_PASSWORD, _find_password_assignments),
    Rule("R-A3-BEARER-TOKEN", Category.A3_GENERIC_SECRET, _find_bearer_tokens),
    Rule("R-A4-CONNECTION-STRING", Category.A4_PASSWORD, _find_connection_passwords),
    Rule("R-A4-NETRC", Category.A4_PASSWORD, _find_netrc_passwords),
    Rule("R-A5-JWT", Category.A5_JWT, _find_jwts),
)
