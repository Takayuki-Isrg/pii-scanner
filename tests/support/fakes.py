"""本物に似た形式のダミー値を、テストの実行時に生成する（要件定義書 9章）。

値は乱数で作るため、実在の鍵やトークンとは一致しない。リポジトリには保存しない。
"""

from __future__ import annotations

import base64
import json
import random

_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def fake_pem_private_key(rng: random.Random, label: str = "", body_chars: int = 256, newline: str = "\n") -> str:
    """label は "RSA "、"OPENSSH " などの末尾に空白を付けた文字列。空なら PKCS#8 形式の見出しになる。"""
    body = "".join(rng.choice(_B64) for _ in range(body_chars))
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return newline.join(
        [f"-----BEGIN {label}PRIVATE KEY-----", *lines, f"-----END {label}PRIVATE KEY-----"]
    )


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fake_jwt(rng: random.Random, alg: str = "HS256", signed: bool = True) -> str:
    header = _b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"sub": f"user{rng.randrange(10**8)}", "iat": rng.randrange(10**9)}).encode())
    signature = _b64url(rng.randbytes(32)) if signed else ""
    return f"{header}.{payload}.{signature}"


# --- A1 の追加形式（PGP、PuTTY） ------------------------------------------


def fake_pgp_key_block(rng: random.Random, kind: str = "PRIVATE", body_chars: int = 256, newline: str = "\n") -> str:
    """kind は "PRIVATE" または "PUBLIC"。見出し、Version 行、空行、本文4行、チェックサム、終了行の9行。"""
    body = "".join(rng.choice(_B64) for _ in range(body_chars))
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    checksum = "=" + "".join(rng.choice(_B64) for _ in range(4))
    return newline.join([
        f"-----BEGIN PGP {kind} KEY BLOCK-----", "Version: FakePG 1.0", "",
        *lines, checksum, f"-----END PGP {kind} KEY BLOCK-----",
    ])


def fake_putty_key(rng: random.Random, version: int = 2, encrypted: bool = False, newline: str = "\n") -> str:
    """PuTTY の秘密鍵ファイル（.ppk）。v2 は 11 行、v3 は 16 行（暗号化あり）または 11 行。"""
    def b64_lines(n_lines: int) -> list[str]:
        return ["".join(rng.choice(_B64) for _ in range(64)) for _ in range(n_lines)]

    encryption = "aes256-cbc" if encrypted else "none"
    lines = [
        f"PuTTY-User-Key-File-{version}: ssh-rsa",
        f"Encryption: {encryption}",
        f"Comment: rsa-key-{rng.randrange(10**8)}",
        "Public-Lines: 2", *b64_lines(2),
    ]
    if version == 3 and encrypted:
        lines += ["Key-Derivation: Argon2id", "Argon2-Memory: 8192", "Argon2-Passes: 13",
                  "Argon2-Parallelism: 1", "Argon2-Salt: " + rng.randbytes(16).hex()]
    lines += ["Private-Lines: 3", *b64_lines(3)]
    lines.append("Private-MAC: " + rng.randbytes(32 if version == 3 else 20).hex())
    return newline.join(lines)


# --- A2〜A4 ---------------------------------------------------------------
#
# 接頭辞は文字列の連結で作る（実在のトークンに見える文字列をリポジトリに置かないため）。
# 乱数の値が、ルールの除外条件（プレースホルダの語、連続した並び）に偶然当たらないよう、引き直す。

_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_UPPER_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_URLSAFE = _ALNUM + "_-"
_AVOID = ("xxxx", "your", "example", "sample", "dummy", "redacted", "changeme", "replace", "placeholder")
_PASSWORD_SYMBOLS = "!#+-?^~"


def _looks_accidental(value: str) -> bool:
    low = value.lower()
    if any(w in low for w in _AVOID):
        return True
    run = 1
    for a, b in zip(low, low[1:]):
        run = run + 1 if ord(b) - ord(a) == 1 else 1
        if run >= 5:
            return True
    return False


def random_chars(rng: random.Random, n: int, alphabet: str = _ALNUM) -> str:
    """乱数の文字列。英数字の場合は、数字・大文字・小文字をそれぞれ1文字以上含める。"""
    while True:
        value = "".join(rng.choice(alphabet) for _ in range(n))
        if _looks_accidental(value):
            continue
        if alphabet == _ALNUM and not (any(c.isdigit() for c in value) and any(c.isupper() for c in value)
                                       and any(c.islower() for c in value)):
            continue
        return value


def _digits(rng: random.Random, n: int) -> str:
    return str(rng.randrange(1, 10)) + "".join(rng.choice("0123456789") for _ in range(n - 1))


# 種類 -> ルールID
PROVIDER_RULES = {
    "github_classic": "R-A2-GITHUB-PAT",
    "github_fine": "R-A2-GITHUB-PAT",
    "github_oauth": "R-A2-GITHUB-TOKEN",
    "github_app_user": "R-A2-GITHUB-TOKEN",
    "github_app_server": "R-A2-GITHUB-TOKEN",
    "github_refresh": "R-A2-GITHUB-TOKEN",
    "gitlab": "R-A2-GITLAB-PAT",
    "aws_akia": "R-A2-AWS-ACCESS-KEY-ID",
    "aws_asia": "R-A2-AWS-ACCESS-KEY-ID",
    "slack_bot": "R-A2-SLACK-TOKEN",
    "slack_user": "R-A2-SLACK-TOKEN",
    "slack_webhook": "R-A2-SLACK-WEBHOOK",
    "discord_webhook": "R-A2-DISCORD-WEBHOOK",
    "stripe_secret": "R-A2-STRIPE-SECRET-KEY",
    "stripe_restricted": "R-A2-STRIPE-SECRET-KEY",
    "google": "R-A2-GOOGLE-API-KEY",
    "openai_project": "R-A2-OPENAI-KEY",
    "openai_legacy": "R-A2-OPENAI-KEY",
    "anthropic": "R-A2-ANTHROPIC-KEY",
    "npm": "R-A2-NPM-TOKEN",
    "sendgrid": "R-A2-SENDGRID-KEY",
    "huggingface": "R-A2-HUGGINGFACE-TOKEN",
    "pypi": "R-A2-PYPI-TOKEN",
}


def fake_provider_token(rng: random.Random, kind: str) -> str:
    r = lambda n, alphabet=_ALNUM: random_chars(rng, n, alphabet)  # noqa: E731
    makers = {
        "github_classic": lambda: "gh" + "p_" + r(36),
        "github_fine": lambda: "github" + "_pat_" + r(22) + "_" + r(59),
        "github_oauth": lambda: "gh" + "o_" + r(36),
        "github_app_user": lambda: "gh" + "u_" + r(36),
        "github_app_server": lambda: "gh" + "s_" + r(36),
        "github_refresh": lambda: "gh" + "r_" + r(36),
        "gitlab": lambda: "glp" + "at-" + r(20),
        "aws_akia": lambda: "AK" + "IA" + r(16, _UPPER_DIGITS),
        "aws_asia": lambda: "AS" + "IA" + r(16, _UPPER_DIGITS),
        "slack_bot": lambda: "xo" + "xb-" + _digits(rng, 12) + "-" + _digits(rng, 13) + "-" + r(24),
        "slack_user": lambda: "xo" + "xp-" + _digits(rng, 12) + "-" + _digits(rng, 13) + "-" + r(32),
        "slack_webhook": lambda: ("https://hooks." + "slack.com/services/T" + r(10, _UPPER_DIGITS)
                                  + "/B" + r(10, _UPPER_DIGITS) + "/" + r(24)),
        "discord_webhook": lambda: ("https://discord.com/api/" + "webhooks/" + _digits(rng, 18)
                                    + "/" + r(68, _URLSAFE)),
        "stripe_secret": lambda: "sk" + "_live_" + r(24),
        "stripe_restricted": lambda: "rk" + "_live_" + r(24),
        "google": lambda: "AI" + "za" + r(35, _URLSAFE),
        "openai_project": lambda: "sk-" + "proj-" + r(48, _URLSAFE),
        "openai_legacy": lambda: "sk-" + r(20) + "T3Blbk" + "FJ" + r(20),
        "anthropic": lambda: "sk-" + "ant-" + "api03-" + r(93, _URLSAFE) + "AA",
        "npm": lambda: "np" + "m_" + r(36),
        "sendgrid": lambda: "S" + "G." + r(22, _URLSAFE) + "." + r(43, _URLSAFE),
        "huggingface": lambda: "h" + "f_" + r(34),
        "pypi": lambda: "pypi-" + "AgEIcHlwaS5vcmc" + r(60, _URLSAFE),
    }
    while True:
        token = makers[kind]()
        if not _looks_accidental(token):
            return token


def fake_secret(rng: random.Random, length: int = 32) -> str:
    """A3 用の汎用の秘密の値（英数字。エントロピーは約5ビット/文字）。"""
    return random_chars(rng, length)


def fake_password(rng: random.Random, length: int = 14) -> str:
    """A4 用のパスワード。英数字と記号を含み、識別子には見えない。区切り文字（: / @ 引用符 空白）は含まない。"""
    while True:
        value = random_chars(rng, length, _ALNUM + _PASSWORD_SYMBOLS)
        if any(c.isdigit() for c in value) and any(c in _PASSWORD_SYMBOLS for c in value):
            return value
