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
