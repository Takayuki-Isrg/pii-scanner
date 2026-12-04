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



