"""B群・E群のテスト用に、個人情報に似た形式の架空の値を実行時に生成する（要件定義書 9章、Q13）。

値は乱数で作るため、実在の人物の情報とは関係がない。リポジトリには保存しない。
電話番号は日本に公式の架空番号帯があるか未確認のため（Q13）、番号の形だけを乱数で作る。
"""

from __future__ import annotations

import random
import string

_LOWER = string.ascii_lowercase


def _letters(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_LOWER) for _ in range(n))


def _digits(rng: random.Random, n: int, first_nonzero: bool = False) -> str:
    head = str(rng.randint(1, 9)) if first_nonzero else str(rng.randint(0, 9))
    return head + "".join(str(rng.randint(0, 9)) for _ in range(n - 1))


def fake_email(rng: random.Random, tld: str = "jp") -> str:
    """予約ドメインやnoreply系に当たらない、架空のメールアドレス。"""
    return f"{_letters(rng, 7)}{rng.randint(10, 99)}@{_letters(rng, 8)}.{tld}"


def fake_mobile(rng: random.Random, sep: str = "-", prefix: str | None = None) -> str:
    """携帯電話・IP電話の形式（3-4-4桁）。"""
    prefix = prefix or rng.choice(["070", "080", "090"])
    return sep.join([prefix, _digits(rng, 4), _digits(rng, 4)])


def fake_fixed_parts(rng: random.Random, area_len: int | None = None) -> tuple[str, str, str]:
    """固定電話の形式（市外局番、市内局番、加入者番号）。市外局番と市内局番の合計は6桁。

    市外局番の2桁目は 2〜4、6 に限り、3桁目以降と市内局番の先頭は 0 にしない
    （IP電話、携帯電話、フリーダイヤル（0120 など）の番号帯と重ならないようにするため）。
    """
    area_len = area_len or rng.randint(2, 5)
    area = "0" + rng.choice("2346") + "".join(str(rng.randint(1, 9)) for _ in range(area_len - 2))
    local = _digits(rng, 6 - area_len, first_nonzero=True)
    return area, local, _digits(rng, 4)


def fake_fixed(rng: random.Random, sep: str = "-", area_len: int | None = None) -> str:
    return sep.join(fake_fixed_parts(rng, area_len))


def fake_birthdate(rng: random.Random) -> tuple[int, int, int]:
    """1950〜2009年の日付（年、月、日）。日は28日までにして、どの月でも正しい日付にする。"""
    return rng.randint(1950, 2009), rng.randint(1, 12), rng.randint(1, 28)


def fake_username(rng: random.Random) -> str:
    """架空のOSユーザー名（英小文字9文字）。"""
    return _letters(rng, 9)


def fake_global_ipv4(rng: random.Random) -> str:
    """除外範囲、プライベート、公開DNSに当たらないグローバルIPv4アドレス。

    第1オクテットを 11〜99（10 を除く）、または 101〜126 から選ぶ。この範囲は除外する範囲とプライベートの範囲
    （100.64.0.0/10 を含む）のどれとも重ならない。8 と 9 を使わないので公開DNSとも一致しない。
    """
    first = rng.choice([*range(11, 100), *range(101, 127)])
    return ".".join(str(n) for n in (first, rng.randint(0, 255), rng.randint(0, 255), rng.randint(1, 254)))


def fake_private_ipv4(rng: random.Random) -> str:
    kind = rng.randrange(3)
    if kind == 0:
        head = (10, rng.randint(0, 255))
    elif kind == 1:
        head = (172, rng.randint(16, 31))
    else:
        head = (192, 168)
    return ".".join(str(n) for n in (*head, rng.randint(0, 255), rng.randint(1, 254)))
