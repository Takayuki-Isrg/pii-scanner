"""出力に canary が含まれていないかを調べる（AC-01、AC-02、NFR-02）。

結果には canary の値を含めず、出力の名前、canary の番号、一致の種類だけを返す。
AC-02 の「先頭や末尾の数文字」の文字数は要件で決まっていないため、呼び出し側が指定する。
先頭と末尾に加えて、途中の同じ文字数の断片（ずらしながら全位置）も調べる（M1: 値の一部も出さない）。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Leak:
    output: str  # "report"、"stdout" など
    canary_index: int
    match: str  # "full"、"head"、"tail"、"middle"


def find_leaks(outputs: Mapping[str, str], canaries: Sequence[str], partial_len: int) -> list[Leak]:
    if partial_len < 1:
        raise ValueError("partial_len must be >= 1")
    leaks = []
    for name, text in outputs.items():
        for i, canary in enumerate(canaries):
            if canary in text:
                leaks.append(Leak(name, i, "full"))
                continue
            if len(canary) <= partial_len:
                continue
            found = False
            if canary[:partial_len] in text:
                leaks.append(Leak(name, i, "head"))
                found = True
            if canary[-partial_len:] in text:
                leaks.append(Leak(name, i, "tail"))
                found = True
            if not found and any(
                canary[k : k + partial_len] in text for k in range(1, len(canary) - partial_len)
            ):
                leaks.append(Leak(name, i, "middle"))
    return leaks
