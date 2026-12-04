"""canary の漏えい確認の仕組みのテスト。"""

import pytest

from support.leaks import Leak, find_leaks

CANARIES = ["CANARY-0123456789", "ZZTOP-abcdefghij"]


def test_no_leak():
    assert find_leaks({"report": "行 12 列 11 理由: 形式に一致した"}, CANARIES, 4) == []


def test_full_head_and_tail_matches():
    outputs = {
        "report": "x CANARY-0123456789 x",
        "stdout": "prefix ZZTO only",
        "stderr": "ends with ghij",
    }
    assert find_leaks(outputs, CANARIES, 4) == [
        Leak("report", 0, "full"),
        Leak("stdout", 1, "head"),
        Leak("stderr", 1, "tail"),
    ]


def test_result_does_not_contain_canary_values():
    leaks = find_leaks({"report": CANARIES[0]}, CANARIES, 4)
    assert all(CANARIES[0] not in repr(leak) for leak in leaks)


def test_partial_check_skipped_for_short_canary():
    assert find_leaks({"report": "abc"}, ["abc"], 4) == [Leak("report", 0, "full")]
    assert find_leaks({"report": "ab"}, ["abc"], 4) == []


def test_partial_len_must_be_positive():
    with pytest.raises(ValueError):
        find_leaks({}, CANARIES, 0)


def test_middle_fragment_is_detected():
    # 先頭・末尾ではない途中の断片も漏えいとして扱う
    assert find_leaks({"report": "x 3456 x"}, CANARIES, 4) == [Leak("report", 0, "middle")]
    assert find_leaks({"report": "x 345 x"}, CANARIES, 4) == []
