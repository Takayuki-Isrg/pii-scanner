"""aggregator のテスト（FR-23、FR-25、6.2節の並び順、NFR-05）。"""

import itertools

from pii_scanner.aggregator import aggregate
from pii_scanner.models import Category, Confidence, Finding, Source


def _finding(**overrides):
    values = dict(
        path="src/a.py",
        line_start=10,
        line_end=10,
        column=5,
        category=Category.A3_GENERIC_SECRET,
        rule_id="R-A3",
        confidence=Confidence.MEDIUM,
        source=Source.RULE,
        reason="テスト用の理由",
    )
    values.update(overrides)
    return Finding(**values)


def test_empty():
    assert aggregate([]) == ()


def test_returns_tuple_and_accepts_iterator():
    result = aggregate(iter([_finding()]))
    assert isinstance(result, tuple)
    assert result == (_finding(),)


def test_different_places_are_not_merged():
    # 同じ行でも列が違えば別の検出（FR-23）
    findings = [
        _finding(column=5),
        _finding(column=30),
        _finding(line_start=11, line_end=11),
        _finding(path="src/b.py"),
    ]
    assert len(aggregate(findings)) == 4


def test_exact_duplicates_are_merged():
    assert aggregate([_finding(), _finding()]) == (_finding(),)


def test_merge_across_categories_prefers_higher_confidence():
    low = _finding(category=Category.B2_PHONE, rule_id="R-B2", confidence=Confidence.LOW)
    high = _finding(category=Category.A2_PROVIDER_TOKEN, rule_id="R-Z", confidence=Confidence.HIGH)
    mid = _finding(category=Category.A3_GENERIC_SECRET, rule_id="R-A", confidence=Confidence.MEDIUM)
    for order in itertools.permutations([low, high, mid]):
        assert aggregate(order) == (high,)


def test_same_confidence_prefers_longer_line_range():
    short = _finding(rule_id="R-A", line_end=10)
    long = _finding(rule_id="R-Z", line_end=39)
    for order in itertools.permutations([short, long]):
        assert aggregate(order) == (long,)


def test_same_confidence_and_range_prefers_smaller_rule_id():
    a = _finding(rule_id="R-A3-AAA")
    b = _finding(rule_id="R-A3-BBB")
    for order in itertools.permutations([a, b]):
        assert aggregate(order) == (a,)


def test_confidence_beats_line_range():
    long_low = _finding(rule_id="R-A", line_end=50, confidence=Confidence.LOW)
    short_high = _finding(rule_id="R-Z", confidence=Confidence.HIGH)
    assert aggregate([long_low, short_high]) == (short_high,)


def test_unsuppressed_is_preferred_over_suppressed():
    # allowlist を先に適用した場合でも、抑制されていない検出を隠さない
    suppressed = _finding(rule_id="R-A", confidence=Confidence.HIGH, suppressed_by="e")
    plain = _finding(rule_id="R-Z", confidence=Confidence.LOW)
    for order in itertools.permutations([suppressed, plain]):
        assert aggregate(order) == (plain,)


def test_full_tie_is_deterministic():
    a = _finding(category=Category.B1_EMAIL, reason="理由A")
    b = _finding(category=Category.A3_GENERIC_SECRET, reason="理由B")
    results = {aggregate(order) for order in itertools.permutations([a, b])}
    assert len(results) == 1


def test_sort_order_path_line_column_rule_id():
    findings = [
        _finding(path="src/b.py", line_start=1, line_end=1, column=1, rule_id="R-1"),
        _finding(path="src/a.py", line_start=20, line_end=20, column=1, rule_id="R-1"),
        _finding(path="src/a.py", line_start=3, line_end=3, column=9, rule_id="R-1"),
        _finding(path="src/a.py", line_start=3, line_end=3, column=2, rule_id="R-2"),
        _finding(path="LICENSE", line_start=5, line_end=5, column=1, rule_id="R-1"),
        _finding(path="docs/setup.md", line_start=7, line_end=7, column=15, rule_id="R-1"),
    ]
    result = aggregate(findings)
    assert [(f.path, f.line_start, f.column) for f in result] == [
        ("LICENSE", 5, 1),
        ("docs/setup.md", 7, 15),
        ("src/a.py", 3, 2),
        ("src/a.py", 3, 9),
        ("src/a.py", 20, 1),
        ("src/b.py", 1, 1),
    ]


def test_line_numbers_sort_numerically():
    findings = [_finding(line_start=n, line_end=n) for n in (100, 9, 20)]
    assert [f.line_start for f in aggregate(findings)] == [9, 20, 100]


def test_input_order_does_not_change_output():
    findings = [
        _finding(column=1, rule_id="R-B", confidence=Confidence.LOW),
        _finding(column=1, rule_id="R-A", confidence=Confidence.LOW),
        _finding(column=2),
        _finding(path="x", column=1),
    ]
    results = {aggregate(order) for order in itertools.permutations(findings)}
    assert len(results) == 1
