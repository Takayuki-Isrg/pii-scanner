"""allowlist のテスト（FR-51、FR-53、FR-54、D14、AC-14、AC-15）。"""

from pii_scanner.allowlist import apply_allowlist
from pii_scanner.config import AllowEntry
from pii_scanner.models import Category, Confidence, Finding, Source


def _finding(**overrides):
    values = dict(
        path="LICENSE",
        line_start=3,
        line_end=3,
        column=20,
        category=Category.B1_EMAIL,
        rule_id="R-B1-EMAIL",
        confidence=Confidence.HIGH,
        source=Source.RULE,
        reason="テスト用の理由",
    )
    values.update(overrides)
    return Finding(**values)


def test_no_entries_leaves_findings_unchanged():
    findings = [_finding(), _finding(line_start=4, line_end=4)]
    assert apply_allowlist(findings, []) == findings


def test_match_by_path_and_category():
    entry = AllowEntry("author-contact", "LICENSE", Category.B1_EMAIL, None)
    [f] = apply_allowlist([_finding()], [entry])
    assert f.suppressed_by == "author-contact"


def test_match_by_path_and_rule_id():
    entry = AllowEntry("e", "LICENSE", None, "R-B1-EMAIL")
    [f] = apply_allowlist([_finding()], [entry])
    assert f.suppressed_by == "e"


def test_both_category_and_rule_id_must_match():
    entry = AllowEntry("e", "LICENSE", Category.B1_EMAIL, "R-B1-EMAIL")
    findings = [
        _finding(),
        _finding(rule_id="R-B1-OTHER"),
        _finding(category=Category.B2_PHONE),
    ]
    result = apply_allowlist(findings, [entry])
    assert [f.suppressed_by for f in result] == ["e", None, None]


def test_path_must_match_exactly():
    entry = AllowEntry("e", "docs/a.md", Category.B1_EMAIL, None)
    findings = [
        _finding(path="docs/a.md"),
        _finding(path="docs/a.md.bak"),
        _finding(path="other/docs/a.md"),
        _finding(path="Docs/a.md"),
        _finding(path="docs"),
    ]
    result = apply_allowlist(findings, [entry])
    assert [f.suppressed_by for f in result] == ["e", None, None, None, None]


def test_other_category_in_same_file_is_not_suppressed():
    entry = AllowEntry("e", "LICENSE", Category.B1_EMAIL, None)
    [f] = apply_allowlist([_finding(category=Category.A4_PASSWORD, rule_id="R-A4")], [entry])
    assert f.suppressed_by is None


def test_first_matching_entry_wins():
    entries = [
        AllowEntry("no-match", "other", Category.B1_EMAIL, None),
        AllowEntry("first", "LICENSE", None, "R-B1-EMAIL"),
        AllowEntry("second", "LICENSE", Category.B1_EMAIL, None),
    ]
    [f] = apply_allowlist([_finding()], entries)
    assert f.suppressed_by == "first"


def test_findings_are_never_dropped_and_order_is_kept():
    entry = AllowEntry("e", "LICENSE", Category.B1_EMAIL, None)
    findings = [
        _finding(path="z.txt"),
        _finding(),
        _finding(path="a.txt"),
        _finding(line_start=9, line_end=9),
    ]
    result = apply_allowlist(iter(findings), [entry])
    assert len(result) == len(findings)
    assert [(f.path, f.line_start) for f in result] == [(f.path, f.line_start) for f in findings]
    assert [f.suppressed_by for f in result] == [None, "e", None, "e"]


def test_only_suppressed_by_changes():
    entry = AllowEntry("e", "LICENSE", Category.B1_EMAIL, None)
    original = _finding()
    [f] = apply_allowlist([original], [entry])
    assert f == _finding(suppressed_by="e")
    assert original.suppressed_by is None  # 元の検出結果は変更しない


def test_already_suppressed_finding_keeps_its_entry():
    entry = AllowEntry("new", "LICENSE", Category.B1_EMAIL, None)
    [f] = apply_allowlist([_finding(suppressed_by="old")], [entry])
    assert f.suppressed_by == "old"


def test_entry_without_category_and_rule_id_never_matches():
    # config で拒否するが、直接作られた場合にも一括抑制にならないこと（FR-53）
    entry = AllowEntry("blanket", "LICENSE", None, None)
    [f] = apply_allowlist([_finding()], [entry])
    assert f.suppressed_by is None
