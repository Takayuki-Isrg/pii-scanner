"""models のテスト。M1 を構造で守れていることを確認する。"""

import dataclasses

import pytest

from pii_scanner.models import Category, Confidence, Finding, Source, Unscanned


def _finding(**overrides):
    values = dict(
        path="src/config.py",
        line_start=12,
        line_end=12,
        column=11,
        category=Category.A2_PROVIDER_TOKEN,
        rule_id="R-TEST",
        confidence=Confidence.HIGH,
        source=Source.RULE,
        reason="テスト用の理由",
    )
    values.update(overrides)
    return Finding(**values)


def test_finding_has_no_field_for_detected_value():
    # フィールドを追加するときは、検出値・その一部・ハッシュ・長さを持たないことを
    # 確認したうえで、この一覧を更新する（M1、FR-40〜42）。
    names = {f.name for f in dataclasses.fields(Finding)}
    assert names == {
        "path", "line_start", "line_end", "column", "category",
        "rule_id", "confidence", "source", "reason", "suppressed_by",
        "location",  # 本文かファイル名か（3-2）。値ではなく場所の種類だけを持つ
    }


def test_finding_cannot_get_extra_attributes():
    f = _finding()
    with pytest.raises((AttributeError, TypeError)):
        f.value = "x"  # slots と frozen により、値を後から持たせられない


def test_finding_is_immutable():
    f = _finding()
    with pytest.raises(dataclasses.FrozenInstanceError):
        f.line_start = 1


@pytest.mark.parametrize(
    "overrides",
    [dict(line_start=0), dict(column=0), dict(line_start=5, line_end=4)],
)
def test_finding_rejects_invalid_position(overrides):
    with pytest.raises(ValueError):
        _finding(**overrides)


def test_finding_accepts_multiline_range():
    f = _finding(line_start=12, line_end=39)
    assert (f.line_start, f.line_end) == (12, 39)


def test_categories_are_phase1_only():
    # B4・B5（Phase 2）と C1（MVP 対象外、D3）は含めない
    assert {c.value for c in Category} == {
        "A1_PRIVATE_KEY", "A2_PROVIDER_TOKEN", "A3_GENERIC_SECRET", "A4_PASSWORD",
        "A5_JWT", "B1_EMAIL", "B2_PHONE", "B3_BIRTHDATE", "B6_CARD_NUMBER",
        "E1_USER_PATH", "E2_IP_ADDRESS",
    }


def test_scan_result_has_no_field_for_detected_values_or_absolute_paths():
    from pii_scanner.models import ScanResult
    # 検出値や絶対パス（ユーザー名を含む）を持たせない。追加時は M1・6.2節を確認して更新する
    assert {f.name for f in dataclasses.fields(ScanResult)} == {
        "target_name", "started_at", "tool_version", "files_scanned",
        "files_excluded_by_gitignore", "git_used", "findings", "unscanned",
        "ignored_sensitive",  # 3-6。対象フォルダからの相対パス（伏せ字済み）だけを持つ
    }


def test_settings_reject_invalid_limits():
    from pii_scanner.models import ReadLimits
    with pytest.raises(ValueError):
        ReadLimits(max_file_bytes=0)


def test_unscanned_line_is_optional_and_validated():
    assert Unscanned(path="a.bin", reason="バイナリ").line is None
    with pytest.raises(ValueError):
        Unscanned(path="a.txt", reason="行が長い", line=0)
