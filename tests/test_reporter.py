"""reporter のテスト（6章、FR-40〜42、FR-51、FR-62、FR-64、AC-10、AC-11、AC-14、AC-15、AC-19）。"""

import dataclasses
import re
import unicodedata
from datetime import datetime

import pytest

from pii_scanner.models import Category, Confidence, Finding, ScanResult, Source, Unscanned
from pii_scanner.reporter import render_report

SECTION_TITLES = [
    " PII・機密情報スキャンレポート",
    " 1. サマリ",
    " 2. 検出結果（ファイル単位）",
    " 3. 抑制済みの検出結果（allowlistに一致）",
    " 4. 未検査",
    " 5. .gitignoreにより対象外のうち、機密情報を含みやすい名前のファイル（中身は検査していない）",  # 3-6
    " 6. 制約事項",
]

ALWAYS_CONSTRAINTS = [
    "- Gitの履歴（過去のコミット）は検査していない。",
    "- PDF、Office文書、画像、アーカイブは検査していない。",
    "- 氏名と住所は、このバージョンでは検査していない（LLM検出が無効のため）。",
    "- クレジットカード番号は、このバージョンでは検査していない。",
    "- 検出が0件でも、機密情報がないことを保証するものではない。",
]
NO_GIT_MARK = "Gitリポジトリではないため、.gitignoreを適用していない"


def _finding(path="src/config.py", line=12, column=11, **overrides):
    values = dict(
        path=path,
        line_start=line,
        line_end=line,
        column=column,
        category=Category.A2_PROVIDER_TOKEN,
        rule_id="R-A2-GITHUB-PAT",
        confidence=Confidence.HIGH,
        source=Source.RULE,
        reason="GitHubのトークンの形式に一致した",
    )
    values.update(overrides)
    return Finding(**values)


def _result(findings=(), unscanned=(), **overrides):
    values = dict(
        target_name="my-project",
        started_at=datetime(2026, 11, 17, 10, 30, 0),
        tool_version="0.1.0",
        files_scanned=42,
        files_excluded_by_gitignore=7,
        git_used=True,
        findings=tuple(findings),
        unscanned=tuple(unscanned),
    )
    values.update(overrides)
    return ScanResult(**values)


def _sample_findings():
    return [
        _finding("src/config.py", 12, 11),
        _finding(
            "src/config.py", 18, 14,
            category=Category.A4_PASSWORD, rule_id="R-A4-ASSIGNMENT",
            confidence=Confidence.MEDIUM, reason="パスワードを表すキー名に値が代入されている",
        ),
        _finding(
            "src/config.py", 40, 9,
            category=Category.E1_USER_PATH, rule_id="R-E1-WINDOWS-USER-PATH",
            reason="OSユーザー名を含むWindowsの絶対パスである",
        ),
        _finding(
            "docs/setup.md", 7, 15,
            category=Category.B1_EMAIL, rule_id="R-B1-EMAIL", reason="メールアドレスの形式に一致した",
        ),
        _finding(
            "LICENSE", 3, 20,
            category=Category.B1_EMAIL, rule_id="R-B1-EMAIL", reason="メールアドレスの形式に一致した",
            suppressed_by="author-contact",
        ),
    ]


def _sample_unscanned():
    return [
        Unscanned("data/export.csv", "UTF-8として読めないため検査していない"),
        Unscanned("assets/logo.png", "バイナリファイルのため検査していない"),
        Unscanned("src/min.js", "行が長すぎるため検査していない", line=3),
    ]


def _section(report, number):
    """番号つきセクションの本文（区切り線の後から次の区切り線の前まで）を返す。"""
    titles = {1: " 1. サマリ", 2: " 2. 検出結果（ファイル単位）",
              3: " 3. 抑制済みの検出結果（allowlistに一致）", 4: " 4. 未検査",
              5: " 5. .gitignoreにより対象外のうち、機密情報を含みやすい名前のファイル（中身は検査していない）", 6: " 6. 制約事項"}
    lines = report.splitlines()
    start = lines.index(titles[number]) + 2
    end = len(lines)
    for i in range(start, len(lines)):
        if lines[i] == "-" * 64:
            end = i - 1  # 区切り線の前の空行も除く
            break
    return lines[start:end]


# --- 構成 -----------------------------------------------------------------


def test_section_order():
    report = render_report(_result(_sample_findings(), _sample_unscanned()))
    lines = report.splitlines()
    positions = [lines.index(t) for t in SECTION_TITLES]
    assert positions == sorted(positions)


def test_header():
    report = render_report(_result())
    lines = report.splitlines()
    assert lines[0] == "=" * 64
    assert "実行日時      : 2026-11-17 10:30:00" in lines
    assert "対象フォルダ  : my-project" in lines
    assert "ツール        : pii-scanner 0.1.0" in lines
    assert "LLM検出       : 無効" in lines


@pytest.mark.parametrize(
    "name", ["C:\\Users\\someone\\my-project", "/home/someone/my-project", "/home/someone/my-project/"]
)
def test_header_shows_only_folder_name_even_if_path_is_given(name):
    report = render_report(_result(target_name=name))
    assert "対象フォルダ  : my-project" in report.splitlines()
    assert "someone" not in report


def test_report_ends_with_newline():
    assert render_report(_result()).endswith("\n")


# --- サマリ ---------------------------------------------------------------


def test_summary_counts():
    summary = _section(render_report(_result(_sample_findings(), _sample_unscanned())), 1)
    assert summary[:6] == [
        "スキャンしたファイル       : 42",
        ".gitignoreにより対象外     : 7",
        "検出があったファイル       : 2",
        "検出件数（抑制済みを除く） : 4",
        "抑制済み件数               : 1",
        "未検査件数                 : 3",
    ]
    assert summary[7:] == [
        "カテゴリ別の検出件数（抑制済みを除く）",
        "  A2_PROVIDER_TOKEN   1",
        "  A4_PASSWORD         1",
        "  B1_EMAIL            1",
        "  E1_USER_PATH        1",
    ]


def test_category_counts_exclude_suppressed_and_follow_category_order():
    findings = [
        _finding("a", 1, category=Category.E2_IP_ADDRESS, rule_id="R-E2"),
        _finding("a", 2, category=Category.A1_PRIVATE_KEY, rule_id="R-A1"),
        _finding("a", 3, category=Category.E2_IP_ADDRESS, rule_id="R-E2"),
        _finding("a", 4, category=Category.B2_PHONE, rule_id="R-B2", suppressed_by="x"),
    ]
    summary = _section(render_report(_result(findings)), 1)
    cat_lines = summary[summary.index("カテゴリ別の検出件数（抑制済みを除く）") + 1:]
    assert cat_lines == ["  A1_PRIVATE_KEY      1", "  E2_IP_ADDRESS       2"]


def test_file_with_only_suppressed_findings_is_not_counted_as_file_with_findings():
    findings = [_finding("a.txt", 1, suppressed_by="x"), _finding("b.txt", 1)]
    assert "検出があったファイル       : 1" in render_report(_result(findings)).splitlines()


# --- 検出結果 -------------------------------------------------------------


def test_findings_section_layout():
    section = _section(render_report(_result(_sample_findings())), 2)
    assert section == [
        "[1] docs/setup.md    検出 1件（高 1 / 中 0 / 低 0）",
        "",
        "  #1  行 7   列 15  B1_EMAIL  確信度: 高  検出元: rule",
        "      ルール: R-B1-EMAIL",
        "      理由  : メールアドレスの形式に一致した",
        "",
        "[2] src/config.py    検出 3件（高 2 / 中 1 / 低 0）",
        "",
        "  #1  行 12  列 11  A2_PROVIDER_TOKEN  確信度: 高  検出元: rule",
        "      ルール: R-A2-GITHUB-PAT",
        "      理由  : GitHubのトークンの形式に一致した",
        "",
        "  #2  行 18  列 14  A4_PASSWORD  確信度: 中  検出元: rule",
        "      ルール: R-A4-ASSIGNMENT",
        "      理由  : パスワードを表すキー名に値が代入されている",
        "",
        "  #3  行 40  列 9   E1_USER_PATH  確信度: 高  検出元: rule",
        "      ルール: R-E1-WINDOWS-USER-PATH",
        "      理由  : OSユーザー名を含むWindowsの絶対パスである",
    ]


def test_multiline_finding_shows_line_range():
    f = _finding("keys/id", 12, 1, line_end=39, category=Category.A1_PRIVATE_KEY, rule_id="R-A1")
    section = _section(render_report(_result([f])), 2)
    assert section[2].startswith("  #1  行 12-39  列 1   A1_PRIVATE_KEY")


def test_confidence_counts_per_file():
    findings = [
        _finding("a", 1, confidence=Confidence.HIGH),
        _finding("a", 2, confidence=Confidence.LOW),
        _finding("a", 3, confidence=Confidence.LOW),
        _finding("a", 4, confidence=Confidence.MEDIUM, suppressed_by="x"),
    ]
    section = _section(render_report(_result(findings)), 2)
    assert section[0] == "[1] a    検出 3件（高 1 / 中 0 / 低 2）"


def test_files_and_findings_are_sorted_even_if_input_is_not():
    # AC-10: ファイルの下に行番号順に並ぶ。ファイルは相対パスの昇順（6.2節）
    findings = [
        _finding("z.py", 1),
        _finding("a.py", 100),
        _finding("a.py", 9, column=7),
        _finding("a.py", 9, column=2),
        _finding("m/b.py", 5),
    ]
    section = _section(render_report(_result(findings)), 2)
    headers = [line for line in section if line.startswith("[")]
    assert headers == [
        "[1] a.py    検出 3件（高 3 / 中 0 / 低 0）",
        "[2] m/b.py    検出 1件（高 1 / 中 0 / 低 0）",
        "[3] z.py    検出 1件（高 1 / 中 0 / 低 0）",
    ]
    entries = [line for line in section if line.startswith("  #")]
    locs = [re.match(r"  #(\d+)\s+行 (\S+)\s+列 (\S+)", line).groups() for line in entries]
    assert locs[:3] == [("1", "9", "2"), ("2", "9", "7"), ("3", "100", "11")]


def test_entry_numbers_are_aligned_with_ten_or_more_findings():
    findings = [_finding("a", n) for n in range(1, 11)]
    entries = [l for l in _section(render_report(_result(findings)), 2) if l.startswith("  #")]
    assert entries[0].startswith("  #1   行 1   列 11")
    assert entries[9].startswith("  #10  行 10  列 11")


def test_each_finding_has_path_line_category_reason():
    # AC-11、M4
    report = render_report(_result(_sample_findings()))
    for f in _sample_findings():
        assert f.path in report
        assert f.category.value in report
        assert f.reason in report
        assert f"行 {f.line_start}" in report


# --- 抑制済み（AC-14、AC-15） ---------------------------------------------


def test_suppressed_section_layout():
    section = _section(render_report(_result(_sample_findings())), 3)
    assert section == [
        "[1] LICENSE    抑制済み 1件",
        "",
        "  #1  行 3   列 20  B1_EMAIL  検出元: rule",
        "      ルール   : R-B1-EMAIL",
        "      allowlist: author-contact",
    ]


def test_suppressed_findings_do_not_appear_in_findings_section():
    findings = [
        _finding("same.py", 1, rule_id="R-SHOWN"),
        _finding("same.py", 2, rule_id="R-HIDDEN", suppressed_by="entry-1"),
        _finding("only-suppressed.py", 1, rule_id="R-HIDDEN", suppressed_by="entry-2"),
    ]
    report = render_report(_result(findings))
    found = "\n".join(_section(report, 2))
    supp = "\n".join(_section(report, 3))
    assert "R-HIDDEN" not in found
    assert "only-suppressed.py" not in found
    assert "[1] same.py    検出 1件" in found
    assert "[1] only-suppressed.py    抑制済み 1件" in supp
    assert "[2] same.py    抑制済み 1件" in supp
    assert "allowlist: entry-1" in supp and "allowlist: entry-2" in supp


def test_suppressed_count_matches_suppressed_section():
    findings = [_finding("a", n, suppressed_by=f"e{n % 2}") for n in range(1, 6)] + [_finding("b", 1)]
    report = render_report(_result(findings))
    entries = [l for l in _section(report, 3) if l.startswith("  #")]
    assert len(entries) == 5
    assert "抑制済み件数               : 5" in report.splitlines()
    assert "検出件数（抑制済みを除く） : 1" in report.splitlines()


# --- 未検査 ---------------------------------------------------------------


def test_unscanned_section_sorted_with_reason_and_line():
    section = _section(render_report(_result(unscanned=_sample_unscanned())), 4)
    assert section == [
        "  assets/logo.png  バイナリファイルのため検査していない",
        "  data/export.csv  UTF-8として読めないため検査していない",
        "  src/min.js  行 3  行が長すぎるため検査していない",
    ]


def test_unscanned_lines_in_same_file_sort_numerically():
    items = [Unscanned("a", "r", line=10), Unscanned("a", "r", line=2), Unscanned("a", "r")]
    section = _section(render_report(_result(unscanned=items)), 4)
    assert [l.split()[0:3] for l in section] == [["a", "r"], ["a", "行", "2"], ["a", "行", "10"]]


# --- 制約事項 -------------------------------------------------------------


def test_constraints_always_present():
    section = _section(render_report(_result()), 6)
    assert section == ALWAYS_CONSTRAINTS


def test_constraints_include_no_git_note_when_git_not_used():
    section = _section(render_report(_result(git_used=False)), 6)
    assert any(NO_GIT_MARK in line for line in section)
    for c in ALWAYS_CONSTRAINTS:
        assert c in section


def test_no_git_note_absent_when_git_used():
    assert NO_GIT_MARK not in render_report(_result(git_used=True))


# --- 0件（FR-62、AC-19） --------------------------------------------------


def test_zero_findings_report_has_all_sections():
    report = render_report(_result(files_scanned=0, files_excluded_by_gitignore=0))
    lines = report.splitlines()
    for t in SECTION_TITLES:
        assert t in lines
    assert "検出件数（抑制済みを除く） : 0" in lines
    assert "抑制済み件数               : 0" in lines
    assert "未検査件数                 : 0" in lines
    assert _section(report, 1)[-1] == "  なし"
    assert _section(report, 2) == ["  検出なし"]
    assert _section(report, 3) == ["  なし"]
    assert _section(report, 4) == ["  なし"]
    assert "- 検出が0件でも、機密情報がないことを保証するものではない。" in lines


# --- 決定性と出力しない情報 -----------------------------------------------


def test_deterministic_except_timestamp():
    findings = _sample_findings()
    a = render_report(_result(findings, _sample_unscanned()))
    b = render_report(
        _result(list(reversed(findings)), list(reversed(_sample_unscanned())),
                started_at=datetime(2030, 1, 2, 3, 4, 5))
    )
    strip = lambda r: [l for l in r.splitlines() if not l.startswith("実行日時")]
    assert strip(a) == strip(b)
    assert "実行日時      : 2030-01-02 03:04:05" in b


def test_report_contains_no_line_end_column_or_length_fields():
    # 終了列・値の長さを表す欄がない（FR-42）
    report = render_report(_result(_sample_findings(), _sample_unscanned()))
    for word in ("長さ", "終了", "文字数", "値:", "値 :", "ハッシュ"):
        assert word not in report


def test_report_uses_only_finding_fields():
    # レポートに現れるルールIDは、渡した検出結果のものだけである
    findings = _sample_findings()
    report = render_report(_result(findings, _sample_unscanned()))
    allowed = set()
    for f in findings:
        allowed |= {f.path, f.rule_id, f.reason, f.category.value, f.suppressed_by or ""}
    for token in re.findall(r"R-[A-Z0-9-]+", report):
        assert token in allowed


def test_reporter_does_not_merge_same_place():
    # 同じ箇所の統合は aggregator の役割。reporter は渡されたものをすべて表示する
    f = _finding("a", 1)
    g = dataclasses.replace(f, rule_id="R-OTHER")
    section = _section(render_report(_result([f, g])), 2)
    assert section[0] == "[1] a    検出 2件（高 2 / 中 0 / 低 0）"

# --- ファイル名による行の偽装を防ぐ --------------------------------------------

_FORGING_NAMES = [
    "a\n  検出なし\nb.txt",        # 改行で偽の行を差し込む
    "a\r[1] fake.py.txt",          # 復帰
    "a\x1b[2Kb.txt",               # 端末の制御シーケンス
    "a\u202eb.txt",                # 双方向テキストの上書き
    "a\u2028b.txt",                # 行区切り
    "a\udcffb.txt",                # 復号できなかったバイト（サロゲート）
]


@pytest.mark.parametrize("name", _FORGING_NAMES)
def test_control_characters_in_paths_are_escaped(name):
    finding = _finding(path=name)
    suppressed = _finding(path=name, suppressed_by="ok")
    report = render_report(_result([finding, suppressed], [Unscanned(name, "理由")]))
    report.encode("utf-8")  # サロゲートが残っていれば書き出しで失敗する
    without_layout = report.replace("\n", "")
    unsafe = [ch for ch in name if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}]
    assert unsafe
    assert [ch for ch in unsafe if ch in without_layout] == []
    assert report.count("\n") == render_report(
        _result([_finding(path="x"), _finding(path="x", suppressed_by="ok")], [Unscanned("x", "理由")])
    ).count("\n")


def test_backslash_in_path_is_escaped_to_stay_unambiguous():
    report = render_report(_result([_finding(path="a\\nb.txt"), _finding(path="a\nb.txt")]))
    assert "a\\\\nb.txt" in report and "a\\x0ab.txt" in report


# --- .gitignoreで対象外のうち注意が必要なファイル（3-6） ------------------------

def test_ignored_sensitive_files_are_listed_separately_from_findings():
    report = render_report(_result(ignored_sensitive=("config/.env", "keys/id_rsa")))
    assert _section(report, 5)[:2] == ["  config/.env", "  keys/id_rsa"]
    assert "config/.env" not in "\n".join(_section(report, 2))  # 検出結果には入れない
    assert "検出件数（抑制済みを除く） : 0" in report.splitlines()


def test_ignored_sensitive_section_without_git():
    report = render_report(_result(git_used=False))
    assert _section(report, 5) == ["  対象外なし（Gitリポジトリではないため、.gitignoreを適用していない）"]


def test_ignored_sensitive_section_empty():
    assert _section(render_report(_result()), 5) == ["  なし"]
