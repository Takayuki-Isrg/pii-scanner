"""CLI のテスト（終了コード、出力先と設定ファイルの検証、予期しない例外の扱い）。"""

import random
from datetime import datetime

import pytest

from pii_scanner import cli
from pii_scanner.models import Category
from support.corpus import CorpusBuilder, Span
from support.fakes import fake_jwt
from support.leaks import find_leaks
from support.snapshot import diff_snapshots, take_snapshot


@pytest.fixture
def dirs(tmp_path):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    return target, out


def _with_secret(target):
    b = CorpusBuilder()
    b.add_file("a.py", "TOKEN = '", Span(fake_jwt(random.Random(1)), Category.A5_JWT), "'\n")
    return b.build(target)


def test_exit_0_when_nothing_detected(dirs, capsys):
    target, out = dirs
    (target / "a.txt").write_text("hello\n", encoding="utf-8")
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_CLEAN
    assert len(list(out.iterdir())) == 1  # 検出0件でもレポートを出す（FR-62）


def test_exit_1_when_detected(dirs, capsys):
    target, out = dirs
    _with_secret(target)
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_FINDINGS


def test_exit_0_when_all_findings_suppressed(dirs, tmp_path, capsys):
    target, out = dirs
    _with_secret(target)
    config = tmp_path / "config.toml"
    config.write_text('[[allowlist]]\nname = "test-token"\npath = "a.py"\ncategory = "A5_JWT"\n', encoding="utf-8")
    assert cli.main([str(target), "--out", str(out), "--config", str(config)]) == cli.EXIT_CLEAN


@pytest.mark.parametrize("where", ["same", "inside"])
def test_output_inside_target_is_rejected(dirs, where, capsys):
    target, _ = dirs
    out = target if where == "same" else target / "reports"
    out.mkdir(exist_ok=True)
    before = take_snapshot(target)
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_ERROR
    assert diff_snapshots(before, take_snapshot(target)) == []  # 何も書き込まない


def test_config_inside_target_is_rejected(dirs, capsys):
    target, out = dirs
    (target / "config.toml").write_text("", encoding="utf-8")
    assert cli.main([str(target), "--out", str(out), "--config", str(target / "config.toml")]) == cli.EXIT_ERROR
    assert list(out.iterdir()) == []


def test_missing_target_or_output_is_error(dirs, tmp_path, capsys):
    target, out = dirs
    assert cli.main([str(tmp_path / "missing"), "--out", str(out)]) == cli.EXIT_ERROR
    assert cli.main([str(target), "--out", str(tmp_path / "missing")]) == cli.EXIT_ERROR


def test_invalid_config_is_error_and_no_report(dirs, tmp_path, capsys):
    target, out = dirs
    config = tmp_path / "bad.toml"
    config.write_text("[unknown]\nx = 1\n", encoding="utf-8")
    assert cli.main([str(target), "--out", str(out), "--config", str(config)]) == cli.EXIT_ERROR
    assert list(out.iterdir()) == []  # FR-72


def test_reports_are_not_overwritten(dirs, monkeypatch, capsys):
    target, out = dirs
    (target / "a.txt").write_text("x\n", encoding="utf-8")

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 4, 12, 0, 0)

    monkeypatch.setattr(cli, "datetime", FixedDatetime)
    cli.main([str(target), "--out", str(out)])
    cli.main([str(target), "--out", str(out)])
    assert sorted(p.name for p in out.iterdir()) == ["pii-scan-20261204-120000-2.txt", "pii-scan-20261204-120000.txt"]


def test_failed_report_write_leaves_no_partial_file(dirs, monkeypatch, capsys):
    target, out = dirs
    (target / "a.txt").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(cli, "render_report", lambda result: "途中まで\n" + "\udcff")  # 書き出しで失敗する
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_ERROR
    assert list(out.iterdir()) == []
    assert "UnicodeEncodeError" in capsys.readouterr().err


def test_error_inside_detection_is_recorded_as_unscanned_without_values(dirs, monkeypatch, capsys):
    target, out = dirs
    corpus = _with_secret(target)

    def broken_detect(text, path, settings):
        raise ValueError(text)  # 例外のメッセージに本文が入る最悪の場合

    monkeypatch.setattr(cli, "detect", broken_detect)
    # 検査できなかったファイルがあるので「問題なし」(0) にはしない（3-1）
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_UNSCANNED
    captured = capsys.readouterr()
    report = next(out.iterdir()).read_text(encoding="utf-8")
    outputs = {"report": report, "stdout": captured.out, "stderr": captured.err}
    assert find_leaks(outputs, corpus.canaries, 8) == []
    assert "a.py" in report  # 未検査として記録される（NFR-09、NFR-12）


def test_allowlist_for_one_category_does_not_hide_other_category_at_same_place(dirs, tmp_path, monkeypatch, capsys):
    # 同じ位置に別カテゴリの検出が2件あり、allowlist が片方のカテゴリだけを指定している場合、
    # もう片方は抑制されずにレポートの検出結果に残る（FR-25 と FR-51 の組み合わせ）
    from pii_scanner.models import Confidence, Finding, Source
    target, out = dirs
    (target / "a.py").write_text("x\n", encoding="utf-8")

    def fake_detect(text, path, settings):
        common = dict(path=path, line_start=1, line_end=1, column=1, source=Source.RULE, reason="r")
        return [
            Finding(category=Category.B1_EMAIL, rule_id="R-B1-X", confidence=Confidence.HIGH, **common),
            Finding(category=Category.A3_GENERIC_SECRET, rule_id="R-A3-X", confidence=Confidence.LOW, **common),
        ]

    monkeypatch.setattr(cli, "detect", fake_detect)
    config = tmp_path / "config.toml"
    config.write_text('[[allowlist]]\nname = "own-mail"\npath = "a.py"\ncategory = "B1_EMAIL"\n', encoding="utf-8")
    assert cli.main([str(target), "--out", str(out), "--config", str(config)]) == cli.EXIT_FINDINGS


def test_unexpected_error_prints_only_type_name(dirs, monkeypatch, capsys):
    target, out = dirs
    corpus = _with_secret(target)

    def broken_scan(root, config_path, started_at):
        raise RuntimeError(corpus.canaries[0])

    monkeypatch.setattr(cli, "scan", broken_scan)
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert find_leaks({"stdout": captured.out, "stderr": captured.err}, corpus.canaries, 8) == []
    assert "RuntimeError" in captured.err


@pytest.mark.parametrize(("active", "unscanned", "expected"), [
    (0, 0, cli.EXIT_CLEAN),
    (0, 2, cli.EXIT_UNSCANNED),
    (1, 0, cli.EXIT_FINDINGS),
    (1, 2, cli.EXIT_FINDINGS),  # 検出と未検査の両方なら、対応が必要な検出を優先する（2 > 1 > 3 > 0）
])
def test_exit_code_priority(active, unscanned, expected):
    assert cli.exit_code(active, unscanned) == expected


def test_exit_3_when_only_unscanned(dirs, capsys):
    target, out = dirs
    (target / "image.bin").write_bytes(b"\x00\x01")
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_UNSCANNED
    assert len(list(out.iterdir())) == 1  # レポートは出す


# --- ファイル名の検査と伏せ字（3-2） --------------------------------------------

def test_secret_in_file_name_is_reported_and_masked(dirs, capsys):
    from support.fakes_personal import fake_email
    target, out = dirs
    rng = random.Random(7)
    token = fake_jwt(rng)
    email = fake_email(rng)
    (target / "keys").mkdir()
    (target / "keys" / f"{token}.txt").write_text("hello\n", encoding="utf-8")
    (target / f"backup-{email}.bin").write_bytes(b"\x00\x01")  # 未検査のファイルの名前も検査する
    assert cli.main([str(target), "--out", str(out)]) == cli.EXIT_FINDINGS
    report = next(out.iterdir()).read_text(encoding="utf-8")
    captured = capsys.readouterr()
    outputs = {"report": report, "stdout": captured.out, "stderr": captured.err}
    assert find_leaks(outputs, [token, email], 8) == []
    # メールアドレスのローカル部には「-」も使えるため、「backup-」もアドレスの一部として伏せる
    assert "keys/[伏字].txt" in report and "[伏字].bin" in report
    findings_section = report.split(" 2. 検出結果", 1)[1].split(" 3. 抑制済み", 1)[0]
    assert findings_section.count("ファイル名") == 2
    assert "A5_JWT" in findings_section and "B1_EMAIL" in findings_section
    unscanned_section = report.split(" 4. 未検査", 1)[1]
    assert "[伏字].bin" in unscanned_section


def test_allowlist_can_suppress_file_name_finding(dirs, tmp_path, capsys):
    from support.fakes_personal import fake_email
    target, out = dirs
    email = fake_email(random.Random(8))
    name = f"{email}.md"
    (target / name).write_text("x\n", encoding="utf-8")
    config = tmp_path / "config.toml"
    config.write_text(f'[[allowlist]]\nname = "own"\npath = "{name}"\ncategory = "B1_EMAIL"\n', encoding="utf-8")
    assert cli.main([str(target), "--out", str(out), "--config", str(config)]) == cli.EXIT_CLEAN
    report = next(out.iterdir()).read_text(encoding="utf-8")
    assert find_leaks({"report": report}, [email], 8) == []  # 抑制済みの欄でも伏せる
