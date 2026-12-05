"""コマンドラインの入口（実装計画 3.1節 `cli`）。

使い方: pii-scanner <対象フォルダ> --out <出力先フォルダ> [--config <設定ファイル>]

終了コード（FR-65。3-1 で決定）:
    0 = 抑制されていない検出がなく、未検査もない
    1 = 抑制されていない検出がある（未検査の有無は問わない）
    2 = エラー（レポートを出していない）
    3 = 抑制されていない検出はないが、未検査がある（検査できなかった部分があるため「問題なし」とはしない）
  複数に当たるときの優先順位は 2 > 1 > 3 > 0。1 と 3 の両方に当たる場合は、対応が必要な検出を優先して 1 にする
  （未検査の件数は標準出力とレポートに出る）。
標準出力・標準エラー出力には、検査対象ファイルの内容を出さない（FR-43、NFR-02）。
予期しない例外も、例外の型名だけを出す（例外のメッセージは値を含みうるため）。
"""

from __future__ import annotations

import argparse
import dataclasses
import sys
from datetime import datetime
from pathlib import Path

from pii_scanner import __version__
from pii_scanner.aggregator import aggregate, sort_key
from pii_scanner.allowlist import apply_allowlist
from pii_scanner.config import ConfigError, load_config
from pii_scanner.models import ScanResult, Unscanned
from pii_scanner.reader import read_file
from pii_scanner.reporter import render_report
from pii_scanner.rule_engine import detect, detect_in_path, mask_path
from pii_scanner.walker import WalkError, enumerate_files

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR, EXIT_UNSCANNED = 0, 1, 2, 3


class CliError(Exception):
    """引数や出力先の不備。メッセージは定型文とパスの区分だけにする。"""


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _resolve_paths(args: argparse.Namespace) -> tuple[Path, Path, Path | None]:
    root = Path(args.target).resolve()
    if not root.is_dir():
        raise CliError("対象フォルダが存在しないか、フォルダではない")
    out = Path(args.out).resolve()
    if not out.is_dir():
        raise CliError("出力先フォルダが存在しないか、フォルダではない")
    # Q4（暫定）: 出力先が対象フォルダの中ならエラー。レポートがスキャン対象に混ざるのを防ぐ（AC-04）
    if _is_within(out, root):
        raise CliError("出力先フォルダが対象フォルダの中にある。対象フォルダの外を指定すること")
    config_path = None
    if args.config is not None:
        config_path = Path(args.config).resolve()
        # Q3（暫定）: 設定ファイルは対象フォルダの外に置く
        if _is_within(config_path, root):
            raise CliError("設定ファイルが対象フォルダの中にある。対象フォルダの外に置くこと")
        if not config_path.is_file():
            raise CliError("設定ファイルが存在しない")
    return root, out, config_path


def scan(root: Path, config_path: Path | None, started_at: datetime) -> ScanResult:
    config = load_config(config_path)
    walk = enumerate_files(root)
    findings = []
    unscanned: list[Unscanned] = list(walk.unscanned)
    files_scanned = 0
    for relpath in walk.files:
        read = read_file(root, relpath, config.read_limits)
        unscanned.extend(read.unscanned)
        if read.text is None:
            continue
        try:
            findings.extend(detect(read.text, relpath, config.detection))
        except Exception as e:  # 1ファイルの失敗で全体を止めない（NFR-09）
            unscanned.append(Unscanned(relpath, f"検査中にエラーが発生したため検査していない（{type(e).__name__}）"))
            continue
        files_scanned += 1
    # 3-2: ファイル名（相対パス）も検査する。GitHub に公開されるのは、検査したファイルと未検査のファイルの名前
    for relpath in sorted(set(walk.files) | {u.path for u in unscanned}):
        try:
            findings.extend(detect_in_path(relpath, config.detection))
        except Exception as e:
            unscanned.append(Unscanned(relpath, f"ファイル名の検査中にエラーが発生した（{type(e).__name__}）"))
    # allowlist を先に適用してから統合する。統合は抑制されていない検出を優先して残すため、
    # 別カテゴリ向けの allowlist エントリが、同じ位置の別の検出を隠すことがない（FR-25、FR-51）
    merged = aggregate(apply_allowlist(findings, config.allowlist))
    # レポートに書くパスは、ファイル名の中の値を伏せたものにする（3-2、M1）。allowlist の照合と統合は元のパスで行う
    masked = _PathMasker(config)
    merged = tuple(sorted((dataclasses.replace(f, path=masked(f.path)) for f in merged), key=sort_key))
    unscanned = [dataclasses.replace(u, path=masked(u.path)) for u in unscanned]
    unscanned.sort(key=lambda u: (u.path, u.line or 0))
    return ScanResult(
        target_name=root.name,
        started_at=started_at,
        tool_version=__version__,
        files_scanned=files_scanned,
        files_excluded_by_gitignore=walk.excluded_by_gitignore,
        git_used=walk.git_used,
        findings=tuple(merged),
        unscanned=tuple(unscanned),
        ignored_sensitive=tuple(sorted(masked(p) for p in walk.ignored_sensitive)),
    )


class _PathMasker:
    """パスごとに伏せた結果を覚えておく。"""

    def __init__(self, config) -> None:
        self._settings = config.detection
        self._cache: dict[str, str] = {}

    def __call__(self, path: str) -> str:
        if path not in self._cache:
            self._cache[path] = mask_path(path, self._settings)
        return self._cache[path]


def _write_report(out: Path, text: str, started_at: datetime) -> Path:
    """実行日時を含むファイル名で書き出す。既存のファイルは上書きしない（FR-63）。"""
    stem = f"pii-scan-{started_at:%Y%m%d-%H%M%S}"
    for n in range(1, 1000):
        path = out / (f"{stem}.txt" if n == 1 else f"{stem}-{n}.txt")
        try:
            fh = open(path, "x", encoding="utf-8", newline="\n")
        except FileExistsError:
            continue
        try:
            with fh:
                fh.write(text)
        except BaseException:
            # 途中まで書いたレポートを残さない（完全なレポートと誤解されるため）。作ったのはこの関数なので消してよい
            path.unlink(missing_ok=True)
            raise
        return path
    raise CliError("レポートのファイル名を決められなかった")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pii-scanner",
        description="フォルダ内の個人情報・認証情報をルールで検査し、値を伏せたレポートを出力する",
    )
    p.add_argument("target", help="検査する対象フォルダ")
    p.add_argument("--out", "-o", required=True, help="レポートの出力先フォルダ（対象フォルダの外）")
    p.add_argument("--config", "-c", help="設定ファイル（TOML。対象フォルダの外）")
    p.add_argument("--version", action="version", version=f"pii-scanner {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    started_at = datetime.now().replace(microsecond=0)
    try:
        root, out, config_path = _resolve_paths(args)
        result = scan(root, config_path, started_at)
        report_path = _write_report(out, render_report(result), started_at)
    except (CliError, ConfigError, WalkError) as e:
        print(f"エラー: {e}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as e:  # 例外のメッセージには値が含まれうるため、型名だけを出す（NFR-02）
        print(f"エラー: 予期しないエラーが発生した（{type(e).__name__}）", file=sys.stderr)
        return EXIT_ERROR

    active = [f for f in result.findings if f.suppressed_by is None]
    print(f"レポート: {report_path}")
    print(f"検出 {len(active)} 件 / 抑制済み {len(result.findings) - len(active)} 件 / 未検査 {len(result.unscanned)} 件")
    return exit_code(len(active), len(result.unscanned))


def exit_code(active_findings: int, unscanned: int) -> int:
    """検出と未検査の件数から終了コードを決める（優先順位 1 > 3 > 0。エラーの 2 は呼び出し側で返す）。"""
    if active_findings:
        return EXIT_FINDINGS
    if unscanned:
        return EXIT_UNSCANNED
    return EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
