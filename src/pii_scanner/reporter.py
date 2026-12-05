"""テキストレポートの生成（実装計画 1-6、要件定義書 5.7節・6章）。

構成は 6.1節の順（ヘッダ、サマリ、検出結果、抑制済み、未検査、制約事項）に、3-6 で決めた
「.gitignoreで対象外のうち注意が必要なファイル」を未検査の後に加えたものとし、
レイアウトは 6.3節の出力例に合わせる。

M1 を守るため、レポートに書くのは ScanResult が持つ情報（相対パス、行番号、開始列、
カテゴリ、ルールID、確信度、検出元、理由の定型文、allowlist の識別名）だけとする。
検出値、行の本文、値の長さ、終了列、絶対パスは出力しない（FR-40〜42、6.2節）。
実行日時以外は、同じ入力に対して同じ出力になる（NFR-05）。
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence

from pii_scanner.aggregator import sort_key
from pii_scanner.models import Category, Confidence, Finding, Location, ScanResult, Unscanned

_HEAVY_RULE = "=" * 64
_LIGHT_RULE = "-" * 64

# 制約事項（FR-64）。この順で常に記載する
_CONSTRAINT_GIT_HISTORY = "- Gitの履歴（過去のコミット）は検査していない。"
_CONSTRAINT_FORMATS = "- PDF、Office文書、画像、アーカイブは検査していない。"
_CONSTRAINT_NAME_ADDRESS = "- 氏名と住所は、このバージョンでは検査していない（LLM検出が無効のため）。"
_CONSTRAINT_CARD = "- クレジットカード番号は、このバージョンでは検査していない。"
_CONSTRAINT_NO_GIT = (
    "- 対象フォルダがGitリポジトリではないため、.gitignoreを適用していない"
    "（.gitignoreに記載されたファイルも検査している）。"
)
_CONSTRAINT_NO_GUARANTEE = "- 検出が0件でも、機密情報がないことを保証するものではない。"


def render_report(result: ScanResult) -> str:
    """ScanResult からテキストレポートを作る。検出が0件でも全セクションを出力する（FR-62）。"""
    findings = sorted(result.findings, key=sort_key)
    active = [f for f in findings if f.suppressed_by is None]
    suppressed = [f for f in findings if f.suppressed_by is not None]

    lines: list[str] = []
    lines += _header(result)
    lines += _summary(result, active, suppressed)
    lines += _findings_section(active)
    lines += _suppressed_section(suppressed)
    lines += _unscanned_section(result.unscanned)
    lines += _ignored_sensitive_section(result)
    lines += _constraints_section(result)
    return "\n".join(lines) + "\n"


def _section_title(title: str) -> list[str]:
    return ["", _LIGHT_RULE, f" {title}", _LIGHT_RULE]


def _header(result: ScanResult) -> list[str]:
    return [
        _HEAVY_RULE,
        " PII・機密情報スキャンレポート",
        _HEAVY_RULE,
        f"実行日時      : {result.started_at.strftime('%Y-%m-%d %H:%M:%S')}",
        f"対象フォルダ  : {_folder_name(result.target_name)}",
        f"ツール        : pii-scanner {result.tool_version}",
        "LLM検出       : 無効",
    ]


def _folder_name(target_name: str) -> str:
    """末尾のフォルダ名だけを返す（6.2節）。万一パスが渡されても、ユーザー名を含む部分は出さない。"""
    parts = [p for p in re.split(r"[\\/]", target_name) if p]
    return parts[-1] if parts else target_name


# 改行、制御文字、書式文字（双方向の上書きなど）、行区切り、サロゲートはエスケープする
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _display_path(path: str) -> str:
    """ファイル名に含まれる改行や制御文字で、レポートの行を偽装されないようにする。

    「\\」自体もエスケープし、エスケープした結果と元から「\\n」のような名前のファイルを区別できるようにする。
    """
    out = []
    for ch in path:
        if ch == "\\":
            out.append("\\\\")
        elif unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _summary(
    result: ScanResult, active: Sequence[Finding], suppressed: Sequence[Finding]
) -> list[str]:
    files_with_findings = len({f.path for f in active})
    lines = _section_title("1. サマリ")
    lines += [
        f"スキャンしたファイル       : {result.files_scanned}",
        f".gitignoreにより対象外     : {result.files_excluded_by_gitignore}",
        f"検出があったファイル       : {files_with_findings}",
        f"検出件数（抑制済みを除く） : {len(active)}",
        f"抑制済み件数               : {len(suppressed)}",
        f"未検査件数                 : {len(result.unscanned)}",
        "",
        "カテゴリ別の検出件数（抑制済みを除く）",
    ]
    counts = Counter(f.category for f in active)
    if not counts:
        lines.append("  なし")
    for category in Category:  # 列挙の定義順（カテゴリ名の昇順と同じ）
        if counts[category]:
            lines.append(f"  {category.value:<20}{counts[category]}")
    return lines


def _group_by_path(findings: Iterable[Finding]) -> list[tuple[str, list[Finding]]]:
    """並べ替え済みの検出結果を、出現順を保ってファイルごとにまとめる。"""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.path, []).append(f)
    return list(groups.items())


def _line_label(f: Finding) -> str:
    if f.line_end == f.line_start:
        return str(f.line_start)
    return f"{f.line_start}-{f.line_end}"


def _place_label(f: Finding) -> str:
    """本文の検出は「行 12」、ファイル名の中の検出（3-2）は「ファイル名」。"""
    return "ファイル名" if f.location is Location.PATH else f"行 {_line_label(f)}"


def _location_columns(items: Sequence[Finding]) -> list[str]:
    """`#1  行 12  列 11` の部分を、ファイル内で桁をそろえて作る。"""
    num_width = len(f"#{len(items)}")
    place_width = max(4, *(len(_place_label(f)) for f in items))
    col_width = max(2, *(len(str(f.column)) for f in items))
    return [
        f"  {f'#{i}':<{num_width}}  {_place_label(f):<{place_width}}  列 {f.column:<{col_width}}"
        for i, f in enumerate(items, start=1)
    ]


def _findings_section(active: Sequence[Finding]) -> list[str]:
    lines = _section_title("2. 検出結果（ファイル単位）")
    if not active:
        lines.append("  検出なし")
        return lines
    for index, (path, items) in enumerate(_group_by_path(active), start=1):
        by_conf = Counter(f.confidence for f in items)
        lines += [
            f"[{index}] {_display_path(path)}    検出 {len(items)}件"
            f"（高 {by_conf[Confidence.HIGH]} / 中 {by_conf[Confidence.MEDIUM]}"
            f" / 低 {by_conf[Confidence.LOW]}）",
            "",
        ]
        for loc, f in zip(_location_columns(items), items):
            lines += [
                f"{loc}  {f.category.value}  確信度: {f.confidence.value}  検出元: {f.source.value}",
                f"      ルール: {f.rule_id}",
                f"      理由  : {f.reason}",
                "",
            ]
    lines.pop()  # 最後の空行は次のセクションの区切りに含める
    return lines


def _suppressed_section(suppressed: Sequence[Finding]) -> list[str]:
    lines = _section_title("3. 抑制済みの検出結果（allowlistに一致）")
    if not suppressed:
        lines.append("  なし")
        return lines
    for index, (path, items) in enumerate(_group_by_path(suppressed), start=1):
        lines += [f"[{index}] {_display_path(path)}    抑制済み {len(items)}件", ""]
        for loc, f in zip(_location_columns(items), items):
            lines += [
                f"{loc}  {f.category.value}  検出元: {f.source.value}",
                f"      ルール   : {f.rule_id}",
                f"      allowlist: {f.suppressed_by}",
                "",
            ]
    lines.pop()
    return lines


def _unscanned_section(unscanned: Sequence[Unscanned]) -> list[str]:
    lines = _section_title("4. 未検査")
    if not unscanned:
        lines.append("  なし")
        return lines
    items = sorted(unscanned, key=lambda u: (u.path, u.line or 0, u.reason))
    places = [_display_path(u.path) if u.line is None else f"{_display_path(u.path)}  行 {u.line}" for u in items]
    width = max(len(p) for p in places)
    for place, u in zip(places, items):
        lines.append(f"  {place:<{width}}  {u.reason}")
    return lines


def _ignored_sensitive_section(result: ScanResult) -> list[str]:
    """3-6: .gitignore で対象外にしたファイルのうち、機密情報を含みやすい名前のもの。検出結果ではない。"""
    lines = _section_title("5. .gitignoreにより対象外のうち、機密情報を含みやすい名前のファイル（中身は検査していない）")
    if not result.git_used:
        lines.append("  対象外なし（Gitリポジトリではないため、.gitignoreを適用していない）")
        return lines
    if not result.ignored_sensitive:
        lines.append("  なし")
        return lines
    lines += [f"  {_display_path(p)}" for p in result.ignored_sensitive]
    lines.append("  ※ .gitignoreにより公開はされないが、誤ってコミットしないよう注意すること。")
    return lines


def _constraints_section(result: ScanResult) -> list[str]:
    lines = _section_title("6. 制約事項")
    lines += [_CONSTRAINT_GIT_HISTORY, _CONSTRAINT_FORMATS]
    if not result.git_used:
        lines.append(_CONSTRAINT_NO_GIT)
    lines += [_CONSTRAINT_NAME_ADDRESS, _CONSTRAINT_CARD, _CONSTRAINT_NO_GUARANTEE]
    return lines
