"""対象ファイルの列挙（実装計画 1-3、要件定義書 5.1節）。

Q2 の暫定方針:
- 対象フォルダの直下に `.git` があれば、読み取りだけの `git ls-files` で対象を決める（FR-03、FR-04）。
  Git が無い、またはコマンドが失敗した場合は WalkError にする（黙って全ファイルを対象にしない）。
- `.git` が無ければ、全ての通常のファイルを対象にする。

どちらの場合も、`.git` には入らず（FR-02）、シンボリックリンクとジャンクションは辿らない（FR-05）。
返すパスはすべて対象フォルダの中にある（NFR-04）。ファイルの内容は読まない。
"""

from __future__ import annotations

import fnmatch
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pii_scanner.models import Unscanned

REASON_LINK = "シンボリックリンクまたはジャンクションのため辿っていない"
REASON_SUBMODULE = "サブモジュールまたは入れ子のGitリポジトリのため検査していない"
REASON_SPECIAL = "通常のファイルではないため検査していない"
REASON_OUTSIDE = "対象フォルダの外を指すため検査していない"
REASON_UNSAFE_GIT_PATH = "Gitが返したパスを安全に扱えないため検査していない"
_REASON_DIR_UNREADABLE = "ディレクトリを読み取れなかった"

GIT_DIR_NAME = ".git"

# 3-6: .gitignore で対象外にしたファイルのうち、機密情報を含みやすい名前（暫定）。中身は読まず、名前だけを
# レポートに挙げる（検出結果とは別の欄）。ファイル名（パスの最後の部分）を、大文字小文字を区別せずに照合する。
SENSITIVE_NAME_PATTERNS = (
    ".env", ".env.*", "*.env",
    "*.pem", "*.key", "*.ppk", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.asc",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "credentials", "*credentials*.json", "*credentials*.y*ml", "*credentials*.toml", "*credentials*.ini",
    "*credentials*.xml", "*credentials*.csv", "secrets.json", "secrets.y*ml", "secrets.toml", "secrets.ini",
    "*.secret", "*.secrets",
    ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", ".htpasswd", "*.tfstate", "*.tfvars",
)
# 見本として作られることが多く、それ自体は秘密を含まない名前
_SENSITIVE_NAME_EXCEPTIONS = ("*.example", "*.sample", "*.template", "*.dist", "*.pub", "*.pyc")
# 仮想環境、依存パッケージ、キャッシュのフォルダ。中にある鍵の名前のファイル（公開のCA証明書など）は
# 利用者の秘密ではないため挙げない
_THIRD_PARTY_DIRS = frozenset({
    ".venv", "venv", "node_modules", "site-packages", "dist-packages", "__pycache__",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "vendor",
})


def is_sensitive_name(relpath: str) -> bool:
    parts = relpath.lower().split("/")
    if any(d in _THIRD_PARTY_DIRS for d in parts[:-1]):
        return False
    name = parts[-1]
    if any(fnmatch.fnmatchcase(name, p) for p in _SENSITIVE_NAME_EXCEPTIONS):
        return False
    return any(fnmatch.fnmatchcase(name, p) for p in SENSITIVE_NAME_PATTERNS)

# 利用者の環境変数で別のリポジトリや索引を指さないよう、Git に渡す前に取り除く
_GIT_ENV_TO_DROP = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    # 呼び出し側の -c を上書き・追加させない
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
)
_GIT_ENV_PREFIXES_TO_DROP = ("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")

# 検査対象のリポジトリの .git/config が指定したプログラムを Git に実行させない（M2、AC-03）。
# コマンドラインの -c はリポジトリの設定より優先される
_GIT_SAFE_CONFIG = (
    "core.quotepath=off",
    "core.fsmonitor=false",
    "core.untrackedCache=false",
)


class WalkError(Exception):
    """列挙を続けられないエラー。メッセージにファイルの内容を含めない。"""


@dataclass(frozen=True)
class WalkResult:
    files: tuple[str, ...]  # 対象フォルダからの相対パス（POSIX形式）。並べ替え済み
    excluded_by_gitignore: int  # ディスク上にあるが .gitignore で対象外としたファイルの数（FR-06）
    unscanned: tuple[Unscanned, ...]  # 辿らなかったリンク、サブモジュールなど
    git_used: bool
    ignored_sensitive: tuple[str, ...] = ()  # .gitignore で対象外のうち、機密情報を含みやすい名前（3-6）。並べ替え済み


def enumerate_files(root: Path) -> WalkResult:
    """root の中の検査対象ファイルを列挙する。"""
    root = Path(root)
    if not root.is_dir():
        raise WalkError("対象フォルダが見つからないか、フォルダではない")
    root_real = root.resolve()

    git_marker = root / GIT_DIR_NAME
    if os.path.lexists(git_marker):
        return _enumerate_with_git(root, root_real)

    disk = _walk_disk(root, skip_nested_repos=False)
    files: list[str] = []
    unscanned = list(disk.unscanned)
    for p in disk.files:
        reason = _outside_reason(root, root_real, p)
        if reason is None:
            files.append(p)
        else:
            unscanned.append(Unscanned(p, reason))  # 黙って落とさない（NFR-09）
    return WalkResult(
        files=tuple(sorted(files)),
        excluded_by_gitignore=0,
        unscanned=_sorted_unscanned(unscanned),
        git_used=False,
    )


# ---------------------------------------------------------------------------
# Git を使う場合


def _enumerate_with_git(root: Path, root_real: Path) -> WalkResult:
    listed = _git_ls_files(root)

    files: set[str] = set()
    unscanned: dict[str, Unscanned] = {}
    checker = _LinkChecker(root)
    for raw in listed:
        rel = _normalize_git_path(raw)
        if rel is None:
            # 検査できないが、黙って落とさずに未検査として残す（NFR-09）
            unscanned.setdefault(raw, Unscanned(raw, REASON_UNSAFE_GIT_PATH))
            continue
        if raw.endswith("/"):
            # --others で入れ子のリポジトリは「name/」の形で出る
            link = checker.first_link(rel, include_self=True)
            if link is not None:
                unscanned.setdefault(link, Unscanned(link, REASON_LINK))
            else:
                unscanned.setdefault(rel, Unscanned(rel, REASON_SUBMODULE))
            continue
        link = checker.first_link(rel, include_self=True)
        if link is not None:
            unscanned.setdefault(link, Unscanned(link, REASON_LINK))
            continue
        try:
            st = os.lstat(root / rel)
        except FileNotFoundError:
            continue  # 索引にはあるが作業ツリーで削除されたファイル。ディスクに無いので漏れる内容も無い
        except OSError as e:
            unscanned.setdefault(rel, Unscanned(rel, f"属性を読み取れなかった（{type(e).__name__}）"))
            continue
        if stat.S_ISDIR(st.st_mode):
            unscanned.setdefault(rel, Unscanned(rel, REASON_SUBMODULE))
        elif not stat.S_ISREG(st.st_mode):
            unscanned.setdefault(rel, Unscanned(rel, REASON_SPECIAL))
        elif (reason := _outside_reason(root, root_real, rel)) is not None:
            unscanned.setdefault(rel, Unscanned(rel, reason))
        else:
            files.add(rel)

    # FR-06: ディスク上の通常のファイルのうち、Git が対象として挙げなかったものを数える
    disk = _walk_disk(root, skip_nested_repos=True)
    listed_keys = {_case_key(p) for p in files}
    excluded_paths = [p for p in disk.files if _case_key(p) not in listed_keys]
    excluded = len(excluded_paths)
    # ディスクを辿れなかったディレクトリは、Git の一覧と無関係に記録する
    for u in disk.unscanned:
        if u.reason.startswith(_REASON_DIR_UNREADABLE):
            unscanned.setdefault(u.path, u)

    return WalkResult(
        files=tuple(sorted(files)),
        excluded_by_gitignore=excluded,
        unscanned=_sorted_unscanned(unscanned.values()),
        git_used=True,
        ignored_sensitive=tuple(sorted(p for p in excluded_paths if is_sensitive_name(p))),
    )


def _git_ls_files(root: Path) -> list[str]:
    """読み取りだけの git ls-files を実行する。シェルは使わない。索引を書き換えさせない（M2）。"""
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in _GIT_ENV_TO_DROP and not k.upper().startswith(_GIT_ENV_PREFIXES_TO_DROP)
    }
    env["GIT_OPTIONAL_LOCKS"] = "0"
    git = _find_git()
    if git is None:
        raise WalkError(
            "対象フォルダはGitリポジトリだが、Gitコマンドが見つからない。"
            "Gitをインストールしてから再実行すること"
        )
    args = [git, "--no-optional-locks", "-C", str(root)]
    for item in _GIT_SAFE_CONFIG:
        args += ["-c", item]
    args += [
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ]
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            check=False,
        )
    except FileNotFoundError:
        raise WalkError(
            "対象フォルダはGitリポジトリだが、Gitコマンドが見つからない。"
            "Gitをインストールしてから再実行すること"
        ) from None
    except OSError as e:
        raise WalkError(f"Gitコマンドを実行できなかった（{type(e).__name__}）") from None
    if proc.returncode != 0:
        # 標準出力・標準エラーの内容はメッセージに含めない
        raise WalkError(
            "対象フォルダはGitリポジトリだが、git ls-files が失敗した"
            f"（終了コード {proc.returncode}）。"
            "所有者の確認（safe.directory）などGitの設定を確認すること"
        )
    out = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [p for p in out.split("\0") if p]


def _find_git() -> str | None:
    """PATH の絶対パスのディレクトリだけから git を探す。

    Windows はカレントディレクトリを PATH より先に探すため、検査対象のフォルダに置かれた git.exe を
    実行しないよう、相対パスのディレクトリ（空、「.」を含む）は使わず、見つけた実行ファイルを絶対パスで呼ぶ。
    """
    names = ["git"]
    if os.name == "nt":
        exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
        names = [f"git{e.lower()}" for e in exts]
    for d in os.environ.get("PATH", "").split(os.pathsep):
        d = d.strip().strip('"')
        if not d or not os.path.isabs(d):
            continue
        for name in names:
            candidate = os.path.join(d, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def _normalize_git_path(raw: str) -> str | None:
    """Git が返したパスを検証して正規化する。対象フォルダの外を指すものは捨てる。"""
    if os.name == "nt" and (":" in raw or "\\" in raw):
        return None  # ドライブ名や区切り文字の解釈で対象フォルダの外を指しうる
    p = PurePosixPath(raw.rstrip("/"))
    if not p.parts or p.is_absolute() or ".." in p.parts or "." in p.parts:
        return None
    if p.parts[0] == GIT_DIR_NAME or GIT_DIR_NAME in p.parts:
        return None
    return p.as_posix()


class _LinkChecker:
    """相対パスの途中にリンク（シンボリックリンク、ジャンクション）が無いかを、上の階層から順に確かめる。"""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._cache: dict[str, bool] = {}

    def first_link(self, rel: str, *, include_self: bool) -> str | None:
        parts = rel.split("/")
        last = len(parts) if include_self else len(parts) - 1
        for i in range(1, last + 1):
            prefix = "/".join(parts[:i])
            is_link = self._cache.get(prefix)
            if is_link is None:
                try:
                    is_link = _is_link(os.lstat(self._root / prefix), self._root / prefix)
                except OSError:
                    is_link = False
                self._cache[prefix] = is_link
            if is_link:
                return prefix
        return None


# ---------------------------------------------------------------------------
# ディスクを辿る


@dataclass
class _DiskWalk:
    files: list[str]
    unscanned: list[Unscanned]


def _walk_disk(root: Path, *, skip_nested_repos: bool) -> _DiskWalk:
    """リンクを辿らずに通常のファイルを列挙する。`.git` には入らない。

    skip_nested_repos が真なら、`.git` を持つ下位のディレクトリ（サブモジュール、入れ子のリポジトリ）に入らない。
    """
    result = _DiskWalk([], [])
    stack: list[str] = [""]
    while stack:
        rel_dir = stack.pop()
        abs_dir = root / rel_dir if rel_dir else root
        try:
            with os.scandir(abs_dir) as it:
                entries = list(it)
        except OSError as e:
            result.unscanned.append(
                Unscanned(rel_dir or ".", f"{_REASON_DIR_UNREADABLE}（{type(e).__name__}）")
            )
            continue
        for entry in entries:
            if entry.name == GIT_DIR_NAME:
                continue  # FR-02
            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as e:
                result.unscanned.append(Unscanned(rel, f"属性を読み取れなかった（{type(e).__name__}）"))
                continue
            if _is_link(st, Path(entry.path)):
                result.unscanned.append(Unscanned(rel, REASON_LINK))
            elif stat.S_ISDIR(st.st_mode):
                if skip_nested_repos and os.path.lexists(os.path.join(entry.path, GIT_DIR_NAME)):
                    continue
                stack.append(rel)
            elif stat.S_ISREG(st.st_mode):
                result.files.append(rel)
            else:
                result.unscanned.append(Unscanned(rel, REASON_SPECIAL))
    return result


# ---------------------------------------------------------------------------
# 共通


def _is_link(st: os.stat_result, path: Path) -> bool:
    """シンボリックリンク、またはジャンクションなどの再解析ポイントなら真。"""
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
        return True
    return os.path.islink(path)


def _outside_reason(root: Path, root_real: Path, rel: str) -> str | None:
    """rel を解決した先が対象フォルダの中なら None。中と確かめられなければ未検査の理由を返す（NFR-04）。"""
    try:
        inside = (root / rel).resolve().is_relative_to(root_real)
    except OSError as e:
        return f"パスを解決できなかった（{type(e).__name__}）"
    return None if inside else REASON_OUTSIDE


def _case_key(rel: str) -> str:
    """Windows では大文字と小文字を区別せずに比べる。"""
    return os.path.normcase(rel)


def _sorted_unscanned(items) -> tuple[Unscanned, ...]:
    return tuple(sorted(items, key=lambda u: (u.path, u.line or 0, u.reason)))
