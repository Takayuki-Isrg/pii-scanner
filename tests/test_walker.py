"""対象ファイルの列挙（walker）のテスト。内容はすべて架空のダミー文字列。"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pii_scanner import walker
from pii_scanner.walker import WalkError, enumerate_files
from support.snapshot import diff_snapshots, take_snapshot

GIT = shutil.which("git")
needs_git = pytest.mark.skipif(GIT is None, reason="git が無い")


def _write(root: Path, rel: str, text: str = "dummy\n") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid", "-C", str(root), *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _init_repo(root: Path) -> None:
    _git(root, "init", "-q")


def _symlink_or_skip(target: Path, link: Path, *, is_dir: bool) -> None:
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError):
        pytest.skip("シンボリックリンクを作れない環境")


def _junction_or_skip(target: Path, link: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("ジャンクションは Windows だけ")
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


# ---------------------------------------------------------------------------
# Git リポジトリでないフォルダ


def test_non_git_folder_lists_all_regular_files_recursively(tmp_path):
    for rel in ["a.txt", "sub/b.py", "sub/deep/c.md", ".hidden", "noext"]:
        _write(tmp_path, rel)
    _write(tmp_path, ".gitignore", "a.txt\n")  # Git でなければ .gitignore は使わない
    result = enumerate_files(tmp_path)
    assert result.files == (".gitignore", ".hidden", "a.txt", "noext", "sub/b.py", "sub/deep/c.md")
    assert result.git_used is False
    assert result.excluded_by_gitignore == 0
    assert result.unscanned == ()


def test_non_git_folder_skips_nested_dot_git_directories(tmp_path):
    _write(tmp_path, "sub/.git/config")
    _write(tmp_path, "sub/x.txt")
    result = enumerate_files(tmp_path)
    assert result.files == ("sub/x.txt",)


def test_files_are_sorted_posix_paths(tmp_path):
    for rel in ["z/1.txt", "a/2.txt", "m.txt"]:
        _write(tmp_path, rel)
    files = enumerate_files(tmp_path).files
    assert files == tuple(sorted(files))
    assert all("\\" not in f for f in files)


def test_missing_root_raises(tmp_path):
    with pytest.raises(WalkError):
        enumerate_files(tmp_path / "nope")


def test_empty_folder(tmp_path):
    result = enumerate_files(tmp_path)
    assert result.files == () and result.unscanned == ()


# ---------------------------------------------------------------------------
# Git リポジトリ


@needs_git
def test_git_repo_tracked_ignored_and_untracked(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, ".gitignore", "*.log\nbuild/\n")
    _write(tmp_path, "tracked.txt")
    _write(tmp_path, "tracked_but_ignored.log")
    _git(tmp_path, "add", "tracked.txt", ".gitignore")
    _git(tmp_path, "add", "-f", "tracked_but_ignored.log")
    _write(tmp_path, "untracked.txt")  # FR-04
    _write(tmp_path, "ignored.log")  # AC-12
    _write(tmp_path, "build/out1.txt")
    _write(tmp_path, "build/out2.txt")

    result = enumerate_files(tmp_path)
    assert result.git_used is True
    assert result.files == (".gitignore", "tracked.txt", "tracked_but_ignored.log", "untracked.txt")
    assert result.excluded_by_gitignore == 3
    assert result.unscanned == ()


@needs_git
def test_git_repo_with_commit_and_subdirectories(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, "src/a.py")
    _write(tmp_path, "src/sub/b.py")
    _write(tmp_path, "src/.gitignore", "secret_dir/\n")
    _write(tmp_path, "src/secret_dir/c.txt")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "init")
    _write(tmp_path, "new.txt")

    result = enumerate_files(tmp_path)
    assert result.files == ("new.txt", "src/.gitignore", "src/a.py", "src/sub/b.py")
    assert result.excluded_by_gitignore == 1


@needs_git
def test_git_repo_never_lists_dot_git(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, "a.txt")
    result = enumerate_files(tmp_path)
    assert result.files == ("a.txt",)
    assert not any(f.split("/")[0] == ".git" for f in result.files)
    assert result.excluded_by_gitignore == 0  # .git の中は数えない


@needs_git
def test_git_tracked_but_deleted_file_is_skipped(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, "gone.txt")
    _write(tmp_path, "keep.txt")
    _git(tmp_path, "add", "-A")
    (tmp_path / "gone.txt").unlink()
    assert enumerate_files(tmp_path).files == ("keep.txt",)


@needs_git
def test_git_non_ascii_file_names(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, "日本語/ファイル.txt")
    _git(tmp_path, "add", "-A")
    _write(tmp_path, "未追跡 名前.txt")
    result = enumerate_files(tmp_path)
    assert result.files == ("日本語/ファイル.txt", "未追跡 名前.txt")


@needs_git
def test_git_nested_untracked_repo_is_unscanned(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, "a.txt")
    nested = tmp_path / "nested"
    nested.mkdir()
    _init_repo(nested)
    _write(nested, "inner.txt")
    result = enumerate_files(tmp_path)
    assert result.files == ("a.txt",)
    assert [(u.path, u.reason) for u in result.unscanned] == [("nested", walker.REASON_SUBMODULE)]
    assert result.excluded_by_gitignore == 0


@needs_git
def test_git_gitlink_entry_is_unscanned(tmp_path):
    inner = tmp_path / "inner_src"
    inner.mkdir()
    _init_repo(inner)
    _write(inner, "x.txt")
    _git(inner, "add", "-A")
    _git(inner, "commit", "-q", "-m", "x")

    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    _write(repo, "a.txt")
    shutil.copytree(inner, repo / "sub")
    _git(repo, "add", "a.txt", "sub")  # sub は gitlink として索引に入る
    result = enumerate_files(repo)
    assert result.files == ("a.txt",)
    assert [(u.path, u.reason) for u in result.unscanned] == [("sub", walker.REASON_SUBMODULE)]
    assert result.excluded_by_gitignore == 0


@needs_git
def test_git_listing_does_not_change_folder(tmp_path):
    _init_repo(tmp_path)
    _write(tmp_path, "a.txt")
    _write(tmp_path, "b.txt")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "commit", "-q", "-m", "x")
    _write(tmp_path, "a.txt", "dummy changed\n")  # 索引の再計算が起きうる状態にする
    before = take_snapshot(tmp_path)
    enumerate_files(tmp_path)
    enumerate_files(tmp_path)
    assert diff_snapshots(before, take_snapshot(tmp_path)) == []


def test_non_git_listing_does_not_change_folder(tmp_path):
    _write(tmp_path, "a.txt")
    _write(tmp_path, "s/b.txt")
    before = take_snapshot(tmp_path)
    enumerate_files(tmp_path)
    assert diff_snapshots(before, take_snapshot(tmp_path)) == []


# ---------------------------------------------------------------------------
# Git が使えない場合


def test_git_missing_raises_walk_error(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "a.txt")

    def fake_run(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(walker.subprocess, "run", fake_run)
    with pytest.raises(WalkError) as exc:
        enumerate_files(tmp_path)
    assert "Git" in str(exc.value)


def test_git_failure_raises_with_exit_code_only(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "a.txt")
    marker = "CANARY_OUTPUT_SHOULD_NOT_APPEAR"

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 128, stdout=marker.encode(), stderr=marker.encode())

    monkeypatch.setattr(walker.subprocess, "run", fake_run)
    with pytest.raises(WalkError) as exc:
        enumerate_files(tmp_path)
    msg = str(exc.value)
    assert "128" in msg
    assert (marker in msg) is False


def test_git_failure_with_real_git_on_broken_repo(tmp_path):
    if GIT is None:
        pytest.skip("git が無い")
    (tmp_path / ".git").write_text("gitdir: does-not-exist\n", encoding="utf-8")
    _write(tmp_path, "a.txt")
    with pytest.raises(WalkError):
        enumerate_files(tmp_path)


def test_git_not_on_path_raises(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty_bin"))
    with pytest.raises(WalkError):
        enumerate_files(tmp_path)


def test_git_command_is_read_only_argument_list(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "a.txt")
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"] = args
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(args, 0, stdout=b"a.txt\0", stderr=b"")

    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setattr(walker.subprocess, "run", fake_run)
    result = enumerate_files(tmp_path)
    assert result.files == ("a.txt",)
    assert isinstance(seen["args"], list)
    assert seen["kwargs"].get("shell", False) is False
    assert seen["args"][-5:] == ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    assert "core.quotepath=off" in seen["args"]
    assert "core.fsmonitor=false" in seen["args"]
    assert "--no-optional-locks" in seen["args"]
    assert os.path.isabs(seen["args"][0])  # git は絶対パスで呼ぶ
    env = seen["kwargs"]["env"]
    assert env["GIT_OPTIONAL_LOCKS"] == "0"
    assert "GIT_DIR" not in env


def test_repo_config_cannot_make_git_run_a_program(tmp_path):
    # 検査対象の .git/config に core.fsmonitor でコマンドを書いても、実行されない（AC-03、M2）
    if GIT is None:
        pytest.skip("git が無い")
    root = tmp_path / "root"
    root.mkdir()
    _init_repo(root)
    _write(root, "a.txt")
    marker = tmp_path / "fsmonitor-ran"
    _git(root, "config", "core.fsmonitor", f"echo ran > '{marker.as_posix()}'")
    result = enumerate_files(root)
    assert "a.txt" in result.files
    assert marker.exists() is False


def test_git_in_current_directory_is_not_used(tmp_path, monkeypatch):
    # Windows はカレントディレクトリの実行ファイルを PATH より先に探す。検査対象に置かれた git を使わない
    bin_dir = tmp_path / "cwd"
    bin_dir.mkdir()
    for name in ("git", "git.exe", "git.cmd", "git.bat"):
        (bin_dir / name).write_text("", encoding="utf-8")
    monkeypatch.chdir(bin_dir)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "cwd", str(tmp_path / "empty_bin")]))
    assert walker._find_git() is None


def test_git_paths_outside_root_are_rejected(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    (root / ".git").mkdir()
    _write(root, "ok.txt")
    _write(tmp_path, "outside.txt")
    listing = b"ok.txt\0../outside.txt\0.git/config\0./ok.txt\0"
    listing += str(tmp_path / "outside.txt").encode() + b"\0"  # 絶対パス

    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=listing, stderr=b"")

    monkeypatch.setattr(walker.subprocess, "run", fake_run)
    result = enumerate_files(root)
    assert result.files == ("ok.txt",)
    # 捨てたパスも黙って落とさず、未検査として残す（NFR-09）
    rejected = {u.path for u in result.unscanned if u.reason == walker.REASON_UNSAFE_GIT_PATH}
    # 「./ok.txt」は ok.txt に正規化されて検査されるため、未検査には入らない
    assert rejected == {"../outside.txt", ".git/config", str(tmp_path / "outside.txt")}


def test_git_listed_file_with_unreadable_attributes_is_unscanned(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    (root / ".git").mkdir()
    _write(root, "ok.txt")
    _write(root, "locked.txt")

    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=b"ok.txt\0locked.txt\0gone.txt\0", stderr=b"")

    real_lstat = os.lstat

    def fake_lstat(path, *a, **k):
        if str(path).endswith("locked.txt"):
            raise PermissionError(13, "denied")
        return real_lstat(path, *a, **k)

    monkeypatch.setattr(walker.subprocess, "run", fake_run)
    monkeypatch.setattr(walker.os, "lstat", fake_lstat)
    result = enumerate_files(root)
    assert result.files == ("ok.txt",)
    reasons = {u.path: u.reason for u in result.unscanned}
    assert "PermissionError" in reasons["locked.txt"]
    assert "gone.txt" not in reasons  # 作業ツリーで削除されたファイルは対象外（ディスクに無い）


def test_non_git_file_whose_path_cannot_be_resolved_is_unscanned(tmp_path, monkeypatch):
    _write(tmp_path, "a.txt")
    _write(tmp_path, "b.txt")
    real_resolve = Path.resolve

    def fake_resolve(self, *a, **k):
        if self.name == "b.txt":
            raise OSError("boom")
        return real_resolve(self, *a, **k)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    result = enumerate_files(tmp_path)
    assert result.files == ("a.txt",)
    assert [(u.path, "OSError" in u.reason) for u in result.unscanned] == [("b.txt", True)]


# ---------------------------------------------------------------------------
# シンボリックリンクとジャンクション（FR-05）


def test_symlinked_file_and_dir_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, "o.txt")
    root = tmp_path / "root"
    _write(root, "a.txt")
    _symlink_or_skip(outside / "o.txt", root / "file_link.txt", is_dir=False)
    _symlink_or_skip(outside, root / "dir_link", is_dir=True)
    result = enumerate_files(root)
    assert result.files == ("a.txt",)
    assert sorted(u.path for u in result.unscanned) == ["dir_link", "file_link.txt"]
    assert {u.reason for u in result.unscanned} == {walker.REASON_LINK}


def test_junction_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, "o.txt")
    root = tmp_path / "root"
    _write(root, "a.txt")
    _junction_or_skip(outside, root / "junc")
    result = enumerate_files(root)
    assert result.files == ("a.txt",)
    assert [(u.path, u.reason) for u in result.unscanned] == [("junc", walker.REASON_LINK)]


@needs_git
def test_junction_in_git_repo_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, "o.txt")
    root = tmp_path / "root"
    root.mkdir()
    _init_repo(root)
    _write(root, "a.txt")
    _junction_or_skip(outside, root / "junc")
    result = enumerate_files(root)
    assert result.files == ("a.txt",)
    assert [u.path for u in result.unscanned] == ["junc"]
    assert result.excluded_by_gitignore == 0


@needs_git
def test_symlink_in_git_repo_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, "o.txt")
    root = tmp_path / "root"
    root.mkdir()
    _init_repo(root)
    _write(root, "a.txt")
    _symlink_or_skip(outside / "o.txt", root / "link.txt", is_dir=False)
    _symlink_or_skip(outside, root / "dlink", is_dir=True)
    result = enumerate_files(root)
    assert result.files == ("a.txt",)
    assert sorted(u.path for u in result.unscanned) == ["dlink", "link.txt"]


def test_git_listed_path_through_junction_is_not_followed(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "o.txt")
    root = tmp_path / "root"
    root.mkdir()
    (root / ".git").mkdir()
    _write(root, "a.txt")
    if sys.platform == "win32":
        _junction_or_skip(outside, root / "junc")
    else:
        _symlink_or_skip(outside, root / "junc", is_dir=True)

    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=b"a.txt\0junc/o.txt\0", stderr=b"")

    monkeypatch.setattr(walker.subprocess, "run", fake_run)
    result = enumerate_files(root)
    assert result.files == ("a.txt",)
    assert [(u.path, u.reason) for u in result.unscanned] == [("junc", walker.REASON_LINK)]


def test_walk_does_not_change_folder_with_links(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, "o.txt")
    root = tmp_path / "root"
    _write(root, "a.txt")
    _junction_or_skip(outside, root / "junc")
    before = take_snapshot(tmp_path)
    enumerate_files(root)
    assert diff_snapshots(before, take_snapshot(tmp_path)) == []


# --- .gitignore で対象外のうち注意が必要なファイル（3-6） ----------------------

@pytest.mark.parametrize(("name", "expected"), [
    (".env", True), ("config/.env.local", True), ("prod.env", True), ("keys/server.pem", True),
    ("id_rsa", True), ("ID_ED25519", True), ("a/credentials.json", True), (".npmrc", True),
    ("terraform.tfstate", True), ("app.ppk", True),
    (".env.example", False), (".env.sample", False), ("id_rsa.pub", False), ("README.md", False),
    ("environment.py", False), ("keyboard.txt", False),
    ("src/__pycache__/credentials.cpython-311.pyc", False), ("secrets.py", False),
    (".venv/Lib/site-packages/certifi/cacert.pem", False), ("node_modules/x/test.key", False),
    ("deploy/secrets.yaml", True), ("gcp-credentials.json", True),
])
def test_is_sensitive_name(name, expected):
    assert walker.is_sensitive_name(name) is expected


def test_git_ignored_sensitive_files_are_listed_but_not_scanned(tmp_path):
    if GIT is None:
        pytest.skip("git が無い")
    _init_repo(tmp_path)
    _write(tmp_path, ".gitignore", ".env\nsecrets/\nbuild/\n")
    _write(tmp_path, ".env")
    _write(tmp_path, "secrets/id_rsa")
    _write(tmp_path, "build/out.js")
    _write(tmp_path, "app.py")
    result = enumerate_files(tmp_path)
    assert ".env" not in result.files
    assert result.ignored_sensitive == (".env", "secrets/id_rsa")  # build/out.js は名前が当たらない


def test_non_git_has_no_ignored_sensitive(tmp_path):
    _write(tmp_path, ".env")
    result = enumerate_files(tmp_path)
    assert result.ignored_sensitive == () and ".env" in result.files
