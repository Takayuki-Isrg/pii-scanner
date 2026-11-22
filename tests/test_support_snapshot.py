"""スナップショット比較の仕組みのテスト。"""

import os

from support.snapshot import diff_snapshots, take_snapshot


def _make_tree(root):
    (root / "sub").mkdir()
    (root / "a.txt").write_bytes(b"alpha\n")
    (root / "sub" / "b.txt").write_bytes(b"beta\n")


def test_unchanged_tree_has_no_diff(tmp_path):
    _make_tree(tmp_path)
    before = take_snapshot(tmp_path)
    for p in ("a.txt", "sub/b.txt"):  # 読むだけなら変化しない
        (tmp_path / p).read_bytes()
    assert diff_snapshots(before, take_snapshot(tmp_path)) == []
    assert set(before) == {"a.txt", "sub/b.txt"}


def test_detects_content_change_even_with_same_mtime(tmp_path):
    _make_tree(tmp_path)
    before = take_snapshot(tmp_path)
    st = os.stat(tmp_path / "a.txt")
    (tmp_path / "a.txt").write_bytes(b"ALPHA\n")  # 同じ長さ
    os.utime(tmp_path / "a.txt", ns=(st.st_atime_ns, st.st_mtime_ns))
    assert diff_snapshots(before, take_snapshot(tmp_path)) == ["changed: a.txt"]


def test_detects_mtime_change_only(tmp_path):
    _make_tree(tmp_path)
    before = take_snapshot(tmp_path)
    st = os.stat(tmp_path / "a.txt")
    os.utime(tmp_path / "a.txt", ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    assert diff_snapshots(before, take_snapshot(tmp_path)) == ["changed: a.txt"]


def test_detects_added_and_removed_files(tmp_path):
    _make_tree(tmp_path)
    before = take_snapshot(tmp_path)
    (tmp_path / "sub" / "b.txt").unlink()
    (tmp_path / "report.txt").write_bytes(b"r\n")
    assert diff_snapshots(before, take_snapshot(tmp_path)) == [
        "removed: sub/b.txt",
        "added: report.txt",
    ]
