"""対象フォルダの状態を記録し、スキャンの前後で比べる（AC-03、AC-04、NFR-01）。

記録するのは、ファイルごとの内容のハッシュ、サイズ、更新日時。
最終アクセス日時は含めない（M2 の「属性」に含めるかは未決定。AC-03 はハッシュと更新日時で判定する）。
シンボリックリンクは辿らず、リンク自身の状態を記録する。
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FileState:
    sha256: str | None  # 通常のファイル以外（リンクなど）は None
    size: int
    mtime_ns: int


def take_snapshot(root: Path) -> dict[str, FileState]:
    states: dict[str, FileState] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        names = filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
        for name in names:
            path = Path(dirpath, name)
            st = path.lstat()
            digest = _sha256(path) if stat.S_ISREG(st.st_mode) else None
            rel = path.relative_to(root).as_posix()
            states[rel] = FileState(digest, st.st_size, st.st_mtime_ns)
    return states


def diff_snapshots(before: dict[str, FileState], after: dict[str, FileState]) -> list[str]:
    """変化したファイルの相対パスを「種類: パス」の形で返す。ファイルの内容は返さない。"""
    changes = [f"removed: {p}" for p in sorted(before.keys() - after.keys())]
    changes += [f"added: {p}" for p in sorted(after.keys() - before.keys())]
    changes += [f"changed: {p}" for p in sorted(before.keys() & after.keys()) if before[p] != after[p]]
    return changes


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()
