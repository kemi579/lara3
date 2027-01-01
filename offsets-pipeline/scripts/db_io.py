#!/usr/bin/env python3
"""Transparent gzip support for the offsets SQLite database.

The canonical committed artifact is ``data/offsets.db.gz`` (SQLite's page
format is compressed with gzip -9, deterministic mtime=0). Scripts accept
either ``.db`` or ``.db.gz``; when only the compressed file is present the
readers transparently decompress it to a temporary file.
"""
from __future__ import annotations

import contextlib
import gzip
import os
import shutil
import tempfile
from pathlib import Path


def is_gz(path: str | Path) -> bool:
    return str(path).endswith(".gz")


def resolve_readable(path: str | Path) -> Path:
    """Return an existing path: exact path, else ``<path>.gz``."""
    p = Path(path)
    if p.is_file():
        return p
    gz = Path(str(p) + ".gz")
    if gz.is_file():
        return gz
    return p


def resolve_output(path: str | Path) -> tuple[Path, bool]:
    """Return (path, is_gz) for a writable DB target.

    ``foo.db.gz`` -> gzip output. ``foo.db`` with only ``foo.db.gz`` present
    is treated as gzip output too, so callers never silently lose old builds.
    """
    p = Path(path)
    if is_gz(p):
        return p, True
    gz = Path(str(p) + ".gz")
    if not p.exists() and gz.exists():
        return gz, True
    return p, False


def decompress_db(src: str | Path, dst: str | Path) -> None:
    src, dst = Path(src), Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(dst) + ".tmp")
    try:
        with gzip.open(src, "rb") as fi, open(tmp, "wb") as fo:
            shutil.copyfileobj(fi, fo, 1 << 20)
        os.replace(tmp, dst)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def compress_db(src: str | Path, dst: str | Path, level: int = 9) -> None:
    src, dst = Path(src), Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(dst) + ".tmp")
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            with gzip.GzipFile(filename="", mode="wb", fileobj=fo,
                               compresslevel=level, mtime=0) as gz:
                shutil.copyfileobj(fi, gz, 1 << 20)
        os.replace(tmp, dst)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


@contextlib.contextmanager
def open_sqlite(path: str | Path):
    """Yield a readable SQLite path, decompressing .gz into a temp file."""
    p = resolve_readable(path)
    if p.is_file() and is_gz(p):
        fd, tmp = tempfile.mkstemp(prefix="offsets_db_", suffix=".db")
        os.close(fd)
        tmp_path = Path(tmp)
        try:
            decompress_db(p, tmp_path)
            yield tmp_path
        finally:
            try:
                tmp_path.unlink()
            except FileNotFoundError:
                pass
    else:
        yield p
