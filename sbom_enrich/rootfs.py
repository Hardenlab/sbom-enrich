"""The image's file system, read once: from a tar stream (`docker export <container> | ...`) or a directory.

Files are visited in order; the caller decides from a file's path and first bytes whether it needs the content,
which is then given as a seekable file (spooled to disk above SPOOL bytes, so memory stays bounded on big libraries).
"""

import os
import shutil
import tarfile
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import IO

SPOOL = 64 * 1024 * 1024
HEAD = 4


@dataclass
class Entry:
    path: str  # absolute, as seen inside the image
    size: int
    head: bytes  # the first HEAD bytes
    _open: Callable[[], IO[bytes]]

    @contextmanager
    def content(self) -> Iterator[IO[bytes]]:
        f = self._open()
        try:
            yield f
        finally:
            f.close()


def walk(source: str) -> Iterator[Entry]:
    """Regular files of a tar stream ("-" for stdin, or a path to a .tar) or of a directory."""
    if os.path.isdir(source):
        yield from _walk_dir(source)
    else:
        yield from _walk_tar(source)


def _walk_dir(root: str) -> Iterator[Entry]:
    root = os.path.abspath(root)
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(d, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                size = os.path.getsize(full)
                with open(full, "rb") as f:
                    head = f.read(HEAD)
            except OSError:
                continue
            path = "/" + os.path.relpath(full, root)
            yield Entry(path, size, head, lambda full=full: open(full, "rb"))  # noqa: SIM115 (closed by Entry.content)


def _walk_tar(source: str) -> Iterator[Entry]:
    import sys

    stream = sys.stdin.buffer if source == "-" else open(source, "rb")  # noqa: SIM115 (read to the end below)
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            if not member.isreg():
                continue
            path = "/" + member.name.removeprefix("./").lstrip("/")
            f = tar.extractfile(member)
            head = f.read(HEAD)
            spooled: list[IO[bytes]] = []

            def opener(f=f, head=head, spooled=spooled):
                # a tar stream can be read once: the first caller copies the rest of the member to a seekable file
                if not spooled:
                    s = tempfile.SpooledTemporaryFile(max_size=SPOOL)  # noqa: SIM115 (closed after the entry)
                    s.write(head)
                    shutil.copyfileobj(f, s, 1 << 20)
                    spooled.append(s)
                s = spooled[0]
                s.seek(0)
                return _Unclosable(s)

            yield Entry(path, member.size, head, opener)
            for s in spooled:
                s.close()


class _Unclosable:
    """A view of the spooled copy that a `with` block can close without discarding the copy."""

    def __init__(self, f):
        self._f = f

    def __getattr__(self, name):
        return getattr(self._f, name)

    def close(self):
        pass
