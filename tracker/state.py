"""Local cross-process coordination and crash-safe replacement for tracker state."""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import time
from typing import Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl


@contextmanager
def exclusive(target: Path, scope: str = "write") -> Iterator[None]:
    # Never lock the data file itself: replacement changes its inode.
    directory = target.parent / ".locks"
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / f"{target.name}.{scope}").open("a+b") as lock:
        if os.name == "nt":
            deadline = time.monotonic() + 180
            lock.seek(0)
            while True:
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except PermissionError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
        else:
            fcntl.flock(lock, fcntl.LOCK_EX)
        # Closing the handle also releases ownership after process interruption.
        yield


def replace_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                     dir=path.parent, prefix=path.name + ".", suffix=".tmp",
                                     delete=False) as stream:
        pending = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            pending.unlink(missing_ok=True)
            raise
    try:
        for retry in range(6):
            try:
                os.replace(pending, path)
                break
            except PermissionError:
                if os.name != "nt" or retry == 5:
                    raise
                time.sleep(0.02 * 2**retry)
        if os.name != "nt":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        pending.unlink(missing_ok=True)
