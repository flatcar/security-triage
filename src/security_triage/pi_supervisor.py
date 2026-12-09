"""Keep Pi and orphaned tool processes inside one supervised lifetime on Linux."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import FrameType


def _terminate(signum: int, frame: FrameType | None) -> None:
    raise SystemExit(124)


def _reap_tools() -> None:
    children = Path(f"/proc/{os.getpid()}/task/{os.getpid()}/children")
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid:
            continue
        # These are our unreaped children, so their PIDs cannot be reused.
        for child in children.read_text(encoding="ascii").split():
            try:
                os.kill(int(child), signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.waitpid(-1, 0)


def supervise(
    command: list[str], timeout: float = 600, parent_pid: int | None = None
) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, *([ctypes.c_ulong] * 4)]
    libc.prctl.restype = ctypes.c_int
    # PR_SET_CHILD_SUBREAPER makes detached tools ours even if Pi exits first.
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Could not enable Pi child subreaper")
    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    if parent_pid is not None:
        # PR_SET_PDEATHSIG plus the identity check closes the pre-registration race.
        if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "Could not bind Pi to caller lifetime")
        if os.getppid() != parent_pid:
            return 124
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(command)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124
    finally:
        # Ignore repeated cancellation while finishing bounded child cleanup.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        _reap_tools()


if __name__ == "__main__":
    sys.exit(supervise(sys.argv[2:], parent_pid=int(sys.argv[1])))
