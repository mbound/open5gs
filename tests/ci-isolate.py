#!/usr/bin/env python3
"""Run one Meson test and contain any orphaned Open5GS child processes.

A failed test remains failed. The private process group prevents an abort
from leaving NF sockets occupied for the following integration test.
"""
import os
import signal
import subprocess
import sys


def main():
    if len(sys.argv) < 2:
        return 2
    child = subprocess.Popen(sys.argv[1:], start_new_session=True)

    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        try:
            rc = child.wait(timeout=240)
            return rc if rc >= 0 else 128 - rc
        except subprocess.TimeoutExpired:
            print("CI: test exceeded 240 seconds", file=sys.stderr)
            return 124
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()


if __name__ == "__main__":
    sys.exit(main())
