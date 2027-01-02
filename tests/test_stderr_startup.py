"""A stderr nobody reads does not stop signet from starting.

The startup lines are printed after the socket is bound. A supervisor that stopped reading, for example right after the
"serving" line while the shared-account warning was still to come, made that print raise and signet exit 1 having
served nothing. Here the pipe is closed before signet starts, so the first startup line fails every time.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

from signet.client import SignetUnavailable, request
from instance import ZETA_LABEL, Instance


def test_signet_serves_when_nobody_reads_its_startup_lines(tmp_path):
    inst = Instance(tmp_path)
    read_end, write_end = os.pipe()
    os.close(read_end)
    inst.proc = subprocess.Popen([sys.executable, "-m", "signet", "serve", "--config", str(inst.config)],
                                 stdout=subprocess.DEVNULL, stderr=write_end)
    os.close(write_end)
    try:
        deadline = time.time() + 15
        while True:
            try:
                _signature, seq = request(inst.socket, "zeta-lock-result", ZETA_LABEL.encode("ascii") + b"x")
                break
            except SignetUnavailable:  # not listening yet, or gone
                assert inst.proc.poll() is None, f"signet exited {inst.proc.returncode} instead of serving"
                assert time.time() < deadline, "signet never answered"
                time.sleep(0.05)
        assert [(line["outcome"], line["seq"]) for line in inst.log_lines()] == [("signed", seq)]
    finally:
        inst.kill()
