"""A SoftHSM token for the tests, and a plain failure (never a skip) when SoftHSM is not installed.

SoftHSM is software that imitates a PKCS#11 device. What runs against it proves signet's code path for a key that
lives in a device. It does not prove anything about real hardware (README, "Limits").
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Dict

import pytest

MODULE_CANDIDATES = ("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
                     "/usr/lib64/softhsm/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so")
PIN = "1234-test-pin"
TOKEN = "signet-test"


def softhsm_module() -> str:
    for path in MODULE_CANDIDATES:
        if os.path.isfile(path):
            return path
    pytest.fail("SoftHSM is not installed, so the pkcs11 tests cannot run. A test that cannot run is a failure here, "
                "never a skip (conftest.py). Install it: apt-get install softhsm2", pytrace=False)


def make_token(root: Path) -> Dict[str, str]:
    """An empty SoftHSM token under `root`. Returns the environment variables that point at it.

    SoftHSM reads its configuration once per process, so a test process can use ONE token directory. The tests share
    one token and each uses its own key labels.
    """
    module = softhsm_module()
    tokens = root / "tokens"
    tokens.mkdir()
    conf = root / "softhsm2.conf"
    conf.write_text(f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\n")
    env = {"SOFTHSM2_CONF": str(conf), "SIGNET_HSM_PIN": PIN, "MODULE": module}
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", TOKEN, "--so-pin", "so-" + PIN,
                    "--pin", PIN], check=True, capture_output=True, env={**os.environ, "SOFTHSM2_CONF": str(conf)})
    return env
