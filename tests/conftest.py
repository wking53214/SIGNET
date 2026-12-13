"""Fixtures for the PKCS#11 tests (tests/test_hsm.py, tests/test_hsm_keys.py, tests/test_hsm_server.py).

This is separate from the repository's root conftest.py, which fails the run on any skip.
"""

import os
import uuid

import pytest
from hsm_support import PIN, make_token

from signet import hsm


@pytest.fixture(scope="session")
def _token(tmp_path_factory):
    """One token for the whole run: SoftHSM reads its configuration once per process (tests/hsm_support.py)."""
    env = make_token(tmp_path_factory.mktemp("softhsm"))
    os.environ["SOFTHSM2_CONF"] = env["SOFTHSM2_CONF"]  # before the library is first loaded in this process
    return env


@pytest.fixture()
def device(_token, monkeypatch):
    """The shared token, with a key label no other test uses in `device["L"]`."""
    monkeypatch.setenv("SIGNET_HSM_PIN", PIN)
    hsm.close_sessions()
    yield {**_token, "L": "k" + uuid.uuid4().hex[:12]}
    hsm.close_sessions()  # the token's login is shared, so each test starts and ends logged out
