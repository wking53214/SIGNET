"""A per-purpose signing rate (T22): a hijacked allowed caller cannot sign, and so grow the log, faster than the
purpose's rate."""

import json
import os

import pytest

from instance import DELTA_LABEL, ZETA_LABEL, Instance
from signet.client import SignetRefused, request
from signet.config import ConfigError, parse
from signet.server import SigningRate

ZETA, DELTA = ZETA_LABEL.encode("ascii"), DELTA_LABEL.encode("ascii")
BASE = {"schema": "signet-config/1", "socket": "/s", "keys_dir": "/k", "log": "/l", "registry_key_id": "root-1",
        "log_key_id": "log-1", "purposes": {"p": {"key_id": "p-1", "label": "p/1\n", "allowed_uids": [1]}}}


def with_rate(rate):
    doc = json.loads(json.dumps(BASE))
    doc["purposes"]["p"]["rate"] = rate
    return json.dumps(doc)


def test_the_rate_is_checked_and_optional():
    assert parse(json.dumps(BASE)).purposes["p"].rate is None
    assert parse(with_rate({"signatures": 10, "window_ms": 60000})).purposes["p"].rate == (10, 60000)
    for bad in ({"signatures": 0, "window_ms": 60000}, {"signatures": 10, "window_ms": 999},
                {"signatures": 10}, {"signatures": 10, "window_ms": 60000, "extra": 1}, [10, 60000],
                {"signatures": True, "window_ms": 60000}, {"signatures": 10, "window_ms": 86_400_001}):
        with pytest.raises(ConfigError, match="rate"):
            parse(with_rate(bad))


def test_the_window_slides():
    now = [0]
    rate = SigningRate({"p": (3, 1000)}, clock=lambda: now[0])
    taken = []
    for at in (0, 100, 200, 300):
        now[0] = at
        taken.append(rate.take("p"))
    assert taken == [True, True, True, False]
    now[0] = 999
    assert rate.take("p") is False  # still inside the window of the first three
    now[0] = 1000
    assert rate.take("p") is True and rate.take("p") is False  # only the first one has aged out
    assert all(rate.take("other") for _ in range(100))  # a purpose without a rate is never limited


def test_a_running_signet_holds_a_purpose_to_its_rate_and_logs_the_refusals(tmp_path):
    uid = os.getuid()
    purposes = {
        "zeta-lock-result": {"key_id": "zeta-1", "label": ZETA_LABEL, "allowed_uids": [uid],
                             "rate": {"signatures": 5, "window_ms": 600000}},
        "delta-receipt": {"key_id": "delta-1", "label": DELTA_LABEL, "allowed_uids": [uid]},
    }
    inst = Instance(tmp_path, purposes=purposes).start()
    try:
        for i in range(5):
            request(inst.socket, "zeta-lock-result", ZETA + bytes([i]))
        for i in range(3):
            with pytest.raises(SignetRefused) as caught:
                request(inst.socket, "zeta-lock-result", ZETA + b"over")
            assert caught.value.code == "busy" and "rate" in caught.value.reason
        for i in range(10):  # another purpose is not held by zeta's rate
            request(inst.socket, "delta-receipt", DELTA + bytes([i]))
    finally:
        inst.stop()
    log = inst.log_lines()
    zeta = [e for e in log if e["purpose"] == "zeta-lock-result"]
    assert [e["outcome"] for e in zeta] == ["signed"] * 5 + ["refused"] * 3
    assert all(e["code"] == "busy" for e in zeta[5:])


def test_gap_the_count_starts_again_after_a_restart(tmp_path):
    """Recorded gap: the rate is counted in memory, so a restart gives a fresh window."""
    uid = os.getuid()
    purposes = {"zeta-lock-result": {"key_id": "zeta-1", "label": ZETA_LABEL, "allowed_uids": [uid],
                                     "rate": {"signatures": 2, "window_ms": 600000}}}
    inst = Instance(tmp_path, purposes=purposes).start()
    try:
        request(inst.socket, "zeta-lock-result", ZETA + b"1")
        request(inst.socket, "zeta-lock-result", ZETA + b"2")
        with pytest.raises(SignetRefused):
            request(inst.socket, "zeta-lock-result", ZETA + b"3")
    finally:
        inst.stop()
    inst.start()
    try:
        request(inst.socket, "zeta-lock-result", ZETA + b"after restart")  # the gap: signed at once
    finally:
        inst.stop()
