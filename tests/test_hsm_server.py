"""signet serving with a signing key held in a PKCS#11 device, as its own process (against SoftHSM).

SoftHSM is a software stand-in. These tests prove the whole path (the real signet process, the real client, the real
verifier) for a key that lives in a device. They say nothing about real hardware.
"""

import json
import os
import subprocess
import sys

import pytest
from hsm_support import PIN, TOKEN, make_token
from instance import DELTA_LABEL, ZETA_LABEL, Instance
from signet.client import SignetRefused, request
from signet.registry import load_registry
from signet.verify import verifier

HSM_KEY = "hsm-zeta-1"
ZETA = ZETA_LABEL.encode()


def _private_token(tmp_path, monkeypatch):
    """A token of this test's own, for the processes this test starts (not for pytest's own process)."""
    (tmp_path / "hsm").mkdir()
    env = make_token(tmp_path / "hsm")
    monkeypatch.setenv("SOFTHSM2_CONF", env["SOFTHSM2_CONF"])
    monkeypatch.setenv("SIGNET_HSM_PIN", PIN)
    return env


def _instance_with_device_key(tmp_path, monkeypatch):
    env = _private_token(tmp_path, monkeypatch)
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(mode=0o700)
    os.chmod(keys_dir, 0o700)
    done = subprocess.run([sys.executable, "-m", "signet", "keygen", "--keys-dir", str(keys_dir), "--hsm-module",
                           env["MODULE"], "--hsm-token", TOKEN, HSM_KEY], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return Instance(tmp_path, key_ids={"zeta": HSM_KEY}), done.stdout.strip(), env


def test_a_real_signet_signs_with_a_key_that_never_leaves_the_device(tmp_path, monkeypatch):
    inst, public_hex, _env = _instance_with_device_key(tmp_path, monkeypatch)
    inst.start()
    try:
        signature, seq = request(inst.socket, "zeta-lock-result", ZETA + b"signed by the device")
    finally:
        inst.kill()
    registry = load_registry(inst.registry().read_bytes(), inst.root_key())
    assert registry.keys[HSM_KEY].public_key == public_hex
    assert verifier(registry, "zeta-lock-result")(ZETA + b"signed by the device", signature)
    assert not verifier(registry, "zeta-lock-result")(ZETA + b"other bytes", signature)
    line = inst.log_lines()[seq - 1]
    assert line["outcome"] == "signed" and line["key_id"] == HSM_KEY
    secret_files = [p for p in inst.keys_dir.iterdir() if p.name.startswith(HSM_KEY)]
    assert [p.name for p in secret_files] == [f"{HSM_KEY}.key"]
    text = secret_files[0].read_text()
    assert PIN not in text and "signet-hsm-key/1" in text and len(text) < 400  # a pointer, not a seed


def test_signet_will_not_start_without_the_pin(tmp_path, monkeypatch):
    inst, _public, _env = _instance_with_device_key(tmp_path, monkeypatch)
    monkeypatch.delenv("SIGNET_HSM_PIN")
    with pytest.raises(RuntimeError, match="SIGNET_HSM_PIN"):
        inst.start()
    assert not inst.log.exists() or inst.log.read_text() == ""


def test_signet_will_not_start_with_the_wrong_pin_and_never_prints_it(tmp_path, monkeypatch):
    inst, _public, _env = _instance_with_device_key(tmp_path, monkeypatch)
    monkeypatch.setenv("SIGNET_HSM_PIN", "a-wrong-pin-5555")
    with pytest.raises(RuntimeError) as caught:
        inst.start()
    assert "a-wrong-pin-5555" not in str(caught.value) and PIN not in str(caught.value)


def test_a_device_that_stops_signing_gets_a_refusal_and_no_signed_line(tmp_path, monkeypatch):
    inst, _public, env = _instance_with_device_key(tmp_path, monkeypatch)
    inst.start()
    try:
        request(inst.socket, "zeta-lock-result", ZETA + b"first")  # works
        import shutil
        shutil.rmtree(tmp_path / "hsm" / "tokens")  # the device goes away under a running signet
        with pytest.raises(SignetRefused) as caught:
            request(inst.socket, "zeta-lock-result", ZETA + b"second")
        assert caught.value.code == "internal"
        assert PIN not in str(caught.value)
        # the other purpose, keyed by a plain file, is still served
        request(inst.socket, "delta-receipt", DELTA_LABEL.encode() + b"still serving")
    finally:
        inst.kill()
    outcomes = [(json.loads(line)["outcome"], json.loads(line)["key_id"]) for line in inst.log.read_text().splitlines()]
    assert outcomes.count(("signed", HSM_KEY)) == 1  # only the first one; the failed one was never logged as signed
