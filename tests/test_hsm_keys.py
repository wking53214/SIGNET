"""A key held in a PKCS#11 device, through signet's normal key loading and `signet keygen` (against SoftHSM).

SoftHSM is a software stand-in. These tests prove signet's code path; they say nothing about real hardware.
"""

import os
import stat
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from hsm_support import PIN, TOKEN

from signet import hsm, keys
from signet.registry import public_key_hex


@pytest.fixture()
def keys_dir(tmp_path):
    path = tmp_path / "keys"
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


def _keygen(device, keys_dir, key_id, *extra, pin=PIN):
    env = {**os.environ, "SOFTHSM2_CONF": device["SOFTHSM2_CONF"], "SIGNET_HSM_PIN": pin}
    return subprocess.run([sys.executable, "-m", "signet", "keygen", "--keys-dir", str(keys_dir),
                           "--hsm-module", device["MODULE"], "--hsm-token", TOKEN, *extra, key_id],
                          capture_output=True, text=True, timeout=60, env=env)


def test_keygen_makes_the_key_in_the_device_and_a_pointer_with_no_secret(device, keys_dir):
    key_id = device["L"]
    done = _keygen(device, keys_dir, key_id)
    assert done.returncode == 0, done.stderr
    public_hex = done.stdout.strip()
    assert len(public_hex) == 64 and public_hex == public_hex.lower()
    pointer = keys_dir / f"{key_id}.key"
    assert stat.S_IMODE(pointer.stat().st_mode) == 0o600
    text = pointer.read_text()
    assert text.startswith("signet-hsm-key/1\n") and "pin_env=SIGNET_HSM_PIN\n" in text
    assert PIN not in text and PIN not in done.stdout and PIN not in done.stderr
    loaded = keys.load(keys_dir, key_id)
    assert isinstance(loaded, hsm.HsmKey) and public_key_hex(loaded) == public_hex
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(loaded.sign(b"abc"), b"abc")


def test_the_object_label_can_differ_from_the_key_id(device, keys_dir):
    done = _keygen(device, keys_dir, device["L"], "--hsm-object", device["L"] + "-on-token")
    assert done.returncode == 0, done.stderr
    assert f"object={device['L']}-on-token\n" in (keys_dir / f"{device['L']}.key").read_text()
    assert public_key_hex(keys.load(keys_dir, device["L"])) == done.stdout.strip()


def test_a_key_id_is_never_replaced(device, keys_dir):
    assert _keygen(device, keys_dir, device["L"]).returncode == 0
    before = (keys_dir / f"{device['L']}.key").read_text()
    again = _keygen(device, keys_dir, device["L"], "--hsm-object", device["L"] + "-second")
    assert again.returncode == 2 and "already exists" in again.stderr
    assert (keys_dir / f"{device['L']}.key").read_text() == before


def test_a_device_that_refuses_leaves_no_pointer_behind(device, keys_dir):
    bad_pin = _keygen(device, keys_dir, device["L"], pin="not-the-pin")
    assert bad_pin.returncode == 2 and "not-the-pin" not in bad_pin.stderr
    assert not (keys_dir / f"{device['L']}.key").exists()
    env = {**os.environ, "SOFTHSM2_CONF": device["SOFTHSM2_CONF"], "SIGNET_HSM_PIN": PIN}
    no_token = subprocess.run([sys.executable, "-m", "signet", "keygen", "--keys-dir", str(keys_dir), "--hsm-module",
                               device["MODULE"], "--hsm-token", "no-such-token", device["L"]],
                              capture_output=True, text=True, timeout=60, env=env)
    assert no_token.returncode == 2 and not (keys_dir / f"{device['L']}.key").exists()


def test_a_label_already_on_the_token_leaves_no_pointer_behind(device, keys_dir):
    assert _keygen(device, keys_dir, device["L"]).returncode == 0
    (keys_dir / f"{device['L']}.key").unlink()  # the pointer is gone, the key on the token is not
    again = _keygen(device, keys_dir, device["L"])
    assert again.returncode == 2 and "already holds" in again.stderr
    assert not (keys_dir / f"{device['L']}.key").exists()


def test_the_pointer_file_gets_the_same_permission_checks_as_any_key_file(device, keys_dir):
    assert _keygen(device, keys_dir, device["L"]).returncode == 0
    os.chmod(keys_dir / f"{device['L']}.key", 0o644)
    with pytest.raises(keys.KeyStoreError, match="group and others must have no access"):
        keys.load(keys_dir, device["L"])


def test_a_pointer_file_with_a_pin_value_in_place_of_a_name_is_refused(device, keys_dir):
    path = keys_dir / f"{device['L']}.key"
    path.write_text(f"signet-hsm-key/1\nmodule={device['MODULE']}\ntoken={TOKEN}\nobject=o\npin_env=1234\n")
    os.chmod(path, 0o600)
    with pytest.raises(keys.KeyStoreError, match="NAME of an environment variable"):
        keys.load(keys_dir, device["L"])


def test_a_plain_key_file_still_loads_as_before(keys_dir):
    public_hex = keys.generate(keys_dir, "plain-1")
    loaded = keys.load(keys_dir, "plain-1")
    assert not isinstance(loaded, hsm.HsmKey) and public_key_hex(loaded) == public_hex


def test_hsm_flags_without_a_module_or_a_token_are_refused(device, keys_dir):
    env = {**os.environ, "SOFTHSM2_CONF": device["SOFTHSM2_CONF"], "SIGNET_HSM_PIN": PIN}
    base = [sys.executable, "-m", "signet", "keygen", "--keys-dir", str(keys_dir)]
    no_token = subprocess.run([*base, "--hsm-module", device["MODULE"], "k1"], capture_output=True, text=True, env=env)
    no_module = subprocess.run([*base, "--hsm-token", TOKEN, "k2"], capture_output=True, text=True, env=env)
    assert no_token.returncode == 2 and "--hsm-token" in no_token.stderr
    assert no_module.returncode == 2 and "--hsm-module" in no_module.stderr
    assert list(keys_dir.iterdir()) == []
