"""The key provider for a PKCS#11 device (signet/hsm.py), against SoftHSM.

SoftHSM is a software stand-in. These tests prove signet's code path; they say nothing about real hardware.
"""

import os
import threading
import uuid

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from signet import hsm

from hsm_support import PIN, TOKEN, make_token, softhsm_module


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


def _make(device, label=None):
    return hsm.create_on_device(device["MODULE"], TOKEN, label or device["L"], "SIGNET_HSM_PIN")


def _key(device, label=None):
    text = hsm.render_pointer(device["MODULE"], TOKEN, label or device["L"], "SIGNET_HSM_PIN")
    return hsm.load(text, "test")


def test_the_stand_in_is_installed():
    assert os.path.isfile(softhsm_module())  # absence is a failure with the install command, not a skip


def test_a_key_made_on_the_device_signs_and_verifies(device):
    public_hex = _make(device)
    key = _key(device)
    signature = key.sign(b"the bytes")
    assert len(signature) == 64
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(signature, b"the bytes")
    assert key.public_key().public_bytes_raw().hex() == public_hex
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(signature, b"other bytes")


def test_ed25519_signing_is_deterministic_through_the_device(device):
    _make(device)
    key = _key(device)
    assert key.sign(b"x") == key.sign(b"x")


def test_the_private_key_cannot_be_read_back_from_the_device(device):
    import pkcs11
    _make(device)
    key = _key(device)
    private = key._private
    assert private[pkcs11.Attribute.EXTRACTABLE] is False and private[pkcs11.Attribute.SENSITIVE] is True
    with pytest.raises(pkcs11.exceptions.AttributeSensitive):
        private[pkcs11.Attribute.VALUE]


def test_a_second_key_with_the_same_label_is_refused(device):
    _make(device)
    with pytest.raises(hsm.HsmError, match="already holds"):
        _make(device)


def test_two_keys_with_one_label_are_refused_at_load(device):
    import pkcs11
    _make(device)
    # a second pair under the same label, made behind signet's back
    lib = pkcs11.lib(device["MODULE"])
    with lib.get_token(token_label=TOKEN).open(rw=True, user_pin=PIN) as session:
        params = session.create_domain_parameters(pkcs11.KeyType.EC_EDWARDS,
                                                  {pkcs11.Attribute.EC_PARAMS: hsm.ED25519_OID}, local=True)
        params.generate_keypair(store=True, label=device["L"],
                                private_template={pkcs11.Attribute.EXTRACTABLE: False,
                                                  pkcs11.Attribute.SENSITIVE: True})
    with pytest.raises(hsm.HsmError, match="exactly one of each"):
        _key(device)


def test_a_missing_label_is_refused(device):
    with pytest.raises(hsm.HsmError, match="0 private and 0 public"):
        _key(device, "nothing-here-" + device["L"])


def test_an_extractable_key_is_refused(device):
    import pkcs11
    lib = pkcs11.lib(device["MODULE"])
    with lib.get_token(token_label=TOKEN).open(rw=True, user_pin=PIN) as session:
        params = session.create_domain_parameters(pkcs11.KeyType.EC_EDWARDS,
                                                  {pkcs11.Attribute.EC_PARAMS: hsm.ED25519_OID}, local=True)
        params.generate_keypair(store=True, label=device["L"],
                                private_template={pkcs11.Attribute.EXTRACTABLE: True,
                                                  pkcs11.Attribute.SENSITIVE: False})
    with pytest.raises(hsm.HsmError, match="extractable or not sensitive"):
        _key(device)


def test_the_pin_comes_from_the_environment_and_never_into_an_error(device, monkeypatch):
    _make(device)
    monkeypatch.delenv("SIGNET_HSM_PIN")
    with pytest.raises(hsm.HsmError, match="SIGNET_HSM_PIN"):
        _key(device)
    monkeypatch.setenv("SIGNET_HSM_PIN", "wrong-pin-value-9876")
    with pytest.raises(hsm.HsmError) as caught:
        _key(device)
    assert "wrong-pin-value-9876" not in str(caught.value) and PIN not in str(caught.value)


def test_a_wrong_token_label_is_refused(device):
    _make(device)
    text = hsm.render_pointer(device["MODULE"], "no-such-token", device["L"], "SIGNET_HSM_PIN")
    with pytest.raises(hsm.HsmError):
        hsm.load(text, "test")


def test_a_library_anyone_can_write_is_refused_before_it_is_loaded(device, tmp_path):
    lib = tmp_path / "evil.so"
    lib.write_bytes(b"not a library, and never loaded")
    lib.chmod(0o666)
    text = hsm.render_pointer(str(lib), TOKEN, device["L"], "SIGNET_HSM_PIN")
    with pytest.raises(hsm.HsmError, match="written by group or others"):
        hsm.load(text, "test")


def test_a_missing_or_irregular_library_is_refused(device, tmp_path):
    for path, reason in ((str(tmp_path / "absent.so"), "does not exist"), (str(tmp_path), "not a regular file")):
        with pytest.raises(hsm.HsmError, match=reason):
            hsm.load(hsm.render_pointer(path, TOKEN, device["L"], "SIGNET_HSM_PIN"), "test")


@pytest.mark.parametrize("text", [
    "",
    "signet-key/1\nmodule=/x\ntoken=t\nobject=o\npin_env=P\n",           # a plain key file's header
    "signet-hsm-key/1\nmodule=/x\ntoken=t\nobject=o\n",                   # a field short
    "signet-hsm-key/1\nmodule=/x\ntoken=t\nobject=o\npin_env=P",          # no final newline
    "signet-hsm-key/1\nmodule=x.so\ntoken=t\nobject=o\npin_env=P\n",      # relative module
    "signet-hsm-key/1\nmodule=/x\ntoken=t\nobject=o\npin_env=pin\n",      # a lower case name, so likely a PIN
    "signet-hsm-key/1\nmodule=/x\ntoken=t t\nobject=o\npin_env=P\n",      # a label with a space
    "signet-hsm-key/1\nmodule=/x\ntoken=t\nobject=o\npin_env=P\nextra\n",  # a line too many
    "signet-hsm-key/1\nmodule=\ntoken=t\nobject=o\npin_env=P\n",          # an empty value
])
def test_a_malformed_pointer_is_refused(text):
    with pytest.raises(hsm.HsmError):
        hsm.parse_pointer(text, "test")


def test_a_pin_value_is_not_accepted_where_a_name_belongs():
    with pytest.raises(hsm.HsmError, match="NAME of an environment variable"):
        hsm.render_pointer("/x", "t", "o", "1234")


def test_many_threads_can_sign_through_one_session(device):
    public_hex = _make(device)
    key = _key(device)
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    failures = []

    def work(n):
        try:
            for i in range(20):
                data = f"{n}-{i}".encode()
                public.verify(key.sign(data), data)
        except Exception as exc:  # noqa: BLE001 - recorded, then asserted below
            failures.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert failures == []


def test_a_public_key_that_does_not_belong_to_the_private_key_is_refused(device):
    import pkcs11
    from pkcs11 import Attribute, ObjectClass
    other = _make(device, device["L"] + "-other")  # the public key we will swap in, 64 hex
    _make(device)
    lib = pkcs11.lib(device["MODULE"])
    with lib.get_token(token_label=TOKEN).open(rw=True, user_pin=PIN) as session:
        for pub in list(session.get_objects({Attribute.CLASS: ObjectClass.PUBLIC_KEY, Attribute.LABEL: device["L"]})):
            pub.destroy()
        session.create_object({Attribute.CLASS: ObjectClass.PUBLIC_KEY, Attribute.KEY_TYPE: pkcs11.KeyType.EC_EDWARDS,
                               Attribute.EC_PARAMS: hsm.ED25519_OID, Attribute.EC_POINT: b"\x04\x20" + bytes.fromhex(other),
                               Attribute.LABEL: device["L"], Attribute.TOKEN: True, Attribute.VERIFY: True})
    hsm.close_sessions()
    with pytest.raises(hsm.HsmError, match="does not verify against its public key"):
        _key(device)


def test_a_library_owned_by_another_account_is_refused(device, tmp_path, monkeypatch):
    lib = tmp_path / "other-owner.so"
    lib.write_bytes(b"never loaded")
    lib.chmod(0o644)
    real_stat = os.stat

    def stat_as_other_owner(path, *args, **kwargs):
        fields = list(real_stat(path, *args, **kwargs))
        fields[4] = 4242  # st_uid: neither root nor the account signet runs as
        return os.stat_result(fields)

    with monkeypatch.context() as patch:
        patch.setattr(hsm.os, "stat", stat_as_other_owner)
        with pytest.raises(hsm.HsmError, match="owned by uid 4242"):
            hsm.load(hsm.render_pointer(str(lib), TOKEN, device["L"], "SIGNET_HSM_PIN"), "test")
