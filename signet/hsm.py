"""hsm: a signing key held in a PKCS#11 device (a hardware security module, a security key, SoftHSM in the tests).

The key file for such a key holds NO secret. It is a pointer, `<keys_dir>/<key_id>.key`, in the same private directory
and with the same permission checks as any key file (keys.py), and it reads:

    signet-hsm-key/1
    module=/absolute/path/to/the/pkcs11/library.so
    token=<the token's label>
    object=<the key's label on the token>
    pin_env=<NAME of the environment variable that holds the token's user PIN>

The PIN is never in the file. It is read from the environment variable the pointer names, when signet starts, and is
never written to a log, a message or an error. Run signet under a service manager that hands it that variable (a
systemd credential, not a world-readable unit file).

WHAT SIGNET CHECKS BEFORE IT USES THE KEY

  - the library path is absolute and the file is a regular file owned by root or by signet's account, writable by
    no one else. Loading a library runs its code, so a library anyone could replace would be a way in;
  - exactly one private key and one public key carry the label, both Ed25519;
  - the device reports the private key as not extractable and as sensitive. A device that says otherwise is refused;
  - a test signature made at start verifies against the public key the device reports.

WHAT THIS DOES NOT DO

  - The attributes above are what the device REPORTS. A real module is trusted to report them truthfully, and SoftHSM,
    which the tests use, is software: it proves the code path, not the hardware. Only a run against a real device
    shows that.
  - Whoever takes over signet's account while it is running can still ASK the device to sign, within whatever the
    device allows, as long as signet holds the logged-in session. What they cannot do is copy the key away.
  - One logged-in session per token is held open for the life of the process, shared by every key signet loads from
    that token. The PIN is checked when that session is first opened, not again for each key. If the device is removed, signing fails (the caller gets
    `internal`, no signature is made and nothing is logged as signed) until signet is restarted.
"""

from __future__ import annotations

import os
import re
import stat
import threading
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HEADER = "signet-hsm-key/1"
ED25519_OID = bytes.fromhex("06032b6570")  # the DER of 1.3.101.112
# PKCS#11 3.0 lets a device name the curve instead: the DER PrintableString "edwards25519". SoftHSM reports this form.
ED25519_NAMES = (ED25519_OID, bytes.fromhex("130c") + b"edwards25519")
_FIELDS = ("module", "token", "object", "pin_env")
_PIN_ENV = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_SELF_TEST = b"signet hsm self test"


class HsmError(Exception):
    """A key the device will not give, or will not sign with. Never carries a PIN."""


def parse_pointer(text: str, where: str) -> Dict[str, str]:
    """The four fields of a pointer file, or HsmError naming the problem."""
    lines = text.split("\n")
    if len(lines) != 6 or lines[0] != HEADER or lines[5] != "":
        raise HsmError(f"{where} is not a signet hsm key file ({HEADER}, then module, token, object, pin_env)")
    fields: Dict[str, str] = {}
    for name, line in zip(_FIELDS, lines[1:5]):
        prefix = name + "="
        if not line.startswith(prefix) or len(line) == len(prefix):
            raise HsmError(f"{where}: line for {name!r} must read {prefix}VALUE")
        fields[name] = line[len(prefix):]
    if not os.path.isabs(fields["module"]) or "\x00" in fields["module"]:
        raise HsmError(f"{where}: module must be an absolute path")
    for name in ("token", "object"):
        if not _LABEL.match(fields[name]):
            raise HsmError(f"{where}: {name} is not a plain label (letters, digits, dot, underscore, hyphen)")
    if not _PIN_ENV.match(fields["pin_env"]):
        raise HsmError(f"{where}: pin_env must be the NAME of an environment variable, such as SIGNET_HSM_PIN")
    return fields


def render_pointer(module: str, token: str, object_label: str, pin_env: str) -> str:
    text = f"{HEADER}\nmodule={module}\ntoken={token}\nobject={object_label}\npin_env={pin_env}\n"
    parse_pointer(text, "the new pointer")  # the same checks a later load makes
    return text


def _check_module(path: str) -> None:
    try:
        info = os.stat(path)
    except FileNotFoundError:
        raise HsmError(f"the pkcs11 module {path} does not exist") from None
    if not stat.S_ISREG(info.st_mode):
        raise HsmError(f"the pkcs11 module {path} is not a regular file")
    if info.st_uid not in (0, os.geteuid()):
        raise HsmError(f"the pkcs11 module {path} is owned by uid {info.st_uid}; it must be root's or signet's")
    if info.st_mode & 0o022:
        raise HsmError(f"the pkcs11 module {path} can be written by group or others; loading it would run their code")


def _pin(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise HsmError(f"the environment variable {name} (the token's PIN) is not set")
    return value


def _open(fields: Dict[str, str], *, write: bool) -> Any:
    """(library, session) for the token, logged in as its user. `write` opens a read-write session."""
    try:
        import pkcs11
    except ImportError:
        raise HsmError("a pkcs11 key needs the python-pkcs11 package (pip install 'signet[hsm]')") from None
    _check_module(fields["module"])
    pin = _pin(fields["pin_env"])
    try:
        lib = pkcs11.lib(fields["module"])
        token = lib.get_token(token_label=fields["token"])
        session = token.open(rw=write, user_pin=pin)
    except pkcs11.exceptions.PKCS11Error as exc:
        raise HsmError(f"the token {fields['token']!r} would not open: {type(exc).__name__}") from None
    return pkcs11, session


# PKCS#11 logs in per TOKEN, not per session: once the user is logged in, a second login fails with
# UserAlreadyLoggedIn. A signet that holds several keys on one token (a key per purpose, the log key) therefore shares
# one logged-in, read-only session per (library, token), and one lock for it.
_SESSIONS: Dict[Tuple[str, str], Tuple[Any, Any, threading.Lock]] = {}
_SESSIONS_LOCK = threading.Lock()


def _shared_session(fields: Dict[str, str]) -> Tuple[Any, Any, threading.Lock]:
    where = (fields["module"], fields["token"])
    with _SESSIONS_LOCK:
        if where not in _SESSIONS:
            pkcs11, session = _open(fields, write=False)
            _SESSIONS[where] = (pkcs11, session, threading.Lock())
        return _SESSIONS[where]


def close_sessions() -> None:
    """Log out and close every shared session. For tests and for `create_on_device`; a running signet never calls it."""
    with _SESSIONS_LOCK:
        for _pkcs11, session, lock in _SESSIONS.values():
            with lock:
                session.close()
        _SESSIONS.clear()


def _public_from_point(raw: bytes) -> Ed25519PublicKey:
    """The device reports the public key as a DER octet string around the 32 bytes."""
    if len(raw) == 34 and raw[:2] == b"\x04\x20":
        raw = raw[2:]
    if len(raw) != 32:
        raise HsmError("the device's public key is not a 32 byte Ed25519 point")
    return Ed25519PublicKey.from_public_bytes(raw)


class HsmKey:
    """Quacks like the Ed25519 private key signet uses elsewhere: `.sign(data)` and `.public_key()`."""

    def __init__(self, fields: Dict[str, str]) -> None:
        self._pkcs11, self._session, self._lock = _shared_session(fields)
        self._describe(fields["object"])

    def _describe(self, label: str) -> None:
        pkcs11 = self._pkcs11
        try:
            privs = list(self._session.get_objects({pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PRIVATE_KEY,
                                                    pkcs11.Attribute.LABEL: label}))
            pubs = list(self._session.get_objects({pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PUBLIC_KEY,
                                                   pkcs11.Attribute.LABEL: label}))
            if len(privs) != 1 or len(pubs) != 1:
                raise HsmError(f"the token holds {len(privs)} private and {len(pubs)} public keys labelled "
                               f"{label!r}; exactly one of each is required")
            self._private = privs[0]
            if self._private[pkcs11.Attribute.KEY_TYPE] != pkcs11.KeyType.EC_EDWARDS:
                raise HsmError(f"the key {label!r} is not an Ed25519 key")
            if bytes(self._private[pkcs11.Attribute.EC_PARAMS]) not in ED25519_NAMES:
                raise HsmError(f"the key {label!r} is not on the Ed25519 curve")
            if self._private[pkcs11.Attribute.EXTRACTABLE] or not self._private[pkcs11.Attribute.SENSITIVE]:
                raise HsmError(f"the device reports the key {label!r} as extractable or not sensitive; "
                               "signet will not use a key the device would give away")
            self._public = _public_from_point(bytes(pubs[0][pkcs11.Attribute.EC_POINT]))
        except pkcs11.exceptions.PKCS11Error as exc:
            raise HsmError(f"the device would not describe the key {label!r}: {type(exc).__name__}") from None
        try:
            self._public.verify(self.sign(_SELF_TEST), _SELF_TEST)
        except InvalidSignature:
            raise HsmError(f"a test signature from {label!r} does not verify against its public key") from None

    def public_key(self) -> Ed25519PublicKey:
        return self._public

    def sign(self, data: bytes) -> bytes:
        with self._lock:  # one session, shared by the server's threads
            try:
                signature = bytes(self._private.sign(data, mechanism=self._pkcs11.Mechanism.EDDSA))
            except self._pkcs11.exceptions.PKCS11Error as exc:
                raise HsmError(f"the device would not sign: {type(exc).__name__}") from None
        if len(signature) != 64:
            raise HsmError("the device returned a signature that is not 64 bytes")
        return signature


def load(text: str, where: str) -> HsmKey:
    return HsmKey(parse_pointer(text, where))


def create_on_device(module: str, token: str, object_label: str, pin_env: str) -> str:
    """Make a new Ed25519 key pair on the device, not extractable, and return its public key (64 hex).

    Refuses if the label is already in use on the token: a label names one key, as a key id does. Run it as its own
    command (`signet keygen --hsm-...`), not inside a running signet: it closes this process's shared sessions.
    """
    fields = parse_pointer(render_pointer(module, token, object_label, pin_env), "the request")
    close_sessions()  # the token's login is shared, so a read-write login needs the shared one out of the way
    pkcs11, session = _open(fields, write=True)
    try:
        with session:
            for cls in (pkcs11.ObjectClass.PRIVATE_KEY, pkcs11.ObjectClass.PUBLIC_KEY):
                if any(True for _ in session.get_objects({pkcs11.Attribute.CLASS: cls,
                                                          pkcs11.Attribute.LABEL: object_label})):
                    raise HsmError(f"the token already holds a key labelled {object_label!r}; choose a new label")
            params = session.create_domain_parameters(pkcs11.KeyType.EC_EDWARDS,
                                                      {pkcs11.Attribute.EC_PARAMS: ED25519_OID}, local=True)
            public, _private = params.generate_keypair(
                store=True, label=object_label,
                private_template={pkcs11.Attribute.EXTRACTABLE: False, pkcs11.Attribute.SENSITIVE: True})
            return _public_from_point(bytes(public[pkcs11.Attribute.EC_POINT])).public_bytes_raw().hex()
    except pkcs11.exceptions.PKCS11Error as exc:
        raise HsmError(f"the device would not make the key: {type(exc).__name__}") from None


def is_pointer(first_line: str) -> bool:
    return first_line == HEADER


__all__ = ["HsmError", "HsmKey", "close_sessions", "create_on_device", "is_pointer", "load", "parse_pointer", "render_pointer"]
