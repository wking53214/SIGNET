"""freshness: a signed statement that a registry was still the newest one at a stated time.

WHY IT EXISTS

A registry has no time in it, and a checker cannot be told that a copy it was handed is old: someone who serves a
frozen copy from before a revocation looks the same as the real file. A host's own clock only says when the host
RECEIVED the file. A freshness note adds signet's clock: "registry version N, with exactly this content, was current at
this time", signed by a key whose only job is that.

THE KEY

The registry may list one `signet-freshness` key (a reserved purpose, so the registry's format does not change and a
registry without one works as before). The root key stays offline and signs registries only. The freshness key lives
with signet, like the log key, and signs a note every few minutes (`signet freshness`). A registry that lists the key
means a checker that cares about freshness must see a note; one that does not list it has freshness off.

THE NOTE

    {"schema": "signet-freshness/1", "registry_version": 3, "registry_digest": "<64 hex>", "at_ms": 1800000000000,
     "signature": "<freshness key id>:<128 hex>"}

The signature is Ed25519 by the registry's CURRENT `signet-freshness` key over `signet-freshness/1\\n` and the canonical
bytes of the other four fields. `registry_digest` is SHA-256 of the registry's signing input rebuilt from what was read
(the same digest `signet.trust` remembers), so a note cannot be paired with another registry of the same version.

`check_note` refuses, naming why (`FreshnessError`): a registry with no freshness key; a note that is not exactly the
shape above; another version or digest; a signature that is not the current freshness key's (a retired or revoked one
does not count); a note older than `max_age_ms` (age at or over the limit is stale, the kernel's rule); a note dated
more than `skew_ms` ahead of the checker's clock. It returns the note's time. It does NOT say the registry is the
newest in the world: only that signet said so at that time.

WHAT IT DOES NOT DO: nothing delivers a note to a checker; whoever takes over signet's own account can sign a false
note (that account already holds every key); and signet's clock is trusted, within `skew_ms`.

This module never imports signet's key store, server, log or config (CLAUDE.md rule 3). `sign_note` takes the key
it signs with from its caller.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .names import FRESHNESS_LABEL, FRESHNESS_PURPOSE
from .registry import KeyEntry, Registry, _public_key, public_key_hex, signing_input, split_signature
from .strict import FormatError, canonical, loads

SCHEMA = "signet-freshness/1"
MAX_AGE_LIMIT_MS = 86_400_000
DEFAULT_SKEW_MS = 60_000
_HEX = frozenset("0123456789abcdef")


class FreshnessError(ValueError):
    """A freshness note that will not be trusted, with the reason."""


@dataclass(frozen=True)
class Fresh:
    key_id: str
    registry_version: int
    registry_digest: str
    at_ms: int


def registry_digest(registry: Registry) -> str:
    """SHA-256 (64 hex) of the registry's signing input, rebuilt from what was read, keys sorted by id."""
    return hashlib.sha256(signing_input(registry.body())).hexdigest()


def freshness_key(registry: Registry) -> Optional[KeyEntry]:
    """The registry's one current freshness key, or None when it names none (freshness is then off)."""
    return registry.current(FRESHNESS_PURPOSE)


def _signed_fields(version: int, digest: str, at_ms: int) -> dict:
    return {"schema": SCHEMA, "registry_version": version, "registry_digest": digest, "at_ms": at_ms}


def _signing_input(version: int, digest: str, at_ms: int) -> bytes:
    return FRESHNESS_LABEL + canonical(_signed_fields(version, digest, at_ms))


def sign_note(registry: Registry, key: Ed25519PrivateKey, key_id: str, at_ms: int) -> str:
    """The note file text for `registry`, signed by `key`, which must be the registry's current freshness key."""
    entry = freshness_key(registry)
    if entry is None or entry.key_id != key_id or entry.public_key != public_key_hex(key):
        raise FreshnessError(f"{key_id!r} is not this registry's current {FRESHNESS_PURPOSE!r} key")
    if type(at_ms) is not int or at_ms < 0:
        raise FreshnessError("at_ms is a whole number of milliseconds, 0 or more")
    digest = registry_digest(registry)
    signature = key_id.encode("ascii") + b":" + key.sign(_signing_input(registry.version, digest, at_ms))
    doc = _signed_fields(registry.version, digest, at_ms)
    doc["signature"] = signature.hex()
    return canonical(doc).decode("ascii") + "\n"


def check_note(text: "bytes | str", registry: Registry, *, now_ms: int, max_age_ms: int,
               skew_ms: int = DEFAULT_SKEW_MS) -> Fresh:
    """The note read and checked against `registry`, or `FreshnessError`. `now_ms` is the checker's own clock."""
    if type(max_age_ms) is not int or not 1 <= max_age_ms <= MAX_AGE_LIMIT_MS:
        raise FreshnessError(f"max_age_ms is a whole number from 1 to {MAX_AGE_LIMIT_MS}")
    if type(skew_ms) is not int or not 0 <= skew_ms <= 600_000 or type(now_ms) is not int:
        raise FreshnessError("skew_ms is 0 to 600000 and now_ms a whole number")
    entry = freshness_key(registry)
    if entry is None:
        raise FreshnessError("this registry names no freshness key, so it has no freshness to check")
    try:
        doc: Any = loads(text)
    except FormatError as exc:
        raise FreshnessError(f"the note is not strict JSON: {exc}") from None
    if set(doc) != {"schema", "registry_version", "registry_digest", "at_ms", "signature"}:
        raise FreshnessError("a note has exactly schema, registry_version, registry_digest, at_ms and signature")
    if doc["schema"] != SCHEMA:
        raise FreshnessError(f"the schema is {doc['schema']!r}, not {SCHEMA!r}")
    version, digest, at_ms = doc["registry_version"], doc["registry_digest"], doc["at_ms"]
    if type(version) is not int or type(at_ms) is not int or at_ms < 0:
        raise FreshnessError("registry_version and at_ms are whole numbers, at_ms 0 or more")
    if type(digest) is not str or len(digest) != 64 or not set(digest) <= _HEX:
        raise FreshnessError("registry_digest is 64 lowercase hex")
    if version != registry.version or digest != registry_digest(registry):
        raise FreshnessError(f"the note is for registry version {version} with another content than this registry "
                             f"(version {registry.version})")
    if type(doc["signature"]) is not str:
        raise FreshnessError("the signature is hex text")
    try:
        key_id, raw = split_signature(bytes.fromhex(doc["signature"]))
    except ValueError as exc:
        raise FreshnessError(f"the note signature is malformed: {exc}") from None
    if key_id != entry.key_id:
        raise FreshnessError(f"the note is signed by {key_id!r}, not the registry's current freshness key "
                             f"{entry.key_id!r}")
    try:
        _public_key(entry.public_key, "the freshness key").verify(raw, _signing_input(version, digest, at_ms))
    except InvalidSignature:
        raise FreshnessError("the note signature does not check out under the registry's freshness key") from None
    if at_ms > now_ms + skew_ms:
        raise FreshnessError(f"the note is dated {at_ms - now_ms} ms ahead of this clock, more than the {skew_ms} ms "
                             "allowed")
    if now_ms - at_ms >= max_age_ms:
        raise FreshnessError(f"the note is {now_ms - at_ms} ms old, at or over the {max_age_ms} ms limit: stale")
    return Fresh(key_id, version, digest, at_ms)
