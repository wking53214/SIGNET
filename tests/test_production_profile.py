"""The production profile: a config that leaves a safety limit off is refused at start; without the profile, nothing
about a config changes."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signet.config import ConfigError, parse
from signet.registry import public_key_hex

RATE = {"signatures": 600, "window_ms": 60000}


def rule(max_age_ms=None):
    keys = sorted((Ed25519PrivateKey.generate() for _ in range(2)), key=public_key_hex)
    out = {"domain": "humanity-issuer/approval/1\n", "approvers": [public_key_hex(k) for k in keys], "quorum": 2}
    if max_age_ms is not None:
        out["max_age_ms"] = max_age_ms
    return out


def production(**changes):
    """A config that satisfies the profile: every limit set. `changes` edits it."""
    doc = {"schema": "signet-config/1", "profile": "production", "socket": "/run/s.sock", "keys_dir": "/k",
           "log": "/l", "registry_key_id": "root", "log_key_id": "log",
           "max_connections": 64, "max_connections_per_account": 16, "rotate_bytes": 67108864,
           "purposes": {"plain": {"key_id": "p", "label": "plain/1\n", "allowed_uids": [1], "rate": RATE},
                        "guarded": {"key_id": "g", "label": "guarded/1\n", "allowed_uids": [1], "rate": RATE,
                                    "approval": rule(max_age_ms=3_600_000)}}}
    doc.update(changes)
    return doc


def test_a_config_with_every_limit_set_starts_in_production():
    cfg = parse(json.dumps(production()))
    assert cfg.profile == "production" and cfg.rotate_bytes == 67108864 and cfg.max_connections_per_account == 16


def test_without_the_profile_a_bare_config_still_starts_exactly_as_before():
    doc = production()
    del doc["profile"], doc["max_connections_per_account"], doc["rotate_bytes"]
    for spec in doc["purposes"].values():
        spec.pop("rate")
    doc["purposes"]["guarded"]["approval"] = rule()  # no max_age_ms
    cfg = parse(json.dumps(doc))
    assert cfg.profile is None and cfg.rotate_bytes == 0 and cfg.purposes["guarded"].rate is None
    assert cfg.purposes["guarded"].approval.max_age_ms is None


def _no_rate(d):
    d["purposes"]["plain"].pop("rate")


def _no_age(d):
    d["purposes"]["guarded"]["approval"] = rule()


def _no_share(d):
    del d["max_connections_per_account"]


def _share_equals_cap(d):
    d["max_connections_per_account"] = d["max_connections"]


def _no_rotation(d):
    del d["rotate_bytes"]


def _rotation_zero(d):
    d["rotate_bytes"] = 0


@pytest.mark.parametrize("change, why", [
    (_no_rate, "purpose 'plain' has no rate"),
    (_no_age, "no max_age_ms"),
    (_no_share, "max_connections_per_account"),
    (_share_equals_cap, "max_connections_per_account"),
    (_no_rotation, "rotate_bytes"),
    (_rotation_zero, "rotate_bytes"),
])
def test_each_missing_limit_is_refused_and_named(change, why):
    doc = production()
    change(doc)
    with pytest.raises(ConfigError, match="production profile") as err:
        parse(json.dumps(doc))
    assert why in str(err.value)


def test_every_gap_is_named_in_one_refusal():
    doc = production()
    for change in (_no_rate, _no_age, _no_share, _no_rotation):
        change(doc)
    with pytest.raises(ConfigError) as err:
        parse(json.dumps(doc))
    text = str(err.value)
    for part in ("has no rate", "no max_age_ms", "max_connections_per_account", "rotate_bytes"):
        assert part in text


def test_an_unknown_profile_is_refused():
    with pytest.raises(ConfigError, match="profile"):
        parse(json.dumps(production(profile="staging")))
