"""Freshness notes (signet.freshness): a signed statement that a registry was still the newest at a stated time.

The point under test: a registry copy frozen from before a revocation cannot keep looking fresh, because the only notes
that exist for it are old, and a note for the newer registry cannot be paired with the old one."""

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import signet
from signet import config as config_mod
from signet.__main__ import main
from signet.freshness import DEFAULT_SKEW_MS, FreshnessError, check_note, freshness_key, registry_digest, sign_note
from signet.keys import generate
from signet.names import FRESHNESS_LABEL, FRESHNESS_PURPOSE, REGISTRY_LABEL, REGISTRY_PURPOSE
from signet.registry import RegistryError, check_body, load_registry, next_body, public_key_hex, sign_registry
from signet.strict import canonical, loads

T0 = 1_800_000_000_000
HOUR = 3_600_000
LOG_KEY = Ed25519PrivateKey.generate()
LABELS = {REGISTRY_PURPOSE: REGISTRY_LABEL, "signet-log": b"signet-log-checkpoint/1\n", FRESHNESS_PURPOSE: FRESHNESS_LABEL,
          "zeta": b"zeta-sig/1\n"}


def make(root, fresh, zeta, *, previous=None, freshness_id="fresh-1", revoke=()):
    current = {REGISTRY_PURPOSE: ("root-1", public_key_hex(root)),
               "signet-log": ("log-1", public_key_hex(LOG_KEY)),
               "zeta": ("zeta-1", public_key_hex(zeta))}
    if fresh is not None:
        current[FRESHNESS_PURPOSE] = (freshness_id, public_key_hex(fresh))
    labels = dict(LABELS)
    if fresh is None:
        labels.pop(FRESHNESS_PURPOSE)
    body = next_body(previous, labels, current, revoke=revoke)
    text = sign_registry(body, root, "root-1")
    return load_registry(text, public_key_hex(root)), text


@pytest.fixture
def keys():
    return Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def test_a_fresh_note_checks_and_returns_its_time(keys):
    root, fresh, zeta = keys
    registry, _ = make(root, fresh, zeta)
    note = sign_note(registry, fresh, "fresh-1", T0)
    got = check_note(note, registry, now_ms=T0 + 5_000, max_age_ms=HOUR)
    assert (got.at_ms, got.registry_version, got.key_id) == (T0, 1, "fresh-1")
    assert got.registry_digest == registry_digest(registry)


def test_a_note_at_or_over_the_age_limit_is_stale_and_one_millisecond_under_is_not(keys):
    root, fresh, zeta = keys
    registry, _ = make(root, fresh, zeta)
    note = sign_note(registry, fresh, "fresh-1", T0)
    check_note(note, registry, now_ms=T0 + HOUR - 1, max_age_ms=HOUR)
    with pytest.raises(FreshnessError, match="stale"):
        check_note(note, registry, now_ms=T0 + HOUR, max_age_ms=HOUR)


def test_a_note_dated_ahead_is_refused_past_the_skew_and_accepted_within_it(keys):
    root, fresh, zeta = keys
    registry, _ = make(root, fresh, zeta)
    note = sign_note(registry, fresh, "fresh-1", T0 + DEFAULT_SKEW_MS)
    assert check_note(note, registry, now_ms=T0, max_age_ms=HOUR).at_ms == T0 + DEFAULT_SKEW_MS
    ahead = sign_note(registry, fresh, "fresh-1", T0 + DEFAULT_SKEW_MS + 1)
    with pytest.raises(FreshnessError, match="ahead"):
        check_note(ahead, registry, now_ms=T0, max_age_ms=HOUR)


def test_a_registry_with_no_freshness_key_has_nothing_to_check(keys):
    root, _, zeta = keys
    registry, _ = make(root, None, zeta)
    assert freshness_key(registry) is None
    with pytest.raises(FreshnessError, match="no freshness key"):
        check_note("{}", registry, now_ms=T0, max_age_ms=HOUR)
    with pytest.raises(FreshnessError):
        sign_note(registry, Ed25519PrivateKey.generate(), "fresh-1", T0)


def test_a_frozen_old_registry_goes_stale_and_a_newer_note_does_not_pair_with_it(keys):
    root, fresh, zeta = keys
    old, old_text = make(root, fresh, zeta)
    new, _ = make(root, fresh, zeta, previous=old, revoke=("zeta-1",))
    old_note = sign_note(old, fresh, "fresh-1", T0)
    new_note = sign_note(new, fresh, "fresh-1", T0 + 2 * HOUR)
    now = T0 + 2 * HOUR + 10
    # The frozen copy: its own note is old, and the newer note is for another registry.
    with pytest.raises(FreshnessError, match="stale"):
        check_note(old_note, old, now_ms=now, max_age_ms=HOUR)
    with pytest.raises(FreshnessError, match="another content|version"):
        check_note(new_note, old, now_ms=now, max_age_ms=HOUR)
    assert check_note(new_note, new, now_ms=now, max_age_ms=HOUR).registry_version == 2


def test_a_note_for_another_registry_of_the_same_version_is_refused(keys):
    root, fresh, zeta = keys
    one, _ = make(root, fresh, zeta)
    other, _ = make(root, fresh, Ed25519PrivateKey.generate())  # version 1 again, a different key list
    assert one.version == other.version and registry_digest(one) != registry_digest(other)
    note = sign_note(one, fresh, "fresh-1", T0)
    with pytest.raises(FreshnessError, match="another content"):
        check_note(note, other, now_ms=T0, max_age_ms=HOUR)


def test_only_the_current_freshness_key_signs_a_note(keys):
    root, fresh, zeta = keys
    first, _ = make(root, fresh, zeta)
    rotated, _ = make(root, Ed25519PrivateKey.generate(), zeta, previous=first, freshness_id="fresh-2")
    stranger = Ed25519PrivateKey.generate()
    forged = sign_note(first, fresh, "fresh-1", T0)  # valid for `first`, but `rotated` is the registry in use
    with pytest.raises(FreshnessError):
        check_note(forged, rotated, now_ms=T0, max_age_ms=HOUR)
    # A note under the right id and registry but another key's signature.
    doc = loads(sign_note(first, fresh, "fresh-1", T0))
    doc["signature"] = (b"fresh-1:" + stranger.sign(b"signet-freshness/1\n" + canonical(
        {k: doc[k] for k in ("schema", "registry_version", "registry_digest", "at_ms")}))).hex()
    with pytest.raises(FreshnessError, match="does not check out"):
        check_note(canonical(doc), first, now_ms=T0, max_age_ms=HOUR)


def test_an_edited_time_breaks_the_signature_and_odd_shapes_are_refused(keys):
    root, fresh, zeta = keys
    registry, _ = make(root, fresh, zeta)
    doc = loads(sign_note(registry, fresh, "fresh-1", T0))
    later = dict(doc, at_ms=T0 + 1000)
    with pytest.raises(FreshnessError, match="does not check out"):
        check_note(canonical(later), registry, now_ms=T0 + 2000, max_age_ms=HOUR)
    for bad in (dict(doc, extra=1), {k: v for k, v in doc.items() if k != "at_ms"}, dict(doc, schema="signet-freshness/2"),
                dict(doc, at_ms=True), dict(doc, registry_digest=doc["registry_digest"].upper())):
        with pytest.raises(FreshnessError):
            check_note(canonical(bad), registry, now_ms=T0, max_age_ms=HOUR)
    with pytest.raises(FreshnessError, match="strict JSON"):
        check_note(b'{"schema": "signet-freshness/1", "schema": "x"}', registry, now_ms=T0, max_age_ms=HOUR)


def test_a_correct_signature_under_another_key_id_or_with_another_version_field_is_refused(keys):
    from signet.freshness import _signing_input
    root, fresh, zeta = keys
    registry, _ = make(root, fresh, zeta)
    digest = registry_digest(registry)
    base = {"schema": "signet-freshness/1", "registry_version": 1, "registry_digest": digest, "at_ms": T0}
    good = dict(base, signature=(b"fresh-1:" + fresh.sign(_signing_input(1, digest, T0))).hex())
    check_note(canonical(good), registry, now_ms=T0, max_age_ms=HOUR)
    other_id = dict(base, signature=(b"fresh-9:" + fresh.sign(_signing_input(1, digest, T0))).hex())
    with pytest.raises(FreshnessError, match="not the registry's current freshness key"):
        check_note(canonical(other_id), registry, now_ms=T0, max_age_ms=HOUR)
    wrong_version = dict(base, registry_version=2, signature=(b"fresh-1:" + fresh.sign(_signing_input(2, digest, T0))).hex())
    with pytest.raises(FreshnessError, match="another content|version"):
        check_note(canonical(wrong_version), registry, now_ms=T0, max_age_ms=HOUR)


def test_a_limit_outside_one_millisecond_to_a_day_is_refused(keys):
    root, fresh, zeta = keys
    registry, _ = make(root, fresh, zeta)
    note = sign_note(registry, fresh, "fresh-1", T0)
    for bad in (0, -1, 86_400_001, True):
        with pytest.raises(FreshnessError, match="max_age_ms"):
            check_note(note, registry, now_ms=T0, max_age_ms=bad)


def test_the_freshness_purpose_is_signets_own_with_a_fixed_label(keys):
    root, fresh, zeta = keys
    body = next_body(None, LABELS, {REGISTRY_PURPOSE: ("root-1", public_key_hex(root)),
                                    "signet-log": ("log-1", public_key_hex(Ed25519PrivateKey.generate()))})
    body["purposes"][FRESHNESS_PURPOSE]["label"] = "something-else/1\n"
    with pytest.raises(RegistryError, match="label is fixed"):
        check_body(body)
    cfg = {"schema": "signet-config/1", "socket": "/s", "keys_dir": "/k", "log": "/l", "registry_key_id": "r",
           "log_key_id": "l", "purposes": {FRESHNESS_PURPOSE: {"key_id": "x", "label": "x/1\n", "allowed_uids": [1]}}}
    with pytest.raises(config_mod.ConfigError, match="signet's own"):
        config_mod.parse(json.dumps(cfg))


def test_the_config_refuses_a_freshness_key_that_another_job_uses_and_a_label_clash():
    base = {"schema": "signet-config/1", "socket": "/s", "keys_dir": "/k", "log": "/l", "registry_key_id": "r",
            "log_key_id": "l", "purposes": {"p": {"key_id": "p1", "label": "p/1\n", "allowed_uids": [1]}}}
    assert config_mod.parse(json.dumps(dict(base, freshness_key_id="f1"))).freshness_key_id == "f1"
    assert config_mod.parse(json.dumps(base)).freshness_key_id is None
    for clash in ("r", "l", "p1"):
        with pytest.raises(config_mod.ConfigError, match="one key does one job"):
            config_mod.parse(json.dumps(dict(base, freshness_key_id=clash)))
    with pytest.raises(config_mod.ConfigError, match="same label"):
        config_mod.parse(json.dumps(dict(base, freshness_key_id="f1", purposes={
            "p": {"key_id": "p1", "label": "signet-freshness/1\n", "allowed_uids": [1]}})))


def test_the_freshness_module_imports_nothing_from_the_signer_side():
    package = Path(signet.__file__).parent
    tree = ast.parse((package / "freshness.py").read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            base = ("signet." + (node.module or "")) if node.level else (node.module or "")
            names.add(base)
            names.update(f"{base}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
    assert not names & {"signet.keys", "signet.server", "signet.log", "signet.config"}
    code = ("import sys, signet.freshness; "
            "print(sorted(m for m in sys.modules if m in {'signet.keys','signet.server','signet.log','signet.config'}))")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stdout.strip() == "[]", done.stderr + done.stdout


# --- the command line, against real key files ---

def _setup(tmp_path, with_freshness=True):
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(mode=0o700)
    os.chmod(keys_dir, 0o700)
    ids = ["root-1", "log-1", "zeta-1"] + (["fresh-1"] if with_freshness else [])
    pubs = {i: generate(keys_dir, i) for i in ids}
    cfg = {"schema": "signet-config/1", "socket": str(tmp_path / "s.sock"), "keys_dir": str(keys_dir),
           "log": str(tmp_path / "log"), "registry_key_id": "root-1", "log_key_id": "log-1",
           "purposes": {"zeta": {"key_id": "zeta-1", "label": "zeta-sig/1\n", "allowed_uids": [os.getuid()]}}}
    if with_freshness:
        cfg["freshness_key_id"] = "fresh-1"
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg))
    return path, pubs["root-1"]


def test_the_commands_write_check_and_replace_a_note_and_refuse_without_a_freshness_key(tmp_path, capsys):
    config, root = _setup(tmp_path)
    registry, note = tmp_path / "registry-1.json", tmp_path / "note.json"
    assert main(["registry", "--config", str(config), "--out", str(registry)]) == 0
    assert FRESHNESS_PURPOSE in json.loads(registry.read_text())["registry"]["purposes"]
    assert main(["freshness", "--config", str(config), "--registry", str(registry), "--root-key", root, "--out", str(note)]) == 0
    first = note.read_text()
    ok = ["check-freshness", "--registry", str(registry), "--root-key", root, "--note", str(note), "--max-age-ms", "60000"]
    assert main(ok) == 0
    # A refresh replaces the note whole.
    assert main(["freshness", "--config", str(config), "--registry", str(registry), "--root-key", root, "--out", str(note)]) == 0
    assert note.read_text() != first and not list(tmp_path.glob(".note.json.tmp-*"))
    assert main(ok) == 0
    # Too old for a 1 ms limit once a moment has passed.
    capsys.readouterr()
    assert main(ok[:-1] + ["1"]) == 1
    assert "stale" in capsys.readouterr().err
    # A pinned root that is not the registry's is refused by the same command.
    assert main(["check-freshness", "--registry", str(registry), "--root-key", "00" * 32, "--note", str(note),
                 "--max-age-ms", "60000"]) == 1
    # No freshness key in the config: nothing to sign with.
    (tmp_path / "plain").mkdir()
    other, other_root = _setup(tmp_path / "plain", with_freshness=False)
    reg2 = tmp_path / "plain" / "registry-1.json"
    assert main(["registry", "--config", str(other), "--out", str(reg2)]) == 0
    assert FRESHNESS_PURPOSE not in json.loads(reg2.read_text())["registry"]["purposes"]
    assert main(["freshness", "--config", str(other), "--registry", str(reg2), "--root-key", other_root,
                 "--out", str(tmp_path / "plain" / "n.json")]) == 2


def test_the_command_will_not_write_a_note_over_a_symlink(tmp_path):
    config, root = _setup(tmp_path)
    registry = tmp_path / "registry-1.json"
    assert main(["registry", "--config", str(config), "--out", str(registry)]) == 0
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    link = tmp_path / "note.json"
    link.symlink_to(target)
    assert main(["freshness", "--config", str(config), "--registry", str(registry), "--root-key", root, "--out", str(link)]) == 2
    assert target.read_text() == "keep"
