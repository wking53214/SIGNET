"""signet's own freshness checker against the shared freshness vectors (docs/vectors/signet-freshness-vectors-v1.json,
tools/make_freshness_vectors.py). The independent Rust verifier is held to the same file by
rust/signet-verify/tests/freshness_vectors.rs; both must give every answer."""

import json
from pathlib import Path

import pytest

from signet.freshness import FreshnessError, check_note
from signet.registry import RegistryError, load_registry

VECTORS = json.loads((Path(__file__).resolve().parent.parent / "docs" / "vectors"
                      / "signet-freshness-vectors-v1.json").read_text())


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_freshness_vectors(case):
    registry = load_registry(VECTORS["registries"][case["registry"]], VECTORS["root"])
    try:
        check_note(case["note"], registry, now_ms=case["now_ms"], max_age_ms=case["max_age_ms"],
                   skew_ms=case["skew_ms"])
        accepted = True
    except FreshnessError:
        accepted = False
    assert accepted == case["accept"]


@pytest.mark.parametrize("text", VECTORS["refused_registries"])
def test_registries_that_misuse_the_freshness_purpose_are_refused(text):
    with pytest.raises(RegistryError):
        load_registry(text, VECTORS["root"])


def test_the_vectors_cover_both_answers():
    answers = {c["accept"] for c in VECTORS["cases"]}
    assert answers == {True, False} and len(VECTORS["cases"]) >= 25
