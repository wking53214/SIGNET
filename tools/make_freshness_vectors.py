"""Write the freshness vectors: docs/vectors/signet-freshness-vectors-v1.json.

Each case names a registry, a note, the checker's clock and limits, and the answer a correct checker must give. Python
(`signet.freshness`) and the independent Rust verifier (`rust/signet-verify`) are tested against the same file and must
give every answer, refusals included. A separate file from signet-vectors-v1.json so that file is untouched.
Regenerating makes new keys; commit the result.

    python tools/make_freshness_vectors.py
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signet.freshness import _signing_input, sign_note
from signet.names import CHECKPOINT_LABEL, FRESHNESS_LABEL, FRESHNESS_PURPOSE, LOG_PURPOSE, REGISTRY_LABEL, REGISTRY_PURPOSE
from signet.registry import load_registry, next_body, public_key_hex, sign_registry, signing_input
from signet.strict import canonical, loads

OUT = Path(__file__).resolve().parent.parent / "docs" / "vectors" / "signet-freshness-vectors-v1.json"
T0 = 1_800_000_000_000
HOUR = 3_600_000
ZL = b"zeta-lock-result-signature/1\n"


def main() -> None:
    k = {n: Ed25519PrivateKey.generate() for n in ("root", "log", "zeta", "zeta2", "fresh1", "fresh2", "stranger")}
    pin = public_key_hex(k["root"])
    labels = {"zeta": ZL, REGISTRY_PURPOSE: REGISTRY_LABEL, LOG_PURPOSE: CHECKPOINT_LABEL,
              FRESHNESS_PURPOSE: FRESHNESS_LABEL}
    base = {REGISTRY_PURPOSE: ("root-1", pin), LOG_PURPOSE: ("log-1", public_key_hex(k["log"])),
            "zeta": ("zeta-1", public_key_hex(k["zeta"])), FRESHNESS_PURPOSE: ("fresh-1", public_key_hex(k["fresh1"]))}

    def make(previous, current, revoke=(), drop_freshness=False):
        lab = {p: v for p, v in labels.items() if not (drop_freshness and p == FRESHNESS_PURPOSE)}
        cur = {p: v for p, v in current.items() if not (drop_freshness and p == FRESHNESS_PURPOSE)}
        text = sign_registry(next_body(previous, lab, cur, revoke=revoke), k["root"], "root-1")
        return text, load_registry(text, pin)

    t1, r1 = make(None, base)
    t2, r2 = make(r1, {**base, "zeta": ("zeta-2", public_key_hex(k["zeta2"]))}, revoke=("zeta-1",))
    t3, r3 = make(r2, {**base, "zeta": ("zeta-2", public_key_hex(k["zeta2"])),
                       FRESHNESS_PURPOSE: ("fresh-2", public_key_hex(k["fresh2"]))})
    tb, rb = make(None, {**base, "zeta": ("zeta-1", public_key_hex(k["zeta2"]))})  # version 1 again, another content
    tn, rn = make(None, base, drop_freshness=True)
    regs = [t1, t2, t3, tb, tn]
    cases = []

    def case(name, registry, note, now_ms, accept, max_age_ms=HOUR, skew_ms=60_000):
        cases.append({"name": name, "registry": registry, "note": note, "now_ms": now_ms, "max_age_ms": max_age_ms,
                      "skew_ms": skew_ms, "accept": accept})

    n1 = sign_note(r1, k["fresh1"], "fresh-1", T0)
    case("a fresh note", 0, n1, T0 + 5_000, True)
    case("one millisecond under the age limit", 0, n1, T0 + HOUR - 1, True)
    case("exactly at the age limit is stale", 0, n1, T0 + HOUR, False)
    case("long past the limit", 0, n1, T0 + 5 * HOUR, False)
    case("dated within the skew ahead", 0, sign_note(r1, k["fresh1"], "fresh-1", T0 + 60_000), T0, True)
    case("dated past the skew ahead", 0, sign_note(r1, k["fresh1"], "fresh-1", T0 + 60_001), T0, False)
    case("a custom skew of 0 refuses one millisecond ahead", 0, sign_note(r1, k["fresh1"], "fresh-1", T0 + 1), T0, False,
         skew_ms=0)
    doc = loads(n1)
    case("at_ms edited after signing", 0, canonical(dict(doc, at_ms=T0 + 1000)).decode(), T0 + 2000, False)
    n2 = sign_note(r2, k["fresh1"], "fresh-1", T0 + 2 * HOUR)
    case("the newer registry's note on the newer registry", 1, n2, T0 + 2 * HOUR + 10, True)
    case("the newer registry's note on the frozen older registry", 0, n2, T0 + 2 * HOUR + 10, False)
    case("the older note on the newer registry", 1, n1, T0 + 10, False)
    case("same version, another content", 3, n1, T0 + 10, False)
    case("a registry that names no freshness key", 4, n1, T0 + 10, False)
    n3 = sign_note(r3, k["fresh2"], "fresh-2", T0)
    case("a rotated freshness key signs for its registry", 2, n3, T0 + 10, True)
    case("the retired freshness key's note on the rotated registry", 2, sign_note(r2, k["fresh1"], "fresh-1", T0), T0 + 10,
         False)
    forged = dict(doc, signature=(b"fresh-1:" + k["stranger"].sign(FRESHNESS_LABEL + canonical(
        {x: doc[x] for x in ("schema", "registry_version", "registry_digest", "at_ms")}))).hex())
    case("a stranger's signature under the listed id", 0, canonical(forged).decode(), T0 + 10, False)
    case("signed by the zeta key's id", 0, canonical(dict(doc, signature=(b"zeta-1:" + k["zeta"].sign(b"x")).hex())).decode(),
         T0 + 10, False)
    # Notes only the freshness key's holder could write: each is correctly signed, but wrong in one field.
    wrong_version = canonical({"schema": "signet-freshness/1", "registry_version": r1.version + 1,
                               "registry_digest": doc["registry_digest"], "at_ms": T0, "signature": (
                                   b"fresh-1:" + k["fresh1"].sign(_signing_input(
                                       r1.version + 1, doc["registry_digest"], T0))).hex()}).decode()
    case("signed correctly, but the version field is not the registry's", 0, wrong_version, T0 + 10, False)
    other_id = canonical(dict(doc, signature=(b"fresh-9:" + k["fresh1"].sign(_signing_input(
        r1.version, doc["registry_digest"], T0))).hex())).decode()
    case("signed by the freshness key's own signature, under another key id", 0, other_id, T0 + 10, False)
    case("an extra field", 0, canonical(dict(doc, extra=1)).decode(), T0 + 10, False)
    case("a field missing", 0, canonical({x: v for x, v in doc.items() if x != "at_ms"}).decode(), T0 + 10, False)
    case("another schema", 0, canonical(dict(doc, schema="signet-freshness/2")).decode(), T0 + 10, False)
    case("an upper-case digest", 0, canonical(dict(doc, registry_digest=doc["registry_digest"].upper())).decode(), T0 + 10,
         False)
    case("a boolean for at_ms", 0, canonical(dict(doc, at_ms=True)).decode(), T0 + 10, False)
    case("not strict JSON (a repeated key)", 0, n1.strip()[:-1] + ',"at_ms":1}', T0 + 10, False)
    case("an age limit of zero", 0, n1, T0 + 10, False, max_age_ms=0)
    case("an age limit over a day", 0, n1, T0 + 10, False, max_age_ms=86_400_001)
    case("an age limit of exactly a day is allowed", 0, n1, T0 + 10, True, max_age_ms=86_400_000)

    # Registries the root signed but that must be refused: the freshness purpose is signet's own, with a fixed label.
    bad = json.loads(json.dumps(loads(t1)["registry"]))
    bad["purposes"][FRESHNESS_PURPOSE]["label"] = "another-label/1\n"
    refused = [canonical({"registry": bad, "signature": (b"root-1:" + k["root"].sign(signing_input(bad))).hex()}).decode()]
    approval = json.loads(json.dumps(loads(t1)["registry"]))
    approval["purposes"][FRESHNESS_PURPOSE]["approval"] = {"approvers": [], "quorum": 2, "domain": "x/1\n"}
    refused.append(canonical({"registry": approval, "signature": (
        b"root-1:" + k["root"].sign(signing_input(approval))).hex()}).decode())

    doc_out = {"schema": "signet-freshness-vectors/1", "root": pin, "registries": regs, "refused_registries": refused,
               "about": "Each case names its registry by index in registries. Every checker of freshness notes must give each answer here. See tools/make_freshness_vectors.py.",
               "cases": cases}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc_out, indent=1) + "\n")
    print(f"wrote {OUT}: {len(regs)} registries, {len(cases)} cases")


if __name__ == "__main__":
    main()
