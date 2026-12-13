"""config: what one signet instance signs, with which key, for whom.

    {"schema": "signet-config/1",
     "socket": "/run/signet/signet.sock",
     "keys_dir": "/var/lib/signet/keys",
     "log": "/var/lib/signet/signatures.log",
     "registry_key_id": "root-2026-11",
     "log_key_id": "log-2026-11",
     "request_timeout_ms": 5000,
     "purposes": {
       "zeta-lock-result": {"key_id": "zeta-2026-11", "label": "zeta-lock-result-signature/1\\n",
                            "allowed_uids": [1001]}}}

`request_timeout_ms` is optional (default 5000): how long one connection may take to send its request before signet
closes it. Also optional, the flood limits (signet.server says what each does):

     "max_connections": 64,                                   (1 to 4096)
     "max_connections_per_account": 16,                       (1 to max_connections; default max_connections)
     "refusal_budget": {"per_account": 100, "window_ms": 60000},
     "min_free_bytes": 67108864                               (refusals stop being written one by one below this)

and log rotation (T14, `signet.log`, SEGMENTS):

     "rotate_bytes": 67108864                                 (0, the default, never rotates; otherwise 4096 or more)

and a freshness key (`signet.freshness`):

     "freshness_key_id": "freshness-2026-11"                  (absent: no freshness key is listed, freshness is off)

Everything else is required. REFUSED at start, naming why (`ConfigError`):

  - a path that is not absolute;
  - a purpose or key id that breaks the naming rules (`signet.names`), or a purpose named `signet-registry` or
    `signet-log` (those are signet's own and are never signed for a caller);
  - one key id used for two purposes, or for a purpose and for the registry or log (one key, one job);
  - two purposes with one label (a key for one could then sign bytes meant for the other);
  - a purpose with no allowed account, or an account listed twice;
  - an `approval` rule that `signet.approval.check_rule` refuses (a quorum under 2, more than the approvers listed, an
    approver twice or out of order, a domain equal to the purpose's label).

An optional `"profile": "production"` makes signet refuse to start unless its safety limits are all written down
(each one is off unless set, which is today's behaviour when the profile is absent). In that profile:

  - every purpose carries a `rate`;
  - every purpose that carries an `approval` rule gives that rule a `max_age_ms`;
  - `max_connections_per_account` is set, and is less than `max_connections` (so no one account can fill the cap);
  - `rotate_bytes` is set, and is not 0.

The profile supplies no numbers: the operator chooses each one, so the choice is on record in the file. Every missing
item is named in one `ConfigError`. Without the profile nothing about a config changes.

A purpose may carry an optional `rate` (T22): `{"signatures": 600, "window_ms": 60000}` signs at most that many for the
purpose, from every caller together, in any window of that length; past it a request is refused `busy` and logged.

A purpose may carry an optional `approval` rule (`signet.approval`): signet then signs for it only when enough listed
approvers signed the exact bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Tuple

from .approval import Approval, check_rule
from .names import CHECKPOINT_LABEL, FRESHNESS_LABEL, REGISTRY_LABEL, RESERVED_PURPOSES, check_label, check_name
from .strict import FormatError, loads

SCHEMA = "signet-config/1"
_REQUIRED = {"schema", "socket", "keys_dir", "log", "registry_key_id", "log_key_id", "purposes"}
_OPTIONAL = {"request_timeout_ms", "max_connections", "refusal_budget", "min_free_bytes", "rotate_bytes",
             "max_connections_per_account", "freshness_key_id", "profile"}


class ConfigError(ValueError):
    """A config signet will not start with, and why."""


@dataclass(frozen=True)
class Purpose:
    name: str
    key_id: str
    label: bytes
    allowed_uids: Tuple[int, ...]
    approval: Optional[Approval] = None
    rate: Optional[Tuple[int, int]] = None  # (signatures, window_ms): at most that many in any window of that length


@dataclass(frozen=True)
class Config:
    socket: Path
    keys_dir: Path
    log: Path
    registry_key_id: str
    log_key_id: str
    request_timeout_ms: int
    purposes: Mapping[str, Purpose]
    max_connections: int = 64
    refusal_per_account: int = 100
    refusal_window_ms: int = 60_000
    min_free_bytes: int = 64 << 20
    rotate_bytes: int = 0
    max_connections_per_account: int = 64
    freshness_key_id: Optional[str] = None  # signs freshness notes (signet.freshness); None: freshness is off
    profile: Optional[str] = None  # "production" refuses to start with a safety limit unset; None: nothing is required


def _path(doc: Mapping[str, Any], name: str) -> Path:
    value = doc[name]
    if type(value) is not str or not value.startswith("/"):
        raise ConfigError(f"{name} must be an absolute path; got {value!r}")
    return Path(value)


def parse(text: "bytes | str") -> Config:
    try:
        doc = loads(text, max_bytes=256 * 1024)
    except FormatError as exc:
        raise ConfigError(f"the config is not strict JSON: {exc}") from None
    if not _REQUIRED <= set(doc) <= _REQUIRED | _OPTIONAL:
        raise ConfigError(f"a config has exactly {', '.join(sorted(_REQUIRED))} and optionally "
                          f"{', '.join(sorted(_OPTIONAL))}")
    if doc["schema"] != SCHEMA:
        raise ConfigError(f"the schema is {doc['schema']!r}, not {SCHEMA!r}")
    timeout = doc.get("request_timeout_ms", 5000)
    if type(timeout) is not int or not 50 <= timeout <= 600_000:
        raise ConfigError("request_timeout_ms is a whole number from 50 to 600000")
    if "profile" in doc and doc["profile"] != "production":
        raise ConfigError("profile is \"production\" or absent")
    limits = _limits(doc)
    try:
        registry_key = check_name("key id", doc["registry_key_id"])
        log_key = check_name("key id", doc["log_key_id"])
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    if registry_key == log_key:
        raise ConfigError("the registry key and the log key must be two different keys")
    if type(doc["purposes"]) is not dict or not doc["purposes"]:
        raise ConfigError("purposes is an object with at least one purpose")
    used = {registry_key: "the registry", log_key: "the log"}
    labels = {REGISTRY_LABEL: "the registry", CHECKPOINT_LABEL: "the log", FRESHNESS_LABEL: "the freshness note"}
    freshness_key = None
    if "freshness_key_id" in doc:
        try:
            freshness_key = check_name("key id", doc["freshness_key_id"])
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
        if freshness_key in used:
            raise ConfigError(f"key {freshness_key!r} is used by {used[freshness_key]} and by the freshness note; one "
                              "key does one job")
        used[freshness_key] = "the freshness note"
    purposes = {}
    for name, spec in doc["purposes"].items():
        try:
            check_name("purpose", name)
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
        if name in RESERVED_PURPOSES:
            raise ConfigError(f"{name!r} is signet's own purpose and is never signed for a caller")
        base = {"key_id", "label", "allowed_uids"}
        if type(spec) is not dict or not base <= set(spec) <= base | {"approval", "rate"}:
            raise ConfigError(f"purpose {name!r} has exactly key_id, label and allowed_uids, and optionally approval "
                              "and rate")
        try:
            key_id = check_name("key id", spec["key_id"])
            label = check_label(spec["label"])
        except ValueError as exc:
            raise ConfigError(f"purpose {name!r}: {exc}") from None
        if key_id in used:
            raise ConfigError(f"key {key_id!r} is used by {used[key_id]} and by {name!r}; one key does one job")
        if label in labels:
            raise ConfigError(f"purpose {name!r} has the same label as {labels[label]}")
        uids = spec["allowed_uids"]
        if type(uids) is not list or not uids or any(type(u) is not int or not 0 <= u < 2**32 for u in uids) \
                or len(set(uids)) != len(uids):
            raise ConfigError(f"purpose {name!r}: allowed_uids is a list of distinct account numbers, at least one")
        rule = None
        if "approval" in spec:
            try:
                rule = check_rule(spec["approval"], label)
            except ValueError as exc:
                raise ConfigError(f"purpose {name!r}: {exc}") from None
        rate = None
        if "rate" in spec:
            r = spec["rate"]
            if type(r) is not dict or set(r) != {"signatures", "window_ms"} \
                    or type(r["signatures"]) is not int or not 1 <= r["signatures"] <= 1_000_000 \
                    or type(r["window_ms"]) is not int or not 1000 <= r["window_ms"] <= 86_400_000:
                raise ConfigError(f"purpose {name!r}: rate has exactly signatures (1 to 1000000) and window_ms (1000 to "
                                  "86400000)")
            rate = (r["signatures"], r["window_ms"])
        used[key_id] = repr(name)
        labels[label] = repr(name)
        purposes[name] = Purpose(name, key_id, label, tuple(uids), rule, rate)
    if doc.get("profile") == "production":
        _check_production(doc, limits, purposes)
    return Config(_path(doc, "socket"), _path(doc, "keys_dir"), _path(doc, "log"), registry_key, log_key, timeout,
                  purposes, *limits, freshness_key_id=freshness_key, profile=doc.get("profile"))


def _check_production(doc: Mapping[str, Any], limits: Tuple[int, int, int, int, int, int],
                      purposes: Mapping[str, Purpose]) -> None:
    """The production profile: every safety limit that is off unless set must be set. Names every gap at once."""
    conns, _per, _window, _floor, rotate, share = limits
    gaps = []
    for name, purpose in purposes.items():
        if purpose.rate is None:
            gaps.append(f"purpose {name!r} has no rate")
        if purpose.approval is not None and purpose.approval.max_age_ms is None:
            gaps.append(f"purpose {name!r} has an approval rule with no max_age_ms (it would never expire)")
    if "max_connections_per_account" not in doc or share >= conns:
        gaps.append("max_connections_per_account is not set below max_connections (one account could fill the cap)")
    if "rotate_bytes" not in doc or rotate == 0:
        gaps.append("rotate_bytes is not set above 0 (the log would grow without bound)")
    if gaps:
        raise ConfigError("the production profile refuses this config: " + "; ".join(gaps))


def _limits(doc: Mapping[str, Any]) -> Tuple[int, int, int, int, int, int]:
    def whole(value: Any, low: int, high: int, name: str) -> int:
        if type(value) is not int or not low <= value <= high:
            raise ConfigError(f"{name} is a whole number from {low} to {high}")
        return value
    conns = whole(doc.get("max_connections", 64), 1, 4096, "max_connections")
    budget = doc.get("refusal_budget", {"per_account": 100, "window_ms": 60_000})
    if type(budget) is not dict or set(budget) != {"per_account", "window_ms"}:
        raise ConfigError("refusal_budget has exactly per_account and window_ms")
    per = whole(budget["per_account"], 1, 1_000_000, "refusal_budget.per_account")
    window = whole(budget["window_ms"], 1000, 3_600_000, "refusal_budget.window_ms")
    floor = whole(doc.get("min_free_bytes", 64 << 20), 0, 2**53 - 1, "min_free_bytes")
    rotate = whole(doc.get("rotate_bytes", 0), 0, 2**53 - 1, "rotate_bytes")
    if 0 < rotate < 4096:
        raise ConfigError("rotate_bytes is 0 (never rotate) or at least 4096")
    share = whole(doc.get("max_connections_per_account", conns), 1, conns, "max_connections_per_account")
    return conns, per, window, floor, rotate, share


def load(path: Path) -> Config:
    try:
        return parse(Path(path).read_bytes())
    except OSError as exc:
        raise ConfigError(f"cannot read the config {path}: {exc}") from None
