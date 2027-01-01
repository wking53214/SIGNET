"""The signet command. Exit 0: done. Exit 1: a check that failed (a log, a registry or a checkpoint that does not
verify). Exit 2: signet would not do it (bad arguments, a config or key it refuses, a file it will not overwrite).

    signet keygen --keys-dir DIR KEY_ID          write a new private key, print its public key
    signet keygen --keys-dir DIR --hsm-module LIB --hsm-token LABEL [--hsm-object LABEL] [--hsm-pin-env NAME] KEY_ID
                                                 make the key inside a PKCS#11 device (it cannot be exported) and
                                                 write a pointer file with no secret in it; print its public key
    signet serve --config FILE                   run the signer
    signet registry --config FILE --out FILE [--previous FILE --root-key HEX] [--revoke KEY_ID ...]
                                                 write the next signed registry from the config's current keys
    signet checkpoint --config FILE --out FILE [--previous FILE | --first]
                                                 sign the log's current length and head with the log key; with
                                                 --previous or --first, a chained schema 2 checkpoint
    signet verify-log --log FILE                 check the whole log chain, print its length and head
    signet match-log --log FILE --purpose NAME --list FILE [--explained SEQ ...]
                                                 compare the signatures made for a purpose with the ledger rows they
                                                 belong to (signet.match); exit 1 on any difference
    signet status --config FILE                  health for monitoring, as one JSON line; exit 1 if unhealthy
    signet check-checkpoint --registry FILE --root-key HEX --checkpoint FILE [--min-version N]
                                                 check a checkpoint against a registry and the pinned root key
    signet freshness --config FILE --registry FILE --root-key HEX --out FILE
                                                 sign a freshness note for that registry with the freshness key
    signet check-freshness --registry FILE --root-key HEX --note FILE --max-age-ms N [--skew-ms N]
                                                 check a note against a registry, the pinned root key and the clock

`registry`, `checkpoint` and `keygen` read private keys, so they run as signet's own account, like `serve`. Every file
signet writes is written whole (a temporary file, synced, then renamed) and an existing output is never replaced,
with one exception: a freshness note is meant to be refreshed, so `freshness` replaces its output atomically (a reader
sees the old note or the new one, never half of one).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import time
import sys
from pathlib import Path
from typing import List, Optional

from . import config as config_mod
from . import keys as key_store
from .log import LogError, head_at, last_entries, verify_file
from .freshness import FreshnessError, check_note, sign_note
from .match import match_file, read_list
from .names import (CHECKPOINT_LABEL, FRESHNESS_LABEL, FRESHNESS_PURPOSE, LOG_PURPOSE, REGISTRY_LABEL,
                    REGISTRY_PURPOSE)
from .registry import RegistryError, load_registry, next_body, public_key_hex, sign_registry
from .strict import canonical, loads
from .verify import CHECKPOINT_SCHEMA, CHECKPOINT_SCHEMA_2, check_checkpoint, checkpoint_signing_input


class Refusal(Exception):
    pass


def _write_new(path: Path, text: str) -> None:
    if path.exists() or path.is_symlink():
        raise Refusal(f"{path} already exists; signet does not replace an output")
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.link(tmp, path)  # fails if path appeared meanwhile, so nothing is ever replaced
    except FileExistsError:
        raise Refusal(f"{path} already exists; signet does not replace an output") from None
    finally:
        os.unlink(tmp)


def _registry(args: argparse.Namespace) -> int:
    cfg = config_mod.load(args.config)
    root = key_store.load(cfg.keys_dir, cfg.registry_key_id)
    log_key = key_store.load(cfg.keys_dir, cfg.log_key_id)
    previous = None
    if args.previous:
        if not args.root_key:
            raise Refusal("--previous needs --root-key, the pinned root public key it is checked against")
        previous = load_registry(Path(args.previous).read_bytes(), args.root_key)
    current = {REGISTRY_PURPOSE: (cfg.registry_key_id, public_key_hex(root)),
               LOG_PURPOSE: (cfg.log_key_id, public_key_hex(log_key))}
    labels = {REGISTRY_PURPOSE: REGISTRY_LABEL, LOG_PURPOSE: CHECKPOINT_LABEL}
    if cfg.freshness_key_id:
        current[FRESHNESS_PURPOSE] = (cfg.freshness_key_id,
                                      public_key_hex(key_store.load(cfg.keys_dir, cfg.freshness_key_id)))
        labels[FRESHNESS_PURPOSE] = FRESHNESS_LABEL
    for p in cfg.purposes.values():
        current[p.name] = (p.key_id, public_key_hex(key_store.load(cfg.keys_dir, p.key_id)))
        labels[p.name] = p.label
    rules = {p.name: p.approval for p in cfg.purposes.values() if p.approval is not None}
    body = next_body(previous, labels, current, revoke=args.revoke or [], approvals=rules)
    _write_new(Path(args.out), sign_registry(body, root, cfg.registry_key_id))
    print(f"signet: registry version {body['version']} written to {args.out}; root public key {public_key_hex(root)}")
    return 0


def _replace_atomic(path: Path, text: str) -> None:
    """Write `text` whole beside `path`, sync it, then rename it over `path`: a reader sees the old file or the new."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise Refusal(f"{path} is not a plain file; signet will not write over it")
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            os.unlink(tmp)
        raise


def _freshness(args: argparse.Namespace) -> int:
    cfg = config_mod.load(args.config)
    if not cfg.freshness_key_id:
        raise Refusal("the config has no freshness_key_id, so there is no freshness key to sign with")
    registry = load_registry(Path(args.registry).read_bytes(), args.root_key)
    key = key_store.load(cfg.keys_dir, cfg.freshness_key_id)
    at_ms = time.time_ns() // 1_000_000
    try:
        text = sign_note(registry, key, cfg.freshness_key_id, at_ms)
    except FreshnessError as exc:
        raise Refusal(str(exc)) from None
    _replace_atomic(Path(args.out), text)
    print(f"signet: freshness note for registry version {registry.version} at {at_ms} written to {args.out}")
    return 0


def _check_freshness(args: argparse.Namespace) -> int:
    registry = load_registry(Path(args.registry).read_bytes(), args.root_key)
    try:
        fresh = check_note(Path(args.note).read_bytes(), registry, now_ms=time.time_ns() // 1_000_000,
                           max_age_ms=args.max_age_ms, skew_ms=args.skew_ms)
    except FreshnessError as exc:
        print(f"signet: {exc}", file=sys.stderr)
        return 1
    print(f"signet: freshness note verifies: registry version {fresh.registry_version}, at {fresh.at_ms}")
    return 0


def _previous_checkpoint(path: Path, log: Path, log_key_id: str, log_public) -> str:
    """SHA-256 of a previous checkpoint file this log still extends, or Refusal. One signed by the current log key
    must verify under it; one from before a log key rotation is checked against the registry by signet_anchor."""
    raw = path.read_bytes()
    try:
        doc = loads(raw)
        extra = {"at_ms": doc["at_ms"], "previous": doc["previous"]} if doc.get("schema") == CHECKPOINT_SCHEMA_2 else {}
        envelope = bytes.fromhex(doc["signature"])
        key_id, _, sig = envelope.partition(b":")
        signed = checkpoint_signing_input(doc["length"], doc["head"], **extra)
        if key_id == log_key_id.encode("ascii"):
            log_public.verify(sig, signed)
    except Exception:  # noqa: BLE001 - any failure to read or verify it is the same refusal
        raise Refusal(f"{path} is not a readable checkpoint, or not signed by this signet's log key") from None
    if head_at(log, doc["length"]) != doc["head"]:
        raise Refusal(f"{path} names a head this log does not have at {doc['length']} entries: the log was rewritten")
    return hashlib.sha256(raw).hexdigest()


def _checkpoint(args: argparse.Namespace) -> int:
    cfg = config_mod.load(args.config)
    key = key_store.load(cfg.keys_dir, cfg.log_key_id)
    length, head = verify_file(cfg.log)
    extra = {}
    if args.previous or args.first:
        previous = _previous_checkpoint(Path(args.previous), cfg.log, cfg.log_key_id, key.public_key()) if args.previous else ""
        extra = {"at_ms": time.time_ns() // 1_000_000, "previous": previous}
    signature = cfg.log_key_id.encode("ascii") + b":" + key.sign(checkpoint_signing_input(length, head, **extra))
    doc = {"schema": CHECKPOINT_SCHEMA_2 if extra else CHECKPOINT_SCHEMA, "length": length, "head": head, **extra,
           "signature": signature.hex()}
    _write_new(Path(args.out), canonical(doc).decode("ascii") + "\n")
    print(f"signet: checkpoint of {length} entries, head {head}, written to {args.out}")
    return 0


def _status(args: argparse.Namespace) -> int:
    """One JSON line an alerting job can read. Unhealthy: the log does not verify, the disk is under the refusal
    floor, a key signet needs is refused, or the socket is missing. It never connects to the socket (that would be a
    logged request) and never signs."""
    import shutil
    import stat as stat_mod
    cfg = config_mod.load(args.config)
    report: dict = {"healthy": True, "problems": []}

    def problem(text: str) -> None:
        report["healthy"] = False
        report["problems"].append(text)
    try:
        length, head = verify_file(cfg.log)
        report.update(log_entries=length, log_head=head)
        recent = last_entries(cfg.log, 1000) if length else []
        report["recent"] = {"signed": sum(e["outcome"] == "signed" for e in recent),
                            "refused": sum(e["outcome"] == "refused" and e["code"] != "suppressed" for e in recent),
                            "suppressed": sum(e.get("suppressed", 0) for e in recent)}
        report["last_entry_at_ms"] = recent[-1]["at_ms"] if recent else None
    except LogError as exc:
        problem(f"log: {exc}")
    if cfg.rotate_bytes:
        try:
            report["log_live_bytes"] = os.path.getsize(cfg.log)
        except FileNotFoundError:
            report["log_live_bytes"] = 0
    free = shutil.disk_usage(cfg.log.parent).free
    report["disk_free_bytes"] = free
    if free < cfg.min_free_bytes:
        problem(f"disk: {free} bytes free, under the floor of {cfg.min_free_bytes}; refusals are only being counted")
    for key_id in [cfg.log_key_id, *([cfg.freshness_key_id] if cfg.freshness_key_id else []),
                   *(p.key_id for p in cfg.purposes.values())]:
        try:
            key_store.load(cfg.keys_dir, key_id)
        except key_store.KeyStoreError as exc:
            problem(f"key: {exc}")
    try:
        if not stat_mod.S_ISSOCK(os.lstat(cfg.socket).st_mode):
            problem(f"socket: {cfg.socket} is not a socket")
    except FileNotFoundError:
        problem(f"socket: {cfg.socket} is missing; signet is not serving")
    print(canonical(report).decode("ascii"))
    return 0 if report["healthy"] else 1


def _match_log(args: argparse.Namespace) -> int:
    rows = read_list(Path(args.list).read_text(encoding="utf-8"))
    try:
        report = match_file(args.log, rows, args.purpose, args.explained or ())
    except LogError as exc:
        print(f"signet: {exc}", file=sys.stderr)
        return 1
    for entry in report.not_in_ledger:
        print(f"signet: NOT IN LEDGER entry {entry['seq']} signed at_ms {entry['at_ms']} for uid {entry['uid']} pid "
              f"{entry['pid']}: no listed row has these bytes. A row was removed or changed after it was signed, or "
              "was never saved")
    for name in report.not_in_log:
        print(f"signet: NOT IN LOG row {name}: this signet did not sign it")
    for name in report.out_of_order:
        print(f"signet: OUT OF ORDER row {name}: signed after a row that now follows it")
    print(f"signet: {'log and ledger match' if report.ok else 'LOG AND LEDGER DIFFER'}: {report.signed} signatures for "
          f"{args.purpose}, {report.listed} rows, {report.matched} matched, {report.newer} rows after the last match, "
          f"{report.explained} explained")
    return 0 if report.ok else 1


def _check_checkpoint(args: argparse.Namespace) -> int:
    registry = load_registry(Path(args.registry).read_bytes(), args.root_key, min_version=args.min_version)
    try:
        length, head = check_checkpoint(Path(args.checkpoint).read_bytes(), registry)
    except ValueError as exc:
        print(f"signet: {exc}", file=sys.stderr)
        return 1
    print(f"signet: checkpoint verifies: {length} entries, head {head}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="signet", description="The keyholder: a separate signer program.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen")
    p.add_argument("--keys-dir", required=True, type=Path)
    p.add_argument("--hsm-module", help="make the key inside a PKCS#11 device: the library's absolute path")
    p.add_argument("--hsm-token", help="with --hsm-module: the token's label")
    p.add_argument("--hsm-object", help="with --hsm-module: the key's label on the token (default: the key id)")
    p.add_argument("--hsm-pin-env", default="SIGNET_HSM_PIN",
                   help="with --hsm-module: the NAME of the environment variable that holds the token's PIN")
    p.add_argument("key_id")
    p = sub.add_parser("serve")
    p.add_argument("--config", required=True, type=Path)
    p = sub.add_parser("registry")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--out", required=True)
    p.add_argument("--previous")
    p.add_argument("--root-key")
    p.add_argument("--revoke", action="append")
    p = sub.add_parser("checkpoint")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--out", required=True)
    chain = p.add_mutually_exclusive_group()
    chain.add_argument("--previous")
    chain.add_argument("--first", action="store_true")
    p = sub.add_parser("verify-log")
    p.add_argument("--log", required=True, type=Path)
    p = sub.add_parser("match-log")
    p.add_argument("--log", required=True, type=Path)
    p.add_argument("--purpose", required=True)
    p.add_argument("--list", required=True)
    p.add_argument("--explained", type=int, nargs="+", metavar="SEQ",
                   help="signatures without a row that a person has looked into")
    p = sub.add_parser("status")
    p.add_argument("--config", required=True, type=Path)
    p = sub.add_parser("check-checkpoint")
    p.add_argument("--registry", required=True)
    p.add_argument("--root-key", required=True)
    p.add_argument("--checkpoint", required=True)
    p.add_argument("--min-version", type=int, default=1)
    p = sub.add_parser("freshness")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--registry", required=True)
    p.add_argument("--root-key", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("check-freshness")
    p.add_argument("--registry", required=True)
    p.add_argument("--root-key", required=True)
    p.add_argument("--note", required=True)
    p.add_argument("--max-age-ms", required=True, type=int)
    p.add_argument("--skew-ms", type=int, default=60_000)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            if args.hsm_module is None:
                if args.hsm_token or args.hsm_object:
                    raise Refusal("--hsm-token and --hsm-object go with --hsm-module")
                print(key_store.generate(args.keys_dir, args.key_id))
                return 0
            if not args.hsm_token:
                raise Refusal("--hsm-module needs --hsm-token")
            print(key_store.generate_hsm(args.keys_dir, args.key_id, args.hsm_module, args.hsm_token,
                                         args.hsm_object or args.key_id, args.hsm_pin_env))
            return 0
        if args.command == "serve":
            from .server import StartError, serve
            try:
                return serve(config_mod.load(args.config))
            except StartError as exc:
                raise Refusal(str(exc)) from None
        if args.command == "registry":
            return _registry(args)
        if args.command == "checkpoint":
            return _checkpoint(args)
        if args.command == "verify-log":
            try:
                length, head = verify_file(args.log)
            except LogError as exc:
                print(f"signet: {exc}", file=sys.stderr)
                return 1
            print(f"signet: log verifies: {length} entries, head {head}")
            return 0
        if args.command == "match-log":
            return _match_log(args)
        if args.command == "status":
            return _status(args)
        if args.command == "freshness":
            return _freshness(args)
        if args.command == "check-freshness":
            try:
                return _check_freshness(args)
            except RegistryError as exc:
                print(f"signet: {exc}", file=sys.stderr)
                return 1
        if args.command == "check-checkpoint":
            try:
                return _check_checkpoint(args)
            except RegistryError as exc:
                print(f"signet: {exc}", file=sys.stderr)
                return 1
    except (Refusal, config_mod.ConfigError, key_store.KeyStoreError, RegistryError, LogError, ValueError,
            OSError) as exc:
        print(f"signet: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
