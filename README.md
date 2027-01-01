# SIGNET

> **Status, checked 2026-11-23 on branch `signet/outside-anchor` (from `6627bea` on main; that branch is long merged, and the
> 2026-12-09 re-run below is at `ba8c40e` on `claude/circuit-validation-benchmark-8nelby`).** Version `0.1.0`, not tagged.
> Here: `python -m pytest -q` gave **139 passed, none skipped** on Python 3.13 on that date (EXECUTED); re-run 2026-12-09 at
> `ba8c40e`: **348 passed, none skipped** on Python 3.13 and on 3.11 (EXECUTED); `ruff check .` is clean
> (EXECUTED); the Rust client's `cargo test` passed 12 tests on that date and passes 13 on 2026-12-09 (2 unit, 5 fake_server, 6 real_signet;
> the real_signet tests need `SIGNET_PYTHON`), with `cargo fmt --check` and `cargo clippy -D warnings`
> clean (EXECUTED). GitHub CI on main at `6627bea` passed on Python 3.10 to 3.13 (EXECUTED by GitHub, before this
> branch). The `dev` extra pins zeta `374d3ff`, beta `d92ca3b` and delta `d05dfcf`, the commits CNS's
> `contracts/spine-manifest.json` names; CNS checks that they match. Not run: any platform other than Linux.
> Phase 2 of 5 in progress (see the table under "Where this goes next"); phase 3's anchor mechanism built; the `anchor` branch has a ruleset, but one account controls it and nothing is published, so it protects nothing yet (see "Where this goes next").

The keyholder for the library. One small program that holds every signing key, signs only what each key is for, and
writes down every signature it makes, plus one signed list of keys that every checker reads.

## Role Within ≡TACK

- **What it is.** A separate signer program (`signet serve`), a signed key registry, a tamper-evident signature log,
  and the two small pieces a library needs to use them: a client that signs (`signet.client`) and a checker built from
  the registry (`signet.verify`).
- **What it owns.** Custody of private keys, the rule for which key may sign which bytes, the record of every signature
  and refusal, and the one list of which keys are trusted, retired or revoked.
- **What it contributes.** It removes keys from the programs that use signatures. zeta, beta, delta, HERALD and the
  HUMANITY issuer each have a signing slot that today says "keys, trust and revocation are the deployer's". signet is
  that deployer side, built once.
- **What it does not own.** What anything means. signet does not decide whether a lock is open, a Decision is right or a
  receipt is honest. It checks who is asking and that the bytes are labelled for the key's purpose, then signs. The
  libraries keep their own rules, and their checkers keep the final say.
- **Depends on.** The Python standard library and `cryptography` (Ed25519 through OpenSSL). Nothing in the package
  imports any other ≡TACK repository. The tests install zeta, beta and delta from the `dev` extra to prove the plug fits.
  `python -m signet_anchor check-witness --sigstore-identity ...` also needs the `sigstore` command (`signet_anchor/witness.py`); without it that check fails closed.
- **Depended on by.** CNS's spine runner and the HUMANITY issuer use it, in part (see "Partly wired in" under Limits).
  JUDGE checks signed evidence with `signet.registry` and `signet.verify` through its optional `judge[signed]` extra
  (`judge/signed.py` in JUDGE).
- **Verified versus declared.** Every line under "What works" names the test that holds it. Every limit under "Limits" is
  either asserted by a test or stated as not established.
- **Failure behavior.** Closed, everywhere. A refused request, a signet that is down, a log that cannot be written, an
  unexpected answer: each ends with no signature, and the client raises. zeta and beta treat a raising signer as "no
  Decision" and put the lock state back (`tests/test_interop.py`). signet refuses to start rather than start unsafe, with
  one exception: a purpose open to signet's own account gets a warning, not a refusal (threat 17).

License: Apache-2.0 (`LICENSE`, `NOTICE`). Copyright 2026 William N. King.

## The problem this solves

Over November 2026 the library gained five signing slots: zeta signs lock results, beta checks them, delta signs
receipts and checkpoints, HERALD signs its export (with a key it is handed; nothing wires it to signet yet), the HUMANITY issuer signs slips. The other four slots were built the same careful
way: the library builds the exact bytes, calls a `sign` it is handed, and holds no key. Each README then carries the same
two sentences, because they are true:

1. **In-process code can still sign a fake.** The key sits in the same program as the code that uses it, so anything
   that takes over that program can sign whatever it likes.
2. **Keys, trust and revocation are the deployer's.** Five slots, five trust lists, no place to revoke a key once.

Every signature in the library is capped by those two sentences. signet is aimed at the cap, not at any one slot.

## Components

Where each piece sits. "Signer" code runs only inside signet's own account. "Caller" code is what a program that needs a signature imports. "Checker" code is what a program that checks signatures imports. "Shared" is a format or rule that more than one side reads. The sides are read from each module's imports and docstring (checked 2026-12-09); `tests/test_boundary.py` holds the rule that `signet.client`, `signet.verify` and `signet.registry` never import `signet.keys`, `signet.server`, `signet.log` or `signet.config`. `signet.trust` and `signet.freshness` are held to the same rule by their own tests (`tests/test_trust.py::test_signet_trust_is_caller_side`, `tests/test_freshness.py::test_the_freshness_module_imports_nothing_from_the_signer_side`); `signet.strict` imports only the standard library, and no test checks it this way.

| Component | What it does | Side |
|---|---|---|
| `signet/server.py`, `signet/__main__.py` | The signer program (`signet serve`) and the `signet` command | Signer |
| `signet/keys.py` | Reads private key files and refuses unsafe permissions | Signer |
| `signet/log.py` | The signature log and its checkpoints | Signer |
| `signet/config.py` | The `signet-config/1` file: which key signs what, for whom | Signer |
| `signet/client.py` | `signer(sock, purpose)`: asks signet for a signature, fails closed | Caller |
| `signet/verify.py` | `verifier(registry, purpose)`: checks a signature against the registry | Checker |
| `signet/trust.py` | A checker's memory of accepted registries (refuses old, forked or resurrected ones) | Checker |
| `signet/registry.py` | The signed key registry: format, writing and loading | Shared (signet writes it, checkers read it) |
| `signet/freshness.py` | A signed note that a registry was still newest at a stated time | Shared |
| `signet/match.py` | `signet match-log`: compares the log with a ledger's list of what was signed | Auditor's check, run by signet's operator |
| `signet/approval.py` | Approval rules for purposes that need approvers' signatures | Shared |
| `signet/protocol.py`, `signet/names.py`, `signet/strict.py` | The socket frame format, the name rules, and the strict JSON reader and writer | Shared |
| `signet_anchor/` | Outside anchor and witness: publishes registries and checkpoints, checks the live log against them (`python -m signet_anchor`). Portable on purpose (see `docs/OUTSIDE_ANCHOR_v1.md`) | Separate tool |
| `rust/signet-client/` | Rust twin of `signet.client` | Caller |
| `rust/signet-verify/` | Independent Rust checker of the registry, signatures, checkpoints and freshness notes. Shares no code with signet | Checker |
| `tools/` | Test vector makers, `two_accounts.py` (two-account separation check) and the witness drill | Tools |

## How it works

```
   program that needs a signature                         signet (its own account)
   (zeta / beta / delta / issuer)
                                                          +---------------------------------+
   sign = signet.client.signer(sock, purpose)             |  private keys (0600, 0700 dir)   |
   library calls sign(bytes) ---- Unix socket ---------->  |  1 frame <= 1 MiB, strict JSON   |
                                  kernel reports caller's  |  2 purpose is one it serves      |
                                  account (SO_PEERCRED)    |  3 caller's account is allowed   |
                                                           |  4 bytes start with the label    |
                                                           |  5 sign, write log, fsync        |
   <---------------- signature (key_id:ed25519) ---------  |  only then answer                |
                                                          +---------------+-----------------+
                                                                          |
   checker (beta / CNS / issuer / JUDGE)                                  | log checkpoint, registry
   verify = signet.verify.verifier(registry, purpose)                     v
   registry checked against a PINNED root key          outside anchor (the mechanism is built; no
                                                        checkpoint published; protects nothing yet)
```

**One key, one job.** Every purpose has its own key. A purpose also has a label: the prefix every byte string signed for
it must start with. The libraries already put that label at the front of what they sign (zeta's is
`zeta-lock-result-signature/1\n`, delta's receipts `delta-ledger-receipt-signature/1\n`). signet checks it before
signing, and the checker checks it again. So the zeta key cannot be talked into signing a delta receipt
(`tests/test_interop.py::test_the_zeta_key_cannot_sign_a_delta_receipt`), and a signature made for one purpose never
checks under another.

**Who may ask.** Each purpose lists the accounts allowed to ask for it. signet does not take the caller's word: it asks
the kernel which account is at the other end of the socket (`SO_PEERCRED`). A caller cannot set that value.

**Nothing leaves before it is written down.** A signature is appended to signet's log and the log is forced to disk
before the signature is sent back. A signature that was not logged is never released
(`tests/test_server.py::test_a_log_that_cannot_be_written_releases_no_signature`).

**The libraries do not change.** signet's client is a `sign(data) -> bytes` callable and its checker a
`verify(data, signature) -> bool` callable, the exact shapes zeta (`LockEvaluator(signer=)`), beta
(`lock_result_signer=`, `lock_result_verifier=`) and delta (`sign_receipt`, `verify_receipt_signature`) already take.
The signature envelope, `key_id:` then the 64-byte Ed25519 signature, is the one CNS's reference deployer
(`chains/receipt_keys.py`) uses, so the two read each other.

## The registry

One file, `{"registry": {...}, "signature": "..."}`, signed by the **root key** over `signet-registry/1\n` and the
canonical bytes of the `registry` object. It lists every purpose with its label and every key with its purpose, public
key and status:

| status | signs now | still checks | how a key gets here |
|---|---|---|---|
| `current` | yes, at most one per purpose | yes | it is the key in the config when the registry is written |
| `verify-only` | no | yes, so what it signed keeps checking | the next version made another key current for its purpose |
| `revoked` | no | never, whatever it signed | `--revoke KEY_ID`; final, and the id can never come back |

A checker **pins the root public key out of band** (it is never read from the file it checks) and loads the registry
with `load_registry(text, root_public_key, min_version=N)`. The **version only goes up**. A checker that remembers the
highest version it has accepted passes it as `min_version`, and an older file (one from before a revocation, replayed by
whoever serves the file) is refused (`tests/test_registry.py::test_rollback_to_an_older_version_is_refused`).
Remembering that number is the checker's job; no file can tell a checker which version is newest. `signet.trust.TrustStore`
keeps that memory in a file and also refuses a fork or a revoked key coming back (`tests/test_trust.py`; threat 10).

A registry that could be read two ways is refused, naming why: a key id twice, one public key under two ids (revoking one
would leave the other), two current keys for one purpose, a key for a purpose the file does not list, an unknown status,
or one of signet's own purposes given a different label (`tests/test_registry.py::test_ambiguous_bodies_are_refused`).
The id and revocation rules are the ones CNS's `chains/receipt_keys.py` already holds, carried over, not reinvented.

**The root key does not have to live on the signer's machine.** `signet serve` never loads it. Only `signet registry`
does, so the safest setup writes registries on a separate, offline machine holding the root key, and copies only the
signed file to the signer and the checkers. Today `signet registry` reads every key named in the config from one
`keys_dir` (root, log, the freshness key if one is set, and each purpose's private key) to compute the public keys (`signet/__main__.py`), so
that offline machine also needs a copy of every signing key, or the root must sit with them.

**Freshness notes (optional).** A registry has no time in it, so a checker cannot tell a copy frozen from before a
revocation from the real file. A registry may list one `signet-freshness` key (a reserved purpose: the registry's
format is unchanged, and a registry without one works as before). The root key stays offline. `signet freshness`
signs a short note with the freshness key: this registry's version, its content digest and signet's time. A checker
that cares calls `signet.freshness.check_note` (or `signet-verify freshness`) with its own clock and an age limit
(1 ms to 24 hours); a stale note, a note for another registry, a note signed by any other key, or one dated more than
a minute ahead of the checker's clock is refused. See `docs/SIGNET_FRESHNESS_v1.md`. It binds nothing until a consumer
uses it: HUMANITY's issuer has the check (`check_slip_key_fresh`, HUMANITY PR #25, merged 2026-11-29), and only its
tests switch it on.

## The log

One JSON line per signature **and per refusal**, each holding: sequence number, previous line's hash, signet's clock
(`at_ms`), outcome and refusal code, purpose, key id, the caller's account and process id, the SHA-256 of the bytes
signed, the SHA-256 of the signature, and the line's own hash. The line's hash covers every other field, and each line
names the one before it, so an edited, removed, inserted or reordered line breaks the chain where it happened
(`tests/test_keys_and_log.py`).

**The log holds digests, never the bytes.** A record of what was signed must not become a copy of everything signed;
patient data that passes through zeta is not written to signet's disk
(`tests/test_server.py::test_the_log_holds_digests_never_the_signed_bytes`).

**Refusals are logged too**, with the account that asked. A program probing for a key it may not use leaves a trail.

**A checkpoint** is the log's length and head, signed with the log key (`signet checkpoint`). Copied somewhere signet's
operator cannot rewrite, it fixes history up to that point. That place is delta's outside anchor: a protected repository
the writer's account cannot force-push. The reason is in "Limits": the log alone cannot show a rewrite of the whole file.

### Matching the log with a ledger

Somebody who controls both a ledger's database and the program that writes it can rebuild the ledger and have every row
signed again. The rebuilt ledger checks out. The first signatures are still in signet's log, in a file that program
cannot write:

```
signet match-log --log signatures.log --purpose NAME --list list.txt
```

`list.txt` has one line for each signed row, in ledger order: the SHA-256 of the exact bytes that were signed, a space,
and the row's name. The library that owns the ledger writes it, because only it knows those bytes. Exit 1 names each
signature with no row (removed, changed, or never saved), each row signet never signed, and rows in another order. Copy
the log first and take the list second, so that a new signature is never mistaken for a removed row. A signature whose
row was honestly never saved leaves the same trace; once a person has looked, `--explained SEQ` accounts for it. It says
nothing about whether a row is true. Held by `tests/test_match_log.py`; the reasons are in `signet/match.py`.

## Purposes that need approvals

Most purposes are signed for an allowed account with no further question: signet does not understand what it signs
(threat 13). A purpose may instead carry an **approval rule** (`signet/approval.py`), and then signet signs only when
enough listed people approved the exact bytes. This exists for the HUMANITY issuer, whose capabilities (signed slips
that let the kernel run one action) must not exist unless assigned approvers signed for them. With the rule, a
taken-over issuer can still reach signet, but without real approvers' signatures it gets a refusal, and the refusal is
in the log.

- **The rule** is in signet's config for that purpose: an approval domain (`humanity-issuer/approval/1\n`), the
  approvers' public keys (sorted, at most 16), and a quorum. The quorum is **at least 2, whatever the config says**: no
  one approver, and no caller claiming an action is minor, gets a signature alone. A caller may ask for more; signet's
  number is a floor. The registry publishes the rule, signed by the root, so a change of approvers is a new version.
- **What each approver signs**, and what signet checks: the domain, then SHA-256 of the bytes to be signed, then
  SHA-256 of the plain-language summary the approver was shown. The caller sends the approvals and that summary digest
  with the request (`signet.client.request(..., approvals=, summary_sha256=)`, or `Client::sign_approved` in Rust).
- **What counts**: distinct listed approvers whose signature verifies over those exact bytes. A repeat counts once; a
  key not listed, or a signature over other bytes or another summary, does not count. Below the quorum the answer is
  `not-approved`. A purpose without a rule refuses approvals as `malformed`.
- **The log** names the approvers who counted on each signed line (an `approvers` field, inside the line's hash), so
  who approved a capability is recorded by a program the issuer does not control.
- **Taking an approver off** is a config change and a restart (and the next registry version). Until signet restarts,
  their approval still counts.

What it does not check: that the summary was honest (that is the approver's device showing, or hashing, the real bytes),
the issuer's settling window and cancels (the kernel still refuses a slip before its start time, but stopping a
cancelled slip relies on the issuer pushing the revocation), and anything about a purpose without a rule.

## What one signature costs a caller

Nothing new to learn. Before:

```python
LockEvaluator(registry, signer=my_private_key_sign)        # the key is inside this program
```

With signet:

```python
from signet.client import signer
from signet.registry import load_registry
from signet.verify import verifier

sign = signer("/run/signet/signet.sock", "zeta-lock-result", expected_uid=SIGNET_UID)
registry = load_registry(open("/etc/signet/registry.json", "rb").read(), PINNED_ROOT_KEY, min_version=LAST_SEEN)
engine = DecisionEngine(rules, locks, lock_result_signer=sign,
                        lock_result_verifier=verifier(registry, "zeta-lock-result"))
```

A checker that should also refuse forks and resurrected keys loads the registry through `signet.trust.TrustStore`
(threat 10) instead of a bare `load_registry`. Pass `expected_uid` (signet's account number) in production. The client then asks the kernel who is at the other end
of the socket and sends nothing to a program squatting on the path
(`tests/test_server.py::test_a_client_that_expects_another_account_sends_nothing`).

**From Rust**, `rust/signet-client` is the same client: `Client::new(socket, purpose, Some(SIGNET_UID), timeout)` and
`client.sign(bytes)`, which returns the key id, the 64-byte signature, the envelope and the log line, or why not. It
keeps every rule above: it fails closed, checks signet's account through the kernel before sending anything, and reads
the reply with its own strict reader (Rust's usual JSON reader keeps the last of two equal keys without saying so). It
does not check the signature; the caller checks every signature under the public key it pinned before relying on it.
Its tests run it against a stand-in that sends malformed and two-faced replies (`tests/fake_server.rs`) and against
the real signet started as its own process (`tests/real_signet.rs`).

## Install and test

Linux, Python 3.10 or newer (CI runs 3.10 to 3.13). From a clone:

```
pip install -e ".[dev]"      # signet, cryptography, pytest, hypothesis, ruff, python-pkcs11, and zeta, beta and delta at the pinned commits
python -m pytest -q          # the Python suite
python -m ruff check .
signet --help                # the command list
```

`pip install .` alone installs signet and `cryptography`, which is all a signer or a checker needs. The Rust crates are tested separately, with `SIGNET_PYTHON` naming a Python that has signet installed (the real-signet tests start it as its own process):

```
cd rust/signet-client && SIGNET_PYTHON=$(which python) cargo test --locked
cd rust/signet-verify && SIGNET_PYTHON=$(which python) cargo test --locked
```

Checked 2026-12-09 at `c27da61`, Python 3.13, fresh virtual environment: 348 passed, none skipped (`conftest.py` fails a run on a skip); `ruff check` clean; client 13 passed (2 unit, 5 fake_server, 6 real_signet); verifier 11 passed (1 differential, 2 freshness vectors, 4 trust, 4 vectors). Not run for this note: `tools/two_accounts.py` (needs `sudo` and new accounts) and the witness drill (needs the network and Sigstore).

## Running it

Linux only: `SO_PEERCRED` is how signet learns the caller's account, and signet refuses to start without it.

1. **Make signet its own account** (for example `signet`), and give it a private state directory and a socket
   directory that no other account can write to:
   `install -d -o signet -m 0700 /var/lib/signet/keys` and `install -d -o signet -m 0755 /run/signet`.
2. **Write the keys, as that account**, one per job: `signet keygen --keys-dir /var/lib/signet/keys root-2026-11`,
   then `log-2026-11`, then one per purpose (`zeta-2026-11`, `delta-2026-11`, ...). Each prints its public key. A key
   id names one key forever; `keygen` never overwrites. To keep a key in a PKCS#11 device instead of a file, add
   `--hsm-module LIB --hsm-token LABEL` (docs/DEVICE_KEYS_v1.md): the key is made inside the device and the file holds
   only a pointer. Tested against SoftHSM only.
3. **Write the config** (`signet-config/1`, documented in `signet/config.py`): the socket, key and log paths, the
   registry and log key ids, and for each purpose its key id, label and the accounts allowed to ask.
4. **Write the first registry**: `signet registry --config CONFIG --out registry-1.json`. It prints the root public
   key; that is the value every checker pins. It needs the root key and every other key in the config's `keys_dir`
   (see "The registry"). Copy the registry to the checkers.
5. **Run it**: `signet serve --config CONFIG`, under a service manager (systemd `User=signet`, `Restart=on-failure`).
6. **Publish checkpoints** on a schedule: `signet checkpoint --config CONFIG --out checkpoint-<n>.json`, copied to the
   outside anchor. Anyone checks one with `signet check-checkpoint --registry FILE --root-key HEX --checkpoint FILE`.
7. **Rotate the log** (optional): set `rotate_bytes` in the config (for example 67108864). Once the live log reaches
   that size, signet signs a seal (a checkpoint, with the log key) and moves the file into `<log>.segments/` before
   the next write. The segments stay one chain, nothing is deleted, and start-up reads only the newest segment and
   the live file. `signet verify-log`, `checkpoint`, `status` and the anchor read every segment. Moving old segments
   off the machine or deleting them is not supported: the anchor and `verify-log` would then refuse the log.
8. **Production profile** (recommended for a real deployment): add `"profile": "production"` to the config. signet then
   refuses to start unless every safety limit that is otherwise off is written down: a `rate` on every purpose, a
   `max_age_ms` on every approval rule, `max_connections_per_account` below `max_connections`, and a `rotate_bytes`
   above 0. It supplies no numbers; you choose each one, and every gap is named in one refusal. Without the profile
   a config behaves exactly as before, so a deployment that does not set it is still unprotected.

### On a one-user machine (a Chromebook's Linux container)

signet's separation is the kernel's account check. If signet and its callers run as the same account, a caller can
read the key files directly and signet adds a log and nothing more. signet now says so at start (a `WARNING` line per
purpose that allows its own account, printed after the `serving` line). It does not refuse, because a developer may
want exactly this on a laptop.

What counts as separate on such a machine, weakest to strongest:

- **A second account in the same container** (`adduser signet`, run signet as it, list only your own account's uid in
  `allowed_uids`). This stops a caller that is merely running as you. It does **not** stop one that can `sudo`: the
  default account in a Chromebook's Linux container usually has passwordless `sudo` (check with `sudo -n true`; if it
  prints nothing, anything running as you can become `signet` or root). Remove that, or treat this setup as a demo.
- **A second container or VM** that holds the keys and runs signet, with only the socket shared into the caller's
  container. A caller then needs a container escape, not a `sudo`, to reach the keys. This is the setup worth
  calling separated.
- **A device that cannot export keys** (see Limits, and docs/DEVICE_KEYS_v1.md). The code is built and tested against
  SoftHSM, a software stand-in, and has not been run on a real device.

signet cannot detect which of these it is in. It checks the one thing it can see: whether the account that asks is
the account that holds the keys.

**Rotating a key**: generate a new id, put it in the config for that purpose, write the next registry with
`--previous registry-N.json --root-key HEX`, restart signet, hand checkers the new file. The old key becomes
`verify-only` on its own, so what it signed keeps checking. **Revoking**: the next registry with `--revoke KEY_ID`.
Both are walked end to end by `tests/test_server.py::test_checkpoint_and_rotation_through_the_command_line`.

**signet refuses to start**, exit 2 with one line naming why, on: a config it refuses (`signet/config.py` lists every
case), a key file or key directory that group or others can open or that is a link, a log that does not verify, a
socket directory another account can write to, a socket already served by a running signet, or a path that is not a
socket. A socket file left by a signet that died is reclaimed.

**After a crash in the middle of a write**, the log's last line can be torn. signet then refuses to start and says so.
That line's signature was never released (lines are synced before signatures leave), so removing the partial line is
safe, but signet will not decide that for the operator: check the line, remove it, start again.

## Outside anchor: built, running, deferred

Read from GitHub on 2026-12-09:

- **Built.** `signet_anchor` publishes registries and checkpoints to an append-only directory, checks the live log against it, and checks witness records (`python -m signet_anchor`; `docs/OUTSIDE_ANCHOR_v1.md`). It is tested here.
- **Running.** The `witness` workflow is scheduled hourly from `main`; GitHub starts scheduled runs less often than that (recent runs were 6 to 14 hours apart on 2026-12-09), and the latest one succeeded. The `anchor` branch holds one commit with only a `README.md`: no checkpoint has been published to it, so the witness has nothing to record yet. The `witness-drill` workflow (a throwaway signet and the attacks the witness must catch) also passed.
- **Deferred.** The protected repository that signet's operator cannot rewrite. As of 2026-12-13 the `anchor` branch has a ruleset (`anchor-protection`, active, empty bypass list, blocks deletion and force pushes), but one account still controls the rules and can switch them off, and no checkpoint or registry has been published to it. By the definition in docs/OUTSIDE_ANCHOR_v1.md (point 3 is not met) it protects nothing yet: the anchor shows the mechanism and does not protect anything (see Limits).

## Threat model, purple-teamed

Red: how would someone get a signature they should not have, or hide one? Blue: what stops it, and which test holds it.
Run on the built code on 2026-11-23. Two holes were found in that run and closed in Step 6 (marked 🔧).

| # | Attack | What stops it | Held by | Result |
|---|---|---|---|---|
| 1 | Read a key from the program that uses it | The key is in another account's files; the caller's process has no key code loaded at all | `test_boundary.py` (both tests) checks the import graph only; the file separation is shown by `tools/two_accounts.py` in CI (separate accounts job) | 🟢 Closed |
| 2 | Another account on the machine asks for a signature | The kernel reports the caller's account; not on the purpose's list means refused and logged | `test_an_account_not_allowed_is_refused` | 🟢 Closed |
| 3 | Use the zeta key to sign a delta receipt (or any bytes) | Each purpose signs only bytes starting with its label; the checker checks the label again | `test_the_zeta_key_cannot_sign_a_delta_receipt`, `test_verifier_refuses_other_purposes_labels_unknown_keys_and_junk` | 🟢 Closed |
| 4 | Ask for signet's own registry or log key over the socket | Those two purposes are never served to a caller and cannot be configured as caller purposes | `test_an_unknown_or_reserved_purpose_is_refused`, `test_config.py` | 🟢 Closed |
| 5 | Two readers, two meanings: duplicate keys, floats, huge numbers, deep nesting, oversize frames | One strict reader for every file and message; the frame size is checked before the body is read | `test_strict.py`, `test_malformed_requests_are_refused` | 🟢 Closed |
| 6 | 🔧 Swap signet's socket for your own, in a directory you can write to | signet refuses a socket directory another account can write to | `test_a_socket_directory_others_can_write_to_stops_the_start` | 🟢 Closed in Step 6 |
| 7 | 🔧 Squat on the socket path while signet is down, and collect callers' bytes | With `expected_uid`, the client checks the account at the other end and sends nothing to anyone else | `test_a_client_that_expects_another_account_sends_nothing` | 🟢 Closed in Step 6, when `expected_uid` is passed |
| 8 | Get a signature that never appears in the log | Write and fsync first, answer second; a failed write releases nothing | `test_a_log_that_cannot_be_written_releases_no_signature` | 🟢 Closed |
| 9 | Edit, remove or reorder log lines | Hash chain; signet will not start on a broken one | `test_an_edited_line_is_found`, `test_a_removed_line_is_found`, `test_reordered_lines_are_found`, `test_an_edited_log_stops_the_start` | 🟢 Closed |
| 10 | Replay an old registry from before a revocation | Versions only go up; a checker passes the highest it has seen | `test_rollback_to_an_older_version_is_refused` | 🟢 Closed for a checker that loads registries through `signet.trust.TrustStore`, which also refuses forks and resurrected keys (`tests/test_trust.py`); 🟡 for one that does not |
| 11 | Forge a registry | Checked against a root key pinned out of band, never against a key in the file | `test_a_wrong_pinned_root_is_refused`, `test_an_edited_registry_is_refused` | 🟢 Closed |
| 12 | Kill signet mid-burst and restart | One verified history continues; the stale socket is reclaimed | `test_sigkill_then_restart_keeps_one_verified_history` | 🟢 Closed |
| 13 | 🔴 Take over an ALLOWED caller and ask for a real-looking signature on fake content | Not stoppable by a signer that does not understand the content. Every such signature is in the log, counted and attributed, for an auditor to match against the ledger it should match. For a purpose with an approval rule, see threat 18 | log tests | 🔴 Residual, now visible (closed by rows 18 to 20 for a purpose with an approval rule) |
| 14 | 🔴 Take over signet's own account, or root | Reads the keys, rewrites the whole log consistently | `test_a_rewritten_chain_is_not_found_by_the_log_alone` asserts the limit | 🔴 Residual: published checkpoints show a rewrite after the fact; a hardware key is the fix |
| 23 | Rewrite the whole log, cut history off, fork it, or replay an older registry, after an anchor holds checkpoints and registries | `signet_anchor`: the live log must match every anchored checkpoint; registries only go up | `test_a_whole_rewrite_the_log_alone_cannot_see_is_found`, `test_lost_history_is_found`, `test_a_fork_is_found_and_a_rewritten_log_cannot_be_published`, `test_the_anchor_is_the_checkers_memory_of_the_newest_registry` | 🟡 Built, chained (schema 2 checkpoints) and witnessed in Rekor, proven by `witness-drill` against the real log (5 of 5 attacks caught); the production witness is merged and scheduled hourly (scheduled runs come less often), but no checkpoint has been published to the `anchor` branch yet, so it anchors nothing today (docs/SIGNET_OPERATIONS_v1.md) |
| 15 | Flood signet with refused requests to fill its disk | Each refusal is logged with the account that sent it; a full disk then refuses everyone (closed, not open) | `tests/test_flood.py` | 🟢 Closed: a per-account refusal budget with summary lines, a disk floor, and a connection cap answered `busy`. Holding every slot still denies service (availability only) |
| 16 | Answer a Rust caller with a reply that says two things (a key twice, a float, trailing bytes) | The Rust client's own strict reader refuses each; a squatter is not sent the bytes at all when `expected_uid` is passed | `fake_server.rs::every_two_faced_or_malformed_reply_is_unavailable`, `a_program_on_the_path_under_another_account_is_sent_nothing` | 🟢 Closed |
| 17 | Run signet and its callers as one account (a one-user machine such as a Chromebook's Linux container) | signet prints a warning for every purpose whose allowed accounts include its own; the separation is gone for that caller and signet says so | `test_a_purpose_open_to_signets_own_account_is_warned_about`, `test_only_the_purpose_that_shares_the_account_is_named`, `test_a_separate_account_gets_no_warning` | 🟡 A warning, not a refusal: it names the problem and does not fix it |
| 18 | Take over the HUMANITY issuer and ask for a capability nobody approved | The purpose's approval rule: signet counts listed approvers' signatures over the exact bytes and refuses below the quorum | `test_one_approver_is_not_enough`, `test_no_approvals_at_all_is_refused`, `real_signet.rs::a_slip_with_two_approvals_is_signed_and_one_approval_is_refused` | 🟢 Closed for a purpose with a rule |
| 19 | Reuse real approvals for another capability, count one approver twice, or add an unlisted one | Approvals cover the SHA-256 of the exact bytes; approvers are counted once and only if listed | `test_approvals_reused_for_another_capability_do_not_count`, `test_the_same_approver_twice_counts_once`, `test_an_approver_who_is_not_listed_does_not_count`, `test_approvals_for_other_bytes_or_another_summary_do_not_count` | 🟢 Closed |
| 20 | Configure the quorum down to 1, or claim an action needs only one approver | The floor of 2 is in signet's code; a rule under it is refused at start and in a registry | `test_an_unsafe_rule_is_refused`, `test_a_rule_on_signets_own_purpose_or_an_unsafe_rule_in_a_registry_is_refused` | 🟢 Closed |
| 21 | Show approvers a misleading summary | Not checked by signet: it sees only the summary's digest | not testable here | 🔴 Residual: the approver's device must show or hash the real bytes |
| 22 | Keep using an approver after they are taken off the list | Counts until signet restarts with the new config | `test_an_approver_taken_off_the_list_stops_counting_after_a_restart` | 🟡 Closed after a restart |

## RACE 9.5 run (2026-11-27)

A baseline, adversarial investigation and hardening run, on branch `signet/race-9.5`. Scored 7.2 at the baseline and
8.4 after, on demonstrated properties only; what stands between 8.4 and 9.5 is in `docs/SIGNET_SCORECARD_v1.md`.
Start with that file; the others are `docs/SIGNET_BASELINE_v1.md`, `SIGNET_THREAT_MODEL_v2.md`,
`SIGNET_SECURITY_ASSESSMENT_v1.md`, `SIGNET_ARCHITECTURE_v1.md`, `SIGNET_OPERATIONS_v3.md`,
`SIGNET_INTEGRATION_MATRIX_v1.md`, `SIGNET_ADVERSARIAL_TEST_REPORT_v1.md` and `CHANGELOG.md`. Every saved version of each document, with its date, is listed in `docs/VERSIONS.md`.

RACE 9.6 (branch `signet/race-9.6`): the trust memory in `rust/signet-verify`, so HUMANITY's Rust issuer checks its
slip key against the registry at start. Now 8.5 (corrected from 8.6: HUMANITY's
kernel is not yet bound to the check); see `docs/SIGNET_SCORECARD_v3.md` and `docs/SIGNET_INTEGRATION_MATRIX_v3.md`.

RACE 9.7 (branch `signet/race-9.7`): approval expiry, opt-in per rule with `max_age_ms` (`signet/approval.py`). Now
8.6; see `docs/SIGNET_SCORECARD_v5.md` and `docs/SIGNET_THREAT_MODEL_v4.md`.

RACE 9.8 (branch `signet/race-9.8`): log rotation into sealed segments that stay one chain (`rotate_bytes`,
`signet/log.py`), each account's share of connection slots (`max_connections_per_account`), and a per-purpose signing rate (`rate`).
Still 8.6 (8.65); see `docs/SIGNET_SCORECARD_v8.md`, `docs/SIGNET_THREAT_MODEL_v7.md` and `docs/SIGNET_OPERATIONS_v3.md`.

RACE 9.9 (branch `signet/race-9.9`, docs only): CNS's spine harness checks registries through `signet.trust` (CNS
PR #199), and stack-kernel's opt-in window limit is used by HUMANITY (HUMANITY PR #23). Now 8.7 (8.66); see
`docs/SIGNET_SCORECARD_v9.md`, `docs/SIGNET_THREAT_MODEL_v8.md` and `docs/SIGNET_INTEGRATION_MATRIX_v4.md`.

RACE 9.10 (branch `signet/race-9.10`, docs only): the kernel now asks a key status source whether the issuer's key is still
allowed, with answers that expire (stack-kernel PR #103, merged), and HUMANITY feeds it from the registry check
(HUMANITY PR #24, open). Still 8.7 (8.66) until PR #24 merges, then 8.68; see `docs/SIGNET_SCORECARD_v10.md`,
`docs/SIGNET_THREAT_MODEL_v9.md` and `docs/SIGNET_INTEGRATION_MATRIX_v5.md`.

RACE 9.11 (branch `signet/race-9.11`, docs only): HUMANITY PR #24 is merged, so the mean is now 8.7 (8.68): Revocation
8.2 to 8.5. The freshness note (above, PR #17, merged) changes no score, because no consumer uses it yet; HUMANITY
PR #25 (open, off by default) would be the first. (PR #25 merged on 2026-11-29; the check is still off by default.) See `docs/SIGNET_SCORECARD_v11.md`, `docs/SIGNET_THREAT_MODEL_v10.md`
and `docs/SIGNET_INTEGRATION_MATRIX_v6.md`.

## What works

Each line names the test that holds it. A claim without one is not made.

- A signature made through signet checks under the registry for its purpose and under no other purpose
  (`tests/test_server.py::test_a_signature_checks_under_the_registry`).
- Every check of a request refuses with its own code and leaves a log line: wrong label, unknown or reserved purpose,
  account not allowed, malformed or oversize frame (`tests/test_server.py`, five tests).
- A connection that never sends its request is closed and other callers are still served
  (`test_a_silent_connection_is_closed_and_others_are_still_served`).
- 32 callers at once each get a distinct signature and log line, and the log verifies
  (`test_many_callers_at_once_get_distinct_logged_signatures`).
- Unchanged zeta and beta: zeta signs lock results through signet, beta checks them through the registry, and the
  Decision equals the unsigned one. A lock result from another signet is refused with lock state put back. signet
  refusing, or signet down, means no Decision and lock state put back (`tests/test_interop.py`, four tests).
- Unchanged delta: receipts sign through signet and check through the registry; an edited receipt does not check; a
  receipt signature does not check under the zeta purpose (`test_delta_receipts_sign_through_signet_and_check_through_the_registry`).
- Rotation keeps old signatures checking; revocation ends them; an old registry is refused once a newer one was seen;
  checkpoints sign and check through the command line; outputs are never overwritten
  (`test_checkpoint_and_rotation_through_the_command_line`, `tests/test_registry.py`).
- Keys: written 0600 and never overwritten; refused when group or others can open them or their directory, when they
  are links, or when damaged (`tests/test_keys_and_log.py`).
- The caller side imports nothing of the signer side, read from the source and from a real import
  (`tests/test_boundary.py`, CLAUDE.md rule 3).
- No test skips; a skip fails the run (`conftest.py`).
- A purpose with an approval rule is signed only with two or more listed approvers' signatures over the exact bytes,
  and the log names them (`tests/test_approvals_live.py`, `real_signet.rs`).
- The Rust client gets a signature from the real signet that checks under signet's key and is in the log; a wrong label
  and an unknown purpose arrive as refusals with their codes; signet killed means no signature
  (`rust/signet-client/tests/real_signet.rs`, six tests).
- A refusal still reaches the caller after whoever read signet's stderr has gone (`tests/test_stderr.py`).

## Limits

- **An allowed caller that is taken over still gets signatures for its own purpose** (threat 13). Separation stops key
  theft and cross-purpose signing. It does not make signet understand content. What changes is that every signature is
  logged by a program the caller does not control. `signet match-log` holds that log against a ledger's own list of what
  was signed (see "Matching the log with a ledger"); delta does not write such a list yet, and nothing schedules the
  comparison. A purpose with an approval rule is the exception: there signet refuses without enough approvers' signatures
  (see "Purposes that need approvals"), though it still cannot tell whether what they approved was described honestly.
- **The root key cannot be replaced from inside signet.** Every checker pins it by hand, so a lost root with no backup,
  or a stolen root, means changing each pin by hand, resetting each checker's remembered version, and starting a new
  anchor directory. docs/KEY_RECOVERY_v2.md is the runbook for every lost or stolen key, rehearsed by
  `tests/test_key_recovery.py`.
- **The keys are files, unless you put them in a device.** A key file can be read by root, or by anyone who takes over
  signet's account, and the key can be read from signet's memory. A key held in a PKCS#11 device (`signet keygen
  --hsm-module ...`, docs/DEVICE_KEYS_v1.md) cannot be copied out, and signet checks that the device says so. That
  route is tested only against SoftHSM, which is software, so no hardware security is claimed; a TPM and a cloud KMS
  are not built; only Ed25519 keys work; and someone who takes over signet's account while it runs can still ask the
  device to sign. Nothing requires device keys yet, not even the production profile.
- **The log alone cannot show a whole rewrite.** Whoever can write the file can write a new, consistent chain
  (asserted by `test_a_rewritten_chain_is_not_found_by_the_log_alone`). Only a checkpoint published outside signet's
  reach shows it, and only for history up to that checkpoint. `signet_anchor` (docs/OUTSIDE_ANCHOR_v1.md) is that check, built; the protected repository it needs does not exist yet (the `anchor` branch has a ruleset, but one account still controls the rules and nothing is published),
  so today it shows the mechanism and protects nothing.
- **Rollback protection is the checker's memory.** `min_version` works only if the checker keeps the last version it
  accepted.
- **The same approvals can be sent twice.** Approvals carry no nonce, so sending the same approvals for the same bytes
  again gets the same signature again and a second log line (asserted by
  `tests/test_baseline_gaps.py::test_gap_the_same_approvals_get_a_second_signature`). A rule that sets `max_age_ms`
  (`signet/approval.py`) limits how long approvals count; it does not stop a repeat inside that time.
- **No freshness for signatures.** `at_ms` is signet's own clock. A signature says nothing about when the signed thing
  happened; that is bound where it already was (beta's Decision timestamp, delta's ledger). (A registry's freshness is
  a separate, optional note; see "Freshness notes".)
- **Rate limits are off until set.** Refusal floods are bounded by the refusal budget and disk floor; signature floods
  only where a purpose sets `rate`, and connection hogging only where `max_connections_per_account` is set. The
  `production` profile (setup step 8) refuses to start with any of these unset, but it is opt-in: a config without
  the profile is not checked.
- **One machine.** The socket is local. Callers on other machines are not served, by design, for now.
- **Linux only.** CI runs Python 3.10 to 3.13.
- **A one-user machine gives no separation unless you build it** (threat 17). signet warns when it sees its own account in a purpose's list. It cannot see a `sudo` that lets a caller become signet.
- **Partly wired in.** CNS's spine runner signs through signet as its own process (CNS PR #191) and checks registries
  through `signet.trust` (CNS PR #199). The HUMANITY issuer signs through the Rust client with an approval rule and
  checks its slip key against the registry at start.

## Where this goes next

| Phase | Work | Closes |
|---|---|---|
| 1 (done) | The signer, the registry, the log, proven against unchanged zeta, beta and delta | the in-process key, the five trust lists |
| 2 (in progress) | The Rust client and approval rules (here); CNS's spine runner signs through signet from a separate process (done, CNS #191); the HUMANITY issuer, with an approval rule | proves phase 1 in the real chains |
| 3 (mechanism built) | Checkpoints and the registry published to an outside anchor (`signet_anchor`, built here and movable; the `anchor` branch has a ruleset but one account controls it and nothing is published, so it protects nothing yet, see docs/OUTSIDE_ANCHOR_v1.md); CNS CI fails on a lost or forked history (not built) | the whole-rewrite limit |
| 4 | Vouched inputs: a data source signs "I supplied this" with its own registered key; ALPHA and HERALD record it | unchecked inputs at the edges |
| 5 | A verifier kit for outside reviewers, from the registry format, the labels and these tests | everything checked by one team |

## What broke and how it was fixed

| when | what broke | how it was found | fixed |
|---|---|---|---|
| 2026-11-23 | 32 callers at once: some were refused with "resource temporarily unavailable" (safe, but wrong) | `test_many_callers_at_once_get_distinct_logged_signatures` | the listen queue raised from Python's default of 5 to 128 (Step 4) |
| 2026-11-23 | a test helper checked "is signet up?" by connecting, and signet logged each check as a refused request | the log tests saw extra lines | the helper waits for signet's "serving" line instead; signet was right to log it (Step 4) |
| 2026-11-23 | a socket directory others could write to was accepted, so a squatter could swap the socket | the purple-team run | refused at start; the client gained `expected_uid` (Step 6) |
| 2026-11-23 | after the reader of signet's stderr went away, every refusal was lost: signet printed it before answering, the print failed, and the caller heard nothing, so a wrong label looked like signet being down | the Rust client's interop test, which stopped reading stderr after the "serving" line | the print is best effort; the refusal is logged either way (phase 2, Step 2) |

## Ceilings code cannot fix

- The repository's first commit is dated 2026-11-23, so it was about two weeks old on 2026-12-09, with one maintainer. No second person has reviewed it.
- No outside user. Every consumer it was tested against has the same author.
- `rust/signet-verify` is a second implementation of the registry, signature, checkpoint and freshness formats, by the
  same author, sharing no code with signet. No independent reader of the log lines exists. Phase 5 is the attempt.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
Copyright 2026 William N. King.
