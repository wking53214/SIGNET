# Changelog

## Unreleased: a stderr nobody reads no longer stops startup (2027-01-01)

signet printed its "serving" line, and then the shared-account warning, with nothing to catch a failed write. A launcher
that closed the pipe before a line was written made signet exit 1 having served nothing. Both prints now ignore that
error, as the refusal line already did. It is also why `tests/test_stderr.py` failed now and then on a busy machine.
New `tests/test_stderr_startup.py` closes the pipe before the start and fails without the fix. No pre-existing test was
edited.

## Unreleased: match the log with a ledger (2026-12-31)

`signet match-log --log FILE --purpose NAME --list FILE [--explained SEQ ...]` compares the signatures the log holds for
a purpose with a ledger's own list of the bytes it had signed. It names signatures with no row, rows with no signature
and rows out of order, and exits 1 on any. This is the audit step the Limits section said was not built. New
`signet/match.py` and `tests/test_match_log.py` (19 tests). Nothing signet signs, logs or refuses changed, and no
pre-existing test was edited. First user: sentinel_os, whose `tools/signed_digests.py` writes the list (its
`claude/signet-connection` change). Limits: nothing schedules the comparison, a signature whose row was never saved
needs a person to explain it, and somebody who controls signet's own account can still rewrite the log up to the last
checkpoint published elsewhere.

## Unreleased: CNS v5.0.0 spine re-pin (2026-12-30)

The `dev` extra pins zeta `374d3ff`, beta `d92ca3b` and delta `d05dfcf` (from `ba6cf8b`, `e98d156` and `a9dd39b`), the interconnected commits whose `cns` extra is CNS `v5.0.0`, and the README line that names them. No code of the three differs. Why: CNS's `contracts/spine-manifest.json` names those commits and its `chains` workflow checks that SIGNET's pins are the same.

## Unreleased: CNS v4.5.1 spine re-pin (2026-12-23)

The `dev` extra pins zeta `ba6cf8b`, beta `e98d156` and delta `a9dd39b` (from `7069e7f`, `d42475b` and `e635b4a`), the interconnected commits whose `cns` extra is CNS `v4.5.1`, and the README line that names them. Why: CNS's `contracts/spine-manifest.json` names those commits and its `chains` workflow checks that SIGNET's pins are the same.

## Unreleased: keys held in a PKCS#11 device (entered 2026-12-14)

A key file can now be a pointer (`signet-hsm-key/1`) to an Ed25519 key made inside a PKCS#11 device, not extractable
and sensitive. New `signet/hsm.py`; `keys.load` returns an `hsm.HsmKey` for such a file after the same directory and
file checks; `signet keygen --hsm-module LIB --hsm-token LABEL [--hsm-object LABEL] [--hsm-pin-env NAME] KEY_ID` makes
the key and writes the pointer. The pointer holds no secret and no PIN: the PIN comes from the environment variable it
names. signet refuses a library that is not root's or its own or is writable by others, a label that is not exactly one
private and one public key, a key the device reports as extractable or not sensitive, and a public key that does not
verify a test signature. One logged-in session is shared per token, with a lock. A device that stops signing under a
running signet gets an `internal` refusal, no signature and no signed log line. `registry.public_key_hex` accepts a
device key (one line). New optional extra `hsm` (python-pkcs11); the dev extra and the CI test job install it and
SoftHSM. New tests: `tests/test_hsm.py` (25), `tests/test_hsm_keys.py` (9), `tests/test_hsm_server.py` (4, the real
signet process); with each safety check removed in turn a test fails. No pre-existing test was edited. Limits: tested
against SoftHSM only, so no hardware security is claimed and the key custody score is unchanged; Ed25519 only; the
shipped systemd unit is untried with a device; device keys are not required by any profile; and whoever takes over
signet's account while it runs can still ask the device to sign. See docs/DEVICE_KEYS_v1.md.

## Unreleased: production profile (entered 2026-12-13)

An optional `"profile": "production"` in the config. In that profile signet refuses to start unless every safety
limit that is off by default is set: a `rate` on every purpose, a `max_age_ms` on every approval rule,
`max_connections_per_account` below `max_connections`, and a `rotate_bytes` above 0. It supplies no numbers (the
operator chooses each one, by owner decision), and it names every gap in one `ConfigError`. Absent the profile, no
config behaves differently. New `Config.profile` field and `tests/test_production_profile.py` (10 tests; with the
check removed, 7 of them fail). No pre-existing test was edited. Limits: it is opt-in, so a deployment that does not
set it is unchanged and unprotected; it checks that a limit is set, not that the number is sensible; and it does not
cover the other settings (`max_connections`, `refusal_budget`, `min_free_bytes`, `request_timeout_ms`).

## Unreleased: connection slot and busy drain (PRs #26 and #27, entered 2026-12-13)

Both changes are in `signet/server.py` and were merged on 2026-12-10; this entry only records them. This entry changes
a docstring and this file, no behaviour. No pre-existing test was edited.

- The connection slot is given back before the reply is written (#26). It used to be given back after the reply, so a
  caller that read the reply and reconnected at once could be answered `busy` because its finished connection still
  held a slot. The handler now releases the slot just before it writes the reply, and the thread's `finally` releases
  it only on paths that never reached the write. Slot owners are keyed by the socket object, not its descriptor. The connection count can therefore
  briefly under-report: a connection still writing its reply no longer counts against either limit (documented in the
  flood limits section of the `signet.server` docstring). New test `tests/test_slot_before_reply.py`.
- A caller turned away at the cap is now read before it is answered `busy` (#27). The listening thread used to write
  `busy` and close without reading the request, so a caller still sending could see a broken pipe or a reset instead of
  `busy`. It now reads and discards that one request frame first, bounded by the 1 MiB frame limit and one 50 ms deadline
  (`BUSY_DRAIN_SECONDS`) for the whole read, then answers and closes. So `busy` is no longer answered "at once": the
  listening thread may wait up to 50 ms for each turned-away caller. The client module is unchanged. New test
  `tests/test_busy_drain.py`.

## Unreleased: CNS v4.4.0 spine re-pin (2026-12-01)

The `dev` extra pins zeta `7069e7f`, beta `d42475b` and delta `e635b4a` (from `1e5c8cf`, `f7e65e2` and `6c24899`), the interconnected `main` commits whose `cns` extra is CNS `v4.4.0`, and the README line that names them. Why: CNS's `contracts/spine-manifest.json` names those commits and its `chains` job requires SIGNET's pins to match. No SIGNET code changed. No pre-existing test was edited.

## Unreleased: CNS v4.3.0 spine re-pin (2026-11-30)

The `dev` extra pins zeta `1e5c8cf`, beta `f7e65e2` and delta `6c24899` (from `3ab587a`, `af99433` and `a8f4ffc`), the interconnected `main` commits whose `cns` extra is CNS `v4.3.0`, and the README line that names them. Why: CNS's `contracts/spine-manifest.json` names those commits and its `chains` job requires SIGNET's pins to equal them. No code or test changed. No pre-existing test was edited.

## Unreleased: RACE 9.11 run (branch `signet/race-9.11`, 2026-11-28)

From `f76b4ef` (main after PR #17). Docs only; no code or test changed. No pre-existing test was edited. No shared test helper was edited.

- Docs: `SIGNET_SCORECARD_v11` (8.66 to 8.68: Revocation 8.2 to 8.5, because HUMANITY PR #24 is merged; the mean was
  recomputed by running it, sum 147.5 over 17; the freshness note changes no score, no consumer uses it), `SIGNET_THREAT_MODEL_v10` (T6 updated, T30
  added), `SIGNET_INTEGRATION_MATRIX_v6` (HUMANITY PR #25, open), README. Test counts updated: 348 Python, 24 Rust. (Steps 1 to 3) Correction: that run's README change
  (`5c26aaf`) did not change the README's test counts; the status block was updated later (`2ed05cf`, `3ec1366`).

## Unreleased: RACE 9.10 freshness (branch `signet/race-9.10-freshness`, 2026-11-28)

From `a000400` (main after PR #15). No pre-existing test was edited. No shared test helper was edited. The existing
vectors file `docs/vectors/signet-vectors-v1.json` is unchanged.

- New `signet.freshness` (caller-side; imports no signer module): a signed note that a registry was still the newest at a
  stated time. `check_note` refuses a registry that names no freshness key, a note for another version or content, a
  signer other than the registry's current freshness key, a stale note (age at or over the limit) and one dated more
  than the skew ahead. (Steps 1, 2)
- New reserved purpose `signet-freshness` (fixed label, never signed for a caller), optional config `freshness_key_id`,
  `signet registry` lists the key when configured, new commands `signet freshness` (replaces its output atomically, the
  one output signet replaces) and `signet check-freshness`. A registry and config without it behave exactly as before.
  (Step 1)
- `rust/signet-verify`: `Registry::check_freshness` and `signet-verify freshness`, held to the same 28 cases as Python in
  `docs/vectors/signet-freshness-vectors-v1.json` (`tools/make_freshness_vectors.py`), plus 2 registries that must be
  refused. (Steps 3, 4)
- Tests: 46 new Python, 2 new Rust; 11 of 11 deliberate breaks in Python and 9 of 9 in Rust caught after Step 4 (the first
  run found two gaps in the tests, closed in Step 4). 348 Python and 11 Rust pass.
- Not done: no consumer uses it (HUMANITY and the kernel are unchanged), nothing delivers notes, and the score is not
  changed.

## Unreleased: RACE 9.10 run (branch `signet/race-9.10`, 2026-11-28)

From `a000400` (main after PR #15). Docs only; no code or test changed. No shared test helper was edited.

- Docs: `SIGNET_SCORECARD_v10` (still 8.66; 8.68 once HUMANITY PR #24 merges: Revocation 8.2 to 8.5; the earlier guess
  of 8.8 is withdrawn as an overstatement; the kernel blocker moves from red to yellow), `SIGNET_THREAT_MODEL_v9` (T6),
  `SIGNET_INTEGRATION_MATRIX_v5`, README. Records stack-kernel PR #103 and HUMANITY PR #24. (Step 1)

## Unreleased: RACE 9.9 run (branch `signet/race-9.9`, 2026-11-28)

From `7648da2` (main after PR #14, which carried RACE 9.8 Steps 20 to 25 that PR #13 missed). Docs only; no code or test changed. No shared test helper was edited.

- Docs: `SIGNET_SCORECARD_v9` (8.65 to 8.66, 8.6 to 8.7: integration 7.2 to 7.4 for CNS's harness on the trust
  memory), `SIGNET_THREAT_MODEL_v8` (T4 closed for CNS within a run; T6 narrowed, still open; new T29: CNS's harness
  creates its memory when none exists), `SIGNET_INTEGRATION_MATRIX_v4`, README. Records CNS PR #199, stack-kernel
  PR #102 and HUMANITY PR #23. (Step 26)

## Unreleased: RACE 9.8 run (branch `signet/race-9.8`, 2026-11-28)

From `ea266bb`. No pre-existing test was edited. No shared test helper was edited. `tools/two_accounts.py` (the
CI separate-accounts check, not a test helper) gained claim 7 and connection limits in its config (Step 21).

- Log rotation (T14), the owner's choice A (keep every sealed segment): with `rotate_bytes`, the live log is sealed
  with a schema 1 checkpoint signed by the log key and moved into `<log>.segments/` before a write once it reaches
  that size. `seq` never restarts and `prev` crosses each boundary, so every segment and the live file are one chain.
  `verify_file`, `head_at` and the new `entries` / `last_entries` read across segments. Start-up checks only the
  newest sealed segment and the live file. A rotation interrupted between seal and move is finished on start only if
  the live file ends where the seal says; a rotation that fails closes the log to writes. (Step 17)
- `rotate_bytes` in the config (0, the default, never rotates; otherwise at least 4096). A rotating signet loads the
  log key at start. `signet status` reads the last 1000 entries across segments and reports `log_live_bytes`. The
  anchor reads heads across segments. (Step 18)
- Docs: `SIGNET_THREAT_MODEL_v5`, `SIGNET_SCORECARD_v6` (8.60 to 8.63, still 8.6). README, Running it, step 7. (Step 19)
- Each account's share of connection slots (T21): optional `max_connections_per_account` (1 to `max_connections`,
  default `max_connections`, so no share until set). One connection over an account's share is answered `busy` by
  the listening thread; the other accounts' slots stay free. A share reserves nothing (asserted). (Step 20)
- `tools/two_accounts.py` claim 7: across real Linux accounts in CI, an intruder trying to hold every slot is turned
  away past its share and the allowed caller is still served. Its config now sets the connection limits. (Step 21)
- Docs: `SIGNET_THREAT_MODEL_v6`, `SIGNET_SCORECARD_v7` (8.63 to 8.64, still 8.6), `SIGNET_OPERATIONS_v2`. (Step 22)
- The production witness (`witness.yml`) ran on schedule from main and failed every run at `git add witness`: the
  anchor holds no checkpoints yet, so there was no witness folder to add. It now finishes cleanly with nothing to
  witness, and an empty checkpoints folder signs nothing. `tests/test_witness_workflow.py` runs its shell steps.
  Not yet shown: a run with real checkpoints, and whether `SIGNET_ROOT_KEY` is set (that check comes after the
  no-checkpoints exit). (Step 23)
- A per-purpose signing rate (T22): optional purpose field `rate` (`signatures` 1 to 1000000 in `window_ms` 1000 to
  86400000), a sliding window over all the purpose's callers, checked after account, label and approvals. Past it,
  refused `busy` (an existing code, so every pinned client already reads it) and logged. Counted in memory: a
  restart starts it again (asserted). (Step 24)
- Docs: `SIGNET_THREAT_MODEL_v7`, `SIGNET_SCORECARD_v8` (8.64 to 8.65, still 8.6), `SIGNET_OPERATIONS_v3`; the
  protocol's description of `busy`. (Step 25)

## Unreleased: RACE 9.7 run (branch `signet/race-9.7`, 2026-11-27)

From `e0d7c60`. No pre-existing test was edited.

- Approval expiry (T10): an approval rule may set `max_age_ms` (1 ms to 24 hours). Approvers then sign the time they
  approved (`domain || SHA-256(bytes) || summary_sha256 || approved_at_ms`, sent as `key:approved_at_ms:signature`),
  and signet counts an approval only from that time until `max_age_ms` later, with a minute of clock drift allowed,
  on its own clock. Rules without it are unchanged. The request limit per approval string grows to 209 characters.
  `rust/signet-verify` reads the field; `rust/signet-client` gains `sign_approved_at`. (Step 13)
- Docs: `SIGNET_THREAT_MODEL_v3`, `SIGNET_SCORECARD_v4` (8.5 to 8.6). (Step 14)
- `rust/signet-verify` `Registry::approval_max_age_ms`: each purpose's approval age from the signed registry, so a
  consumer (HUMANITY) can refuse to start when its own setting differs from signet's. (Step 15)
- Docs: `SIGNET_SCORECARD_v5` (8.56 to 8.60, still 8.6) and `SIGNET_THREAT_MODEL_v4`: HUMANITY applies approval expiry
  (HUMANITY branch `humanity/approval-expiry`, decision 6). (Step 16)

## Unreleased: RACE 9.6 run (branch `signet/race-9.6`, 2026-11-27)

From `cd70204` (main after PR #8). No pre-existing test was edited.

### Added

- `rust/signet-verify` `trust`: the checker's memory (`TrustState`, `TrustStore`) in Rust, written from
  `signet.trust`'s rules, same state file format. `Registry::digest` and `Registry::current(purpose)`.
  `tests/trust.rs` replays registry sequences made by `signet.trust` (`tests/trust_scenarios.py`) and must give the
  same answer and the same state bytes at every step; signet's Python reads the file the Rust store writes. For
  HUMANITY's startup check, which is Rust. (Step 9)
- Docs: `SIGNET_SCORECARD_v2` (8.4 to 8.6) and `SIGNET_INTEGRATION_MATRIX_v2` (the HUMANITY row: the slip key from
  the registry at start, trust that ends after a window, on HUMANITY branch `humanity/signet-trust`). (Step 10)
- The trust differential sequences carry an approval rule in every registry. (Step 11)
- Docs: `SIGNET_SCORECARD_v3` corrects v2 (8.6 to 8.5: HUMANITY's kernel takes any trust set its host gives it, so
  the check binds the issuer's signer only) and `SIGNET_INTEGRATION_MATRIX_v3`. (Step 12)

## Unreleased: RACE 9.5 run (branch `signet/race-9.5`, 2026-11-27)

From baseline `213c5a6`. Every format change is additive: old configs, logs, checkpoints and registries read as
before. No pre-existing test was edited except as listed.

### Added

- `signet.trust`: a checker's memory of accepted registries (`TrustState`, `TrustStore`); refuses rollback, forks,
  resurrection of revoked keys or public keys, and optional version jumps. (Step 2)
- Chained log checkpoints, schema `signet-log-checkpoint/2` (`at_ms`, `previous`); `signet checkpoint --first` /
  `--previous FILE`; `signet.verify.read_checkpoint`; `signet.log.head_at`. (Step 3)
- `signet_anchor`: chain, downgrade and time checks; anchored registries walked through `signet.trust`;
  `check --max-unanchored / --max-age-ms`. (Step 3)
- `signet_anchor.witness` and `check-witness`: Sigstore bundles as Rekor witness records for each checkpoint.
  `tools/witness_drill.py`, `.github/workflows/witness-drill.yml` (real Rekor), `.github/workflows/witness.yml`
  (production, scheduled, from main). (Steps 4, 6)
- Flood limits: `max_connections` with the `busy` refusal code, `refusal_budget` with `suppressed` summary log lines,
  `min_free_bytes`. The Rust client knows `busy`. (Step 5)
- `signet status`; `deploy/signet.service`; `tools/two_accounts.py` and the CI job `separate accounts`. (Step 6)
- `rust/signet-verify`, an independent verifier; `docs/vectors/signet-vectors-v1.json` and `tools/make_vectors.py`;
  CI job `independent verifier`. (Step 7)
- Docs: `SIGNET_BASELINE_v1`, `SIGNET_THREAT_MODEL_v1` and `_v2`, `SIGNET_SECURITY_ASSESSMENT_v1`,
  `SIGNET_ARCHITECTURE_v1`, `SIGNET_OPERATIONS_v1`, `SIGNET_INTEGRATION_MATRIX_v1`,
  `SIGNET_ADVERSARIAL_TEST_REPORT_v1`, `SIGNET_SCORECARD_v1`, this file. (Steps 1, 8)

### Changed

- Refusals past an account's budget, or below the disk floor, are answered but written as one summary line per
  account and window instead of one line each. A signature is never affected.
- The error text for a malformed checkpoint now names both schemas.

### Dev dependencies

- `hypothesis` (property tests). `sigstore` is installed in CI workflows only, never by the package.

### Tests edited

- `tests/test_baseline_gaps.py` (written in Step 1 of this run): gaps P1 to P3 moved to `tests/test_trust.py` in
  Step 2, and P5 to `tests/test_flood.py` in Step 5, as each closed. No test that existed at the baseline was edited.

## Modified and added files, and why

| File | Why |
|---|---|
| `signet/trust.py` | new: checker memory (T4) |
| `signet/verify.py` | checkpoint schema 2 and `read_checkpoint` (T2) |
| `signet/log.py` | `head_at`; optional `suppressed` field (T2, T13) |
| `signet/__main__.py` | chained checkpoints; `status` (T2, T18) |
| `signet/config.py` | optional flood limits (T13, T16) |
| `signet/server.py` | connection cap, refusal budget, disk floor, summary flushing (T13, T16) |
| `signet/protocol.py`, `rust/signet-client/src/lib.rs` | the `busy` code |
| `signet_anchor/anchor.py`, `__init__.py`, `__main__.py` | chain, monotonic revocation, staleness, witness command (T2, T3, T5) |
| `signet_anchor/witness.py` | new: Rekor witness records (T1) |
| `rust/signet-verify/*` | new: independent verifier (T20) |
| `tools/witness_drill.py`, `tools/two_accounts.py`, `tools/make_vectors.py` | new: drills and vectors |
| `.github/workflows/ci.yml` | jobs `independent verifier`, `separate accounts` |
| `.github/workflows/witness-drill.yml`, `witness.yml` | new: the witness |
| `deploy/signet.service` | new: deployment (T17) |
| `pyproject.toml` | `hypothesis` in the dev extra |
| `.gitignore` | the new crate's build folder |
| `tests/test_trust.py`, `test_anchor_chain.py`, `test_witness.py`, `test_flood.py`, `test_vectors.py`, `test_baseline_gaps.py`; one test added to `test_server.py` | new tests |
| `docs/*` (listed above), `README.md` | deliverables; README threat table and pointers |
