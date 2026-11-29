# SIGNET integration matrix, v6

Date: 2026-11-28 (v6: HUMANITY PR #24 merged, and SIGNET's freshness note, SIGNET PR #17, with HUMANITY PR #25 open. v5: the kernel's key status source, stack-kernel PR #103, and HUMANITY PR #24. v4: CNS on the trust memory, CNS PR #199; the kernel window limit, stack-kernel PR #102 and HUMANITY PR #23. v3: the HUMANITY row after RACE 9.6, corrected). Which ≡TACK components use SIGNET, how, and what has been exercised end to end. Evidence tags as in
`SIGNET_BASELINE_v1.md`. CNS stays the interchange layer; nothing here adds a dependency between repositories.

## The ten-step path, per consumer

Steps: 1 asks, 2 identity, 3 purpose, 4 approvals, 5 right key, 6 logged, 7 log independently checkable, 8 checked
against the registry, 9 revocation stops acceptance, 10 history still checks.

| Consumer | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | Exercised where |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zeta (lock results) | 🟢 | 🟢 | 🟢 | n/a | 🟢 | 🟢 | 🟢 | 🟢 via beta | 🟢 | 🟢 | SIGNET `test_interop.py` (EXECUTED), CNS spine scenarios (INSPECTED) |
| beta (checks lock results) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | 🟢 | 🟢 | 🟢 | same |
| delta (receipts) | 🟢 | 🟢 | 🟢 | n/a | 🟢 | 🟢 | 🟢 | 🟢 | 🟢 | 🟢 | same |
| delta (its own ledger checkpoints) | 🔴 | | | | | | | | | | delta signs those with its own anchor code, not SIGNET (INSPECTED) |
| CNS spine runner | 🟢 | 🟡 one account | 🟢 | n/a | 🟢 | 🟢 | 🟢 | 🟢 through `signet.trust`; 🟡 memory created on first use (T29) | 🟢 | 🟢 | CNS `chains/signet_live.py` (CNS main `45ac5f2`): the rollback refusal EXECUTED here; the spine scenarios INSPECTED |
| HUMANITY issuer | 🟢 | 🟢 `expected_uid` | 🟢 | 🟢 | 🟢 | 🟢 | 🟢 | 🟢 at start, signer side | 🟡 when the host loads a newer registry into the kernel's key status source (HUMANITY PR #24, merged; the kernel refuses a revoked or unknown key and an answer older than the host's limit, PR #103; a host that requires SIGNET's freshness note also refuses a frozen copy, HUMANITY PR #25, open and off by default), or within one window if the host builds the kernel's trust from the check (that set refuses windows over 24 hours, PR #23, merged) | 🟡 current key only | HUMANITY `issuer/tests/signet.rs` and `issuer/tests/signet_trust.rs`, real kernel included (EXECUTED on HUMANITY PR #24, `353c7ce`, from a fresh clone before it merged as `fb6a10f`; the freshness requirement EXECUTED on PR #25, `02ef09d`, from a fresh clone: 94 tests pass, 12 of 12 deliberate breaks caught) |
| HERALD | 🔴 | | | | | | | | | | no reference to SIGNET (EXECUTED search) |

HUMANITY, steps 8 to 10: at start the slip key is taken from SIGNET's signed registry through `rust/signet-verify`'s
trust memory (rollback, fork and resurrection refused; a missing memory refuses), and the kernel's trust anchor ends
after a window (default 1 hour). A revocation reaches the kernel when the host loads the newer registry into the key status source (PR #24, merged), not when SIGNET publishes it: nothing delivers registries or notes. With the freshness requirement on (PR #25, open), a frozen copy with an old note is refused through the same age limit; with it off, as today, it passes. The kernel takes any trust set it is given (asserted as a gap), but a hand-trusted revoked key is refused once the source is loaded. An always-yes source defeats it.
Only the current key is trusted, so a slip caught by a rotation is issued again.

Step 7 ("the audit record is independently checkable") is now 🟢 for every row that reaches step 6: the log's
checkpoints can be anchored, witnessed in Rekor and checked by `signet_anchor` and `rust/signet-verify`.

## Changes needed outside SIGNET (identified, not made)

| Repo | Change | Consequence | Why not made here |
|---|---|---|---|
| HUMANITY | Done, merged in HUMANITY PR #20 (decision 5 in HUMANITY's `DECISIONS_v4.md`): the slip key from SIGNET's registry at start, a trust anchor that ends after a window, both pins moved to SIGNET `93bcf31` | Revocation reaches the kernel within one window; a production build with no registry check refuses to start | Approved by the owner 2026-11-27; merged |
| stack-kernel | Partly done: `TrustSet::with_max_window` (PR #102, merged, opt-in; HUMANITY PR #23, merged, uses it) and the key status source (PR #103, merged: the kernel asks, with answers that expire; HUMANITY PR #24, merged, uses it). Still to do: a delivery path for registries and notes, and a guard on `Admission::authority()`. A frozen copy is now detectable through SIGNET's freshness note (SIGNET PR #17, merged), but only for a host that requires it | A required limit binds every host to the window; the registry check gives revocation at once and safe retired keys | Owner's choice, not yet made |
| CNS | Done (CNS PR #199, merged): `signet_live` loads its registries through `signet.trust.TrustStore`; a rollback is refused. Left: refuse a missing memory instead of creating one (T29) | Rollback and fork protection on the spine, within a run | Needs the owner's approval |
| CNS | CI runs `python -m signet_anchor check` and `check-witness` against the `anchor` branch | The "CNS CI fails on lost or forked history" item from SIGNET's roadmap | Needs the production witness running first |
| HUMANITY | Open, HUMANITY PR #25 (`02ef09d`): a host may require SIGNET's freshness note (`check_slip_key_fresh`, decision 9), off by default; the SIGNET pins move to `f76b4ef` | A frozen registry copy is refused once its note ages out, for a host that turns it on | Not merged; the owner reviews and merges |
| HERALD | Sign its export through SIGNET with its own purpose and label | HERALD's export becomes checkable through the registry | HERALD has no signing slot wired today; a design decision first |
