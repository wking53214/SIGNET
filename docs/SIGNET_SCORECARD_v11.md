# SIGNET scorecard, v11 (RACE 9.11, Step 1)

Date: 2026-11-28. Branch `signet/race-9.11` from SIGNET main `f76b4ef` (after PR #17), with CNS main `45ac5f2`,
stack-kernel main `ca42419` (PR #103, merged), HUMANITY main `fb6a10f` (PR #24, merged) and HUMANITY PR #25 (`02ef09d`, open, not merged). Scored on demonstrated properties only. v1 is
the RACE 9.5 result. v11 records two things: HUMANITY PR #24 is now merged, so Revocation moves to 8.5; and SIGNET's freshness note (PR #17, merged) exists, with no consumer yet, so it changes no score. v10 recorded what the kernel now asks: stack-kernel's key status source (PR #103, merged) and HUMANITY's use of it (PR #24, then open, now merged). v9 recorded what other repositories now do: CNS's spine harness checks registries through
`signet.trust` (CNS PR #199), and stack-kernel's opt-in window limit, which HUMANITY PR #23 uses. v8 added a per-purpose signing rate (T22) to v7, which added each account's share of connection slots (T21) to v6, which added log rotation (T14) to v5, which added HUMANITY's use of approval expiry to v4, which added Step 13 to v3. v3 corrected v2, which scored 8.6: v2
scored revocation as reaching HUMANITY's kernel, but the kernel takes any trust set its host gives it, so the check
binds only the issuer's signer (now an asserted gap in HUMANITY).

## Result

**Baseline 7.2. RACE 9.5: 8.4. RACE 9.6: 8.5. RACE 9.7: 8.6 (8.60). RACE 9.8: 8.6 (8.65). RACE 9.9: 8.7 (8.66). RACE 9.10: 8.7 (8.66, held). Now 8.7 (8.68).** Not 9.5. One row moved: Revocation 8.2 to 8.5 (sum 147.2 to 147.5 over 17), because HUMANITY PR #24 is merged; v10 held this until the merge, the same rule v9 applied to PR #23. The v9 guess of 8.8 stays withdrawn.

SIGNET's freshness note (PR #17, merged) changes no score. No consumer uses it: HUMANITY PR #25 (open) would be the first, and it is off unless a host switches it on, so any credit waits until a host runs with it on, and would be small (Revocation, at most). This run is docs only. What separates 8.7 from 9.5 is listed under "Production blockers" below, and
none of it is a matter of more tests or more documentation.

| Dimension | Baseline | 9.5 | Now | Evidence for the current score |
|---|---|---|---|---|
| Architecture | 9.0 | 9.3 | 9.3 | Checker memory, witness and second verifier added as separate modules; boundary rule held by tests for the new caller-side module |
| Cryptographic correctness | 8.5 | 9.2 | 9.2 | Two independent implementations agree on 45 vectors and 3,000 generated canonical encodings; chained checkpoints. No Ed25519 edge-case vectors yet |
| Key custody | 6.0 | 6.0 | 6.0 | Unchanged: keys are files read into Python memory. No hardware provider |
| Identity enforcement | 8.0 | 9.0 | 9.0 | Three real Linux accounts in CI, six claims held, including "the caller cannot read the keys"; systemd unit proven |
| Purpose isolation | 9.5 | 9.5 | 9.5 | Unchanged, re-held by vectors in a second implementation |
| Registry integrity | 6.5 | 9.0 | 9.2 | `signet.trust` refuses rollback, forks, resurrection and (optionally) jumps; a second implementation in `rust/signet-verify` gives the same answer and state bytes on every step of signet's own sequences, and the two read each other's memory file. One consumer (HUMANITY) uses it |
| Revocation | 6.5 | 8.0 | 8.5 | HUMANITY's issuer takes its slip key from the registry at start, and a kernel built from that check stops trusting it after a window, shown against the real kernel. The kernel's trust set from the check refuses any window over 24 hours (HUMANITY PR #23, merged). New, merged in stack-kernel (PR #103): the kernel asks a key status source for every capability and refuses a revoked, unknown or unavailable key and an answer older than the host's limit (at most 24 hours); HUMANITY PR #24 (merged, HUMANITY main `fb6a10f`) feeds it from the registry check, and a hand-trusted revoked key is then refused (EXECUTED from a fresh clone before the merge: 79 and 28 tests pass, 5 of 5 deliberate breaks caught). SIGNET can now sign a freshness note (PR #17, merged); HUMANITY PR #25 (open) lets a host require it, off by default. Not closed: the answer is only as fresh as the registry the host loads and nothing delivers registries or notes; a frozen copy still passes until its age passes the limit, unless a host requires notes (nothing does yet); a host that wires an always-yes source defeats it; the host's own `Admission::authority()` can still change trust |
| Approval integrity | 8.0 | 8.0 | 8.8 | A rule may set `max_age_ms`: approvals carry a signed time and stop counting once stale, shown against a running signet from Python, the Rust client and HUMANITY's issuer. HUMANITY applies the same rule itself and a production HUMANITY refuses to start without it or with an age different from the registry's. Rules without it never expire (asserted); clocks are trusted; approver removal needs a restart |
| Audit integrity | 7.5 | 8.8 | 9.1 | Refusal floods bounded, and signature floods too where a purpose sets a `rate` (off by default) with summary lines, disk floor, chained checkpoints. Log rotation into sealed segments that stay one chain, shown against a real signet with the anchor; an edited old segment found by the anchor and `verify-log`. Start-up does not recheck older segments (asserted) |
| External anchoring | 2.5 | 8.0 | 8.0 | Real Rekor witness: 6 entries made by 2 CI runs, 5 of 5 attacks caught each run. Production witness merged to main and scheduled; not confirmed running (needs the root-key variable and a first real checkpoint); the signing identity is in the owner's own repository |
| Failure handling | 8.5 | 9.0 | 9.2 | `busy`, a per-account share of the connection slots held across real accounts in CI (off by default), suppressed counts, missing trust memory stops the checker, missing `sigstore` fails closed |
| Independent verification | 5.0 | 9.0 | 9.2 | `rust/signet-verify`: another language, JSON reader and Ed25519 library, CLI for outside reviewers, in CI; now also the trust memory and the freshness check, held to the same 28 cases as the Python one (PR #17) |
| Integration | 6.0 | 6.0 | 7.4 | HUMANITY on the registry, the trust memory and the approval age it publishes. CNS's spine harness loads registries through `signet.trust` (CNS PR #199); a rollback is refused (EXECUTED here). Harness only, and its memory is created on first use, so a deleted memory file takes an old registry again (EXECUTED, T29). HERALD absent |
| Testing | 8.5 | 9.3 | 9.4 | 348 Python, 24 Rust here (46 Python and 2 Rust new in the freshness run, PR #17: 11 of 11 Python and 9 of 9 Rust deliberate breaks caught after two gaps were closed); earlier, 28 new tests (17 rotation, 4 connection share, 3 witness workflow, 4 signing rate; 7 against a real signet), 18 deliberate breaks of the new checks each caught; separate-accounts CI now 7 claims; no skips |
| Operational readiness | 4.5 | 7.5 | 7.8 | `signet status` (now across segments, with the live file's size), hardened systemd unit proven under systemd, separate-account CI, log rotation with start-up time bounded by `rotate_bytes`. Disk use still grows; no alert wiring, no deployed instance |
| Documentation | 9.0 | 9.2 | 9.2 | Evidence-tagged deliverables; README updated |
| Maintainability | 8.5 | 8.7 | 8.7 | Additive changes, one runtime dependency still; two new dev-only dependencies (hypothesis; sigstore in CI only) |
| **Mean** | **7.2** | **8.4** | **8.7** | 8.68 (sum 147.5 over 17, recomputed by running it) |

## Production blockers (must close before calling SIGNET production-grade trust infrastructure)

1. 🔴 **Keys are files.** No non-exporting device. The mission's own rule: do not claim hardware security when only an
   interface exists, so none is claimed.
2. 🟡 **CNS uses the checker memory in its harness only.** CNS's `signet_live` loads registries through `signet.trust`
   (CNS PR #199, merged): rollback, forks and resurrection refused within a run. It creates the memory when none
   exists, so it does not refuse a fresh start the way HUMANITY does (T29). No production CNS checker exists.
3. 🟡 **HUMANITY's kernel takes any trust set its host gives it, but now also asks a key status source.** The kernel
   cannot be built without a source (stack-kernel PR #103, merged). With the registry-fed source (HUMANITY PR #24,
   merged) a hand-trusted revoked key is refused. Still open: the source is only as fresh as the registry the host loads
   and nothing delivers registries; an always-yes source defeats it; `TrustSet::new` still has no limit; and the host can
   change trust through `Admission::authority()`. No production host exists yet. Closing it: a delivery path for
   fresh registries and notes, hosts that require the freshness note (built in SIGNET, PR #17, merged; HUMANITY PR #25
   is open and off by default), and the host's trust changes guarded.
4. 🟡 **Revocation reaches a correctly built kernel only when the host loads a newer registry** (within the host's
   answer limit at most), and a host handed a frozen registry copy is not told unless it requires the freshness note (asserted as a gap in HUMANITY
   for the check that asks for none). No restart or refresh loop exists, so a host that does not reload within the
   limit refuses every slip (fail closed). The freshness note is one more online key: if stolen, it can keep a frozen
   copy looking fresh to a host that has not seen the revocation (no worse than before). Closing it: a delivery path,
   and hosts that require notes.
5. 🔴 **The production witness is not confirmed running.** Merged to main (PR #8, 2026-11-27); scheduled hourly. Still
   needs: the `SIGNET_ROOT_KEY` repository variable (not readable from this session), a real signet publishing checkpoints to the `anchor` branch, and the anchor branch's protection confirmed
   (the rules API lists none today). Update 2026-12-10: checked again; no ruleset and no branch protection exist on
   `anchor`, and its README now says the ruleset is planned, so this is open, not unconfirmed. Later update 2026-12-10: the owner then created the ruleset `anchor-protection` (active, target `anchor` only, empty bypass list, rules block deletion and block force pushes), GitHub shows `anchor` as protected, and the anchor README now says it is in place (PR #30). The note above is left as written.
6. 🔴 **No real deployment.** The only owner machine is a one-account Chromebook container; the separation is proven
   in CI, not in use.

## Remaining weaknesses (not blockers, needed for 9.5)

- A rule without `max_age_ms` never expires (asserted); approvals with it trust the approver's and signet's clocks.
- Approver removal needs a restart.
- Disk use grows without bound (no segment is ever deleted, by choice); start-up does not recheck older segments.
- The connection share is off until set, and reserves nothing: enough accounts together can still fill the cap.
- A purpose's signing rate is off until set, is shared by all its callers, and starts again on restart.
- No Ed25519 edge-case vectors.
- The owner can witness a forked chain; only outside copies make that conflict found.
- No review yet by a person who did not write the fixes.

## What would make 9.5 defensible

Blockers 1 to 6 closed (a PKCS#11 or TPM key provider tested against a real device, a production CNS checker on the
checker memory that refuses a missing memory, the kernel requiring the window limit, a delivery path for fresh registries and notes, hosts requiring the freshness note, the witness running from main against real checkpoints, one deployment under separate
accounts). Approval expiry and log rotation are now built. With those, the low dimensions move to about: key custody 8.5,
integration 8.5, approval 9.0, audit 9.3, anchoring 9.0, operations 8.8, which brings the mean to about 9.3, and an
outside review is what would earn the rest.
