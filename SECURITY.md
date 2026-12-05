# Security policy

Status: draft, 2026-12-05. SIGNET holds signing keys and sits on the trust path of the systems that use it, so reports matter here. It also has one maintainer and no outside review (README, "Ceilings code cannot fix"). Read this with the README's "Threat model, purple-teamed" and "Limits".

## Reporting a vulnerability

Please report privately. Do not put exploit details in a public issue or pull request.

- Use GitHub's private form: https://github.com/wking53214/SIGNET/security/advisories/new, or the "Report a vulnerability" button on this repository's Security tab.
- If that form is unavailable, open a public issue titled "security contact request" with **no technical details**, and a private channel will be arranged.

Useful in a report: the commit you tested, what you did, what you expected, what happened, and whether it needs a particular configuration.

If you run SIGNET and a key is lost or stolen, that is an operations problem and not a report: follow `docs/KEY_RECOVERY_v1.md`.

## What counts as a new finding

A way around something the threat model says holds. Rows are numbered in the README:

- getting a signature you should not have: another account's purpose (rows 2 and 3), signet's own registry or log key (row 4), or an approval-gated purpose with fewer approvals than its rule needs (rows 18 to 20);
- getting a signature that never reaches the log (row 8), or editing, removing or reordering log lines without being found (row 9);
- making a checker accept a forged or rolled-back registry (rows 10 and 11);
- making a client accept a forged or malformed reply, or send bytes to something that is not SIGNET when `expected_uid` is set (rows 7 and 16);
- two readers disagreeing about the same file or message (row 5), taking over the socket (row 6), or a flood that releases signatures or fills the disk open instead of closed (row 15);
- defeating an anchored history once `signet_anchor` is in use (row 23).

## What is already known, not a new report

The README lists these as residual: an allowed caller that is taken over still gets signatures for its own purpose (row 13); root or SIGNET's own account can read the keys and rewrite the whole log (row 14); running SIGNET and its callers as one account gives no separation (row 17); approvers can be shown a misleading summary (row 21); keys are files; there is no hardware key custody yet. A way around a limit it claims to hold is still a report.

## Scope

In scope: `signet/`, `signet_anchor/`, the Rust crates in `rust/`, and the files in `deploy/`.

Out of scope here, and reported to their own repositories: the systems that call SIGNET (STACK-Kernel, CNS, HUMANITY, and others).

## What to expect

There is one maintainer and no service level. No response time is promised. Reports are read, reproduced where possible, and fixed in the order of how much of SIGNET's claims they break. A fix lands on `main` with a CHANGELOG note that says what was wrong and what the fix does not cover. There are no release tags, so the only supported version is `main`.

If a report is valid you will be told, and credited in the CHANGELOG unless you ask not to be.
