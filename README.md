# signet outside anchor

This branch is the outside anchor for signet (see `docs/OUTSIDE_ANCHOR_v1.md` on main). It holds published
registries in `registries/` and signed log checkpoints in `checkpoints/`, numbered `000001.json`, `000002.json`, and
so on. Files are only ever added.

Status: this branch holds only this README today. No registry and no checkpoint has been published to it yet, so the
hourly witness job (from main) finds nothing to witness. The witness job only adds a `witness/` folder with new
commits and does not rewrite this file.

Protection: a branch ruleset named `anchor-protection` is in place. GitHub showed it active on 2026-12-10, targeting
only this branch, with an empty bypass list and two rules: block deletion and block force pushes (non-fast-forward
updates). Ordinary pushes that add commits are still allowed. It stops a stolen publishing token from rewriting or
deleting history. It does not stop a takeover of the owning account, because a repository admin can change or disable
the ruleset.

Publish with a fine-grained token limited to this repository, with contents write only and no admin rights.
