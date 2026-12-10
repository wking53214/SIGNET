# signet outside anchor

This branch is the outside anchor for signet (see `docs/OUTSIDE_ANCHOR_v1.md` on main). It holds published
registries in `registries/` and signed log checkpoints in `checkpoints/`, numbered `000001.json`, `000002.json`, and
so on. Files are only ever added.

Status: this branch holds only this README today. No registry and no checkpoint has been published to it yet, so the
hourly witness job (from main) finds nothing to witness. The witness job only adds a `witness/` folder with new
commits and does not rewrite this file.

Protection: a ruleset that blocks force pushes and deletion, with no bypass, is planned and is not yet in place.
GitHub shows no branch protection and no ruleset on this branch (checked 2026-12-10). Until the owner sets it up,
nothing stops a force push or deletion here. The planned one-account setup (🟡) would stop a stolen publishing token
from rewriting history, not a takeover of the owning account.

Publish with a fine-grained token limited to this repository, with contents write only and no admin rights.
