# SIGNET freshness notes, v1

Date: 2026-11-28 (RACE 9.10). Evidence tags: EXECUTED, INSPECTED, INFERRED, UNKNOWN.

## The problem

A registry has no time in it. Someone who serves a copy frozen from before a revocation looks the same as the real file,
and a host's own clock only says when the host received it. The kernel's key status limit (stack-kernel PR #103) counts
from that moment, so a frozen copy looks fresh until the host's limit passes.

## What this adds (EXECUTED: Python and Rust agree on 28 cases)

- The registry may list one `signet-freshness` key. The root key stays offline and signs registries only.
- `signet freshness` signs a note with that key: registry version, the registry's content digest, signet's clock.
- A checker gives `check_note` its own clock, an age limit (1 ms to 24 h) and a skew allowance (default 60 s). It refuses a
  stale note (at or over the limit, the kernel's rule), a note for another registry (version or content), a note signed
  by any key but the registry's current freshness key, and a note dated past the skew ahead.
- A registry without the key has freshness off and works as before. The registry format did not change.

## What it fixes and what it does not

| | |
|---|---|
| 🟢 A frozen or replayed old registry | After the limit its only notes are old; a newer note will not pair with it. |
| 🟠 Delivery | Nothing carries notes to hosts. A host that gets none refuses everything after its limit (fail closed). |
| 🟠 A taken-over signet account | It can sign false notes. That account already holds every key, so this adds no new reach. |
| 🟡 Clocks | The note's time is signet's clock, trusted within the skew. |
| 🟠 No consumer yet | Until HUMANITY requires a note and gives its time to the kernel, nothing is protected by this. |

## What the next step would be (not done; needs the owner's approval, in HUMANITY)

When the registry names a freshness key, HUMANITY's check would require a note and pass the note's time (never later
than the host's own clock, because the kernel refuses answers dated ahead) to the kernel as the answer's time, so the
kernel's limit counts from signet's time and not from when the host received the file. The kernel is unchanged. HUMANITY's
SIGNET pins move to the merged commit.

## Operating it

1. Add `"freshness_key_id": "..."` to the config, `signet keygen` the key, write a new registry version (`signet
   registry`), and give checkers the new file.
2. Run `signet freshness --config C --registry R --root-key HEX --out NOTE` on a timer shorter than the checkers' limit
   (every few minutes). The output is replaced whole, so a reader sees the old note or the new one.
3. Checkers fetch NOTE with the registry. UNKNOWN: how, since nothing delivers it today.
