"""match: compare signet's log with the ledger its signatures belong to.

WHY IT EXISTS

signet cannot tell whether what it signs is true, and a caller that was taken over still gets signatures (threat 13).
What it can do is remember, in a file that caller cannot write, every signature it made. Held against the caller's own
ledger, that memory shows what the ledger alone cannot:

  - a signature with no ledger row: a row was removed or rewritten after it was signed, or a signature was asked for
    and its row never written;
  - a ledger row with no signature here: its signature was not made by this signet, so the key was used elsewhere or
    this log was cut;
  - rows in another order than they were signed.

Somebody who owns both the ledger's database and the program that writes it can rebuild the ledger and have every row
signed again. The rebuilt ledger checks out. The first set of signatures is still in this log.

THE LIST

The ledger's side is a plain text file, one line for each signed row, in ledger order:

    <SHA-256 of the exact bytes that were signed, 64 lowercase hex> <the row's name, such as its number>

The library that owns the ledger writes it, because only it knows which bytes it had signed. signet stays ignorant of
what they mean.

WHEN THE TWO WERE TAKEN. Copy the log first, then take the list. Every signature in the copy must then be in the list.
Rows after the last one that matched may be newer than the copy: they are counted in `newer`, not reported as a
difference, and the next run covers them. Taken the other way round, a new signature looks like a removed row.

WHAT IT DOES NOT SHOW. That a row is true. A false row, signed in the ordinary way and left in place, matches. Nor
can it say why a signature has no row: a program that stopped between signing and saving leaves the same trace as a
removed row, so a person looks, and then names the line in `explained`. Somebody who controls signet's account as well
can rewrite the log; a checkpoint published elsewhere (`signet checkpoint`) is what shows that.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, Iterable, List, Tuple

from .log import entries, verify_file

_HEX = frozenset("0123456789abcdef")


class MatchError(ValueError):
    """A list that cannot be compared."""


@dataclass(frozen=True)
class Report:
    signed: int  # signatures in the log for this purpose
    listed: int  # rows in the list
    matched: int
    newer: int  # rows after the last one that matched: signed after the log was copied, or never signed here
    explained: int  # signatures with no row that the caller of this check accounted for
    not_in_ledger: List[Dict[str, Any]] = field(default_factory=list)  # the log entries
    not_in_log: List[str] = field(default_factory=list)  # the rows' names
    out_of_order: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.not_in_ledger or self.not_in_log or self.out_of_order)


def read_list(text: str) -> List[Tuple[str, str]]:
    """`(digest, name)` for each line, or MatchError. A digest twice is refused: two rows are never the same bytes."""
    rows: List[Tuple[str, str]] = []
    seen = set()
    for number, line in enumerate(text.splitlines(), 1):
        digest, gap, name = line.partition(" ")
        if len(digest) != 64 or not set(digest) <= _HEX or not gap or not name.strip():
            raise MatchError(f"line {number} of the list is not 64 lowercase hex characters, a space and a name")
        if digest in seen:
            raise MatchError(f"line {number} of the list repeats an earlier digest")
        seen.add(digest)
        rows.append((digest, name.strip()))
    return rows


def compare(log_entries: Iterable[Dict[str, Any]], rows: List[Tuple[str, str]], purpose: str,
            explained: Collection[int] = ()) -> Report:
    """Match each signature the log holds for `purpose` with the row of the same digest, each used once."""
    place = {digest: index for index, (digest, _name) in enumerate(rows)}
    used: Dict[int, int] = {}  # row index -> the log seq that signed it
    order: List[int] = []
    left: List[Dict[str, Any]] = []
    signed = 0
    for entry in log_entries:
        if entry["outcome"] != "signed" or entry["purpose"] != purpose:
            continue
        signed += 1
        index = place.get(entry["data_sha256"])
        if index is None or index in used:  # a second signature over one row's bytes is not that row's
            left.append(entry)
        else:
            used[index] = entry["seq"]
            order.append(index)
    known = set(explained)
    unknown = known - {entry["seq"] for entry in left}
    if unknown:
        raise MatchError(f"entries {sorted(unknown)} were explained, but they are not signatures without a row")
    last = max(used, default=-1)
    missing = [name for index, (_digest, name) in enumerate(rows) if index <= last and index not in used]
    newer = len(rows) - 1 - last
    if not used and rows:  # nothing in common is not "all of them are newer": it is the wrong log, or the wrong list
        missing, newer = [name for _digest, name in rows], 0
    moved, highest = [], -1
    for index in order:
        if index < highest:
            moved.append(rows[index][1])
        highest = max(highest, index)
    return Report(signed=signed, listed=len(rows), matched=len(used), newer=newer, explained=len(known),
                  not_in_ledger=[entry for entry in left if entry["seq"] not in known],
                  not_in_log=missing, out_of_order=moved)


def match_file(log: Path, rows: List[Tuple[str, str]], purpose: str, explained: Collection[int] = ()) -> Report:
    """`compare` over a log that verifies whole first: `LogError` when its own chain is broken."""
    verify_file(log)
    return compare(entries(log), rows, purpose, explained)
