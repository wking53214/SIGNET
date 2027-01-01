"""signet match-log: signet's own log held against the ledger its signatures belong to (signet/match.py)."""

import hashlib

import pytest
from instance import DELTA_LABEL, ZETA_LABEL, Instance, cli

from signet.client import signer
from signet.match import MatchError, compare, read_list

PURPOSE = "delta-receipt"


def _row(n: int, text: str = "row") -> bytes:
    return DELTA_LABEL.encode() + f"{text} {n}".encode()


def _listed(rows) -> str:
    return "".join(f"{hashlib.sha256(data).hexdigest()} {name}\n" for name, data in rows)


@pytest.fixture()
def signed(tmp_path):
    """A real signet that signed five ledger rows, and one thing for another purpose."""
    box = Instance(tmp_path).start()
    sign = signer(box.socket, PURPOSE)
    rows = [(str(n), _row(n)) for n in range(1, 6)]
    for _name, data in rows:
        sign(data)
    signer(box.socket, "zeta-lock-result")(ZETA_LABEL.encode() + b"{}")
    yield box, rows, sign
    box.stop()


def _run(box, rows, *extra):
    path = box.root / "list.txt"
    path.write_text(_listed(rows))
    return cli("match-log", "--log", str(box.log), "--purpose", PURPOSE, "--list", str(path), *extra)


def test_a_ledger_that_was_left_alone_matches(signed):
    box, rows, _ = signed
    done = _run(box, rows)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "5 signatures for delta-receipt, 5 rows, 5 matched, 0 rows after" in done.stdout


def test_a_rebuilt_ledger_signed_again_is_found(signed):
    """The attack: change row 3, sign it and every later row again. Each new signature is real."""
    box, rows, sign = signed
    rebuilt = rows[:2] + [(str(n), _row(n, "changed")) for n in (3, 4, 5)]
    for _name, data in rebuilt[2:]:
        sign(data)
    done = _run(box, rebuilt)
    assert done.returncode == 1
    assert [line.split()[5] for line in done.stdout.splitlines() if "NOT IN LEDGER" in line] == ["2", "3", "4"]


def test_rows_cut_off_the_end_are_found(signed):
    box, rows, _ = signed
    done = _run(box, rows[:3])
    assert done.returncode == 1 and done.stdout.count("NOT IN LEDGER") == 2


def test_a_row_this_signet_never_signed_is_found(signed):
    box, rows, _ = signed
    done = _run(box, rows[:2] + [("2b", _row(99))] + rows[2:])
    assert done.returncode == 1 and "NOT IN LOG row 2b" in done.stdout


def test_rows_newer_than_the_log_are_counted_not_reported(signed):
    box, rows, _ = signed
    done = _run(box, rows + [("6", _row(6))])
    assert done.returncode == 0 and "1 rows after the last match" in done.stdout


def test_a_list_with_nothing_in_common_is_not_called_newer(signed):
    box, _rows, _ = signed
    done = _run(box, [("1", _row(70)), ("2", _row(71))])
    assert done.returncode == 1 and done.stdout.count("NOT IN LOG") == 2


def test_an_empty_log_does_not_vouch_for_a_ledger_with_rows(tmp_path):
    (tmp_path / "empty.log").write_bytes(b"")
    (tmp_path / "list.txt").write_text(_listed([("1", _row(1))]))
    done = cli("match-log", "--log", str(tmp_path / "empty.log"), "--purpose", PURPOSE, "--list",
               str(tmp_path / "list.txt"))
    assert done.returncode == 1 and "NOT IN LOG row 1" in done.stdout


def test_rows_in_another_order_are_found(signed):
    box, rows, _ = signed
    done = _run(box, [rows[0], rows[2], rows[1], *rows[3:]])
    assert done.returncode == 1 and "OUT OF ORDER" in done.stdout


def test_a_second_signature_over_the_same_row_is_found(signed):
    box, rows, sign = signed
    sign(rows[1][1])
    done = _run(box, rows)
    assert done.returncode == 1 and done.stdout.count("NOT IN LEDGER") == 1


def test_a_signature_whose_row_was_never_saved_can_be_explained_and_only_that_one(signed):
    box, rows, sign = signed
    sign(_row(6, "the program stopped here"))
    seq = str(box.log_lines()[-1]["seq"])
    assert _run(box, rows).returncode == 1
    assert _run(box, rows, "--explained", seq).returncode == 0
    wrong = _run(box, rows, "--explained", "0")  # entry 0 has its row: explaining it away is a mistake
    assert wrong.returncode == 2 and "not signatures without a row" in wrong.stderr


def test_a_refused_request_is_not_a_signature(signed):
    box, rows, sign = signed
    with pytest.raises(Exception, match="refused"):
        sign(b"no label")
    assert _run(box, rows).returncode == 0


def test_an_edited_log_is_refused_before_anything_is_compared(signed):
    box, rows, _ = signed
    box.stop()
    lines = box.log.read_text().splitlines(keepends=True)
    box.log.write_text("".join(lines[:2] + lines[3:]))
    done = _run(box, rows)
    assert done.returncode == 1 and "a line was removed" in done.stderr


@pytest.mark.parametrize("text", ["abc 1\n", "A" * 64 + " 1\n", "a" * 64 + "\n", "a" * 64 + " \n", "\n",
                                  f"{'a' * 64} 1\n{'a' * 64} 2\n"])
def test_a_list_that_could_be_misread_is_refused(text):
    with pytest.raises(MatchError):
        read_list(text)


def test_another_purpose_is_not_mixed_in():
    entry = {"seq": 0, "outcome": "signed", "purpose": "other", "data_sha256": "b" * 64}
    assert compare([entry], [], PURPOSE).ok
