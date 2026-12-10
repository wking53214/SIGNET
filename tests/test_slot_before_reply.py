"""A connection's slot is given back before its reply is written, so a caller that reads the reply and reconnects
never finds the slot still held (it was answered `busy` when the slot was given back after the reply)."""

import json
import threading

from instance import ZETA_LABEL, Instance
from signet import server as server_mod
from signet.client import request
from signet.config import load

ZETA = ZETA_LABEL.encode("ascii")


def test_the_slot_is_free_while_the_reply_is_still_being_written(tmp_path, monkeypatch):
    inst = Instance(tmp_path)
    doc = json.loads(inst.config.read_text())
    doc.update(max_connections=1, max_connections_per_account=1)
    inst.config.write_text(json.dumps(doc))
    srv, log = server_mod.build(load(inst.config))
    writing, go = threading.Event(), threading.Event()
    real, first = server_mod.write_frame, []

    def slow_write(sock, answer):
        if not first:  # only the first reply is held; it is "being written" until the test lets it go
            first.append(1)
            writing.set()
            assert go.wait(10)
        return real(sock, answer)

    monkeypatch.setattr(server_mod, "write_frame", slow_write)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    held = threading.Thread(target=lambda: request(inst.socket, "zeta-lock-result", ZETA + b"a", timeout=10),
                            daemon=True)
    held.start()
    try:
        assert writing.wait(10)  # the first reply is not yet written; with a cap of 1 its slot must already be free
        sig, _seq = request(inst.socket, "zeta-lock-result", ZETA + b"b", timeout=10)
        assert sig
    finally:
        go.set()
        held.join(10)
        srv.shutdown()
        srv.server_close()
        log.close()
