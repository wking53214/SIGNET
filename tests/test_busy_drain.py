"""A caller turned away at the cap still hears `busy`: the server reads the one request frame it was sent before it
answers, so closing the connection does not reset a caller that is still sending."""

import json
import socket
import struct

from instance import Instance
from signet.protocol import MAX_FRAME, read_frame


def test_a_large_request_sent_while_the_cap_is_full_still_gets_the_busy_frame(tmp_path):
    inst = Instance(tmp_path, timeout_ms=600000)
    doc = json.loads(inst.config.read_text())
    doc.update(max_connections=1)
    inst.config.write_text(json.dumps(doc))
    inst.start()
    held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    caller = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # The listening thread takes connections in the order they were made, so `held` has the only slot before
        # `caller` is looked at; no wait is needed to know the cap is full.
        held.connect(str(inst.socket))
        caller.connect(str(inst.socket))
        caller.settimeout(10)
        caller.sendall(struct.pack(">I", MAX_FRAME) + b"x" * MAX_FRAME)  # far more than the socket buffer holds
        reply = json.loads(read_frame(caller))
        assert reply["code"] == "busy" and reply["ok"] is False
    finally:
        caller.close()
        held.close()
        inst.kill()
