# SPDX-License-Identifier: GPL-3.0-only
"""Run the lab checks against a freshly built Linux NOR and USB double only."""
from pathlib import Path
import resource
import subprocess
import sys
from unittest.mock import patch

from fido2.ctap import CtapError, STATUS
from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import CTAPHID
from fido2.utils import websafe_encode
from fido2.webauthn import AttestationObject, CollectedClientData

from oath_lab import applet, flow
from . import cards, fido, workflow


class Controller:
    capabilities = 0x0C

    def __init__(self, process):
        self.p = process
        self.press = False

    def transfer(self, flags, data):
        self.p.stdin.write(bytes([flags]) + len(data).to_bytes(2, "big") + data)
        self.p.stdin.flush()
        visited, hi, lo = self.p.stdout.read(3)
        reply = self.p.stdout.read(hi * 256 + lo)
        assert len(reply) == hi * 256 + lo
        return visited, reply

    def call(self, cmd, data, event=None, on_keepalive=None):
        assert cmd == CTAPHID.CBOR
        visited, reply = self.transfer(int(self.press), data)
        if visited and on_keepalive:
            on_keepalive(STATUS.UPNEEDED)
        return reply

    def card(self, data):
        _, reply = self.transfer(2 + int(self.press), data)
        assert len(reply) >= 2
        return reply[:-2], int.from_bytes(reply[-2:], "big")

    def ready(self):
        self.press = True
        return True

    def reboot(self):
        self.p.stdin.write(bytes([4]))
        self.p.stdin.flush()


def ceremony(ctap, lab, pin, action):
    options = lab.begin(action)["publicKey"]
    create = action == "register"
    client = ClientPin(ctap)
    data = CollectedClientData.create("webauthn.create" if create else "webauthn.get",
                                      options["challenge"], lab.origin)
    perm = ClientPin.PERMISSION.MAKE_CREDENTIAL if create else ClientPin.PERMISSION.GET_ASSERTION
    token = client.get_pin_token(pin, perm, "localhost")
    args = dict(pin_uv_param=client.protocol.authenticate(token, data.hash),
                pin_uv_protocol=client.protocol.VERSION)
    fields = {"clientDataJSON": websafe_encode(data)}
    if create:
        user = {"id": lab.user.id, "name": lab.user.name, "displayName": lab.user.display_name}
        result = ctap.make_credential(data.hash, {"id": "localhost", "name": "Hardware Keys lab"},
                                      user, [{"alg": -7, "type": "public-key"}], options={"rk": True},
                                      extensions={"credProtect": 2}, **args)
        key = result.auth_data.credential_data
        key.public_key.verify(result.auth_data + data.hash, result.att_stmt["sig"])
        fields.update(attestationObject=websafe_encode(AttestationObject.create("none", result.auth_data, {})))
        raw = websafe_encode(key.credential_id)
    else:
        result = ctap.get_assertion("localhost", data.hash, **args)
        fields.update(userHandle=websafe_encode(result.user["id"]),
                      authenticatorData=websafe_encode(result.auth_data),
                      signature=websafe_encode(result.signature))
        raw = websafe_encode(result.credential["id"])
    response = {"id": raw, "rawId": raw, "type": "public-key", "response": fields,
                "authenticatorAttachment": "cross-platform"}
    assert lab.finish(action, response) == {"verified": True, "uv": True, "up": True}


def run(controller):
    # The simulated Core installs its public synthetic test credentials.
    user, admin = bytes(range(49, 55)), bytes(range(49, 57))
    exchange = controller.card
    peers = workflow.enroll(exchange, user, admin)
    state = peers.cards
    # The Linux controller advances simulated ticks without waiting in real time.
    with patch.object(cards, "time") as clock:
        clock.monotonic.side_effect = (10, 40)
        cards.exercise(exchange, state, user, admin, controller.ready)
    controller.press = False
    ctap = Ctap2(controller)
    fido._info(ctap, False, 1)
    try:
        ctap.make_credential(bytes(32), {"id": "localhost"}, {"id": bytes(32)},
                             [{"alg": -7, "type": "public-key"}], options={"rk": True})
    except CtapError as error:
        assert error.code == CtapError.ERR.PIN_NOT_SET
    else:
        raise AssertionError("resident registration before PIN setup")
    with patch.object(fido, "monotonic", side_effect=(10, 40)):
        fido._make(ctap, False)
    controller.ready()
    fido._make(ctap, True)

    def ask():
        return bytearray(user)

    def guard():
        assert controller.p.poll() is None

    pin = user.decode("ascii")
    ClientPin(ctap).set_pin(pin)
    fido._store(ctap, ask, guard)
    lab = fido._BrowserLab("http://localhost:17290", guard)
    ceremony(ctap, lab, pin, "register")
    ceremony(ctap, lab, pin, "login")
    fido._store(ctap, ask, guard, lab)
    cards.observe(exchange, state)
    otp = applet.Applet(exchange)
    flow.start(otp, expected_handle=peers.handle)
    controller.reboot()
    cards.observe(exchange, state)
    flow.finish(applet.Applet(exchange), otp.handle)
    fido._store(ctap, ask, guard, lab)
    lab.allowed = "login"
    ceremony(ctap, lab, pin, "login")
    fido._store(ctap, ask, guard, lab, delete=True)
    fido._absent(ctap, ask, lab)
    controller.reboot()
    cards.observe(exchange, state)
    fido._store(ctap, ask, guard)
    clean = applet.Applet(exchange)
    clean.select()
    assert clean.handle == otp.handle and not clean.inventory()
    workflow._unchanged(exchange, peers)


def main():
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("Use assertions and one verified output directory")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for variant in ("host", "instrumented"):
        path = Path(sys.argv[1]) / variant / "lab"
        with subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                run(Controller(proc))
            finally:
                proc.stdin.close()
            assert proc.wait(10) == 0
        print("Passed four-applet simulation, two cold reboots and scoped cleanup.", variant)


if __name__ == "__main__":
    main()
