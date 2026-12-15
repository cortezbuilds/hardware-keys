"""One libfido2 registration, with independent assertions for recovery."""

from cryptography.hazmat.primitives.asymmetric import ec
from fido2.webauthn import AuthenticationResponse

from . import libfido
from .rp import Lab, require


class Backup:
    def __init__(self, target, origin, ask):
        self.target = target
        self.lab = Lab(origin, resident=False)
        self.ask = ask

    def _exchange(self, action, challenge=None):
        target = self.target
        target.guard(target.path)
        operation = libfido.register if action == "register" else libfido.authenticate
        pin = self.ask()
        try:
            options = self.lab.begin(action, challenge=challenge)
            reply = operation(target.path, self.lab.origin, options, target.guard, pin)
        finally:
            pin[:] = bytes(len(pin))
        report = self.lab.finish(action, reply)
        require(report["verified"] and report["up"] and report["uv"])
        return reply

    def enroll(self):
        self._exchange("register")
        key = self.lab.credential.public_key
        return ec.EllipticCurvePublicNumbers(int.from_bytes(key[-2], "big"),
                                             int.from_bytes(key[-3], "big"),
                                             ec.SECP256R1()).public_key()

    def prove(self, challenge):
        reply = self._exchange("login", challenge)
        response = AuthenticationResponse.from_dict(reply).response
        return bytes(response.authenticator_data), bytes(response.client_data), response.signature
