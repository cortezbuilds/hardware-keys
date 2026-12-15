"""An ephemeral, single-user WebAuthn relying party for the two lab clients."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import secrets
from time import monotonic

from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (AuthenticationResponse, PublicKeyCredentialUserEntity,
                            RegistrationResponse)


def require(condition):
    if not condition:
        raise ValueError("ceremony rejected")


class Lab:
    """One credential per run. Registration never replaces an enrolled identity."""

    def __init__(self, origin, *, resident=True, guard=None):
        self.guard = guard
        match = re.fullmatch(r"http://localhost:([1-9][0-9]{0,4})", origin)
        require(match and 1024 <= int(match[1]) <= 65535)
        self.origin = origin
        self.resident = resident
        self.rp = Fido2Server(
            {"id": "localhost", "name": "Hardware Keys lab"},
            verify_origin=lambda value: value == origin, verify_top_origin=reject_cross_origin,
            allowed_algorithms=[-7], timeout=120000)
        self.user = PublicKeyCredentialUserEntity(
            id=secrets.token_bytes(32), name="lab", display_name="Disposable test account")
        self.credential = None
        self.pending = None
        self.counter = 0
        self.logins = 0

    def begin(self, operation, *, challenge=None):
        require(operation in ("register", "login"))
        require((operation == "register") == (self.credential is None))
        if self.guard:
            self.guard()
        policy = "required" if self.resident else "discouraged"
        if operation == "register":
            options, state = self.rp.register_begin(
                self.user, resident_key_requirement=policy, user_verification="required",
                authenticator_attachment="cross-platform", challenge=challenge,
                extensions={"credProps": True} if self.resident else None)
        else:
            options, state = self.rp.authenticate_begin(
                None if self.resident else [self.credential],
                user_verification="required", challenge=challenge)
        self.pending = operation, state, monotonic() + 120
        return dict(options)

    def finish(self, operation, response):
        # Consume every challenge once, even on a failed verification.
        pending, self.pending = self.pending, None
        require(pending and pending[0] == operation and monotonic() < pending[2])
        if self.guard:
            self.guard()
        state = pending[1]
        require(response["type"] == "public-key" and response["id"] == response["rawId"])
        if self.resident:
            require(response.get("authenticatorAttachment") == "cross-platform")
        if operation == "register":
            result = RegistrationResponse.from_dict(response)
            data = self.rp.register_complete(state, result)
            key = data.credential_data
            require(key and key.credential_id == result.raw_id and key.credential_id)
            require(key.public_key[1] == 2 and key.public_key[-1] == 1)
            if self.resident:
                require(response.get("clientExtensionResults", {}).get("credProps", {})
                        .get("rk", True) is True)
        else:
            result = AuthenticationResponse.from_dict(response)
            handle = result.response.user_handle
            require(handle == self.user.id or (handle is None and not self.resident))
            key = self.rp.authenticate_complete(state, [self.credential], result)
            data = result.response.authenticator_data
            require(data.counter > self.counter or data.counter == self.counter == 0)
        require(not data.is_backup_eligible() and not data.is_backed_up())
        self.credential = key
        self.counter = data.counter
        if operation == "login":
            self.logins += 1
        return {"verified": True, "up": data.is_user_present(), "uv": data.is_user_verified()}


ASSETS = {"/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"),
          "/client.js": ("client.js", "text/javascript"), "/style.css": ("style.css", "text/css")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_body(self, status, content=b"", mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
                         "object-src 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(content)

    def host_ok(self):
        return self.headers.get_all("Host") == [self.server.lab.origin[7:]]

    def do_GET(self):
        if not self.host_ok() or self.path not in ASSETS:
            return self.send_body(404)
        name, mime = ASSETS[self.path]
        self.send_body(200, Path(__file__).with_name(name).read_bytes(), mime)

    def do_POST(self):
        try:
            require(self.host_ok() and self.headers.get_all("Origin") == [self.server.lab.origin])
            require(self.headers.get_content_type() == "application/json")
            require("Transfer-Encoding" not in self.headers)
            require(len(self.headers.get_all("Content-Length", [])) == 1)
            size = int(self.headers["Content-Length"])
            require(0 < size <= 65536)
            match = re.fullmatch(r"/(login|register)/(begin|finish)", self.path)
            require(match)
            payload = json.loads(self.rfile.read(size))
            operation, step = match.groups()
            require(type(payload) is dict)
            if step == "begin":
                require(not payload)
                reply = self.server.lab.begin(operation)
            else:
                reply = self.server.lab.finish(operation, payload)
        except Exception:
            return self.send_body(400, b'{"verified":false}')
        self.send_body(200, json.dumps(reply).encode())


class LocalServer(HTTPServer):
    """Loopback only. No account, identifier or credential survives process exit."""

    def __init__(self, *, guard=None):
        super().__init__(("127.0.0.1", 0), Handler)
        self.lab = Lab(f"http://localhost:{self.server_port}", guard=guard)

    def get_request(self):
        sock, client = super().get_request()
        sock.settimeout(4)
        return sock, client

    def handle_error(self, request, client_address):
        # A dropped browser connection must not print request data.
        pass


if __name__ == "__main__":
    with LocalServer() as server:
        print(server.lab.origin, flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
