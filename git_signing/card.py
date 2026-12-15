"""Bind the one PC/SC reader to the disposable public certificate from M1."""

import hashlib
from pathlib import Path
import re
import subprocess as sp
import time

from acceptance import checks, isolation
from acceptance.isolation import require
from acceptance.session import exact_config
from usb_checks import middleware
from usb_checks.__main__ import target

AGENT = b"no-allow-external-cache\npinentry-program /usr/bin/pinentry-qt\n"


def sandbox(home, *, public_only):
    home.mkdir(mode=0o700)
    env = isolation.environment(home)
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    (home / "common.conf").touch()
    options = "no-auto-key-retrieve\nauto-key-locate clear\nno-auto-check-trustdb\n"
    if public_only:
        options += "no-autostart\npinentry-mode error\n"
        (home / "gpg-agent.conf").write_bytes(b"disable-scdaemon\n")
    (home / "gpg.conf").write_text(options)
    return env


def query(env, *args, data=b""):
    """Read or import without permitting a PIN dialog. Never echo command output."""
    result = sp.run(["gpg", "--no-tty", "--batch", "--pinentry-mode", "error", *args],
                    env=env, cwd=env["GNUPGHOME"], capture_output=True, input=data, timeout=30)
    require(result.returncode == 0, "gpg-preflight-failed")
    return result.stdout


def certificate(raw):
    keys = {}
    expiry = []
    current = None
    for line in raw.decode().splitlines():
        fields = line.split(":")
        require(fields[0] not in ("sec", "ssb"), "secret-certificate")
        if fields[0] in ("pub", "sub"):
            require(len(fields) > 11 and current is None and fields[1] not in "erdin"
                    and fields[6].isdigit(), "invalid-key")
            expiry.append(int(fields[6]))
            roles = [role for role in "sea" if role in fields[11]]
            require(len(roles) == 1 and (fields[0] == "pub") == (roles[0] == "s"),
                    "invalid-key-role")
            current = roles[0]
        elif fields[0] == "fpr":
            require(current and current not in keys and len(fields) > 9
                    and re.fullmatch(checks.HEX, fields[9]), "ambiguous-key")
            keys[current] = fields[9]
            current = None
    require(not current and len(set(keys.values())) == 3, "missing-key")
    require(min(expiry) > time.time(), "expired-certificate")
    return tuple(keys[role] for role in "sea")


def public_keys(env, armored):
    require(armored.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
            and b"PRIVATE KEY" not in armored, "expected-public-armor")
    expected = certificate(query(env, "--no-autostart", "--with-colons", "--show-keys", data=armored))
    query(env, "--no-autostart", "--import", data=armored)
    require(certificate(query(env, "--with-colons", "--list-keys")) == expected,
            "import-mismatch")
    require(not list(Path(env["GNUPGHOME"]).glob("private-keys-v1.d/*")), "private-key-in-verifier")
    binary = query(env, "--export")
    require(binary, "empty-public-keyring")
    return expected, binary


def count(raw):
    fields = checks.one(raw.decode().splitlines(), "sigcount")
    require(len(fields) == 3 and fields[0].isdigit() and fields[1:] == ["", ""],
            "invalid-signature-count")
    return int(fields[0])


class Card:
    def __init__(self, home, env, port, expected, binary):
        self.home, self.env, self.port, self.expected = home, env, port, expected
        with target(port) as device:
            self.serial = device.serial_number
        self.reader = middleware.probe_card()
        self.scd = f"disable-ccid\nreader-port {self.reader}\n".encode("ascii")
        (home / "scdaemon.conf").write_bytes(self.scd)
        (home / "gpg-agent.conf").write_bytes(AGENT)
        query(env, "--no-autostart", "--import", data=binary)

    def inspect(self):
        with target(self.port) as device:
            require(device.serial_number == self.serial, "wrong-usb")
        require(middleware.reader_name() == self.reader, "wrong-reader")
        exact_config(self.home / "scdaemon.conf", self.scd)
        exact_config(self.home / "gpg-agent.conf", AGENT)
        status = query(self.env, "--with-colons", "--card-status")
        aid = middleware.card_id(status, self.reader, self.serial)
        _, slots = checks.card(status, self.reader, hashlib.sha256(aid).hexdigest())
        require(slots == self.expected, "card-certificate-mismatch")
        secret = query(self.env, "--with-colons", "--with-keygrip", "--list-secret-keys")
        files = {f.name for f in (self.home / "private-keys-v1.d").iterdir()}
        checks.key_inventory(secret, aid.decode("ascii"), slots, files)
        require(certificate(query(self.env, "--with-colons", "--list-keys")) == slots,
                "changed-certificate")
        return count(status)
