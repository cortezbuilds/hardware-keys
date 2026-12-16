# SPDX-License-Identifier: GPL-3.0-only
"""Isolated software GnuPG post-quantum encryption check, without card access."""
import os
from pathlib import Path
import resource
import subprocess
import tempfile

from acceptance.isolation import agent_socket, current, require, stop_agent

UID = "Experimental fixture <pq@fixture.invalid>"
DATA = bytes(range(256)) + bytes(64)


def exercise(home, env):
    def gpg(*args, data=b"", success=True):
        result = subprocess.run(
            ["gpg", "--no-options", "--batch", "--no-tty", "--disable-dirmngr",
             "--no-auto-key-locate", "--no-auto-key-retrieve", "--no-auto-key-upload",
             "--pinentry-mode", "loopback", "--passphrase", "", "--status-fd", "2", *args],
            env=env, cwd=home, capture_output=True, input=data, timeout=30)
        require((result.returncode == 0) if success else (result.returncode > 0),
                "unexpected-gpg-result")
        return result.stdout, result.stderr

    gpg("--quick-generate-key", UID, "pqc", "default", "1d")
    listing, _ = gpg("--with-colons", "--list-keys")
    rows = [s.split(b":") for s in listing.splitlines() if s.startswith((b"pub:", b"sub:"))]
    require(len(rows) == 2 and rows[0][0] == b"pub" and rows[1][0] == b"sub", "key-count")
    sub = rows[1]
    require(len(sub) > 16 and sub[3] == b"8" and sub[16] == b"ky768_bp256" and b"e" in sub[11],
            "unexpected-pqc-subkey")
    ciphertext, _ = gpg("--require-pqc-encryption", "--recipient", UID, "--encrypt", data=DATA)
    clear, status = gpg("--decrypt", data=ciphertext)
    require(clear == DATA and b"[GNUPG:] DECRYPTION_OKAY" in status, "roundtrip")
    recipients = [line.split()[2:4] for line in status.splitlines()
                  if line.startswith(b"[GNUPG:] ENC_TO ")]
    require(recipients == [[sub[4], sub[3]]], "unexpected-encryption-key")
    _, bad = gpg("--decrypt", data=ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), success=False)
    require(b"[GNUPG:] DECRYPTION_FAILED" in bad and b"[GNUPG:] BADMDC" in bad
            and b"[GNUPG:] DECRYPTION_OKAY" not in bad, "missing-integrity-rejection")
    return len(ciphertext)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    before = current()
    with tempfile.TemporaryDirectory(prefix="pq-gpg-", dir="/tmp") as tmp:
        home = Path(tmp) / "gnupg"
        home.mkdir(mode=0o700)
        env = dict(PATH="/usr/local/bin:/usr/bin:/bin", LC_ALL="C", HOME=tmp,
                   GNUPGHOME=str(home), SSH_ASKPASS_REQUIRE="never")
        (home / "common.conf").touch()
        (home / "gpg-agent.conf").write_text(
            "disable-scdaemon\npinentry-program /bin/false\nno-allow-external-cache\n")
        socket = agent_socket(home, env).with_name("S.gpg-agent")
        require(not socket.exists() and not socket.is_symlink(), "unexpected-agent")
        try:
            size = exercise(home, env)
        finally:
            stop_agent(home, env)
    require(current() == before, "host-state-changed")
    print("GnuPG software PQC encryption verified, altered input rejected. Ciphertext bytes", size)


if __name__ == "__main__":
    main()
