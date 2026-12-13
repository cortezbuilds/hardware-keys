"""PC/SC and private GnuPG discovery after releasing raw USB."""

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

from . import ATR, require


def check_home(home):
    parent = home.parent.stat()
    require(home.is_absolute() and home.resolve() == home and not home.exists()
            and not home.is_symlink() and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700, "private_directory_required")
    default = Path.home() / ".gnupg"
    for host in (default, Path(os.getenv("GNUPGHOME", default))):
        require(not home.is_relative_to(host.resolve()), "host_home_forbidden")


def save_digest(path, value):
    with path.open("x", encoding="ascii") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(hashlib.sha256(value).hexdigest() + "\n")


def readers():
    from smartcard.System import readers as list_readers

    return list_readers()


def only_reader(found):
    require(len(found) == 1, "pcsc_reader_count")
    name = str(found[0])
    # Never admit a line break or directive from an untrusted reader name.
    require(re.fullmatch(r"(?:Pol Henarejos )?Pico (?:OpenPGP|Key) [a-zA-Z0-9 ._\[\]()-]+",
                         name), "unexpected_reader")
    return found[0]


def reader_name():
    """Check sole-reader selection for the acceptance worker without opening a card."""
    return str(only_reader(readers()))


def probe_card():
    reader = only_reader(readers())
    connection = reader.createConnection()
    try:
        connection.connect()
        require(bytes(connection.getATR()) == ATR, "pcsc_atr")
    finally:
        connection.release()
    return str(reader)


def card_id(status, reader, serial):
    # GnuPG writes Reader and AID on the same colon-delimited line.
    rows = [line for line in status.splitlines() if line.startswith(b"Reader:")]
    require(len(rows) == 1, "gpg_reader_count")
    aid = b"D276000124010304FFFE" + serial[:8].encode("ascii") + b"0000"
    expected = b"Reader:" + reader.encode("ascii") + b":AID:" + aid + b":openpgp-card:"
    require(rows[0] == expected, "gpg_card_mismatch")
    return aid


def discover(home, reader, serial):
    check_home(home)
    only_reader([reader])
    home.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                                     "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
    env.update(PATH="/usr/local/bin:/usr/bin:/bin", HOME=str(home.parent),
               GNUPGHOME=str(home), LC_ALL="C", SSH_ASKPASS_REQUIRE="never")
    (home / "scdaemon.conf").write_text(f"disable-ccid\nreader-port {reader}\n")
    (home / "gpg-agent.conf").write_text("enable-ssh-support\n")

    def run(program, *args):
        return subprocess.run(
            [program, "--homedir", str(home), *args], env=env, stdin=subprocess.DEVNULL,
            capture_output=True, check=True, timeout=20,
        ).stdout

    # Check the only reader each time. Some scdaemon versions interpret a
    # nonnumeric PC/SC name as slot zero. Also verify the actual returned name.
    try:
        for _ in range(3):
            require(reader_name() == reader, "pcsc_changed")
            status = run("gpg", "--no-options", "--batch", "--with-colons", "--card-status")
            aid = card_id(status, reader, serial)
        save_digest(home / "m09-card.sha256", aid)
    except BaseException:
        run("gpgconf", "--kill", "all")
        raise
    return {"pcsc": True, "same_card": True, "checks": 3}
