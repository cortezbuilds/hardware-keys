"""N01. Sign a scratch commit and annotated tag on the existing M1 card."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import termios
import tty

from acceptance import isolation
from acceptance.__main__ import emit
from acceptance.isolation import Stop, require
from acceptance.session import QT
from usb_checks import CheckFailed
from .card import Card, public_keys, sandbox
from .verify import verify


def baseline():
    settings = sp.check_output(["git", "config", "--global", "--null", "--includes", "--list"],
                               stderr=sp.DEVNULL, timeout=10)
    return isolation.current(), hashlib.sha256(settings).digest()


def ready():
    require(os.isatty(0), "needs-terminal")
    original = termios.tcgetattr(0)
    try:
        tty.setcbreak(0)
        print("Matched the M1 card and certificate. Press Enter to sign the commit and tag. "
              "Use local pinentry only for the board user PIN.", file=sys.stderr, flush=True)
        require(os.read(0, 1) in (b"\n", b"\r"), "canceled")
    finally:
        termios.tcsetattr(0, termios.TCSAFLUSH, original)


def git(repo, env, *args):
    result = sp.run(["git", "-c", "user.name=Hardware Keys Lab",
                     "-c", "user.email=lab@example.invalid", "-c", "gpg.format=openpgp", *args],
                    env=env, cwd=repo, stdin=sp.DEVNULL, capture_output=True, timeout=180)
    require(result.returncode == 0, "git-" + args[0] + "-failed")


def exercise(root, card, public, ring, evidence):
    repo = root / "repo"
    repo.mkdir(mode=0o700)
    git(repo, card.env, "init", "--template=", "--initial-branch=lab", "--object-format=sha1")
    signer = card.expected[0]
    before = card.inspect()
    ready()
    require(card.inspect() == before, "signing-count-changed")
    # Keep one isolated agent alive across both operations. Do not retry on failure.
    actions = (("commit", "-S" + signer + "!", "--allow-empty", "-m", "Lab commit"),
               ("tag", "-u", signer + "!", "-m", "Lab tag", "lab-v1", "HEAD"))
    for index, args in enumerate(actions, 1):
        kind = args[0]
        evidence["phase"] = kind
        git(repo, card.env, *args)
        require(card.inspect() == before + index, "wrong-signature-count")
        verify(repo, public, ring, signer, tag=kind == "tag")
        evidence[kind] = {"git_verified": True, "gpgv_verified": True, "tamper_rejected": True}
        evidence["counter_delta"] = index
    del evidence["phase"]


def run(root, port, cert, evidence):
    public = sandbox(root / "verify", public_only=True)
    require(QT.is_file() and os.access(QT, os.X_OK), "missing-pinentry")
    require(shutil.which("gpgv", path=public["PATH"]), "missing-gpgv")
    expected, binary = public_keys(public, cert.read_bytes())
    ring = root / "public.gpg"
    ring.write_bytes(binary)
    home = root / "sign"
    env = sandbox(home, public_only=False)
    try:
        card = Card(home, env, port, expected, binary)
        exercise(root, card, public, ring, evidence)
    except (Exception, KeyboardInterrupt):
        # Preserve the first failure if shutdown also fails.
        try:
            isolation.stop_agent(home, env)
        except (Exception, KeyboardInterrupt):
            evidence["cleanup_failed"] = True
        raise
    else:
        isolation.stop_agent(home, env)


def main(port, cert):
    evidence = {}
    try:
        before = baseline()
        try:
            with tempfile.TemporaryDirectory(prefix="keys-n01-", dir="/tmp") as work:
                run(Path(work), port, cert, evidence)
        finally:
            try:
                evidence["host_unchanged"] = baseline() == before
            except (Exception, KeyboardInterrupt):
                evidence["host_unchanged"] = None
        require(evidence["host_unchanged"] is not None, "host-check-failed")
        require(evidence["host_unchanged"], "host-state-changed")
    except (Stop, CheckFailed) as error:
        emit("N01", "fail", reason=str(error), **evidence)
    except (Exception, KeyboardInterrupt):
        emit("N01", "blocked", reason="local-command-or-middleware", **evidence)
    else:
        emit("N01", "pass", **evidence)
        return 0
    return 1


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="confirmed native USB port path")
    parser.add_argument("cert", type=Path, help="M1 armored public certificate")
    sys.exit(main(**vars(parser.parse_args())))
